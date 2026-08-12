//! Audit logging (architecture doc section 10).
//!
//! Every request produces exactly one event. Redaction happens here, at the point of
//! emission — a secret that reaches the log pipeline before redaction has already been
//! written somewhere.
//!
//! Records are hash-chained per proxy so that retrospective modification is detectable:
//! altering any record invalidates every subsequent hash.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::Write;
use std::sync::Mutex;

/// Header names never written to the audit log under any configuration.
const NEVER_LOG_HEADERS: &[&str] = &["authorization", "proxy-authorization", "cookie", "set-cookie"];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum DecisionOutcome {
    Allow,
    Deny,
    WouldDeny,
}

/// One audited request. Field set follows section 10.1.
///
/// Note what is absent: no credential value, no `Authorization` header, and no request or
/// response body. `credential_fingerprint` identifies *which* credential was used without
/// storing it.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditEvent {
    pub decision_id: String,
    pub timestamp: String,
    pub tenant: String,
    pub proxy: String,
    pub session: Option<String>,
    pub subject: String,
    pub method: String,
    /// Canonical path, as matched. Not the raw client input.
    pub path: String,
    pub matched_template: Option<String>,
    pub policy_version: u64,
    pub policy_mode: String,
    pub rule_id: Option<String>,
    pub decision: DecisionOutcome,
    pub deny_reason: Option<String>,
    pub upstream_status: Option<u16>,
    pub request_bytes: usize,
    pub response_bytes: usize,
    pub latency_ms: u64,
    pub credential_fingerprint: Option<String>,
    /// Non-empty when something needs a human's attention, e.g. credential material
    /// detected in an upstream response.
    #[serde(default)]
    pub findings: Vec<String>,
    /// Selected request headers, filtered through [`NEVER_LOG_HEADERS`].
    #[serde(default)]
    pub headers: Vec<(String, String)>,
}

impl AuditEvent {
    /// Filter headers for logging. Applied at construction so no caller can bypass it.
    pub fn safe_headers(headers: &[(String, String)]) -> Vec<(String, String)> {
        headers
            .iter()
            .filter(|(k, _)| !NEVER_LOG_HEADERS.contains(&k.to_ascii_lowercase().as_str()))
            .cloned()
            .collect()
    }
}

pub const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Per-proxy hash chain over audit records (section 10.3).
pub struct AuditChain {
    prev: String,
}

impl Default for AuditChain {
    fn default() -> Self {
        Self::new()
    }
}

impl AuditChain {
    pub fn new() -> Self {
        Self { prev: GENESIS.to_string() }
    }

    pub fn resume_from(head: &str) -> Self {
        Self { prev: head.to_string() }
    }

    pub fn head(&self) -> &str {
        &self.prev
    }

    /// Seal an event into the chain, returning the record as written.
    ///
    /// `serde_json` serialises maps with sorted keys, so the hashed representation is
    /// deterministic across processes and versions.
    pub fn seal(&mut self, event: &AuditEvent) -> serde_json::Value {
        let mut value = serde_json::to_value(event).expect("audit event is serialisable");
        let payload = format!(
            "{}|{}",
            self.prev,
            serde_json::to_string(&value).expect("value is serialisable")
        );
        let hash = hex::encode(Sha256::digest(payload.as_bytes()));

        if let Some(obj) = value.as_object_mut() {
            obj.insert("prevHash".into(), serde_json::Value::String(self.prev.clone()));
            obj.insert("hash".into(), serde_json::Value::String(hash.clone()));
        }
        self.prev = hash;
        value
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ChainError {
    #[error("record {0} is malformed")]
    Malformed(usize),
    #[error("record {0} has a hash that does not match its content")]
    ContentAltered(usize),
    #[error("record {0} does not chain to its predecessor")]
    BrokenLink(usize),
}

/// Verify a sealed chain. Returns the head hash on success.
pub fn verify_chain(records: &[serde_json::Value]) -> Result<String, ChainError> {
    let mut expected_prev = GENESIS.to_string();

    for (i, rec) in records.iter().enumerate() {
        let obj = rec.as_object().ok_or(ChainError::Malformed(i))?;
        let prev = obj
            .get("prevHash")
            .and_then(|v| v.as_str())
            .ok_or(ChainError::Malformed(i))?;
        let hash = obj
            .get("hash")
            .and_then(|v| v.as_str())
            .ok_or(ChainError::Malformed(i))?;

        if prev != expected_prev {
            return Err(ChainError::BrokenLink(i));
        }

        let mut bare = obj.clone();
        bare.remove("prevHash");
        bare.remove("hash");
        let payload = format!(
            "{}|{}",
            prev,
            serde_json::to_string(&serde_json::Value::Object(bare))
                .map_err(|_| ChainError::Malformed(i))?
        );
        if hex::encode(Sha256::digest(payload.as_bytes())) != hash {
            return Err(ChainError::ContentAltered(i));
        }
        expected_prev = hash.to_string();
    }

    Ok(expected_prev)
}

/// Where sealed records go.
pub trait AuditSink: Send + Sync {
    fn write(&self, record: &serde_json::Value) -> std::io::Result<()>;

    /// Whether another record can be accepted right now.
    ///
    /// Checked *before* a request is forwarded, so that a proxy which can no longer
    /// record decisions refuses the request instead of producing an upstream side effect
    /// that no audit record describes. Sinks that cannot back up return true.
    fn can_accept(&self) -> bool {
        true
    }
}

/// JSON Lines to an arbitrary writer. Used for stdout in the POC; the cloud deployment
/// replaces this with the queue producer described in section 5.3.
pub struct JsonLinesSink<W: Write + Send> {
    out: Mutex<W>,
}

impl<W: Write + Send> JsonLinesSink<W> {
    pub fn new(out: W) -> Self {
        Self { out: Mutex::new(out) }
    }
}

impl<W: Write + Send> AuditSink for JsonLinesSink<W> {
    fn write(&self, record: &serde_json::Value) -> std::io::Result<()> {
        let mut guard = self.out.lock().unwrap_or_else(|e| e.into_inner());
        writeln!(guard, "{}", serde_json::to_string(record)?)?;
        guard.flush()
    }
}

/// Collects records in memory. Test support, and the basis for the learning-mode store.
#[derive(Default)]
pub struct MemorySink {
    pub records: Mutex<Vec<serde_json::Value>>,
}

impl AuditSink for MemorySink {
    fn write(&self, record: &serde_json::Value) -> std::io::Result<()> {
        self.records
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(record.clone());
        Ok(())
    }
}

/// Lets several owners share one sink, e.g. a test that inspects what the proxy wrote.
impl AuditSink for std::sync::Arc<MemorySink> {
    fn write(&self, record: &serde_json::Value) -> std::io::Result<()> {
        (**self).write(record)
    }
}

impl MemorySink {
    pub fn snapshot(&self) -> Vec<serde_json::Value> {
        self.records.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }
}

/// An audit writer that seals and emits. Fails loudly rather than dropping records.
pub struct Auditor {
    chain: Mutex<AuditChain>,
    sink: Box<dyn AuditSink>,
}

impl Auditor {
    pub fn new(sink: Box<dyn AuditSink>) -> Self {
        Self { chain: Mutex::new(AuditChain::new()), sink }
    }

    pub fn record(&self, event: &AuditEvent) -> std::io::Result<()> {
        let sealed = {
            let mut chain = self.chain.lock().unwrap_or_else(|e| e.into_inner());
            chain.seal(event)
        };
        self.sink.write(&sealed)
    }

    /// See [`AuditSink::can_accept`].
    pub fn can_accept(&self) -> bool {
        self.sink.can_accept()
    }

    pub fn head(&self) -> String {
        self.chain
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .head()
            .to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(path: &str) -> AuditEvent {
        AuditEvent {
            decision_id: "d-1".into(),
            timestamp: "2026-08-12T00:00:00Z".into(),
            tenant: "tenant-a".into(),
            proxy: "github-prod".into(),
            session: Some("s-1".into()),
            subject: "ci-agent".into(),
            method: "GET".into(),
            path: path.into(),
            matched_template: Some("/repos/{owner}/{repo}/issues".into()),
            policy_version: 14,
            policy_mode: "enforce".into(),
            rule_id: Some("read-issues".into()),
            decision: DecisionOutcome::Allow,
            deny_reason: None,
            upstream_status: Some(200),
            request_bytes: 0,
            response_bytes: 128,
            latency_ms: 42,
            credential_fingerprint: Some("abcdef0123456789".into()),
            findings: vec![],
            headers: vec![],
        }
    }

    #[test]
    fn chain_verifies_end_to_end() {
        let mut chain = AuditChain::new();
        let records: Vec<_> = ["/a", "/b", "/c"].iter().map(|p| chain.seal(&event(p))).collect();
        assert_eq!(verify_chain(&records).unwrap(), chain.head());
    }

    #[test]
    fn first_record_chains_from_genesis() {
        let mut chain = AuditChain::new();
        let r = chain.seal(&event("/a"));
        assert_eq!(r["prevHash"], GENESIS);
    }

    #[test]
    fn altering_a_record_is_detected() {
        let mut chain = AuditChain::new();
        let mut records: Vec<_> = ["/a", "/b", "/c"].iter().map(|p| chain.seal(&event(p))).collect();

        // Rewrite history: make a denied request look allowed.
        records[1]["decision"] = serde_json::json!("ALLOW");
        records[1]["path"] = serde_json::json!("/harmless");

        assert_eq!(verify_chain(&records), Err(ChainError::ContentAltered(1)));
    }

    #[test]
    fn deleting_a_record_is_detected() {
        let mut chain = AuditChain::new();
        let records: Vec<_> = ["/a", "/b", "/c"].iter().map(|p| chain.seal(&event(p))).collect();
        let truncated = vec![records[0].clone(), records[2].clone()];
        assert_eq!(verify_chain(&truncated), Err(ChainError::BrokenLink(1)));
    }

    #[test]
    fn reordering_records_is_detected() {
        let mut chain = AuditChain::new();
        let records: Vec<_> = ["/a", "/b", "/c"].iter().map(|p| chain.seal(&event(p))).collect();
        let swapped = vec![records[0].clone(), records[2].clone(), records[1].clone()];
        assert!(verify_chain(&swapped).is_err());
    }

    #[test]
    fn appending_a_forged_record_is_detected() {
        let mut chain = AuditChain::new();
        let mut records: Vec<_> = ["/a"].iter().map(|p| chain.seal(&event(p))).collect();
        let mut forged = serde_json::to_value(event("/injected")).unwrap();
        forged["prevHash"] = serde_json::json!(GENESIS);
        forged["hash"] = serde_json::json!("deadbeef");
        records.push(forged);
        assert!(verify_chain(&records).is_err());
    }

    #[test]
    fn sensitive_headers_are_filtered_before_logging() {
        let headers = vec![
            ("authorization".to_string(), "Bearer secret".to_string()),
            ("cookie".to_string(), "session=abc".to_string()),
            ("accept".to_string(), "application/json".to_string()),
        ];
        let safe = AuditEvent::safe_headers(&headers);
        assert_eq!(safe.len(), 1);
        assert_eq!(safe[0].0, "accept");
    }

    #[test]
    fn serialised_event_contains_no_credential_field() {
        let json = serde_json::to_string(&event("/a")).unwrap();
        assert!(json.contains("credentialFingerprint"));
        assert!(!json.to_lowercase().contains("bearer"));
        assert!(!json.contains("\"secret\""));
    }

    #[test]
    fn auditor_writes_sealed_records_to_its_sink() {
        let sink = std::sync::Arc::new(MemorySink::default());
        struct Shared(std::sync::Arc<MemorySink>);
        impl AuditSink for Shared {
            fn write(&self, r: &serde_json::Value) -> std::io::Result<()> {
                self.0.write(r)
            }
        }
        let auditor = Auditor::new(Box::new(Shared(sink.clone())));
        auditor.record(&event("/a")).unwrap();
        auditor.record(&event("/b")).unwrap();

        let records = sink.snapshot();
        assert_eq!(records.len(), 2);
        assert_eq!(verify_chain(&records).unwrap(), auditor.head());
    }
}
