//! The data plane request lifecycle (architecture doc section 6).
//!
//! Order matters and is not negotiable: authenticate, canonicalise, evaluate, inject,
//! forward, filter, audit. Every step runs against the canonical form, and the upstream
//! request is rebuilt from it rather than relayed.

use crate::audit::{AuditEvent, Auditor, DecisionOutcome};
use crate::canon::{canonicalise, CanonicalRequest};
use crate::config::{authenticate, Config};
use crate::credential::{CredentialBroker, SecretScanner};
use crate::learn::{LearnConfig, Learner, Observation};
use crate::policy::{ClientIdentity, DenyReason, Mode, Outcome, Policy};
use axum::body::Body;
use axum::extract::State;
use axum::http::{Request, Response, StatusCode};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Response headers never passed back to the client.
const RESPONSE_STRIP: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "transfer-encoding",
    "upgrade",
    "content-length",
    // We force identity encoding upstream so bodies can be inspected; if an upstream
    // compresses anyway, the header would misdescribe what we return after redaction.
    "content-encoding",
];

/// Fixed-window rate limiter, keyed by rule and subject.
#[derive(Default)]
pub struct RateLimiter {
    windows: Mutex<HashMap<String, (u64, u32)>>,
}

impl RateLimiter {
    /// Returns true if the request is within budget.
    pub fn check(&self, key: &str, limit: u32, window_secs: u64) -> bool {
        if window_secs == 0 {
            return true;
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let bucket = now / window_secs;

        let mut w = self.windows.lock().unwrap_or_else(|e| e.into_inner());
        let entry = w.entry(key.to_string()).or_insert((bucket, 0));
        if entry.0 != bucket {
            *entry = (bucket, 0);
        }
        if entry.1 >= limit {
            return false;
        }
        entry.1 += 1;
        true
    }
}

/// The workload-facing router. Everything arriving here is hostile input, so every
/// method and path lands on the same handler rather than being routed selectively.
pub fn data_router(state: Arc<ProxyState>) -> axum::Router {
    axum::Router::new()
        .fallback(axum::routing::any(handle))
        .with_state(state)
}

pub struct ProxyState {
    pub config: Config,
    pub policy: Policy,
    pub broker: CredentialBroker,
    pub auditor: Auditor,
    pub learner: Mutex<Learner>,
    pub scanner: SecretScanner,
    pub http: reqwest::Client,
    pub limiter: RateLimiter,
}

impl ProxyState {
    pub fn new(
        config: Config,
        policy: Policy,
        broker: CredentialBroker,
        auditor: Auditor,
    ) -> anyhow::Result<Arc<Self>> {
        let http = reqwest::Client::builder()
            // Following redirects would turn the proxy into an SSRF primitive with a
            // credential attached (section 6.3).
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_millis(config.upstream.timeout_ms))
            .build()?;

        Ok(Arc::new(Self {
            config,
            policy,
            broker,
            auditor,
            learner: Mutex::new(Learner::new(LearnConfig::default())),
            scanner: SecretScanner::new(),
            http,
            limiter: RateLimiter::default(),
        }))
    }
}

fn now_rfc3339() -> String {
    time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string())
}

/// Client-facing error body. Deliberately uniform: distinguishing "denied by policy"
/// from "no such path" tells a probing agent which paths exist (section 16.8). The
/// detail lives in the tenant's audit log, retrievable by decision id.
fn client_error(status: StatusCode, decision_id: &str) -> Response<Body> {
    let body = serde_json::json!({
        "error": match status {
            StatusCode::UNAUTHORIZED => "unauthenticated",
            StatusCode::FORBIDDEN => "request denied by policy",
            StatusCode::BAD_REQUEST => "request rejected",
            StatusCode::PAYLOAD_TOO_LARGE => "request too large",
            StatusCode::TOO_MANY_REQUESTS => "rate limit exceeded",
            StatusCode::SERVICE_UNAVAILABLE => "proxy temporarily unable to serve",
            _ => "request failed",
        },
        "decisionId": decision_id,
    });
    Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .expect("static response is valid")
}

#[allow(clippy::too_many_arguments)]
fn base_event(
    state: &ProxyState,
    decision_id: &str,
    subject: &str,
    method: &str,
    path: &str,
    session: Option<String>,
    started: Instant,
) -> AuditEvent {
    AuditEvent {
        decision_id: decision_id.to_string(),
        timestamp: now_rfc3339(),
        tenant: state.config.tenant.clone(),
        proxy: state.config.proxy.clone(),
        session,
        subject: subject.to_string(),
        method: method.to_string(),
        path: path.to_string(),
        matched_template: None,
        policy_version: state.policy.metadata.version,
        policy_mode: format!("{:?}", state.policy.metadata.mode).to_lowercase(),
        rule_id: None,
        decision: DecisionOutcome::Deny,
        deny_reason: None,
        upstream_status: None,
        request_bytes: 0,
        response_bytes: 0,
        latency_ms: started.elapsed().as_millis() as u64,
        credential_fingerprint: None,
        findings: Vec::new(),
        headers: Vec::new(),
    }
}

fn emit(state: &ProxyState, event: &AuditEvent) {
    if let Err(e) = state.auditor.record(event) {
        // Audit is the billing source of truth and the forensic record. A failure to
        // write is a real incident, not a debug detail.
        tracing::error!(error = %e, "failed to write audit record");
    }
}

fn deny_reason_str(r: &DenyReason) -> String {
    match r {
        DenyReason::NoMatchingAllowRule => "no matching allow rule".into(),
        DenyReason::ExplicitDenyRule(id) => format!("explicit deny rule `{id}`"),
        DenyReason::ConstraintFailed { rule, detail } => {
            format!("constraint failed on rule `{rule}`: {detail}")
        }
        DenyReason::UnknownSubject => "client identity does not match any policy subject".into(),
        DenyReason::DefaultDeny => "default deny".into(),
        DenyReason::RateLimited(id) => format!("rate limit exceeded on rule `{id}`"),
    }
}

pub async fn handle(State(state): State<Arc<ProxyState>>, req: Request<Body>) -> Response<Body> {
    let started = Instant::now();
    let decision_id = uuid::Uuid::new_v4().to_string();

    let method = req.method().as_str().to_string();
    let raw_path = req.uri().path().to_string();
    let raw_query = req.uri().query().map(|s| s.to_string());

    let mut raw_headers: Vec<(String, String)> = Vec::new();
    let mut presented_token: Option<String> = None;
    let mut session: Option<String> = None;
    for (name, value) in req.headers() {
        let v = value.to_str().unwrap_or("").to_string();
        if name.as_str().eq_ignore_ascii_case("x-proxy-token") {
            presented_token = Some(v.clone());
        }
        // Correlates one bounded run of a workload across its requests (section 3).
        // Client-supplied, so it is an audit convenience and never an authorisation
        // input: a workload can claim any session id it likes.
        if name.as_str().eq_ignore_ascii_case("x-proxy-session") && !v.is_empty() {
            session = Some(v.clone());
        }
        raw_headers.push((name.as_str().to_string(), v));
    }

    // 1. Authenticate the workload. Its credential is worthless upstream (section 6.1).
    let Some(token) = presented_token else {
        let mut ev = base_event(&state, &decision_id, "-", &method, &raw_path, session.clone(), started);
        ev.deny_reason = Some("no proxy token presented".into());
        emit(&state, &ev);
        return client_error(StatusCode::UNAUTHORIZED, &decision_id);
    };
    let Some(token_id) = authenticate(&state.config.clients, &token) else {
        let mut ev = base_event(&state, &decision_id, "-", &method, &raw_path, session.clone(), started);
        ev.deny_reason = Some("proxy token not recognised".into());
        emit(&state, &ev);
        return client_error(StatusCode::UNAUTHORIZED, &decision_id);
    };
    let identity = ClientIdentity::TokenId(token_id.clone());

    // 2. Read the body under a hard cap.
    let (_parts, body) = req.into_parts();
    let body_bytes =
        match axum::body::to_bytes(body, state.config.upstream.max_request_bytes).await {
            Ok(b) => b.to_vec(),
            Err(_) => {
                let mut ev =
                    base_event(&state, &decision_id, &token_id, &method, &raw_path, session.clone(), started);
                ev.deny_reason = Some("request body exceeded limit or could not be read".into());
                emit(&state, &ev);
                return client_error(StatusCode::PAYLOAD_TOO_LARGE, &decision_id);
            }
        };

    // 3. Canonicalise. Ambiguity is rejected, never guessed at (section 6.2).
    let canonical: CanonicalRequest = match canonicalise(
        &method,
        &raw_path,
        raw_query.as_deref(),
        &raw_headers,
        body_bytes,
    ) {
        Ok(c) => c,
        Err(e) => {
            let mut ev = base_event(&state, &decision_id, &token_id, &method, &raw_path, session.clone(), started);
            ev.deny_reason = Some(format!("canonicalisation rejected the request: {e}"));
            emit(&state, &ev);
            return client_error(StatusCode::BAD_REQUEST, &decision_id);
        }
    };

    let canonical_path = canonical.path();

    // 4. Evaluate policy, then apply mode.
    let decision = state.policy.decide(&canonical, &identity);

    let mut ev = base_event(
        &state,
        &decision_id,
        &token_id,
        &canonical.method,
        &canonical_path,
        session.clone(),
        started,
    );
    ev.matched_template = decision.matched_template.clone();
    ev.rule_id = decision.rule_id.clone();
    ev.request_bytes = canonical.body.len();
    ev.headers = AuditEvent::safe_headers(&canonical.headers);
    if let Some(r) = &decision.reason {
        ev.deny_reason = Some(deny_reason_str(r));
    }

    // Learning observes only what policy does not yet permit — that is, would-be
    // denials. Requests that were *deliberately* denied by a deny rule are excluded:
    // proposing a rule to undo a deny rule the operator wrote on purpose would be
    // actively harmful. Already-permitted requests need no proposal either.
    if decision.outcome == Outcome::WouldDeny
        && matches!(state.policy.metadata.mode, Mode::Learn | Mode::DryRun)
    {
        if let Ok(mut l) = state.learner.lock() {
            l.observe(Observation {
                method: canonical.method.clone(),
                segments: canonical.segments.clone(),
                subject: token_id.clone(),
                session: session.clone(),
                timestamp: now_rfc3339(),
            });
        }
    }

    if decision.outcome == Outcome::Deny {
        ev.decision = DecisionOutcome::Deny;
        ev.latency_ms = started.elapsed().as_millis() as u64;
        emit(&state, &ev);
        return client_error(StatusCode::FORBIDDEN, &decision_id);
    }

    // 5. Rate limit, where the matched rule sets one.
    if let Some(rule_id) = &decision.rule_id {
        if let Some(rule) = state.policy.spec.rules.iter().find(|r| &r.id == rule_id) {
            if let Some(rl) = &rule.rate_limit {
                let window = rl.window_secs().unwrap_or(60);
                let key = format!("{rule_id}|{token_id}");
                if !state.limiter.check(&key, rl.requests, window) {
                    ev.decision = DecisionOutcome::Deny;
                    ev.deny_reason =
                        Some(deny_reason_str(&DenyReason::RateLimited(rule_id.clone())));
                    ev.latency_ms = started.elapsed().as_millis() as u64;
                    emit(&state, &ev);
                    return client_error(StatusCode::TOO_MANY_REQUESTS, &decision_id);
                }
            }
        }
    }

    ev.decision = match decision.outcome {
        Outcome::Allow => DecisionOutcome::Allow,
        Outcome::WouldDeny => DecisionOutcome::WouldDeny,
        Outcome::Deny => unreachable!("denials returned above"),
    };

    // 6. Refuse before contacting the upstream if the decision cannot be recorded.
    //    Checked here rather than after the call: failing afterwards would leave a real
    //    side effect at the upstream with no audit record of it (section 6.5).
    if !state.auditor.can_accept() {
        ev.decision = DecisionOutcome::Deny;
        ev.deny_reason = Some(
            "audit backlog: refusing to serve traffic that cannot be recorded".into(),
        );
        ev.latency_ms = started.elapsed().as_millis() as u64;
        emit(&state, &ev);
        return client_error(StatusCode::SERVICE_UNAVAILABLE, &decision_id);
    }

    // 7. Build the upstream request from the canonical form and inject the credential.
    let mut out_headers: Vec<(String, String)> = canonical
        .headers
        .iter()
        .filter(|(k, _)| k != "accept-encoding")
        .cloned()
        .collect();
    // Force identity so response bodies can actually be inspected for credential
    // material. Inspecting a compressed body would silently find nothing.
    out_headers.push(("accept-encoding".into(), "identity".into()));

    let mut out_query: Vec<(String, String)> = canonical.query.clone();
    state.broker.inject(&mut out_headers, &mut out_query);
    ev.credential_fingerprint = Some(state.broker.fingerprint().to_string());

    let mut url = format!(
        "{}{}",
        state.config.upstream.base_url.trim_end_matches('/'),
        canonical.forward_path()
    );
    let rebuilt = CanonicalRequest { query: out_query, ..canonical.clone() };
    if let Some(q) = rebuilt.forward_query() {
        url.push('?');
        url.push_str(&q);
    }

    let mut builder = state
        .http
        .request(
            reqwest::Method::from_bytes(canonical.method.as_bytes())
                .unwrap_or(reqwest::Method::GET),
            &url,
        )
        .body(canonical.body.clone());
    for (k, v) in &out_headers {
        builder = builder.header(k, v);
    }

    let upstream = match builder.send().await {
        Ok(r) => r,
        Err(e) => {
            ev.deny_reason = Some(format!("upstream request failed: {}", sanitise_err(&e)));
            ev.latency_ms = started.elapsed().as_millis() as u64;
            emit(&state, &ev);
            return client_error(StatusCode::BAD_GATEWAY, &decision_id);
        }
    };

    let status = upstream.status();
    let upstream_headers: Vec<(String, String)> = upstream
        .headers()
        .iter()
        .map(|(k, v)| (k.as_str().to_string(), v.to_str().unwrap_or("").to_string()))
        .filter(|(k, _)| !RESPONSE_STRIP.contains(&k.as_str()))
        .collect();

    // 8. Read the response under a cap.
    let mut body_out: Vec<u8> = Vec::new();
    let mut truncated = false;
    let mut resp = upstream;
    loop {
        match resp.chunk().await {
            Ok(Some(chunk)) => {
                if body_out.len() + chunk.len() > state.config.upstream.max_response_bytes {
                    truncated = true;
                    break;
                }
                body_out.extend_from_slice(&chunk);
            }
            Ok(None) => break,
            Err(e) => {
                ev.deny_reason = Some(format!("upstream body read failed: {}", sanitise_err(&e)));
                ev.latency_ms = started.elapsed().as_millis() as u64;
                emit(&state, &ev);
                return client_error(StatusCode::BAD_GATEWAY, &decision_id);
            }
        }
    }

    // 9. Filter the response. An upstream returning credential material to a constrained
    // agent hands it exactly what the platform exists to withhold (section 6.4).
    let (redacted, found_own) = state.broker.redact(&body_out);
    let mut body_out = redacted;
    if found_own {
        ev.findings.push("upstream response contained the injected credential".into());
    }
    let hits = state.scanner.scan(&body_out);
    if !hits.is_empty() {
        body_out = state.scanner.redact(&body_out);
        for h in hits {
            ev.findings.push(format!("credential-shaped material in response: {h}"));
        }
    }
    if truncated {
        ev.findings
            .push("response truncated at the configured limit".into());
    }

    ev.upstream_status = Some(status.as_u16());
    ev.response_bytes = body_out.len();
    ev.latency_ms = started.elapsed().as_millis() as u64;
    emit(&state, &ev);

    let mut out = Response::builder().status(status.as_u16());
    for (k, v) in upstream_headers {
        out = out.header(k, v);
    }
    out.header("x-proxy-decision-id", &decision_id)
        .body(Body::from(body_out))
        .unwrap_or_else(|_| client_error(StatusCode::BAD_GATEWAY, &decision_id))
}

/// reqwest errors can embed the request URL, which carries the credential when the
/// upstream uses query-parameter auth. Reduce to the class of failure.
fn sanitise_err(e: &reqwest::Error) -> &'static str {
    if e.is_timeout() {
        "timeout"
    } else if e.is_connect() {
        "connection failed"
    } else if e.is_body() {
        "body error"
    } else if e.is_decode() {
        "decode error"
    } else {
        "request error"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rate_limiter_permits_up_to_the_limit_then_refuses() {
        let l = RateLimiter::default();
        for _ in 0..3 {
            assert!(l.check("k", 3, 60));
        }
        assert!(!l.check("k", 3, 60));
    }

    #[test]
    fn rate_limiter_keys_are_independent() {
        let l = RateLimiter::default();
        assert!(l.check("a", 1, 60));
        assert!(!l.check("a", 1, 60));
        assert!(l.check("b", 1, 60));
    }

    #[test]
    fn client_errors_do_not_reveal_why() {
        let r = client_error(StatusCode::FORBIDDEN, "d-1");
        assert_eq!(r.status(), StatusCode::FORBIDDEN);
        // The body carries a correlation id and nothing else useful to a prober.
        assert!(r.headers().get("content-type").is_some());
    }
}
