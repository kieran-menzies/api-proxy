//! Credential custody (architecture doc section 7).
//!
//! # What this module does and does not achieve
//!
//! A bearer token must exist in plaintext at the moment it is written to the upstream
//! TLS socket. That is unavoidable, and any claim to the contrary is false. What this
//! module provides is:
//!
//! - a narrow interface: callers ask for injection into an outbound header set and never
//!   receive the plaintext, so the request-handling code that touches hostile input has
//!   no reference to the secret;
//! - zeroisation on drop;
//! - process-level hardening (no swap, no core dumps, no ptrace) via [`harden`];
//! - redaction of the credential from anything on its way to a log or a client.
//!
//! **Not yet implemented:** the separate broker *process* described in section 7.3. The
//! interface here is deliberately narrow so that split is mechanical later, but today the
//! broker shares an address space with the request parser. Until that lands, a
//! memory-disclosure bug in request parsing could reach the plaintext. See the README's
//! implementation-status table.

use hmac::{Hmac, Mac};
use serde::Deserialize;
use sha2::Sha256;
use zeroize::Zeroizing;

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum AuthScheme {
    /// `Authorization: Bearer <secret>`
    Bearer,
    /// `Authorization: Basic <secret>` where the secret is the pre-encoded credential.
    Basic,
    /// An arbitrary header, e.g. `X-Api-Key: <secret>`.
    Header { name: String },
    /// A query parameter. Discouraged: it lands in upstream access logs.
    QueryParam { name: String },
}

#[derive(Debug, thiserror::Error)]
pub enum CredentialError {
    #[error("credential is empty")]
    Empty,
    #[error("fingerprint key is missing; refusing to start without one")]
    MissingFingerprintKey,
    #[error("credential contains characters not valid in a header value")]
    InvalidForHeader,
}

/// Holds one upstream credential and performs injection on behalf of callers.
///
/// There is deliberately no accessor returning the plaintext.
pub struct CredentialBroker {
    secret: Zeroizing<Vec<u8>>,
    scheme: AuthScheme,
    fingerprint: String,
}

impl std::fmt::Debug for CredentialBroker {
    /// Never render the secret, including via `{:?}` in an error path.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CredentialBroker")
            .field("scheme", &self.scheme)
            .field("fingerprint", &self.fingerprint)
            .field("secret", &"<redacted>")
            .finish()
    }
}

impl CredentialBroker {
    pub fn new(
        scheme: AuthScheme,
        secret: Zeroizing<String>,
        fingerprint_key: &[u8],
    ) -> Result<Self, CredentialError> {
        if secret.is_empty() {
            return Err(CredentialError::Empty);
        }
        if fingerprint_key.is_empty() {
            return Err(CredentialError::MissingFingerprintKey);
        }
        if secret.contains(['\r', '\n', '\0']) {
            return Err(CredentialError::InvalidForHeader);
        }

        let mut mac = HmacSha256::new_from_slice(fingerprint_key)
            .map_err(|_| CredentialError::MissingFingerprintKey)?;
        mac.update(secret.as_bytes());
        // Truncated to 16 hex chars: enough to identify which credential was used,
        // not enough to assist recovery.
        let fingerprint = hex::encode(&mac.finalize().into_bytes()[..8]);

        Ok(Self {
            secret: Zeroizing::new(secret.as_bytes().to_vec()),
            scheme,
            fingerprint,
        })
    }

    /// Stable identifier for the credential, safe to log and display. Section 10.2.
    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    /// Attach the credential to an outbound header set and query string.
    ///
    /// The plaintext is materialised only inside this call. The returned values are the
    /// header list and optional query addition the caller forwards; the caller never sees
    /// the secret except as it sits inside the header it is about to send.
    pub fn inject(&self, headers: &mut Vec<(String, String)>, query: &mut Vec<(String, String)>) {
        // Safe: validated as UTF-8 at construction and never mutated after.
        let plaintext = Zeroizing::new(String::from_utf8_lossy(&self.secret).into_owned());

        match &self.scheme {
            AuthScheme::Bearer => {
                headers.push(("authorization".into(), format!("Bearer {}", *plaintext)));
            }
            AuthScheme::Basic => {
                headers.push(("authorization".into(), format!("Basic {}", *plaintext)));
            }
            AuthScheme::Header { name } => {
                headers.push((name.to_ascii_lowercase(), plaintext.to_string()));
            }
            AuthScheme::QueryParam { name } => {
                query.push((name.clone(), plaintext.to_string()));
            }
        }
    }

    /// True if `data` contains the credential verbatim.
    pub fn appears_in(&self, data: &[u8]) -> bool {
        contains_subslice(data, &self.secret)
    }

    /// Replace any verbatim occurrence of the credential with a redaction marker.
    ///
    /// Section 6.4: an upstream that returns credential material to a constrained agent
    /// is a policy design error, and the response must not carry it back.
    pub fn redact(&self, data: &[u8]) -> (Vec<u8>, bool) {
        if !self.appears_in(data) {
            return (data.to_vec(), false);
        }
        let marker = b"[REDACTED-CREDENTIAL]";
        let mut out = Vec::with_capacity(data.len());
        let mut i = 0;
        while i < data.len() {
            if data[i..].starts_with(&self.secret[..]) {
                out.extend_from_slice(marker);
                i += self.secret.len();
            } else {
                out.push(data[i]);
                i += 1;
            }
        }
        (out, true)
    }
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// Conservative patterns for credential material an upstream might return.
///
/// This is best-effort by nature (section 16.7): it catches well-known shapes and will
/// miss an unusual encoding. The durable control is not permitting agents to reach
/// endpoints that mint or return credentials.
pub struct SecretScanner {
    patterns: Vec<(&'static str, regex::Regex)>,
}

impl Default for SecretScanner {
    fn default() -> Self {
        Self::new()
    }
}

impl SecretScanner {
    pub fn new() -> Self {
        let raw: Vec<(&'static str, &'static str)> = vec![
            ("github-token", r"gh[pousr]_[A-Za-z0-9]{36,}"),
            ("github-pat", r"github_pat_[A-Za-z0-9_]{ic}"),
            ("aws-access-key", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
            ("slack-token", r"xox[baprs]-[A-Za-z0-9-]{10,}"),
            ("private-key", r"-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----"),
            ("jwt", r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
            ("google-api-key", r"\bAIza[0-9A-Za-z_-]{35}\b"),
        ];
        let patterns = raw
            .into_iter()
            .filter_map(|(name, p)| {
                // `{ic}` is a placeholder for a length range that varies by format.
                let p = p.replace("{ic}", "{22,}");
                regex::Regex::new(&p).ok().map(|re| (name, re))
            })
            .collect();
        Self { patterns }
    }

    /// Names of the patterns found in `data`. Values are never returned or logged.
    pub fn scan(&self, data: &[u8]) -> Vec<&'static str> {
        let Ok(text) = std::str::from_utf8(data) else {
            return Vec::new();
        };
        let mut hits: Vec<&'static str> = self
            .patterns
            .iter()
            .filter(|(_, re)| re.is_match(text))
            .map(|(n, _)| *n)
            .collect();
        hits.sort_unstable();
        hits.dedup();
        hits
    }

    pub fn redact(&self, data: &[u8]) -> Vec<u8> {
        let Ok(text) = std::str::from_utf8(data) else {
            return data.to_vec();
        };
        let mut out = text.to_string();
        for (name, re) in &self.patterns {
            out = re
                .replace_all(&out, format!("[REDACTED-{}]", name.to_uppercase()))
                .into_owned();
        }
        out.into_bytes()
    }
}

/// Process-level hardening for the memory holding secrets (section 7.3).
pub mod harden {
    /// Outcome of each hardening step, so startup can report honestly rather than
    /// claiming protection it did not obtain.
    #[derive(Debug, Clone)]
    pub struct HardenReport {
        pub swap_disabled: Result<(), String>,
        pub core_dumps_disabled: Result<(), String>,
        pub ptrace_disabled: Result<(), String>,
    }

    impl Default for HardenReport {
        /// Defaults to "not attempted" rather than "succeeded". A report that claims
        /// protection nobody applied is the failure mode worth designing against.
        fn default() -> Self {
            let unattempted = || Err("not attempted".to_string());
            Self {
                swap_disabled: unattempted(),
                core_dumps_disabled: unattempted(),
                ptrace_disabled: unattempted(),
            }
        }
    }

    impl HardenReport {
        pub fn all_applied(&self) -> bool {
            self.swap_disabled.is_ok()
                && self.core_dumps_disabled.is_ok()
                && self.ptrace_disabled.is_ok()
        }

        pub fn warnings(&self) -> Vec<String> {
            let mut w = Vec::new();
            if let Err(e) = &self.swap_disabled {
                w.push(format!(
                    "memory locking unavailable ({e}); secrets may be written to swap if the host has any"
                ));
            }
            if let Err(e) = &self.core_dumps_disabled {
                w.push(format!("could not disable core dumps ({e}); a crash could persist secrets to disk"));
            }
            if let Err(e) = &self.ptrace_disabled {
                w.push(format!("could not disable ptrace ({e}); a same-user process could attach and read memory"));
            }
            w
        }
    }

    #[cfg(target_os = "linux")]
    pub fn apply() -> HardenReport {
        let mut r = HardenReport::default();

        // Prevent secret pages reaching swap. Requires CAP_IPC_LOCK or a sufficient
        // RLIMIT_MEMLOCK; commonly unavailable in unprivileged containers, which is why
        // the failure is reported rather than swallowed.
        r.swap_disabled = unsafe {
            if libc::mlockall(libc::MCL_CURRENT | libc::MCL_FUTURE) == 0 {
                Ok(())
            } else {
                Err(std::io::Error::last_os_error().to_string())
            }
        };

        // A core dump of this process would contain the plaintext credential.
        r.core_dumps_disabled = unsafe {
            let lim = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
            if libc::setrlimit(libc::RLIMIT_CORE, &lim) == 0 {
                Ok(())
            } else {
                Err(std::io::Error::last_os_error().to_string())
            }
        };

        // PR_SET_DUMPABLE 0 also blocks ptrace attachment by a same-uid process.
        r.ptrace_disabled = unsafe {
            if libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) == 0 {
                Ok(())
            } else {
                Err(std::io::Error::last_os_error().to_string())
            }
        };

        r
    }

    #[cfg(not(target_os = "linux"))]
    pub fn apply() -> HardenReport {
        let unsupported = || Err("only implemented on Linux".to_string());
        HardenReport {
            swap_disabled: unsupported(),
            core_dumps_disabled: unsupported(),
            ptrace_disabled: unsupported(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &[u8] = b"test-fingerprint-key";

    fn broker(secret: &str) -> CredentialBroker {
        CredentialBroker::new(
            AuthScheme::Bearer,
            Zeroizing::new(secret.to_string()),
            KEY,
        )
        .unwrap()
    }

    #[test]
    fn bearer_is_injected() {
        let b = broker("upstream-secret-123");
        let mut h = Vec::new();
        let mut q = Vec::new();
        b.inject(&mut h, &mut q);
        assert_eq!(h[0].0, "authorization");
        assert_eq!(h[0].1, "Bearer upstream-secret-123");
    }

    #[test]
    fn custom_header_scheme_is_injected() {
        let b = CredentialBroker::new(
            AuthScheme::Header { name: "X-Api-Key".into() },
            Zeroizing::new("k123".into()),
            KEY,
        )
        .unwrap();
        let mut h = Vec::new();
        let mut q = Vec::new();
        b.inject(&mut h, &mut q);
        assert_eq!(h[0], ("x-api-key".to_string(), "k123".to_string()));
    }

    #[test]
    fn query_param_scheme_goes_to_the_query_not_the_headers() {
        let b = CredentialBroker::new(
            AuthScheme::QueryParam { name: "api_key".into() },
            Zeroizing::new("k123".into()),
            KEY,
        )
        .unwrap();
        let mut h = Vec::new();
        let mut q = Vec::new();
        b.inject(&mut h, &mut q);
        assert!(h.is_empty());
        assert_eq!(q[0], ("api_key".to_string(), "k123".to_string()));
    }

    #[test]
    fn fingerprint_is_stable_and_does_not_reveal_the_secret() {
        let a = broker("upstream-secret-123");
        let b = broker("upstream-secret-123");
        assert_eq!(a.fingerprint(), b.fingerprint());
        assert_ne!(a.fingerprint(), broker("different").fingerprint());
        assert!(!a.fingerprint().contains("upstream"));
        assert_eq!(a.fingerprint().len(), 16);
    }

    #[test]
    fn debug_output_never_contains_the_secret() {
        let b = broker("very-secret-value");
        let rendered = format!("{b:?}");
        assert!(!rendered.contains("very-secret-value"), "leaked: {rendered}");
        assert!(rendered.contains("<redacted>"));
    }

    #[test]
    fn credential_is_redacted_from_response_bodies() {
        let b = broker("upstream-secret-123");
        let body = b"{\"echo\":\"upstream-secret-123\",\"ok\":true}";
        assert!(b.appears_in(body));
        let (redacted, found) = b.redact(body);
        assert!(found);
        let s = String::from_utf8(redacted).unwrap();
        assert!(!s.contains("upstream-secret-123"));
        assert!(s.contains("[REDACTED-CREDENTIAL]"));
        assert!(s.contains("\"ok\":true"));
    }

    #[test]
    fn redaction_is_a_no_op_when_the_credential_is_absent() {
        let b = broker("upstream-secret-123");
        let body = b"nothing to see";
        let (out, found) = b.redact(body);
        assert!(!found);
        assert_eq!(out, body);
    }

    #[test]
    fn empty_credential_is_rejected() {
        assert!(matches!(
            CredentialBroker::new(AuthScheme::Bearer, Zeroizing::new(String::new()), KEY),
            Err(CredentialError::Empty)
        ));
    }

    #[test]
    fn credential_with_crlf_is_rejected_to_prevent_header_injection() {
        assert!(matches!(
            CredentialBroker::new(
                AuthScheme::Bearer,
                Zeroizing::new("abc\r\nX-Evil: 1".into()),
                KEY
            ),
            Err(CredentialError::InvalidForHeader)
        ));
    }

    #[test]
    fn missing_fingerprint_key_fails_closed() {
        assert!(matches!(
            CredentialBroker::new(AuthScheme::Bearer, Zeroizing::new("x".into()), b""),
            Err(CredentialError::MissingFingerprintKey)
        ));
    }

    #[test]
    fn scanner_detects_common_credential_shapes() {
        let s = SecretScanner::new();
        assert!(s
            .scan(b"token: ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789")
            .contains(&"github-token"));
        assert!(s.scan(b"key AKIAIOSFODNN7EXAMPLE here").contains(&"aws-access-key"));
        assert!(s
            .scan(b"-----BEGIN RSA PRIVATE KEY-----")
            .contains(&"private-key"));
        assert!(s.scan(b"nothing interesting").is_empty());
    }

    #[test]
    fn scanner_redacts_without_destroying_surrounding_content() {
        let s = SecretScanner::new();
        let out = s.redact(b"{\"tok\":\"ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789\",\"n\":1}");
        let text = String::from_utf8(out).unwrap();
        assert!(!text.contains("ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"));
        assert!(text.contains("[REDACTED-GITHUB-TOKEN]"));
        assert!(text.contains("\"n\":1"));
    }

    #[test]
    fn scanner_tolerates_non_utf8_without_panicking() {
        let s = SecretScanner::new();
        assert!(s.scan(&[0xff, 0xfe, 0x00]).is_empty());
    }

    #[test]
    fn hardening_reports_each_step_honestly() {
        // Whether these succeed depends on capabilities; the contract under test is that
        // the report describes what actually happened rather than asserting success.
        let r = harden::apply();
        if !r.all_applied() {
            assert!(!r.warnings().is_empty());
        }
    }
}
