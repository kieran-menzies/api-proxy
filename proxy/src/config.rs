//! Proxy configuration.
//!
//! Secrets are never written in the config file itself: the file names an environment
//! variable, and the value is read once at startup, wrapped for zeroisation, and removed
//! from the process environment so it cannot be recovered from `/proc/self/environ`.
//!
//! In the cloud deployment this whole struct comes from the control plane as a signed
//! bundle (section 8.2); the file is the POC's stand-in.

use crate::credential::AuthScheme;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("failed to parse config: {0}")]
    Parse(String),
    #[error("environment variable `{0}` is not set")]
    MissingEnv(String),
    #[error("invalid config: {0}")]
    Invalid(String),
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpstreamConfig {
    /// Fixed destination. No client input ever influences routing (section 6.3).
    pub base_url: String,
    pub auth: AuthConfig,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
    #[serde(default = "default_max_body")]
    pub max_request_bytes: usize,
    #[serde(default = "default_max_body")]
    pub max_response_bytes: usize,
}

fn default_timeout_ms() -> u64 {
    10_000
}
fn default_max_body() -> usize {
    1024 * 1024
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AuthKind {
    Bearer,
    Basic,
    Header,
    QueryParam,
}

/// Deliberately not `#[serde(flatten)]`: flattening silently disables
/// `deny_unknown_fields`, and a typo'd auth field that parses to a default is a
/// silently missing control.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AuthConfig {
    #[serde(rename = "type")]
    pub kind: AuthKind,
    /// Header or query-parameter name. Required for `header` and `query-param`.
    pub name: Option<String>,
    /// Name of the environment variable holding the credential.
    pub secret_env: String,
}

impl AuthConfig {
    pub fn scheme(&self) -> Result<AuthScheme, ConfigError> {
        match self.kind {
            AuthKind::Bearer => Ok(AuthScheme::Bearer),
            AuthKind::Basic => Ok(AuthScheme::Basic),
            AuthKind::Header => self
                .name
                .clone()
                .map(|name| AuthScheme::Header { name })
                .ok_or_else(|| {
                    ConfigError::Invalid("auth type `header` requires `name`".into())
                }),
            AuthKind::QueryParam => self
                .name
                .clone()
                .map(|name| AuthScheme::QueryParam { name })
                .ok_or_else(|| {
                    ConfigError::Invalid("auth type `query-param` requires `name`".into())
                }),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ClientConfig {
    /// Stable identifier referenced by policy subjects. Never the token itself.
    pub token_id: String,
    /// SHA-256 of the proxy token, hex encoded. The token itself is not stored.
    pub token_sha256: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ControlPlaneConfig {
    pub url: String,
    pub proxy_id: String,
    /// Environment variable holding the per-proxy enrolment token.
    pub enrol_token_env: String,
    /// Audit records buffered before the proxy fails closed (section 6.5).
    #[serde(default = "default_queue")]
    pub audit_queue_capacity: usize,
    #[serde(default = "default_batch")]
    pub audit_batch_size: usize,
    #[serde(default = "default_flush_ms")]
    pub audit_flush_interval_ms: u64,
}

fn default_queue() -> usize {
    10_000
}
fn default_batch() -> usize {
    200
}
fn default_flush_ms() -> u64 {
    2_000
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ListenConfig {
    /// Where workload traffic arrives. Treated as hostile.
    pub data: String,
    /// Admin/observability endpoints. Must not be reachable by the workload —
    /// candidate rules and chain state are not for the client being constrained.
    pub admin: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Config {
    pub tenant: String,
    pub proxy: String,
    pub listen: ListenConfig,
    pub upstream: UpstreamConfig,
    pub clients: Vec<ClientConfig>,
    /// Environment variable holding the HMAC key used for credential fingerprints.
    pub fingerprint_key_env: String,
    /// Path to the signed policy bundle, for deployments without a control plane.
    /// Mutually exclusive with `controlPlane`.
    ///
    /// There is deliberately no option to load an *unsigned* policy: a flag like
    /// `allowUnsignedPolicy` would end up set in production. For local development, sign
    /// a policy with `api-proxy-control sign`.
    pub policy_bundle_path: Option<String>,
    /// Fetch policy from, and ship audit to, a control plane. Mutually exclusive with
    /// `policyBundlePath`.
    pub control_plane: Option<ControlPlaneConfig>,
    /// The control plane's Ed25519 public key, hex encoded. Not a secret, so it lives in
    /// config rather than the environment.
    pub policy_public_key_hex: String,
    /// Where audit records go. `-` means stdout.
    #[serde(default = "default_audit")]
    pub audit_path: String,
    /// Refuse to start if process hardening could not be applied (section 7.3).
    #[serde(default)]
    pub require_hardening: bool,
}

fn default_audit() -> String {
    "-".to_string()
}

impl Config {
    pub fn from_yaml(s: &str) -> Result<Self, ConfigError> {
        let c: Config =
            serde_yaml_ng::from_str(s).map_err(|e| ConfigError::Parse(e.to_string()))?;
        c.validate()?;
        Ok(c)
    }

    fn validate(&self) -> Result<(), ConfigError> {
        if !self.upstream.base_url.starts_with("https://")
            && !self.upstream.base_url.starts_with("http://")
        {
            return Err(ConfigError::Invalid(
                "upstream.baseUrl must be an absolute http(s) URL".into(),
            ));
        }
        // Plaintext upstreams defeat the point; permitted only for local testing so the
        // POC can run against a mock without certificates.
        if self.upstream.base_url.starts_with("http://")
            && !(self.upstream.base_url.contains("localhost")
                || self.upstream.base_url.contains("127.0.0.1"))
        {
            return Err(ConfigError::Invalid(
                "upstream.baseUrl must use https except for localhost testing".into(),
            ));
        }
        // Resolve the auth scheme now so a malformed auth block fails at startup rather
        // than on the first request.
        self.upstream.auth.scheme()?;
        // Same for the verification key: a malformed key must fail here, not when the
        // first bundle arrives.
        proxy_bundle::verifying_key_from_hex(&self.policy_public_key_hex)
            .map_err(|_| ConfigError::Invalid("policyPublicKeyHex is not a valid Ed25519 public key".into()))?;

        // Exactly one policy source. Two would leave which one wins to chance; none
        // leaves the proxy with nothing to verify.
        match (&self.policy_bundle_path, &self.control_plane) {
            (Some(_), Some(_)) => {
                return Err(ConfigError::Invalid(
                    "set either policyBundlePath or controlPlane, not both".into(),
                ))
            }
            (None, None) => {
                return Err(ConfigError::Invalid(
                    "one of policyBundlePath or controlPlane is required".into(),
                ))
            }
            _ => {}
        }
        if self.clients.is_empty() {
            return Err(ConfigError::Invalid(
                "at least one client must be configured; a proxy with no clients cannot \
                 authenticate anything"
                    .into(),
            ));
        }
        for c in &self.clients {
            if c.token_sha256.len() != 64 || hex::decode(&c.token_sha256).is_err() {
                return Err(ConfigError::Invalid(format!(
                    "client `{}` tokenSha256 must be 64 hex characters",
                    c.token_id
                )));
            }
        }
        Ok(())
    }

    /// Read the upstream credential and fingerprint key from the environment, then
    /// remove them from it.
    pub fn take_secrets(&self) -> Result<(Zeroizing<String>, Zeroizing<Vec<u8>>), ConfigError> {
        let secret = std::env::var(&self.upstream.auth.secret_env)
            .map_err(|_| ConfigError::MissingEnv(self.upstream.auth.secret_env.clone()))?;
        let fp = std::env::var(&self.fingerprint_key_env)
            .map_err(|_| ConfigError::MissingEnv(self.fingerprint_key_env.clone()))?;

        // Once held, drop them from the environment so a later read of the process
        // environment does not recover them.
        std::env::remove_var(&self.upstream.auth.secret_env);
        std::env::remove_var(&self.fingerprint_key_env);

        if fp.len() < 32 {
            return Err(ConfigError::Invalid(
                "fingerprint key must be at least 32 characters".into(),
            ));
        }

        Ok((Zeroizing::new(secret), Zeroizing::new(fp.into_bytes())))
    }
}

/// Authenticate a proxy token against the configured clients.
///
/// Compares in constant time so that a timing side channel cannot be used to recover a
/// valid token byte by byte.
pub fn authenticate(clients: &[ClientConfig], presented: &str) -> Option<String> {
    let digest = Sha256::digest(presented.as_bytes());
    for c in clients {
        let Ok(expected) = hex::decode(&c.token_sha256) else {
            continue;
        };
        if digest.as_slice().ct_eq(expected.as_slice()).into() {
            return Some(c.token_id.clone());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    const CONFIG: &str = r#"
tenant: tenant-a
proxy: github-prod
listen:
  data: "0.0.0.0:8080"
  admin: "127.0.0.1:9090"
upstream:
  baseUrl: "https://api.github.com"
  auth:
    type: bearer
    secretEnv: UPSTREAM_TOKEN
  timeoutMs: 5000
clients:
  - tokenId: t-ci-agent
    tokenSha256: "8ba9c4b0dbe6b1e77e3b0f1a9e0d3a7a6a0e0e4f1c2d3b4a5968778695a4b3c2"
fingerprintKeyEnv: FINGERPRINT_KEY
policyBundlePath: /etc/proxy/policy.bundle.json
policyPublicKeyHex: "PUBKEY_PLACEHOLDER"
"#;

    /// Config text with a real public key substituted in.
    fn config_text() -> String {
        let (_, vk) = proxy_bundle::generate_keypair();
        CONFIG.replace("PUBKEY_PLACEHOLDER", &hex::encode(vk.to_bytes()))
    }

    #[test]
    fn malformed_verification_key_is_rejected_at_load() {
        let bad = CONFIG.replace("PUBKEY_PLACEHOLDER", "not-a-key");
        assert!(Config::from_yaml(&bad).is_err());
    }

    #[test]
    fn config_parses() {
        let c = Config::from_yaml(&config_text()).unwrap();
        assert_eq!(c.tenant, "tenant-a");
        assert_eq!(c.upstream.auth.scheme().unwrap(), AuthScheme::Bearer);
        assert_eq!(c.upstream.timeout_ms, 5000);
        assert_eq!(c.audit_path, "-");
    }

    #[test]
    fn plaintext_upstream_is_rejected_except_for_localhost() {
        let bad = config_text().replace("https://api.github.com", "http://api.github.com");
        assert!(Config::from_yaml(&bad).is_err());

        let ok = config_text().replace("https://api.github.com", "http://127.0.0.1:9999");
        assert!(Config::from_yaml(&ok).is_ok());
    }

    #[test]
    fn config_with_no_clients_is_rejected() {
        let bad = config_text().replace(
            "clients:\n  - tokenId: t-ci-agent\n    tokenSha256: \"8ba9c4b0dbe6b1e77e3b0f1a9e0d3a7a6a0e0e4f1c2d3b4a5968778695a4b3c2\"",
            "clients: []",
        );
        assert!(Config::from_yaml(&bad).is_err());
    }

    #[test]
    fn malformed_token_hash_is_rejected() {
        let bad = config_text().replace(
            "8ba9c4b0dbe6b1e77e3b0f1a9e0d3a7a6a0e0e4f1c2d3b4a5968778695a4b3c2",
            "tooshort",
        );
        assert!(Config::from_yaml(&bad).is_err());
    }

    #[test]
    fn unknown_config_fields_are_rejected() {
        let bad = format!("{}\nunexpectedKey: true\n", config_text());
        assert!(Config::from_yaml(&bad).is_err());
    }

    #[test]
    fn authentication_matches_the_right_client() {
        let token = "super-secret-proxy-token";
        let hash = hex::encode(Sha256::digest(token.as_bytes()));
        let clients = vec![ClientConfig {
            token_id: "t-agent".into(),
            token_sha256: hash,
        }];
        assert_eq!(authenticate(&clients, token).as_deref(), Some("t-agent"));
        assert_eq!(authenticate(&clients, "wrong"), None);
        assert_eq!(authenticate(&clients, ""), None);
    }
}
