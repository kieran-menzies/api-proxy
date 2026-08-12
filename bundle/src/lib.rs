//! Signed policy bundles (architecture doc section 8.2).
//!
//! The control plane compiles a policy to a bundle and signs it. Data plane instances
//! verify before serving any traffic and refuse to start otherwise, so policy changes are
//! tamper-evident end to end: the control plane cannot silently push an unrecorded
//! change, and a compromised distribution channel cannot forge one.
//!
//! Verification checks three things, and all three matter:
//!
//! 1. **Signature** — the bundle came from the holder of the signing key.
//! 2. **Expiry** — a correctly signed but stale bundle is refused, so a revoked policy
//!    cannot be replayed indefinitely by withholding updates.
//! 3. **Binding** — the bundle names the tenant and proxy it is for. A validly signed
//!    bundle for a *different* proxy is still the wrong policy, and accepting it would
//!    let one tenant's rules be served by another tenant's instance.

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use time::OffsetDateTime;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum BundleError {
    #[error("bundle signature is invalid")]
    BadSignature,
    #[error("signature or key is malformed")]
    Malformed,
    #[error("bundle expired at {0}")]
    Expired(String),
    #[error("bundle timestamps are unparseable")]
    BadTimestamp,
    #[error("bundle is for proxy `{found}`, expected `{expected}`")]
    WrongProxy { expected: String, found: String },
    #[error("bundle is for tenant `{found}`, expected `{expected}`")]
    WrongTenant { expected: String, found: String },
    #[error("bundle was signed by key `{found}`, expected `{expected}`")]
    WrongKey { expected: String, found: String },
}

/// The signed content. Field order is irrelevant: the canonical form used for signing is
/// JSON with sorted keys, which `serde_json` produces by default.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct BundlePayload {
    pub tenant: String,
    pub proxy: String,
    pub version: u64,
    pub issued_at: String,
    pub not_after: String,
    /// The policy document, verbatim YAML.
    pub policy: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignedBundle {
    pub payload: BundlePayload,
    /// Identifies which signing key was used, so keys can be rotated without ambiguity.
    pub key_id: String,
    pub signature: String,
}

/// Canonical bytes over which the signature is computed.
fn signing_input(payload: &BundlePayload) -> Vec<u8> {
    let value = serde_json::to_value(payload).expect("payload is serialisable");
    serde_json::to_string(&value)
        .expect("value is serialisable")
        .into_bytes()
}

/// Short, stable identifier for a public key.
pub fn key_id(verifying: &VerifyingKey) -> String {
    hex::encode(&Sha256::digest(verifying.as_bytes())[..8])
}

/// Generate a signing keypair. The control plane holds the private half; data plane
/// instances are configured with the public half only.
pub fn generate_keypair() -> (SigningKey, VerifyingKey) {
    let signing = SigningKey::generate(&mut rand::rngs::OsRng);
    let verifying = signing.verifying_key();
    (signing, verifying)
}

pub fn signing_key_from_hex(s: &str) -> Result<SigningKey, BundleError> {
    let bytes = hex::decode(s.trim()).map_err(|_| BundleError::Malformed)?;
    let arr: [u8; 32] = bytes.try_into().map_err(|_| BundleError::Malformed)?;
    Ok(SigningKey::from_bytes(&arr))
}

pub fn verifying_key_from_hex(s: &str) -> Result<VerifyingKey, BundleError> {
    let bytes = hex::decode(s.trim()).map_err(|_| BundleError::Malformed)?;
    let arr: [u8; 32] = bytes.try_into().map_err(|_| BundleError::Malformed)?;
    VerifyingKey::from_bytes(&arr).map_err(|_| BundleError::Malformed)
}

pub fn sign(payload: BundlePayload, signing: &SigningKey) -> SignedBundle {
    let sig = signing.sign(&signing_input(&payload));
    SignedBundle {
        payload,
        key_id: key_id(&signing.verifying_key()),
        signature: hex::encode(sig.to_bytes()),
    }
}

/// What the verifying party expects this bundle to be.
#[derive(Debug, Clone)]
pub struct Expectation {
    pub tenant: String,
    pub proxy: String,
}

impl SignedBundle {
    /// Full verification. Returns the policy document only when every check passes.
    ///
    /// Order is deliberate: signature first, because nothing else in the bundle can be
    /// trusted until it holds.
    pub fn verify(
        &self,
        verifying: &VerifyingKey,
        expect: &Expectation,
        now: OffsetDateTime,
    ) -> Result<&str, BundleError> {
        let expected_key = key_id(verifying);
        if self.key_id != expected_key {
            return Err(BundleError::WrongKey {
                expected: expected_key,
                found: self.key_id.clone(),
            });
        }

        let sig_bytes = hex::decode(&self.signature).map_err(|_| BundleError::Malformed)?;
        let arr: [u8; 64] = sig_bytes.try_into().map_err(|_| BundleError::Malformed)?;
        let signature = Signature::from_bytes(&arr);

        verifying
            .verify(&signing_input(&self.payload), &signature)
            .map_err(|_| BundleError::BadSignature)?;

        let not_after = OffsetDateTime::parse(
            &self.payload.not_after,
            &time::format_description::well_known::Rfc3339,
        )
        .map_err(|_| BundleError::BadTimestamp)?;
        if now > not_after {
            return Err(BundleError::Expired(self.payload.not_after.clone()));
        }

        if self.payload.tenant != expect.tenant {
            return Err(BundleError::WrongTenant {
                expected: expect.tenant.clone(),
                found: self.payload.tenant.clone(),
            });
        }
        if self.payload.proxy != expect.proxy {
            return Err(BundleError::WrongProxy {
                expected: expect.proxy.clone(),
                found: self.payload.proxy.clone(),
            });
        }

        Ok(&self.payload.policy)
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).expect("bundle is serialisable")
    }

    pub fn from_json(s: &str) -> Result<Self, BundleError> {
        serde_json::from_str(s).map_err(|_| BundleError::Malformed)
    }
}

/// Build a payload valid for `ttl_secs` from now.
pub fn payload(
    tenant: &str,
    proxy: &str,
    version: u64,
    policy: &str,
    ttl_secs: i64,
) -> BundlePayload {
    let now = OffsetDateTime::now_utc();
    let fmt = &time::format_description::well_known::Rfc3339;
    BundlePayload {
        tenant: tenant.to_string(),
        proxy: proxy.to_string(),
        version,
        issued_at: now.format(fmt).unwrap_or_default(),
        not_after: (now + time::Duration::seconds(ttl_secs))
            .format(fmt)
            .unwrap_or_default(),
        policy: policy.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn expect() -> Expectation {
        Expectation { tenant: "tenant-a".into(), proxy: "github-prod".into() }
    }

    fn make() -> (SigningKey, VerifyingKey, SignedBundle) {
        let (sk, vk) = generate_keypair();
        let b = sign(
            payload("tenant-a", "github-prod", 7, "policy: yaml", 3600),
            &sk,
        );
        (sk, vk, b)
    }

    #[test]
    fn round_trip_verifies() {
        let (_, vk, b) = make();
        assert_eq!(
            b.verify(&vk, &expect(), OffsetDateTime::now_utc()).unwrap(),
            "policy: yaml"
        );
    }

    #[test]
    fn survives_json_serialisation() {
        let (_, vk, b) = make();
        let parsed = SignedBundle::from_json(&b.to_json()).unwrap();
        assert!(parsed.verify(&vk, &expect(), OffsetDateTime::now_utc()).is_ok());
    }

    #[test]
    fn tampering_with_the_policy_is_detected() {
        let (_, vk, mut b) = make();
        b.payload.policy = "policy: something-far-more-permissive".into();
        assert_eq!(
            b.verify(&vk, &expect(), OffsetDateTime::now_utc()),
            Err(BundleError::BadSignature)
        );
    }

    #[test]
    fn tampering_with_the_version_is_detected() {
        let (_, vk, mut b) = make();
        b.payload.version = 999;
        assert_eq!(
            b.verify(&vk, &expect(), OffsetDateTime::now_utc()),
            Err(BundleError::BadSignature)
        );
    }

    #[test]
    fn extending_the_expiry_is_detected() {
        // The interesting attack: keep a stale permissive policy alive by pushing its
        // not-after forward. The signature covers it, so this fails.
        let (_, vk, mut b) = make();
        b.payload.not_after = "2099-01-01T00:00:00Z".into();
        assert_eq!(
            b.verify(&vk, &expect(), OffsetDateTime::now_utc()),
            Err(BundleError::BadSignature)
        );
    }

    #[test]
    fn a_bundle_signed_by_another_key_is_rejected() {
        let (_, _, b) = make();
        let (_, other_vk) = generate_keypair();
        assert!(matches!(
            b.verify(&other_vk, &expect(), OffsetDateTime::now_utc()),
            Err(BundleError::WrongKey { .. })
        ));
    }

    #[test]
    fn an_expired_bundle_is_rejected_even_though_the_signature_is_good() {
        let (sk, vk) = generate_keypair();
        let b = sign(payload("tenant-a", "github-prod", 7, "p", -10), &sk);
        assert!(matches!(
            b.verify(&vk, &expect(), OffsetDateTime::now_utc()),
            Err(BundleError::Expired(_))
        ));
    }

    #[test]
    fn a_validly_signed_bundle_for_another_proxy_is_rejected() {
        let (sk, vk) = generate_keypair();
        let b = sign(payload("tenant-a", "jira-prod", 1, "p", 3600), &sk);
        assert!(matches!(
            b.verify(&vk, &expect(), OffsetDateTime::now_utc()),
            Err(BundleError::WrongProxy { .. })
        ));
    }

    #[test]
    fn a_validly_signed_bundle_for_another_tenant_is_rejected() {
        let (sk, vk) = generate_keypair();
        let b = sign(payload("tenant-b", "github-prod", 1, "p", 3600), &sk);
        assert!(matches!(
            b.verify(&vk, &expect(), OffsetDateTime::now_utc()),
            Err(BundleError::WrongTenant { .. })
        ));
    }

    #[test]
    fn a_truncated_signature_is_rejected_rather_than_panicking() {
        let (_, vk, mut b) = make();
        b.signature = "abcd".into();
        assert_eq!(
            b.verify(&vk, &expect(), OffsetDateTime::now_utc()),
            Err(BundleError::Malformed)
        );
    }

    #[test]
    fn key_hex_round_trips() {
        let (sk, vk) = generate_keypair();
        let sk2 = signing_key_from_hex(&hex::encode(sk.to_bytes())).unwrap();
        let vk2 = verifying_key_from_hex(&hex::encode(vk.to_bytes())).unwrap();
        assert_eq!(sk.to_bytes(), sk2.to_bytes());
        assert_eq!(key_id(&vk), key_id(&vk2));
    }
}
