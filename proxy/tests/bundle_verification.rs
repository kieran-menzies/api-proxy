//! Startup verification of signed policy bundles (architecture doc sections 6.5, 8.2).
//!
//! These run the real binary, because the property under test is a startup property: a
//! proxy that cannot verify the policy it was handed must not serve traffic at all. A
//! unit test of the verification function would not catch a wiring mistake that logs the
//! failure and carries on regardless.

use proxy_bundle::{generate_keypair, payload, sign, SignedBundle};
use std::io::Write;
use std::process::{Command, Stdio};

const POLICY: &str = r#"
apiVersion: proxy.policy/v1
kind: Policy
metadata:
  proxy: test-proxy
  version: 3
  mode: enforce
spec:
  defaultAction: deny
  subjects:
    - id: agent
      match: { tokenId: t-agent }
  rules:
    - id: allow-issues
      subjects: [agent]
      methods: [GET]
      paths: ["/repos/{owner}/{repo}/issues"]
      constraints:
        pathParams:
          owner: { equals: acme }
      action: allow
"#;

struct Fixture {
    dir: tempfile::TempDir,
    port: u16,
    admin_port: u16,
}

impl Fixture {
    fn new() -> Self {
        // Distinct ports per test so the suite can run in parallel.
        let port = pick_port();
        let admin_port = pick_port();
        Self { dir: tempfile::tempdir().unwrap(), port, admin_port }
    }

    fn write_config(&self, pubkey_hex: &str) -> String {
        let path = self.dir.path().join("config.yaml");
        let bundle_path = self.dir.path().join("policy.bundle.json");
        let config = format!(
            r#"
tenant: tenant-a
proxy: test-proxy
listen:
  data: "127.0.0.1:{}"
  admin: "127.0.0.1:{}"
upstream:
  baseUrl: "http://127.0.0.1:1"
  auth:
    type: bearer
    secretEnv: UPSTREAM_TOKEN
clients:
  - tokenId: t-agent
    tokenSha256: "{}"
fingerprintKeyEnv: FINGERPRINT_KEY
policyBundlePath: "{}"
policyPublicKeyHex: "{}"
"#,
            self.port,
            self.admin_port,
            "a".repeat(64),
            bundle_path.display(),
            pubkey_hex
        );
        std::fs::write(&path, config).unwrap();
        path.display().to_string()
    }

    fn write_bundle(&self, bundle: &SignedBundle) {
        std::fs::write(
            self.dir.path().join("policy.bundle.json"),
            bundle.to_json(),
        )
        .unwrap();
    }

    fn write_raw_bundle(&self, text: &str) {
        std::fs::write(self.dir.path().join("policy.bundle.json"), text).unwrap();
    }

    /// Run to completion and return (success, combined output). Used for the failure
    /// cases, which exit promptly.
    fn run_expecting_exit(&self, config_path: &str) -> (bool, String) {
        let out = Command::new(env!("CARGO_BIN_EXE_api-proxy"))
            .args(["--config", config_path])
            .env("UPSTREAM_TOKEN", "secret")
            .env("FINGERPRINT_KEY", "0123456789abcdef0123456789abcdef")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .expect("binary runs");
        let combined = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        (out.status.success(), combined)
    }
}

fn pick_port() -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let p = l.local_addr().unwrap().port();
    drop(l);
    p
}

#[test]
fn a_valid_bundle_starts_and_serves() {
    let f = Fixture::new();
    let (sk, vk) = generate_keypair();
    let cfg = f.write_config(&hex::encode(vk.to_bytes()));
    f.write_bundle(&sign(payload("tenant-a", "test-proxy", 3, POLICY, 3600), &sk));

    let mut child = Command::new(env!("CARGO_BIN_EXE_api-proxy"))
        .args(["--config", &cfg])
        .env("UPSTREAM_TOKEN", "secret")
        .env("FINGERPRINT_KEY", "0123456789abcdef0123456789abcdef")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("binary runs");

    let mut healthy = false;
    for _ in 0..60 {
        if std::net::TcpStream::connect(("127.0.0.1", f.admin_port)).is_ok() {
            healthy = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    let _ = child.kill();
    let _ = child.wait();

    assert!(healthy, "a correctly signed bundle should start and listen");
}

#[test]
fn a_tampered_policy_prevents_startup() {
    let f = Fixture::new();
    let (sk, vk) = generate_keypair();
    let cfg = f.write_config(&hex::encode(vk.to_bytes()));

    let mut bundle = sign(payload("tenant-a", "test-proxy", 3, POLICY, 3600), &sk);
    // Someone edits the bundle on disk to widen the policy.
    bundle.payload.policy = bundle.payload.policy.replace(
        "owner: { equals: acme }",
        "owner: { matches: \".*\" }",
    );
    f.write_bundle(&bundle);

    let (ok, out) = f.run_expecting_exit(&cfg);
    assert!(!ok, "must not start with a tampered policy");
    assert!(out.contains("failed verification"), "unexpected output: {out}");
}

#[test]
fn a_bundle_signed_by_the_wrong_key_prevents_startup() {
    let f = Fixture::new();
    let (other_sk, _) = generate_keypair();
    let (_, expected_vk) = generate_keypair();
    let cfg = f.write_config(&hex::encode(expected_vk.to_bytes()));
    f.write_bundle(&sign(
        payload("tenant-a", "test-proxy", 3, POLICY, 3600),
        &other_sk,
    ));

    let (ok, out) = f.run_expecting_exit(&cfg);
    assert!(!ok, "must not start with a bundle from an unknown signer");
    assert!(out.contains("failed verification"), "unexpected output: {out}");
}

#[test]
fn a_bundle_for_another_proxy_prevents_startup() {
    let f = Fixture::new();
    let (sk, vk) = generate_keypair();
    let cfg = f.write_config(&hex::encode(vk.to_bytes()));
    // Correctly signed, but for a different proxy — still the wrong policy to serve.
    f.write_bundle(&sign(
        payload("tenant-a", "some-other-proxy", 3, POLICY, 3600),
        &sk,
    ));

    let (ok, out) = f.run_expecting_exit(&cfg);
    assert!(!ok, "must not serve another proxy's policy");
    assert!(out.contains("failed verification"), "unexpected output: {out}");
}

#[test]
fn a_bundle_for_another_tenant_prevents_startup() {
    let f = Fixture::new();
    let (sk, vk) = generate_keypair();
    let cfg = f.write_config(&hex::encode(vk.to_bytes()));
    f.write_bundle(&sign(
        payload("tenant-b", "test-proxy", 3, POLICY, 3600),
        &sk,
    ));

    let (ok, out) = f.run_expecting_exit(&cfg);
    assert!(!ok, "must not serve another tenant's policy");
    assert!(out.contains("failed verification"), "unexpected output: {out}");
}

#[test]
fn an_expired_bundle_prevents_startup() {
    let f = Fixture::new();
    let (sk, vk) = generate_keypair();
    let cfg = f.write_config(&hex::encode(vk.to_bytes()));
    f.write_bundle(&sign(payload("tenant-a", "test-proxy", 3, POLICY, -60), &sk));

    let (ok, out) = f.run_expecting_exit(&cfg);
    assert!(!ok, "must not start with an expired bundle");
    assert!(out.contains("failed verification"), "unexpected output: {out}");
}

#[test]
fn a_version_mismatch_between_bundle_and_policy_prevents_startup() {
    let f = Fixture::new();
    let (sk, vk) = generate_keypair();
    let cfg = f.write_config(&hex::encode(vk.to_bytes()));
    // Bundle claims version 9; the policy inside says 3. Inconsistent assembly — refuse
    // rather than pick one to believe.
    f.write_bundle(&sign(payload("tenant-a", "test-proxy", 9, POLICY, 3600), &sk));

    let (ok, out) = f.run_expecting_exit(&cfg);
    assert!(!ok, "must not start when bundle and policy versions disagree");
    assert!(out.contains("does not match policy version"), "unexpected output: {out}");
}

#[test]
fn a_malformed_bundle_prevents_startup() {
    let f = Fixture::new();
    let (_, vk) = generate_keypair();
    let cfg = f.write_config(&hex::encode(vk.to_bytes()));
    f.write_raw_bundle("{ this is not a bundle");

    let (ok, out) = f.run_expecting_exit(&cfg);
    assert!(!ok, "must not start with a malformed bundle");
    assert!(out.contains("malformed"), "unexpected output: {out}");
}

#[test]
fn a_missing_bundle_prevents_startup() {
    let f = Fixture::new();
    let (_, vk) = generate_keypair();
    let cfg = f.write_config(&hex::encode(vk.to_bytes()));
    // No bundle written at all.

    let (ok, out) = f.run_expecting_exit(&cfg);
    assert!(!ok, "must not start without a policy bundle");
    assert!(out.contains("cannot read policy bundle"), "unexpected output: {out}");
    // Keep the fixture alive until the assertions are done.
    drop(f);
}

#[test]
fn stdout_and_stderr_never_contain_the_credential() {
    let f = Fixture::new();
    let (sk, vk) = generate_keypair();
    let cfg = f.write_config(&hex::encode(vk.to_bytes()));
    f.write_bundle(&sign(payload("tenant-a", "test-proxy", 3, POLICY, 3600), &sk));

    // Force an early exit by pointing at a bundle we then corrupt, so we capture output.
    f.write_raw_bundle("{ broken");
    let (_, out) = f.run_expecting_exit(&cfg);
    assert!(!out.contains("secret"), "credential appeared in startup output: {out}");

    let mut sink = std::io::sink();
    let _ = sink.write_all(out.as_bytes());
}
