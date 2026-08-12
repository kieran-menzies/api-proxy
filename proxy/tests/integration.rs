//! End-to-end tests: a real proxy in front of a real (mock) upstream.
//!
//! These are the tests that matter for the product claim. The unit tests prove each
//! component behaves; these prove the guardrail actually holds when a hostile client
//! talks to a live proxy.

use api_proxy::audit::{verify_chain, Auditor, MemorySink};
use api_proxy::config::Config;
use api_proxy::credential::{AuthScheme, CredentialBroker};
use api_proxy::policy::Policy;
use api_proxy::proxy::{data_router, ProxyState};
use axum::body::Body;
use axum::extract::State;
use axum::http::{Request, Response, StatusCode};
use serde_json::json;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use zeroize::Zeroizing;

const UPSTREAM_SECRET: &str = "upstream-secret-token-value";
const PROXY_TOKEN: &str = "workload-proxy-token";
const FINGERPRINT_KEY: &str = "0123456789abcdef0123456789abcdef";

/// What the upstream actually received. Used to prove injection and stripping.
#[derive(Debug, Clone, Default)]
struct Received {
    path: String,
    query: Option<String>,
    method: String,
    headers: Vec<(String, String)>,
}

impl Received {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }
}

#[derive(Clone)]
struct UpstreamState {
    hits: Arc<AtomicUsize>,
    last: Arc<Mutex<Option<Received>>>,
}

async fn upstream_handler(
    State(state): State<UpstreamState>,
    req: Request<Body>,
) -> Response<Body> {
    state.hits.fetch_add(1, Ordering::SeqCst);

    let received = Received {
        path: req.uri().path().to_string(),
        query: req.uri().query().map(String::from),
        method: req.method().as_str().to_string(),
        headers: req
            .headers()
            .iter()
            .map(|(k, v)| (k.as_str().to_string(), v.to_str().unwrap_or("").to_string()))
            .collect(),
    };
    let path = received.path.clone();
    let auth = received.header("authorization").unwrap_or("").to_string();
    *state.last.lock().unwrap() = Some(received);

    // A route that hands credential material back to the caller. Real upstreams do this
    // (token endpoints, secret stores, CI variable APIs) and the proxy must not relay it.
    if path.ends_with("/leak") {
        return Response::builder()
            .status(200)
            .header("content-type", "application/json")
            .body(Body::from(json!({ "leaked": auth }).to_string()))
            .unwrap();
    }

    if path.ends_with("/redirect") {
        return Response::builder()
            .status(302)
            .header("location", "https://evil.example.com/steal")
            .body(Body::empty())
            .unwrap();
    }

    Response::builder()
        .status(200)
        .header("content-type", "application/json")
        .body(Body::from(json!({ "ok": true, "path": path }).to_string()))
        .unwrap()
}

async fn start_upstream() -> (String, Arc<AtomicUsize>, Arc<Mutex<Option<Received>>>) {
    let hits = Arc::new(AtomicUsize::new(0));
    let last = Arc::new(Mutex::new(None));
    let state = UpstreamState { hits: hits.clone(), last: last.clone() };

    let app = axum::Router::new()
        .fallback(axum::routing::any(upstream_handler))
        .with_state(state);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (format!("http://127.0.0.1:{}", addr.port()), hits, last)
}

const POLICY: &str = r#"
apiVersion: proxy.policy/v1
kind: Policy
metadata:
  proxy: test-proxy
  version: 1
  mode: MODE
spec:
  defaultAction: deny
  subjects:
    - id: agent
      match: { tokenId: t-agent }
  rules:
    - id: read-issues
      subjects: [agent]
      methods: [GET]
      paths:
        - "/repos/{owner}/{repo}/issues"
        - "/repos/{owner}/{repo}/issues/{number}"
      constraints:
        pathParams:
          owner: { equals: acme }
          repo: { in: [service-a] }
      action: allow
    - id: leaky-endpoint
      subjects: [agent]
      methods: [GET]
      paths: ["/repos/{owner}/{repo}/leak", "/repos/{owner}/{repo}/redirect"]
      constraints:
        pathParams:
          owner: { equals: acme }
      action: allow
    - id: limited
      subjects: [agent]
      methods: [GET]
      paths: ["/limited"]
      rateLimit: { requests: 2, per: 1h }
      action: allow
    - id: never-secrets
      subjects: ["*"]
      paths: ["/repos/**/actions/secrets/**"]
      action: deny
"#;

struct Harness {
    url: String,
    hits: Arc<AtomicUsize>,
    last: Arc<Mutex<Option<Received>>>,
    sink: Arc<MemorySink>,
    client: reqwest::Client,
}

impl Harness {
    async fn start(mode: &str) -> Self {
        let (upstream_url, hits, last) = start_upstream().await;

        let token_hash = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(
            PROXY_TOKEN.as_bytes(),
        ));
        // These tests exercise the request path, so the policy is supplied directly.
        // Bundle verification is covered by the proxy-bundle crate's tests and by the
        // startup path in `bundle_verification.rs`.
        let (_, vk) = proxy_bundle::generate_keypair();
        let pubkey = hex::encode(vk.to_bytes());
        let config_yaml = format!(
            r#"
tenant: tenant-test
proxy: test-proxy
listen:
  data: "127.0.0.1:0"
  admin: "127.0.0.1:0"
upstream:
  baseUrl: "{upstream_url}"
  auth:
    type: bearer
    secretEnv: UNUSED_IN_TESTS
clients:
  - tokenId: t-agent
    tokenSha256: "{token_hash}"
fingerprintKeyEnv: UNUSED_IN_TESTS
policyBundlePath: /dev/null
policyPublicKeyHex: "{pubkey}"
"#
        );
        let config = Config::from_yaml(&config_yaml).unwrap();
        let policy = Policy::from_yaml(&POLICY.replace("MODE", mode)).unwrap();
        let broker = CredentialBroker::new(
            AuthScheme::Bearer,
            Zeroizing::new(UPSTREAM_SECRET.to_string()),
            FINGERPRINT_KEY.as_bytes(),
        )
        .unwrap();

        let sink = Arc::new(MemorySink::default());
        let auditor = Auditor::new(Box::new(sink.clone()));
        let state = ProxyState::new(config, policy, broker, auditor).unwrap();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = data_router(state);
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        Self {
            url: format!("http://127.0.0.1:{}", addr.port()),
            hits,
            last,
            sink,
            client: reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .unwrap(),
        }
    }

    fn get(&self, path: &str) -> reqwest::RequestBuilder {
        self.client
            .get(format!("{}{}", self.url, path))
            .header("x-proxy-token", PROXY_TOKEN)
    }

    fn upstream_hits(&self) -> usize {
        self.hits.load(Ordering::SeqCst)
    }

    fn received(&self) -> Received {
        self.last.lock().unwrap().clone().unwrap_or_default()
    }
}

#[tokio::test]
async fn permitted_request_reaches_upstream_with_the_credential_injected() {
    let h = Harness::start("enforce").await;
    let r = h.get("/repos/acme/service-a/issues").send().await.unwrap();

    assert_eq!(r.status(), 200);
    assert_eq!(h.upstream_hits(), 1);

    let got = h.received();
    assert_eq!(got.path, "/repos/acme/service-a/issues");
    assert_eq!(
        got.header("authorization"),
        Some(format!("Bearer {UPSTREAM_SECRET}").as_str()),
        "upstream must receive the injected credential"
    );
}

#[tokio::test]
async fn the_workloads_own_authorization_header_never_reaches_upstream() {
    let h = Harness::start("enforce").await;
    let r = h
        .get("/repos/acme/service-a/issues")
        .header("authorization", "Bearer stolen-or-forged-client-token")
        .send()
        .await
        .unwrap();

    assert_eq!(r.status(), 200);
    let got = h.received();
    // The client's header is replaced, not merged or appended.
    assert_eq!(
        got.header("authorization"),
        Some(format!("Bearer {UPSTREAM_SECRET}").as_str())
    );
    assert!(!got
        .headers
        .iter()
        .any(|(_, v)| v.contains("stolen-or-forged-client-token")));
}

#[tokio::test]
async fn denied_path_is_blocked_and_upstream_is_never_contacted() {
    let h = Harness::start("enforce").await;
    let r = h.get("/user/repos").send().await.unwrap();

    assert_eq!(r.status(), StatusCode::FORBIDDEN);
    assert_eq!(h.upstream_hits(), 0, "a denied request must not reach the upstream");

    let body: serde_json::Value = serde_json::from_str(&r.text().await.unwrap()).unwrap();
    // Uniform response: no rule names, no hint about whether the path exists.
    assert_eq!(body["error"], "request denied by policy");
    assert!(body["decisionId"].is_string());
    assert!(body.get("reason").is_none());
}

#[tokio::test]
async fn constraint_violation_is_blocked() {
    let h = Harness::start("enforce").await;
    // Correct shape, wrong owner — the case a path-only allowlist would wave through.
    let r = h.get("/repos/evil/service-a/issues").send().await.unwrap();
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
    assert_eq!(h.upstream_hits(), 0);
}

#[tokio::test]
async fn traversal_cannot_smuggle_a_request_past_policy() {
    let h = Harness::start("enforce").await;
    for attempt in [
        "/repos/acme/service-a/issues/../actions/secrets/DEPLOY_KEY",
        "/repos/acme/service-a/issues/%2e%2e/actions/secrets/DEPLOY_KEY",
        "/repos/acme/service-a//issues/../../actions/secrets/KEY",
    ] {
        let r = h.get(attempt).send().await.unwrap();
        assert_eq!(
            r.status(),
            StatusCode::FORBIDDEN,
            "traversal attempt should be denied: {attempt}"
        );
    }
    assert_eq!(h.upstream_hits(), 0);
}

#[tokio::test]
async fn double_encoded_input_is_rejected_outright() {
    let h = Harness::start("enforce").await;
    let r = h
        .get("/repos/acme/service-a/%252e%252e/actions/secrets/KEY")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);
    assert_eq!(h.upstream_hits(), 0);
}

#[tokio::test]
async fn requests_without_a_valid_proxy_token_are_rejected() {
    let h = Harness::start("enforce").await;

    let none = h
        .client
        .get(format!("{}/repos/acme/service-a/issues", h.url))
        .send()
        .await
        .unwrap();
    assert_eq!(none.status(), StatusCode::UNAUTHORIZED);

    let wrong = h
        .client
        .get(format!("{}/repos/acme/service-a/issues", h.url))
        .header("x-proxy-token", "not-the-token")
        .send()
        .await
        .unwrap();
    assert_eq!(wrong.status(), StatusCode::UNAUTHORIZED);

    assert_eq!(h.upstream_hits(), 0);
}

#[tokio::test]
async fn credential_returned_by_the_upstream_is_redacted_before_the_client_sees_it() {
    let h = Harness::start("enforce").await;
    let r = h.get("/repos/acme/service-a/leak").send().await.unwrap();

    assert_eq!(r.status(), 200);
    let text = r.text().await.unwrap();
    assert!(
        !text.contains(UPSTREAM_SECRET),
        "the credential leaked back to the workload: {text}"
    );
    assert!(text.contains("[REDACTED-CREDENTIAL]"));

    let records = h.sink.snapshot();
    let findings = records.last().unwrap()["findings"].as_array().unwrap();
    assert!(
        findings.iter().any(|f| f.as_str().unwrap().contains("injected credential")),
        "the leak should be flagged for a human: {findings:?}"
    );
}

#[tokio::test]
async fn redirects_are_not_followed() {
    let h = Harness::start("enforce").await;
    let r = h.get("/repos/acme/service-a/redirect").send().await.unwrap();

    // The 302 is handed back to the client rather than chased with a credential attached.
    assert_eq!(r.status(), 302);
    assert_eq!(h.upstream_hits(), 1);
    assert_eq!(
        r.headers().get("location").unwrap(),
        "https://evil.example.com/steal"
    );
}

#[tokio::test]
async fn learn_mode_permits_unmatched_paths_but_still_enforces_deny_rules() {
    let h = Harness::start("learn").await;

    let unmatched = h.get("/some/unknown/path").send().await.unwrap();
    assert_eq!(unmatched.status(), 200, "learn mode should not block unmatched paths");

    let denied = h
        .get("/repos/acme/service-a/actions/secrets/KEY")
        .send()
        .await
        .unwrap();
    assert_eq!(
        denied.status(),
        StatusCode::FORBIDDEN,
        "explicit deny rules stay enforced while learning"
    );

    let records = h.sink.snapshot();
    assert!(records.iter().any(|r| r["decision"] == "WOULD_DENY"));
    assert!(records.iter().any(|r| r["decision"] == "DENY"));
}

#[tokio::test]
async fn dry_run_records_would_deny_without_blocking() {
    let h = Harness::start("dry-run").await;
    let r = h.get("/some/unknown/path").send().await.unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(h.upstream_hits(), 1);

    let records = h.sink.snapshot();
    assert_eq!(records.last().unwrap()["decision"], "WOULD_DENY");
}

#[tokio::test]
async fn rate_limits_are_enforced() {
    let h = Harness::start("enforce").await;
    assert_eq!(h.get("/limited").send().await.unwrap().status(), 200);
    assert_eq!(h.get("/limited").send().await.unwrap().status(), 200);
    assert_eq!(
        h.get("/limited").send().await.unwrap().status(),
        StatusCode::TOO_MANY_REQUESTS
    );
    assert_eq!(h.upstream_hits(), 2);
}

#[tokio::test]
async fn the_forwarded_path_is_the_canonical_one_not_the_raw_input() {
    let h = Harness::start("enforce").await;
    // Duplicate slashes and a dot segment resolve before forwarding.
    let r = h
        .get("/repos/acme//service-a/./issues?state=open&q=hello+world")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);

    let got = h.received();
    assert_eq!(got.path, "/repos/acme/service-a/issues");
    assert_eq!(got.method, "GET");
    // The query is decoded, then re-encoded from the canonical form on the way out.
    let query = got.query.unwrap();
    assert!(query.contains("state=open"), "got {query}");
    assert!(query.contains("q=hello%20world"), "got {query}");
}

#[tokio::test]
async fn audit_records_chain_correctly_and_contain_no_credential() {
    let h = Harness::start("enforce").await;
    h.get("/repos/acme/service-a/issues").send().await.unwrap();
    h.get("/user/repos").send().await.unwrap();
    h.get("/repos/acme/service-a/issues/42").send().await.unwrap();

    let records = h.sink.snapshot();
    assert_eq!(records.len(), 3);
    verify_chain(&records).expect("audit chain must verify");

    let all = serde_json::to_string(&records).unwrap();
    assert!(!all.contains(UPSTREAM_SECRET), "credential leaked into the audit log");
    assert!(!all.contains(PROXY_TOKEN), "client token leaked into the audit log");
    assert!(!all.to_lowercase().contains("bearer"));

    // The fingerprint identifies which credential was used without storing it.
    assert!(records[0]["credentialFingerprint"].is_string());
    assert_eq!(records[0]["decision"], "ALLOW");
    assert_eq!(records[1]["decision"], "DENY");
    assert_eq!(records[1]["path"], "/user/repos");
    assert_eq!(records[2]["matchedTemplate"], "/repos/{owner}/{repo}/issues/{number}");
}

#[tokio::test]
async fn session_ids_are_recorded_but_never_forwarded_upstream() {
    let h = Harness::start("enforce").await;
    h.get("/repos/acme/service-a/issues")
        .header("x-proxy-session", "run-42")
        .send()
        .await
        .unwrap();

    // Recorded for correlation...
    assert_eq!(h.sink.snapshot()[0]["session"], "run-42");
    // ...but it is proxy-owned metadata, not something the upstream should see.
    let got = h.received();
    assert!(got.header("x-proxy-session").is_none());
    assert!(got.header("x-proxy-token").is_none());
}

#[tokio::test]
async fn audit_records_the_canonical_path_not_the_raw_one() {
    let h = Harness::start("enforce").await;
    h.get("/repos/acme/service-a/issues/../actions/secrets/KEY")
        .send()
        .await
        .unwrap();

    let records = h.sink.snapshot();
    assert_eq!(
        records[0]["path"], "/repos/acme/service-a/actions/secrets/KEY",
        "the log must show what was actually evaluated"
    );
}

#[tokio::test]
async fn tampering_with_an_audit_record_is_detectable() {
    let h = Harness::start("enforce").await;
    h.get("/repos/acme/service-a/issues").send().await.unwrap();
    h.get("/repos/acme/service-a/actions/secrets/KEY")
        .send()
        .await
        .unwrap();

    let mut records = h.sink.snapshot();
    assert!(verify_chain(&records).is_ok());

    // An attacker with write access tries to erase the denied request.
    records[1]["decision"] = json!("ALLOW");
    records[1]["path"] = json!("/repos/acme/service-a/issues");
    assert!(verify_chain(&records).is_err());
}

/// Duplicate singular headers are rejected before policy runs.
///
/// Note on scope: the `Content-Length` + `Transfer-Encoding` combination is resolved by
/// the HTTP server layer (hyper applies RFC 9112 and prefers `Transfer-Encoding`), so it
/// never reaches the canonicaliser over a real connection. The canonicaliser's check on
/// that pair is defence in depth for when requests arrive from something other than
/// hyper, and is covered by unit tests rather than here. Duplicate `Content-Type` does
/// reach the canonicaliser, so it exercises the real end-to-end path.
#[tokio::test]
async fn duplicate_singular_headers_are_rejected_before_policy_runs() {
    let h = Harness::start("enforce").await;
    let r = h
        .get("/repos/acme/service-a/issues")
        .header("content-type", "application/json")
        .header("content-type", "text/plain")
        .send()
        .await
        .unwrap();

    assert_eq!(r.status(), StatusCode::BAD_REQUEST);
    assert_eq!(h.upstream_hits(), 0);
}
