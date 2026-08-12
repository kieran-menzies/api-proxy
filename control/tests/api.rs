//! Control plane HTTP surface tests.
//!
//! The store tests prove tenant isolation at the query layer. These prove it survives the
//! HTTP layer, where the tenant is inferred from a credential rather than passed as an
//! argument — which is where isolation usually breaks in practice.

use api_proxy_control::app::{router, App};
use api_proxy_control::lifecycle;
use api_proxy_control::store::Store;
use std::sync::Arc;

const ADMIN_TOKEN: &str = "admin-token-for-tests-0000";

struct Harness {
    url: String,
    app: Arc<App>,
    client: reqwest::Client,
}

async fn start() -> Harness {
    let store = Store::open(":memory:").unwrap();
    let (signing, _) = proxy_bundle::generate_keypair();
    let app = Arc::new(App {
        store,
        signing,
        admin_token: ADMIN_TOKEN.to_string(),
        bundle_ttl_secs: 3600,
    });

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let r = router(app.clone());
    tokio::spawn(async move {
        axum::serve(listener, r).await.unwrap();
    });

    Harness {
        url: format!("http://127.0.0.1:{}", addr.port()),
        app,
        client: reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap(),
    }
}

/// Create a tenant with one proxy carrying a starter policy. Returns (proxy id, enrol token).
fn seed(app: &App, tenant: &str, proxy_name: &str) -> (String, String) {
    let scope = app.store.create_tenant(tenant, tenant).unwrap();
    let created = app
        .store
        .create_proxy(&scope, proxy_name, "https://api.example.com", "bearer", None, None)
        .unwrap();
    let policy = lifecycle::starter_policy(proxy_name, "t-agent");
    app.store
        .add_policy_version(&scope, &created.id, &policy, "learn", "test", None)
        .unwrap();
    app.store.set_current_version(&scope, &created.id, 1).unwrap();
    (created.id, created.enrol_token)
}

#[tokio::test]
async fn a_data_plane_can_fetch_and_verify_its_own_bundle() {
    let h = start().await;
    let (proxy_id, token) = seed(&h.app, "tenant-a", "github-prod");

    let resp = h
        .client
        .get(format!("{}/api/v1/proxies/{}/bundle", h.url, proxy_id))
        .header("x-enrol-token", &token)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);

    let bundle = proxy_bundle::SignedBundle::from_json(&resp.text().await.unwrap()).unwrap();
    let vk = proxy_bundle::verifying_key_from_hex(&h.app.public_key_hex()).unwrap();
    let policy = bundle
        .verify(
            &vk,
            &proxy_bundle::Expectation {
                tenant: "tenant-a".into(),
                proxy: "github-prod".into(),
            },
            time::OffsetDateTime::now_utc(),
        )
        .expect("the control plane's own bundle must verify against its published key");

    assert!(policy.contains("apiVersion: proxy.policy/v1"));
    assert!(api_proxy::policy::Policy::from_yaml(policy).is_ok());
}

#[tokio::test]
async fn one_tenants_enrolment_token_cannot_fetch_another_tenants_bundle() {
    let h = start().await;
    let (_a_id, a_token) = seed(&h.app, "tenant-a", "a-proxy");
    let (b_id, _b_token) = seed(&h.app, "tenant-b", "b-proxy");

    let resp = h
        .client
        .get(format!("{}/api/v1/proxies/{}/bundle", h.url, b_id))
        .header("x-enrol-token", &a_token)
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), 401, "tenant A's token must not open tenant B's bundle");
}

#[tokio::test]
async fn bundle_requests_without_a_token_are_refused() {
    let h = start().await;
    let (proxy_id, _) = seed(&h.app, "tenant-a", "p");

    let resp = h
        .client
        .get(format!("{}/api/v1/proxies/{}/bundle", h.url, proxy_id))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 401);

    let wrong = h
        .client
        .get(format!("{}/api/v1/proxies/{}/bundle", h.url, proxy_id))
        .header("x-enrol-token", "enr_not-the-token")
        .send()
        .await
        .unwrap();
    assert_eq!(wrong.status(), 401);
}

#[tokio::test]
async fn audit_ingestion_is_authenticated_and_idempotent() {
    let h = start().await;
    let (proxy_id, token) = seed(&h.app, "tenant-a", "p");

    let batch = serde_json::json!({
        "records": [
            { "decisionId": "d1", "timestamp": "2026-08-12T00:00:00Z", "decision": "ALLOW",
              "method": "GET", "path": "/a", "subject": "t-agent", "findings": [] },
            { "decisionId": "d2", "timestamp": "2026-08-12T00:00:01Z", "decision": "WOULD_DENY",
              "method": "GET", "path": "/b", "subject": "t-agent", "findings": [] }
        ]
    });

    let post = |tok: Option<&str>| {
        let mut r = h
            .client
            .post(format!("{}/api/v1/proxies/{}/audit", h.url, proxy_id))
            .json_body(&batch);
        if let Some(t) = tok {
            r = r.header("x-enrol-token", t);
        }
        r
    };

    assert_eq!(post(None).send().await.unwrap().status(), 401);
    assert_eq!(post(Some("wrong")).send().await.unwrap().status(), 401);

    let first = post(Some(&token)).send().await.unwrap();
    assert_eq!(first.status(), 200);
    assert!(first.text().await.unwrap().contains("\"stored\":2"));

    // Redelivery of the same batch stores nothing new.
    let second = post(Some(&token)).send().await.unwrap();
    assert!(second.text().await.unwrap().contains("\"stored\":0"));
}

#[tokio::test]
async fn one_tenants_token_cannot_inject_audit_into_another_tenant() {
    let h = start().await;
    let (_a_id, a_token) = seed(&h.app, "tenant-a", "a-proxy");
    let (b_id, _) = seed(&h.app, "tenant-b", "b-proxy");

    let resp = h
        .client
        .post(format!("{}/api/v1/proxies/{}/audit", h.url, b_id))
        .header("x-enrol-token", &a_token)
        .json_body(&serde_json::json!({
            "records": [{ "decisionId": "x", "timestamp": "t", "decision": "ALLOW",
                          "method": "GET", "path": "/forged", "subject": "s", "findings": [] }]
        }))
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), 401);

    let b_scope = h.app.store.scope("tenant-b").unwrap().unwrap();
    assert!(
        h.app.store.list_audit(&b_scope, &b_id, 10).unwrap().is_empty(),
        "no forged record should have landed in tenant B"
    );
}

#[tokio::test]
async fn console_pages_require_authentication() {
    let h = start().await;
    let (proxy_id, _) = seed(&h.app, "tenant-a", "p");

    for path in [
        "/".to_string(),
        format!("/proxies/{proxy_id}"),
        format!("/proxies/{proxy_id}/candidates"),
        format!("/proxies/{proxy_id}/policy"),
        format!("/proxies/{proxy_id}/audit"),
    ] {
        let resp = h.client.get(format!("{}{}", h.url, path)).send().await.unwrap();
        assert_eq!(
            resp.status(),
            303,
            "unauthenticated access to {path} should redirect to sign-in"
        );
        assert_eq!(resp.headers()["location"], "/login");
    }
}

#[tokio::test]
async fn an_incorrect_admin_token_is_rejected() {
    let h = start().await;
    let resp = h
        .client
        .post(format!("{}/login", h.url))
        .header("content-type", "application/x-www-form-urlencoded")
        .body("token=wrong")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 401);
}

#[tokio::test]
async fn signing_in_grants_access_and_a_tenant_cookie_scopes_the_console() {
    let h = start().await;
    seed(&h.app, "tenant-a", "a-proxy");
    let (b_id, _) = seed(&h.app, "tenant-b", "b-proxy");

    // Authenticated but scoped to tenant A.
    let resp = h
        .client
        .get(format!("{}/proxies/{}", h.url, b_id))
        .header("cookie", format!("cp_admin={ADMIN_TOKEN}; cp_tenant=tenant-a"))
        .send()
        .await
        .unwrap();

    assert_eq!(
        resp.status(),
        404,
        "tenant B's proxy must not be reachable while scoped to tenant A"
    );

    // The same request scoped to tenant B works.
    let ok = h
        .client
        .get(format!("{}/proxies/{}", h.url, b_id))
        .header("cookie", format!("cp_admin={ADMIN_TOKEN}; cp_tenant=tenant-b"))
        .send()
        .await
        .unwrap();
    assert_eq!(ok.status(), 200);
}

#[tokio::test]
async fn a_hostile_path_in_the_audit_log_is_escaped_in_the_console() {
    let h = start().await;
    let (proxy_id, token) = seed(&h.app, "tenant-a", "p");

    // An agent requests a path containing markup; it lands in the audit log and is
    // rendered back to an operator.
    h.client
        .post(format!("{}/api/v1/proxies/{}/audit", h.url, proxy_id))
        .header("x-enrol-token", &token)
        .json_body(&serde_json::json!({
            "records": [{
                "decisionId": "d1", "timestamp": "2026-08-12T00:00:00Z", "decision": "DENY",
                "method": "GET", "path": "/x/<script>alert(1)</script>/y",
                "subject": "t-agent", "findings": []
            }]
        }))
        .send()
        .await
        .unwrap();

    let body = h
        .client
        .get(format!("{}/proxies/{}/audit", h.url, proxy_id))
        .header("cookie", format!("cp_admin={ADMIN_TOKEN}; cp_tenant=tenant-a"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();

    assert!(body.contains("&lt;script&gt;"), "the path should be escaped");
    assert!(
        !body.contains("<script>alert(1)</script>"),
        "workload-controlled text must never become markup in the console"
    );
}

const SPEC: &str = r#"
openapi: 3.0.3
info: { title: Demo API, version: "1" }
paths:
  /repos/{owner}/{repo}/issues:
    get:
      operationId: listIssues
      parameters:
        - { name: owner, in: path }
        - { name: repo, in: path }
  /repos/{owner}/{repo}/actions/secrets/{name}:
    get:
      operationId: getSecret
      parameters:
        - { name: owner, in: path }
        - { name: repo, in: path }
        - { name: name, in: path }
"#;

fn admin_cookie(tenant: &str) -> String {
    format!("cp_admin={ADMIN_TOKEN}; cp_tenant={tenant}")
}

#[tokio::test]
async fn importing_a_specification_lists_operations_without_permitting_any() {
    let h = start().await;
    let (proxy_id, _) = seed(&h.app, "tenant-a", "p");

    let resp = h
        .client
        .post(format!("{}/proxies/{}/openapi", h.url, proxy_id))
        .header("cookie", admin_cookie("tenant-a"))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(format!("spec={}", urlencoding(SPEC)))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 303);

    let page = h
        .client
        .get(format!("{}/proxies/{}/openapi", h.url, proxy_id))
        .header("cookie", admin_cookie("tenant-a"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();

    assert!(page.contains("Demo API"));
    assert!(page.contains("/repos/{owner}/{repo}/issues"));
    // The credential operation is listed but offered as a deny rule, not for approval.
    assert!(page.contains("Suggested deny rules"));
    assert!(page.contains("actions/secrets"));

    // Crucially: importing changed no policy. Still the starter version.
    let scope = h.app.store.scope("tenant-a").unwrap().unwrap();
    let p = h.app.store.get_proxy(&scope, &proxy_id).unwrap();
    assert_eq!(p.current_version, 1, "import must not grant anything by itself");
}

#[tokio::test]
async fn adding_the_suggested_deny_rules_creates_a_new_policy_version() {
    let h = start().await;
    let (proxy_id, _) = seed(&h.app, "tenant-a", "p");
    let scope = h.app.store.scope("tenant-a").unwrap().unwrap();
    let spec = api_proxy_control::openapi::parse(SPEC).unwrap();
    h.app.store.save_spec(&scope, &proxy_id, &spec).unwrap();

    let resp = h
        .client
        .post(format!("{}/proxies/{}/openapi/deny", h.url, proxy_id))
        .header("cookie", admin_cookie("tenant-a"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 303);

    let p = h.app.store.get_proxy(&scope, &proxy_id).unwrap();
    assert_eq!(p.current_version, 2);

    // The generated policy denies the secrets path, and still parses in the data plane.
    let v = h.app.store.get_policy_version(&scope, &proxy_id, 2).unwrap();
    let policy = api_proxy::policy::Policy::from_yaml(&v.yaml).unwrap();
    let req = api_proxy::canon::canonicalise(
        "GET",
        "/repos/acme/service-a/actions/secrets/DEPLOY_KEY",
        None,
        &[],
        vec![],
    )
    .unwrap();
    let id = api_proxy::policy::ClientIdentity::TokenId("t-agent".into());
    assert_eq!(
        policy.decide(&req, &id).outcome,
        api_proxy::policy::Outcome::Deny
    );
}

#[tokio::test]
async fn one_tenant_cannot_read_or_import_a_specification_for_another() {
    let h = start().await;
    let (a_id, _) = seed(&h.app, "tenant-a", "a-proxy");
    seed(&h.app, "tenant-b", "b-proxy");

    let scope_a = h.app.store.scope("tenant-a").unwrap().unwrap();
    let spec = api_proxy_control::openapi::parse(SPEC).unwrap();
    h.app.store.save_spec(&scope_a, &a_id, &spec).unwrap();

    // Scoped to tenant B, tenant A's proxy is simply not there.
    let resp = h
        .client
        .get(format!("{}/proxies/{}/openapi", h.url, a_id))
        .header("cookie", admin_cookie("tenant-b"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 404);
}

#[tokio::test]
async fn a_malformed_specification_is_rejected_with_a_readable_message() {
    let h = start().await;
    let (proxy_id, _) = seed(&h.app, "tenant-a", "p");

    let resp = h
        .client
        .post(format!("{}/proxies/{}/openapi", h.url, proxy_id))
        .header("cookie", admin_cookie("tenant-a"))
        .header("content-type", "application/x-www-form-urlencoded")
        .body("spec=not+a+specification")
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), 400);
    let body = resp.text().await.unwrap();
    assert!(body.contains("does not look like an OpenAPI") || body.contains("could not parse"));
}

/// Minimal form encoding, to avoid pulling in a dependency for two tests.
fn urlencoding(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                (b as char).to_string()
            }
            b' ' => "+".to_string(),
            other => format!("%{other:02X}"),
        })
        .collect()
}

/// Small helper so these tests can post JSON without enabling reqwest's `json` feature.
trait JsonBody {
    fn json_body(self, v: &serde_json::Value) -> Self;
}

impl JsonBody for reqwest::RequestBuilder {
    fn json_body(self, v: &serde_json::Value) -> Self {
        self.header("content-type", "application/json")
            .body(serde_json::to_vec(v).unwrap())
    }
}
