//! Control plane HTTP surface: UI for operators, API for data planes.
//!
//! # Authentication, and what it is not
//!
//! Operators authenticate with a single shared admin token held in a `SameSite=Strict`,
//! `HttpOnly` cookie, then select a tenant. That is enough for a POC and no more: there
//! are no user accounts, no per-user tenant membership, no RBAC, no session rotation, and
//! no CSRF tokens (SameSite is doing that work alone). Section 5.1 describes what
//! production needs. Do not put this on the internet.
//!
//! Data planes authenticate with a per-proxy enrolment token that resolves to a
//! [`TenantScope`], so machine callers sit inside the same isolation model as humans.

use crate::lifecycle::{self, ApprovedCandidate, Mode, ParamConstraint, PromotionRequest};
use crate::store::{Store, StoreError, TenantScope};
use crate::view::{self, esc};
use axum::extract::{Path, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Form, Json, Router};
use ed25519_dalek::SigningKey;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Write as _;
use std::sync::Arc;

pub struct App {
    pub store: Store,
    pub signing: SigningKey,
    pub admin_token: String,
    pub bundle_ttl_secs: i64,
}

impl App {
    pub fn public_key_hex(&self) -> String {
        hex::encode(self.signing.verifying_key().to_bytes())
    }
}

pub fn router(app: Arc<App>) -> Router {
    Router::new()
        .route("/login", get(login_form).post(login))
        .route("/logout", get(logout))
        .route("/", get(index))
        .route("/tenant", post(select_tenant))
        .route("/tenants", post(create_tenant))
        .route("/proxies", post(create_proxy))
        .route("/proxies/:id", get(proxy_detail))
        .route("/proxies/:id/mode", post(set_mode))
        .route("/proxies/:id/candidates", get(candidates).post(approve_candidates))
        .route("/proxies/:id/policy", get(policy_page))
        .route("/proxies/:id/rollback", post(rollback))
        .route("/proxies/:id/audit", get(audit_page))
        .route(
            "/proxies/:id/openapi",
            get(openapi_page).post(openapi_import).layer(
                // Published specifications are large: GitHub's runs to tens of megabytes,
                // well past axum's 2 MB default body limit.
                axum::extract::DefaultBodyLimit::max(48 * 1024 * 1024),
            ),
        )
        .route("/proxies/:id/openapi/approve", post(openapi_approve))
        .route("/proxies/:id/openapi/deny", post(openapi_deny))
        .route("/proxies/:id/openapi/forget", post(openapi_forget))
        .route("/api/v1/proxies/:id/bundle", get(api_bundle))
        .route("/api/v1/proxies/:id/audit", post(api_ingest_audit))
        .with_state(app)
}

// --- session helpers --------------------------------------------------------

fn cookies(headers: &HeaderMap) -> HashMap<String, String> {
    headers
        .get(header::COOKIE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .split(';')
        .filter_map(|kv| kv.split_once('='))
        .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
        .collect()
}

fn constant_time_eq(a: &str, b: &str) -> bool {
    use subtle::ConstantTimeEq;
    a.len() == b.len() && bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

fn admin_ok(app: &App, headers: &HeaderMap) -> bool {
    cookies(headers)
        .get("cp_admin")
        .is_some_and(|t| constant_time_eq(t, &app.admin_token))
}

fn scope_of(app: &App, headers: &HeaderMap) -> Option<TenantScope> {
    if !admin_ok(app, headers) {
        return None;
    }
    let tenant = cookies(headers).get("cp_tenant")?.clone();
    app.store.scope(&tenant).ok().flatten()
}

fn set_cookie(name: &str, value: &str, max_age: i64) -> String {
    format!("{name}={value}; Path=/; HttpOnly; SameSite=Strict; Max-Age={max_age}")
}

fn err_page(status: StatusCode, msg: &str) -> Response {
    (
        status,
        Html(view::page(
            "Error",
            None,
            &format!(
                "{}<p><a href=\"/\">Back</a></p>",
                view::banner("bad", msg)
            ),
        )),
    )
        .into_response()
}

fn store_err(e: StoreError) -> Response {
    match e {
        StoreError::NotFound => err_page(StatusCode::NOT_FOUND, "Not found."),
        StoreError::Conflict(m) => err_page(StatusCode::CONFLICT, &m),
        StoreError::Db(e) => {
            tracing::error!(error = %e, "database error");
            err_page(StatusCode::INTERNAL_SERVER_ERROR, "Database error.")
        }
    }
}

// --- auth pages -------------------------------------------------------------

async fn login_form() -> Html<String> {
    Html(view::page(
        "Sign in",
        None,
        r#"<h1>Sign in</h1>
        <p class="sub">Enter the control plane admin token.</p>
        <div class="panel"><form method="post" action="/login">
          <label for="token">Admin token</label>
          <input type="password" id="token" name="token" autofocus>
          <p style="margin-top:16px"><button class="primary" type="submit">Sign in</button></p>
        </form></div>
        <div class="note warn">Shared-token auth with no user accounts or RBAC. This is
        POC-grade and is not suitable for internet exposure.</div>"#,
    ))
}

#[derive(serde::Deserialize)]
struct LoginForm {
    token: String,
}

async fn login(State(app): State<Arc<App>>, Form(f): Form<LoginForm>) -> Response {
    if !constant_time_eq(&f.token, &app.admin_token) {
        return err_page(StatusCode::UNAUTHORIZED, "Incorrect token.");
    }
    (
        [(header::SET_COOKIE, set_cookie("cp_admin", &f.token, 28800))],
        Redirect::to("/"),
    )
        .into_response()
}

async fn logout() -> Response {
    (
        [
            (header::SET_COOKIE, set_cookie("cp_admin", "", 0)),
            (header::SET_COOKIE, set_cookie("cp_tenant", "", 0)),
        ],
        Redirect::to("/login"),
    )
        .into_response()
}

// --- tenant selection -------------------------------------------------------

#[derive(serde::Deserialize)]
struct TenantForm {
    tenant: String,
}

async fn select_tenant(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Form(f): Form<TenantForm>,
) -> Response {
    if !admin_ok(&app, &headers) {
        return Redirect::to("/login").into_response();
    }
    match app.store.scope(&f.tenant) {
        Ok(Some(_)) => (
            [(header::SET_COOKIE, set_cookie("cp_tenant", &f.tenant, 28800))],
            Redirect::to("/"),
        )
            .into_response(),
        Ok(None) => err_page(StatusCode::NOT_FOUND, "No such tenant."),
        Err(e) => store_err(e),
    }
}

#[derive(serde::Deserialize)]
struct NewTenantForm {
    id: String,
    name: String,
}

async fn create_tenant(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Form(f): Form<NewTenantForm>,
) -> Response {
    if !admin_ok(&app, &headers) {
        return Redirect::to("/login").into_response();
    }
    if f.id.trim().is_empty() {
        return err_page(StatusCode::BAD_REQUEST, "Tenant id is required.");
    }
    match app.store.create_tenant(f.id.trim(), f.name.trim()) {
        Ok(_) => (
            [(header::SET_COOKIE, set_cookie("cp_tenant", f.id.trim(), 28800))],
            Redirect::to("/"),
        )
            .into_response(),
        Err(_) => err_page(StatusCode::CONFLICT, "That tenant id already exists."),
    }
}

fn tenant_picker(app: &App) -> Response {
    let tenants = app.store.list_tenants().unwrap_or_default();
    let options: String = tenants
        .iter()
        .map(|(id, name)| {
            format!(
                r#"<option value="{}">{} ({})</option>"#,
                esc(id),
                esc(name),
                esc(id)
            )
        })
        .collect();

    let picker = if tenants.is_empty() {
        r#"<p class="muted">No tenants yet.</p>"#.to_string()
    } else {
        format!(
            r#"<form method="post" action="/tenant">
                 <label for="tenant">Tenant</label>
                 <select id="tenant" name="tenant">{options}</select>
                 <p style="margin-top:16px"><button class="primary" type="submit">Continue</button></p>
               </form>"#
        )
    };

    Html(view::page(
        "Select tenant",
        None,
        &format!(
            r#"<h1>Select tenant</h1>
            <p class="sub">Everything below this point is scoped to one tenant. Nothing in
            one tenant is visible from another.</p>
            <div class="panel">{picker}</div>
            <h2>Create a tenant</h2>
            <div class="panel"><form method="post" action="/tenants">
              <div class="row">
                <div><label for="id">Id</label><input type="text" id="id" name="id" placeholder="acme"></div>
                <div><label for="name">Name</label><input type="text" id="name" name="name" placeholder="Acme Corp"></div>
              </div>
              <p style="margin-top:16px"><button type="submit">Create</button></p>
            </form></div>"#
        ),
    ))
    .into_response()
}

// --- proxy list and creation ------------------------------------------------

async fn index(State(app): State<Arc<App>>, headers: HeaderMap) -> Response {
    if !admin_ok(&app, &headers) {
        return Redirect::to("/login").into_response();
    }
    let Some(scope) = scope_of(&app, &headers) else {
        return tenant_picker(&app);
    };

    let proxies = match app.store.list_proxies(&scope) {
        Ok(p) => p,
        Err(e) => return store_err(e),
    };

    let rows: Vec<String> = proxies
        .iter()
        .map(|p| {
            let usage = app.store.usage(&scope, &p.id).unwrap_or_default();
            format!(
                r#"<td><a href="/proxies/{}">{}</a></td><td class="mono">{}</td><td>{}</td><td>v{}</td><td>{}</td>"#,
                esc(&p.id),
                esc(&p.name),
                esc(&p.upstream_base_url),
                view::mode_tag(&p.mode),
                p.current_version,
                usage.requests
            )
        })
        .collect();

    let body = format!(
        r#"<h1>Proxies</h1>
        <p class="sub">Each proxy fronts exactly one upstream API and carries its own
        policy and credential.</p>
        <div class="panel">{}</div>
        <h2>Create a proxy</h2>
        <div class="panel"><form method="post" action="/proxies">
          <div class="row">
            <div><label for="name">Name</label>
              <input type="text" id="name" name="name" placeholder="github-prod"></div>
            <div><label for="upstream">Upstream base URL</label>
              <input type="text" id="upstream" name="upstream" placeholder="https://api.github.com"></div>
          </div>
          <div class="row">
            <div><label for="auth_type">Upstream auth</label>
              <select id="auth_type" name="auth_type">
                <option value="bearer">Bearer token</option>
                <option value="header">Custom header</option>
                <option value="basic">Basic</option>
                <option value="query-param">Query parameter</option>
              </select></div>
            <div><label for="auth_name">Header / parameter name (if applicable)</label>
              <input type="text" id="auth_name" name="auth_name" placeholder="X-Api-Key"></div>
          </div>
          <p style="margin-top:16px"><button class="primary" type="submit">Create proxy</button></p>
        </form></div>
        <div class="note">New proxies start in <strong>learn</strong> mode with a
        deny-by-default policy. The credential itself is never entered here — the data
        plane reads it from its own environment, so the control plane never holds it.</div>"#,
        view::table(&["Proxy", "Upstream", "Mode", "Policy", "Requests"], rows)
    );

    Html(view::page("Proxies", Some(scope.tenant_id()), &body)).into_response()
}

#[derive(serde::Deserialize)]
struct NewProxyForm {
    name: String,
    upstream: String,
    auth_type: String,
    auth_name: String,
}

async fn create_proxy(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Form(f): Form<NewProxyForm>,
) -> Response {
    let Some(scope) = scope_of(&app, &headers) else {
        return Redirect::to("/login").into_response();
    };
    let name = f.name.trim();
    let upstream = f.upstream.trim();
    if name.is_empty() || upstream.is_empty() {
        return err_page(StatusCode::BAD_REQUEST, "Name and upstream URL are required.");
    }
    if !upstream.starts_with("https://")
        && !(upstream.starts_with("http://")
            && (upstream.contains("localhost") || upstream.contains("127.0.0.1")))
    {
        return err_page(
            StatusCode::BAD_REQUEST,
            "Upstream must use https, except for localhost during testing.",
        );
    }

    let auth_name = (!f.auth_name.trim().is_empty()).then(|| f.auth_name.trim());
    let created = match app
        .store
        .create_proxy(&scope, name, upstream, &f.auth_type, auth_name, None)
    {
        Ok(c) => c,
        Err(e) => return store_err(e),
    };

    // Issue the workload's proxy token, storing only its hash.
    let client_token = format!("pxy_{}", uuid::Uuid::new_v4().simple());
    let client_hash = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(client_token.as_bytes()));
    if let Err(e) = app.store.add_client(&scope, &created.id, "t-agent", &client_hash) {
        return store_err(e);
    }

    let starter = lifecycle::starter_policy(name, "t-agent");
    if let Err(e) =
        app.store
            .add_policy_version(&scope, &created.id, &starter, "learn", "console", Some("initial"))
    {
        return store_err(e);
    }
    if let Err(e) = app.store.set_current_version(&scope, &created.id, 1) {
        return store_err(e);
    }

    let body = format!(
        r#"<h1>Proxy created</h1>
        <p class="sub">These values are shown once and are not recoverable. Store them now.</p>
        <div class="panel">
          <label>Workload proxy token — the agent presents this as <code>X-Proxy-Token</code></label>
          <pre>{}</pre>
          <label>Enrolment token — the data plane presents this to the control plane</label>
          <pre>{}</pre>
          <label>Proxy id</label>
          <pre>{}</pre>
          <label>Policy signing public key — put this in the data plane config</label>
          <pre>{}</pre>
        </div>
        <div class="note">Only hashes are stored. If you lose these, issue new ones rather
        than trying to recover them.</div>
        <p><a class="btn" href="/proxies/{}">Open proxy</a></p>"#,
        esc(&client_token),
        esc(&created.enrol_token),
        esc(&created.id),
        esc(&app.public_key_hex()),
        esc(&created.id),
    );
    Html(view::page("Proxy created", Some(scope.tenant_id()), &body)).into_response()
}

// --- proxy detail -----------------------------------------------------------

async fn proxy_detail(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let Some(scope) = scope_of(&app, &headers) else {
        return Redirect::to("/login").into_response();
    };
    let p = match app.store.get_proxy(&scope, &id) {
        Ok(p) => p,
        Err(e) => return store_err(e),
    };

    let usage = app.store.usage(&scope, &id).unwrap_or_default();
    let would_deny = app.store.count_decision(&scope, &id, "WOULD_DENY").unwrap_or(0);
    let denied = app.store.count_decision(&scope, &id, "DENY").unwrap_or(0);
    let recent = app.store.list_audit(&scope, &id, 10).unwrap_or_default();
    let findings: Vec<&crate::store::AuditRow> =
        recent.iter().filter(|r| !r.findings.is_empty()).collect();

    let mode_note = match p.mode.as_str() {
        "learn" => view::banner(
            "warn",
            "This proxy is in learning mode: it is recording traffic, not constraining it. \
             Requests outside policy are permitted. Do not leave a proxy here believing it \
             is protected.",
        ),
        "dry-run" => view::banner(
            "warn",
            "Dry-run: policy is evaluated and would-be denials are recorded, but nothing is \
             blocked yet.",
        ),
        _ => view::banner("ok", "Enforcing: requests outside policy are blocked."),
    };

    let promote = promote_controls(&p.mode, would_deny, &id);

    let findings_html = if findings.is_empty() {
        String::new()
    } else {
        let rows: Vec<String> = findings
            .iter()
            .map(|r| {
                format!(
                    "<td class=\"mono\">{}</td><td>{}</td>",
                    esc(&r.path),
                    r.findings
                        .iter()
                        .map(|f| format!("<div class=\"finding\">{}</div>", esc(f)))
                        .collect::<String>()
                )
            })
            .collect();
        format!(
            "<h2>Findings needing attention</h2>{}",
            view::table(&["Path", "Finding"], rows)
        )
    };

    let audit_rows: Vec<String> = recent
        .iter()
        .map(|r| {
            format!(
                r#"<td>{}</td><td class="mono">{}</td><td class="mono">{}</td><td class="muted">{}</td>"#,
                view::decision_tag(&r.decision),
                esc(&r.method),
                esc(&r.path),
                esc(r.matched_template.as_deref().unwrap_or("—"))
            )
        })
        .collect();

    let body = format!(
        r#"<h1>{}</h1>
        <p class="sub mono">{}</p>
        {mode_note}
        <div class="panel"><div class="row">
          <div><div class="stat">{}<small>Mode</small></div>
               <p class="muted" style="font-size:13px">{}</p></div>
          <div><div class="stat">v{}<small>Policy version</small></div></div>
          <div><div class="stat">{}<small>Requests</small></div></div>
          <div><div class="stat">{}<small>Would deny</small></div></div>
          <div><div class="stat">{}<small>Denied</small></div></div>
        </div></div>
        {promote}
        <p>
          <a class="btn" href="/proxies/{id}/candidates">Review candidate rules</a>
          <a class="btn" href="/proxies/{id}/policy">Policy versions</a>
          <a class="btn" href="/proxies/{id}/audit">Audit log</a>
        </p>
        {findings_html}
        <h2>Recent decisions</h2>
        {}"#,
        esc(&p.name),
        esc(&p.upstream_base_url),
        view::mode_tag(&p.mode),
        esc(view::mode_explainer(&p.mode)),
        p.current_version,
        usage.requests,
        would_deny,
        denied,
        view::table(&["Decision", "Method", "Path", "Matched"], audit_rows),
        id = esc(&id),
    );

    Html(view::page(&p.name, Some(scope.tenant_id()), &body)).into_response()
}

/// Mode controls, with the guardrail stated on the button rather than discovered after.
fn promote_controls(mode: &str, would_deny: i64, id: &str) -> String {
    let id = esc(id);
    let mut s = String::from(r#"<div class="panel"><h2 style="margin-top:0">Mode</h2>"#);

    match mode {
        "learn" => {
            let _ = write!(
                s,
                r#"<p class="muted">Next step: dry-run, which evaluates policy on every
                   request and records what it <em>would</em> block without blocking it.</p>
                   <form class="inline" method="post" action="/proxies/{id}/mode">
                     <input type="hidden" name="to" value="dry-run">
                     <button class="primary" type="submit">Promote to dry-run</button>
                   </form>
                   <p class="muted" style="font-size:13px;margin-top:12px">
                   Promoting straight to enforce is not offered: observation alone cannot
                   tell you what <em>should</em> be permitted.</p>"#
            );
        }
        "dry-run" => {
            if would_deny > 0 {
                let _ = write!(
                    s,
                    r#"<div class="note bad">{would_deny} request(s) would have been denied
                       under the current policy. Promoting now starts blocking them.
                       Review the candidates first, or confirm explicitly.</div>
                       <form class="inline" method="post" action="/proxies/{id}/mode">
                         <input type="hidden" name="to" value="enforce">
                         <input type="hidden" name="acknowledge" value="yes">
                         <button class="danger" type="submit">
                           Enforce anyway and block {would_deny} request pattern(s)</button>
                       </form>"#
                );
            } else {
                let _ = write!(
                    s,
                    r#"<div class="note ok">Nothing would be denied under the current
                       policy. Safe to enforce.</div>
                       <form class="inline" method="post" action="/proxies/{id}/mode">
                         <input type="hidden" name="to" value="enforce">
                         <button class="primary" type="submit">Promote to enforce</button>
                       </form>"#
                );
            }
            let _ = write!(
                s,
                r#" <form class="inline" method="post" action="/proxies/{id}/mode">
                      <input type="hidden" name="to" value="learn">
                      <button type="submit">Back to learn</button></form>"#
            );
        }
        _ => {
            let _ = write!(
                s,
                r#"<p class="muted">De-escalation is always available.</p>
                   <form class="inline" method="post" action="/proxies/{id}/mode">
                     <input type="hidden" name="to" value="dry-run">
                     <button type="submit">Back to dry-run</button></form>
                   <form class="inline" method="post" action="/proxies/{id}/mode">
                     <input type="hidden" name="to" value="learn">
                     <button type="submit">Back to learn</button></form>"#
            );
        }
    }
    s.push_str("</div>");
    s
}

#[derive(serde::Deserialize)]
struct ModeForm {
    to: String,
    #[serde(default)]
    acknowledge: String,
}

async fn set_mode(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Form(f): Form<ModeForm>,
) -> Response {
    let Some(scope) = scope_of(&app, &headers) else {
        return Redirect::to("/login").into_response();
    };
    let p = match app.store.get_proxy(&scope, &id) {
        Ok(p) => p,
        Err(e) => return store_err(e),
    };

    let (Some(from), Some(to)) = (Mode::parse(&p.mode), Mode::parse(&f.to)) else {
        return err_page(StatusCode::BAD_REQUEST, "Unknown mode.");
    };

    let evidence = lifecycle::PromotionEvidence {
        total_observations: app.store.usage(&scope, &id).map(|u| u.requests).unwrap_or(0),
        would_deny_count: app.store.count_decision(&scope, &id, "WOULD_DENY").unwrap_or(0),
    };
    let req = PromotionRequest { to, acknowledge_would_deny: f.acknowledge == "yes" };

    if let Err(e) = lifecycle::check_transition(from, &req, &evidence) {
        return err_page(StatusCode::BAD_REQUEST, &e.to_string());
    }

    // The mode lives in the policy document too, so a new signed version carries it to
    // the data plane. Changing the stored column alone would leave the proxy enforcing
    // whatever its last bundle said.
    let current = match app.store.get_policy_version(&scope, &id, p.current_version) {
        Ok(v) => v,
        Err(e) => return store_err(e),
    };
    let next_version = p.current_version as u64 + 1;
    let yaml = match lifecycle::retarget(&current.yaml, next_version, to) {
        Ok(y) => y,
        Err(e) => return err_page(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    };

    let v = match app.store.add_policy_version(
        &scope,
        &id,
        &yaml,
        to.as_str(),
        "console",
        Some(&format!("mode {} → {}", from.as_str(), to.as_str())),
    ) {
        Ok(v) => v,
        Err(e) => return store_err(e),
    };
    if let Err(e) = app.store.set_current_version(&scope, &id, v) {
        return store_err(e);
    }
    if let Err(e) = app.store.set_mode(&scope, &id, to.as_str()) {
        return store_err(e);
    }

    Redirect::to(&format!("/proxies/{id}")).into_response()
}

// --- candidates -------------------------------------------------------------

/// Derive candidate rules from requests the current policy does not yet permit.
///
/// Only `WOULD_DENY` records feed the learner. `ALLOW` records are already covered by
/// policy, and `DENY` records were denied on purpose — proposing rules to undo a
/// deliberate deny rule would be actively harmful.
fn derive_candidates(
    app: &App,
    scope: &TenantScope,
    id: &str,
) -> Result<Vec<api_proxy::learn::CandidateRule>, StoreError> {
    let rows = app.store.list_audit(scope, id, 10_000)?;
    let mut learner = api_proxy::learn::Learner::new(Default::default());
    for r in rows.iter().filter(|r| r.decision == "WOULD_DENY") {
        learner.observe(api_proxy::learn::Observation {
            method: r.method.clone(),
            segments: r
                .path
                .trim_matches('/')
                .split('/')
                .filter(|s| !s.is_empty())
                .map(String::from)
                .collect(),
            subject: r.subject.clone(),
            session: r.session.clone(),
            timestamp: r.timestamp.clone(),
        });
    }
    Ok(learner.candidates())
}

async fn candidates(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let Some(scope) = scope_of(&app, &headers) else {
        return Redirect::to("/login").into_response();
    };
    let p = match app.store.get_proxy(&scope, &id) {
        Ok(p) => p,
        Err(e) => return store_err(e),
    };
    let cands = match derive_candidates(&app, &scope, &id) {
        Ok(c) => c,
        Err(e) => return store_err(e),
    };

    let mut forms = String::new();
    for (i, c) in cands.iter().enumerate() {
        let params: Vec<String> = c
            .template
            .split('/')
            .filter(|s| s.starts_with('{') && s.ends_with('}'))
            .map(|s| s.trim_matches(['{', '}']).to_string())
            .collect();

        let mut param_inputs = String::new();
        for name in &params {
            let seen = c
                .evidence
                .sample_values
                .get(name)
                .map(|v| v.join(", "))
                .unwrap_or_default();
            let _ = write!(
                param_inputs,
                r#"<div><label for="p{i}{n}">Constrain <code>{{{n}}}</code>
                     <span class="muted">(seen: {seen})</span></label>
                   <input type="text" id="p{i}{n}" name="p.{i}.{n}"
                     placeholder="leave blank to permit any value"></div>"#,
                i = i,
                n = esc(name),
                seen = esc(&seen)
            );
        }

        let cautions: String = c
            .cautions
            .iter()
            .map(|w| format!(r#"<div class="caution">{}</div>"#, esc(w)))
            .collect();

        let _ = write!(
            forms,
            r#"<div class="panel">
                 <label style="margin-top:0">
                   <input type="checkbox" name="sel.{i}" value="on" style="width:auto">
                   Approve this rule
                 </label>
                 <p class="mono" style="margin:8px 0 4px"><strong>{method}</strong> {template}</p>
                 <p class="muted" style="font-size:13px;margin:0">
                   {obs} observation(s) · {sessions} session(s) · {subjects} subject(s)
                   · first seen {first} · last seen {last}</p>
                 {cautions}
                 <input type="hidden" name="m.{i}" value="{method}">
                 <input type="hidden" name="t.{i}" value="{template}">
                 <div class="row">{param_inputs}</div>
               </div>"#,
            i = i,
            method = esc(&c.method),
            template = esc(&c.template),
            obs = c.evidence.observations,
            sessions = c.evidence.distinct_sessions,
            subjects = c.evidence.distinct_subjects,
            first = esc(&c.evidence.first_seen),
            last = esc(&c.evidence.last_seen),
            cautions = cautions,
            param_inputs = param_inputs,
        );
    }

    let body = if cands.is_empty() {
        format!(
            r#"<h1>Candidate rules</h1>
            <p class="sub">{}</p>
            <p class="muted">No traffic outside the current policy has been observed yet.
            Run the workload in learn or dry-run mode to gather evidence.</p>
            <p><a class="btn" href="/proxies/{}">Back</a></p>"#,
            esc(&p.name),
            esc(&id)
        )
    } else {
        format!(
            r#"<h1>Candidate rules</h1>
            <p class="sub">{name} · derived from {n} request pattern(s) the current policy
            does not permit.</p>
            <div class="note warn">These record what the workload <em>did</em>, not what it
            <em>should</em> be allowed to do. If the workload was compromised or
            misconfigured while observed, that behaviour appears here as a proposal.
            Approve deliberately, and constrain parameters wherever you can.</div>
            <form method="post" action="/proxies/{id}/candidates">
              {forms}
              <button class="primary" type="submit">Approve selected and create new policy version</button>
            </form>"#,
            name = esc(&p.name),
            n = cands.len(),
            id = esc(&id),
            forms = forms,
        )
    };

    Html(view::page("Candidates", Some(scope.tenant_id()), &body)).into_response()
}

async fn approve_candidates(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Form(form): Form<HashMap<String, String>>,
) -> Response {
    let Some(scope) = scope_of(&app, &headers) else {
        return Redirect::to("/login").into_response();
    };
    let p = match app.store.get_proxy(&scope, &id) {
        Ok(p) => p,
        Err(e) => return store_err(e),
    };

    let mut approved: Vec<ApprovedCandidate> = Vec::new();
    for (key, _) in form.iter().filter(|(k, _)| k.starts_with("sel.")) {
        let idx = &key[4..];
        let (Some(method), Some(template)) =
            (form.get(&format!("m.{idx}")), form.get(&format!("t.{idx}")))
        else {
            continue;
        };

        let prefix = format!("p.{idx}.");
        let mut path_params: BTreeMap<String, ParamConstraint> = BTreeMap::new();
        for (k, v) in form.iter() {
            if let Some(name) = k.strip_prefix(&prefix) {
                let v = v.trim();
                if !v.is_empty() {
                    path_params.insert(
                        name.to_string(),
                        ParamConstraint { equals: Some(v.to_string()), in_: None },
                    );
                }
            }
        }

        approved.push(ApprovedCandidate {
            method: method.clone(),
            template: template.clone(),
            path_params,
            subjects: vec!["agent".to_string()],
        });
    }

    if approved.is_empty() {
        return err_page(StatusCode::BAD_REQUEST, "No candidates were selected.");
    }

    let current = match app.store.get_policy_version(&scope, &id, p.current_version) {
        Ok(v) => v,
        Err(e) => return store_err(e),
    };
    let mode = Mode::parse(&p.mode).unwrap_or(Mode::Learn);
    let next_version = p.current_version as u64 + 1;

    let yaml = match lifecycle::apply_candidates(&current.yaml, &approved, next_version, mode) {
        Ok(y) => y,
        Err(e) => return err_page(StatusCode::BAD_REQUEST, &e.to_string()),
    };

    let v = match app.store.add_policy_version(
        &scope,
        &id,
        &yaml,
        mode.as_str(),
        "console",
        Some(&format!("approved {} candidate rule(s)", approved.len())),
    ) {
        Ok(v) => v,
        Err(e) => return store_err(e),
    };
    if let Err(e) = app.store.set_current_version(&scope, &id, v) {
        return store_err(e);
    }

    Redirect::to(&format!("/proxies/{id}/policy")).into_response()
}

// --- policy versions --------------------------------------------------------

async fn policy_page(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let Some(scope) = scope_of(&app, &headers) else {
        return Redirect::to("/login").into_response();
    };
    let p = match app.store.get_proxy(&scope, &id) {
        Ok(p) => p,
        Err(e) => return store_err(e),
    };
    let versions = app.store.list_policy_versions(&scope, &id).unwrap_or_default();

    let rows: Vec<String> = versions
        .iter()
        .map(|v| {
            let current = if v.version == p.current_version {
                r#" <span class="tag enforce">CURRENT</span>"#
            } else {
                ""
            };
            let rollback = if v.version == p.current_version {
                String::new()
            } else {
                format!(
                    r#"<form class="inline" method="post" action="/proxies/{}/rollback">
                         <input type="hidden" name="version" value="{}">
                         <button type="submit">Restore</button></form>"#,
                    esc(&id),
                    v.version
                )
            };
            format!(
                r#"<td>v{}{}</td><td>{}</td><td>{}</td><td class="muted">{}</td><td>{}</td>"#,
                v.version,
                current,
                view::mode_tag(&v.mode),
                esc(&v.author),
                esc(v.note.as_deref().unwrap_or("")),
                rollback
            )
        })
        .collect();

    let current_yaml = versions
        .iter()
        .find(|v| v.version == p.current_version)
        .map(|v| v.yaml.clone())
        .unwrap_or_default();

    let lints = lifecycle::lint(&current_yaml).unwrap_or_default();
    let lint_html = if lints.is_empty() {
        String::new()
    } else {
        format!(
            r#"<div class="note warn"><strong>Policy warnings</strong>{}</div>"#,
            lints
                .iter()
                .map(|l| format!("<div>{}</div>", esc(l)))
                .collect::<String>()
        )
    };

    let body = format!(
        r#"<h1>Policy</h1>
        <p class="sub">{} · versions are immutable; restoring creates a new version rather
        than rewriting history.</p>
        {}
        <h2>Current policy (v{})</h2>
        {lint_html}
        <pre>{}</pre>
        <p><a class="btn" href="/proxies/{}">Back</a></p>"#,
        esc(&p.name),
        view::table(&["Version", "Mode", "Author", "Note", ""], rows),
        p.current_version,
        esc(&current_yaml),
        esc(&id),
    );
    Html(view::page("Policy", Some(scope.tenant_id()), &body)).into_response()
}

#[derive(serde::Deserialize)]
struct RollbackForm {
    version: i64,
}

async fn rollback(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Form(f): Form<RollbackForm>,
) -> Response {
    let Some(scope) = scope_of(&app, &headers) else {
        return Redirect::to("/login").into_response();
    };
    let p = match app.store.get_proxy(&scope, &id) {
        Ok(p) => p,
        Err(e) => return store_err(e),
    };
    let old = match app.store.get_policy_version(&scope, &id, f.version) {
        Ok(v) => v,
        Err(e) => return store_err(e),
    };

    let mode = Mode::parse(&p.mode).unwrap_or(Mode::Learn);
    let next_version = p.current_version as u64 + 1;
    let yaml = match lifecycle::retarget(&old.yaml, next_version, mode) {
        Ok(y) => y,
        Err(e) => return err_page(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    };

    let v = match app.store.add_policy_version(
        &scope,
        &id,
        &yaml,
        mode.as_str(),
        "console",
        Some(&format!("restored content of v{}", f.version)),
    ) {
        Ok(v) => v,
        Err(e) => return store_err(e),
    };
    if let Err(e) = app.store.set_current_version(&scope, &id, v) {
        return store_err(e);
    }
    Redirect::to(&format!("/proxies/{id}/policy")).into_response()
}

// --- audit ------------------------------------------------------------------

async fn audit_page(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let Some(scope) = scope_of(&app, &headers) else {
        return Redirect::to("/login").into_response();
    };
    let p = match app.store.get_proxy(&scope, &id) {
        Ok(p) => p,
        Err(e) => return store_err(e),
    };
    let rows = app.store.list_audit(&scope, &id, 250).unwrap_or_default();

    let trs: Vec<String> = rows
        .iter()
        .map(|r| {
            let findings: String = r
                .findings
                .iter()
                .map(|f| format!(r#"<div class="finding">{}</div>"#, esc(f)))
                .collect();
            format!(
                r#"<td class="muted mono">{}</td><td>{}</td><td class="mono">{}</td><td class="mono">{}{}</td><td class="muted">{}</td><td class="muted mono">{}</td>"#,
                esc(&r.timestamp),
                view::decision_tag(&r.decision),
                esc(&r.method),
                esc(&r.path),
                findings,
                esc(&r.deny_reason.clone().unwrap_or_default()),
                esc(&r.decision_id[..8.min(r.decision_id.len())]),
            )
        })
        .collect();

    let body = format!(
        r#"<h1>Audit log</h1>
        <p class="sub">{} · most recent {} records. Credential values, authorisation
        headers and bodies are never recorded.</p>
        {}
        <p><a class="btn" href="/proxies/{}">Back</a></p>"#,
        esc(&p.name),
        rows.len(),
        view::table(
            &["Time", "Decision", "Method", "Path", "Reason", "Decision id"],
            trs
        ),
        esc(&id),
    );
    Html(view::page("Audit", Some(scope.tenant_id()), &body)).into_response()
}

// --- data plane API ---------------------------------------------------------

fn enrol_scope(app: &App, headers: &HeaderMap, id: &str) -> Option<TenantScope> {
    let token = headers.get("x-enrol-token")?.to_str().ok()?;
    app.store.authenticate_proxy(id, token).ok().flatten()
}

async fn api_bundle(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let Some(scope) = enrol_scope(&app, &headers, &id) else {
        return (StatusCode::UNAUTHORIZED, "unauthorised").into_response();
    };
    let p = match app.store.get_proxy(&scope, &id) {
        Ok(p) => p,
        Err(_) => return (StatusCode::NOT_FOUND, "not found").into_response(),
    };
    let version = match app.store.get_policy_version(&scope, &id, p.current_version) {
        Ok(v) => v,
        Err(_) => return (StatusCode::NOT_FOUND, "no policy version").into_response(),
    };

    let bundle = proxy_bundle::sign(
        proxy_bundle::payload(
            scope.tenant_id(),
            &p.name,
            p.current_version as u64,
            &version.yaml,
            app.bundle_ttl_secs,
        ),
        &app.signing,
    );
    (
        [(header::CONTENT_TYPE, "application/json")],
        bundle.to_json(),
    )
        .into_response()
}

#[derive(serde::Deserialize)]
struct AuditBatch {
    records: Vec<serde_json::Value>,
}

async fn api_ingest_audit(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(batch): Json<AuditBatch>,
) -> Response {
    let Some(scope) = enrol_scope(&app, &headers, &id) else {
        return (StatusCode::UNAUTHORIZED, "unauthorised").into_response();
    };
    match app.store.ingest_audit(&scope, &id, &batch.records) {
        Ok(n) => Json(serde_json::json!({
            "received": batch.records.len(),
            "stored": n,
        }))
        .into_response(),
        Err(e) => {
            tracing::error!(error = %e, "audit ingestion failed");
            (StatusCode::INTERNAL_SERVER_ERROR, "ingest failed").into_response()
        }
    }
}

// --- OpenAPI import ---------------------------------------------------------

/// How many requests have been seen against each specification path.
///
/// Reuses the data plane's own template matcher, so "observed" means exactly what the
/// policy engine would consider a match rather than an approximation of it.
fn observed_counts(
    app: &App,
    scope: &TenantScope,
    proxy_id: &str,
    spec: &crate::openapi::Spec,
) -> HashMap<String, i64> {
    let mut out: HashMap<String, i64> = HashMap::new();

    // Bounded: a large specification against a busy proxy should not turn a page render
    // into a long scan. Coverage is a hint for reviewers, not an accounting figure.
    if spec.operations.len() > 800 {
        return out;
    }
    let Ok(rows) = app.store.list_audit(scope, proxy_id, 4000) else {
        return out;
    };

    // Collapse to distinct (method, path) so repeated traffic costs one match, not one
    // per request.
    let mut distinct: HashMap<(String, String), i64> = HashMap::new();
    for r in &rows {
        *distinct.entry((r.method.clone(), r.path.clone())).or_insert(0) += 1;
    }

    for op in &spec.operations {
        let Ok(template) = api_proxy::policy::PathTemplate::parse(&op.path) else {
            continue;
        };
        let mut hits = 0i64;
        for ((method, path), n) in &distinct {
            if method != &op.method {
                continue;
            }
            let segments: Vec<String> = path
                .trim_matches('/')
                .split('/')
                .filter(|s| !s.is_empty())
                .map(String::from)
                .collect();
            if template.match_path(&segments).is_some() {
                hits += n;
            }
        }
        if hits > 0 {
            out.insert(format!("{} {}", op.method, op.path), hits);
        }
    }
    out
}

fn import_form_html(id: &str) -> String {
    format!(
        r#"<h2>Import a specification</h2>
        <div class="panel"><form method="post" action="/proxies/{id}/openapi">
          <label for="spec">Paste an OpenAPI 3.x or Swagger 2.0 document (JSON or YAML)</label>
          <textarea id="spec" name="spec" rows="10" placeholder="openapi: 3.0.3"></textarea>
          <p style="margin-top:16px"><button class="primary" type="submit">Import</button></p>
        </form></div>
        <div class="note">The console takes a pasted document rather than fetching a URL.
        A web form that fetches arbitrary URLs is a request-forgery primitive reachable by
        anyone holding the admin token. To pull a specification from a URL, use
        <code>api-proxy-control import-openapi --url</code>, which is a deliberate action
        taken on the control plane host.</div>"#,
        id = esc(id)
    )
}

async fn openapi_page(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    axum::extract::Query(q): axum::extract::Query<HashMap<String, String>>,
) -> Response {
    let Some(scope) = scope_of(&app, &headers) else {
        return Redirect::to("/login").into_response();
    };
    let p = match app.store.get_proxy(&scope, &id) {
        Ok(p) => p,
        Err(e) => return store_err(e),
    };

    let import_form = import_form_html(&id);

    let Some((spec, imported_at)) = (match app.store.get_spec(&scope, &id) {
        Ok(s) => s,
        Err(e) => return store_err(e),
    }) else {
        let body = format!(
            r#"<h1>API specification</h1>
            <p class="sub">{} · no specification imported yet.</p>
            <div class="note">Importing the upstream's specification gives you every path
            and method it offers up front, so a ruleset can be drafted before any traffic
            has been observed. A specification describes what the API <em>offers</em>, not
            what this workload <em>should</em> be allowed to do, so nothing is approved
            automatically.</div>
            {import_form}
            <p><a class="btn" href="/proxies/{}">Back</a></p>"#,
            esc(&p.name),
            esc(&id)
        );
        return Html(view::page("API specification", Some(scope.tenant_id()), &body))
            .into_response();
    };

    let observed = observed_counts(&app, &scope, &id, &spec);

    // Filters, so a thousand-operation specification stays reviewable.
    let want_risk = q.get("risk").map(|s| s.as_str()).unwrap_or("");
    let want_tag = q.get("tag").map(|s| s.as_str()).unwrap_or("");
    let search = q.get("q").map(|s| s.to_ascii_lowercase()).unwrap_or_default();
    let only_observed = q.get("observed").map(|s| s == "1").unwrap_or(false);

    let filtered: Vec<&crate::openapi::Operation> = spec
        .operations
        .iter()
        .filter(|o| want_risk.is_empty() || o.risk.as_str() == want_risk)
        .filter(|o| want_tag.is_empty() || o.tags.iter().any(|t| t == want_tag))
        .filter(|o| {
            search.is_empty()
                || o.path.to_ascii_lowercase().contains(&search)
                || o.operation_id
                    .as_deref()
                    .unwrap_or("")
                    .to_ascii_lowercase()
                    .contains(&search)
        })
        .filter(|o| !only_observed || observed.contains_key(&format!("{} {}", o.method, o.path)))
        .collect();

    const PAGE: usize = 250;

    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    for o in &spec.operations {
        *counts.entry(o.risk.as_str()).or_insert(0) += 1;
    }
    let mut tags: BTreeSet<String> = BTreeSet::new();
    for o in &spec.operations {
        for t in &o.tags {
            tags.insert(t.clone());
        }
    }

    let mut warnings = String::new();
    for w in &spec.warnings {
        warnings.push_str(&view::banner("warn", w));
    }
    if let Some(m) = crate::openapi::prefix_mismatch(&spec, &p.upstream_base_url) {
        warnings.push_str(&view::banner("bad", &m));
    }

    let deny_paths = crate::openapi::suggested_deny_paths(&spec);
    let deny_block = if deny_paths.is_empty() {
        String::new()
    } else {
        let list: String = deny_paths
            .iter()
            .take(25)
            .map(|p| format!("<div class=\"mono\">{}</div>", esc(p)))
            .collect();
        format!(
            r#"<h2>Suggested deny rules</h2>
            <div class="panel">
              <p class="muted" style="margin-top:0">{n} path(s) touch credentials, tokens
              or auth configuration. Adding these as deny rules is the highest-value part
              of an import: they are the operations that would hand an agent the keys this
              proxy exists to withhold.</p>
              {list}
              <form method="post" action="/proxies/{id}/openapi/deny" style="margin-top:14px">
                <button class="primary" type="submit">Add {n} deny rule(s)</button>
              </form>
            </div>"#,
            n = deny_paths.len(),
            list = list,
            id = esc(&id),
        )
    };

    let mut rows = String::new();
    for (i, o) in filtered.iter().take(PAGE).enumerate() {
        let key = format!("{} {}", o.method, o.path);
        let seen = observed.get(&key).copied().unwrap_or(0);
        let seen_cell = if seen > 0 {
            format!(r#"<span class="tag enforce">{seen}x</span>"#)
        } else {
            r#"<span class="muted">—</span>"#.to_string()
        };

        let select = if o.is_selectable() {
            format!(
                r#"<input type="checkbox" name="sel.{i}" value="on" style="width:auto"><input type="hidden" name="m.{i}" value="{m}"><input type="hidden" name="t.{i}" value="{t}">"#,
                i = i,
                m = esc(&o.method),
                t = esc(&o.path)
            )
        } else if o.risk == crate::openapi::Risk::CredentialAdjacent {
            r#"<span class="muted" title="credential endpoint">—</span>"#.to_string()
        } else {
            r#"<span class="muted" title="cannot be expressed as a rule">—</span>"#.to_string()
        };

        let mut notes = String::new();
        if o.deprecated {
            notes.push_str(r#"<div class="caution">deprecated</div>"#);
        }
        for issue in &o.issues {
            notes.push_str(&format!(r#"<div class="caution">{}</div>"#, esc(issue)));
        }
        if !o.scopes.is_empty() {
            notes.push_str(&format!(
                r#"<div class="muted">scopes: {}</div>"#,
                esc(&o.scopes.join(", "))
            ));
        }
        for prm in &o.path_params {
            if !prm.enum_values.is_empty() {
                notes.push_str(&format!(
                    r#"<div class="muted">{}: {}</div>"#,
                    esc(&prm.name),
                    esc(&prm.enum_values.join(" | "))
                ));
            }
        }

        rows.push_str(&format!(
            r#"<tr><td>{select}</td><td><span class="tag {risk}">{risk}</span></td><td class="mono">{method}</td><td class="mono">{path}{notes}</td><td>{seen_cell}</td></tr>"#,
            select = select,
            risk = esc(o.risk.as_str()),
            method = esc(&o.method),
            path = esc(&o.path),
            notes = notes,
            seen_cell = seen_cell,
        ));
    }

    let shown = filtered.iter().take(PAGE).count();

    let table = if rows.is_empty() {
        r#"<p class="muted">No operations match these filters.</p>"#.to_string()
    } else {
        format!(
            r#"<form method="post" action="/proxies/{id}/openapi/approve">
              <table><thead><tr><th></th><th>Risk</th><th>Method</th><th>Path</th><th>Observed</th></tr></thead>
              <tbody>{rows}</tbody></table>
              <p style="margin-top:16px"><button class="primary" type="submit">Approve selected as allow rules</button></p>
            </form>"#,
            id = esc(&id),
            rows = rows,
        )
    };

    let tag_options: String = tags
        .iter()
        .map(|t| {
            format!(
                r#"<option value="{v}"{sel}>{v}</option>"#,
                v = esc(t),
                sel = if want_tag == t { " selected" } else { "" }
            )
        })
        .collect();

    let body = format!(
        r#"<h1>API specification</h1>
        <p class="sub">{title} {ver} · {fmt} · {n} operations · imported {at}</p>
        {warnings}
        <div class="panel"><div class="row">
          <div><div class="stat">{read}<small>Read</small></div></div>
          <div><div class="stat">{write}<small>Write</small></div></div>
          <div><div class="stat">{destructive}<small>Destructive</small></div></div>
          <div><div class="stat">{credential}<small>Credential</small></div></div>
        </div></div>
        <div class="note warn">A specification lists everything the API offers. Approving
        all of it would produce a proxy that permits everything while appearing to have a
        policy. Approve the operations this workload actually needs — the
        <strong>Observed</strong> column shows which ones it has genuinely used.</div>
        {deny_block}
        <h2>Operations</h2>
        <div class="panel"><form method="get" action="/proxies/{id}/openapi">
          <div class="row">
            <div><label for="q">Search path or operation id</label>
              <input type="text" id="q" name="q" value="{q}"></div>
            <div><label for="risk">Risk</label>
              <select id="risk" name="risk">
                <option value="">any</option>
                <option value="read"{r_read}>read</option>
                <option value="write"{r_write}>write</option>
                <option value="destructive"{r_destr}>destructive</option>
                <option value="credential"{r_cred}>credential</option>
              </select></div>
            <div><label for="tag">Tag</label>
              <select id="tag" name="tag"><option value="">any</option>{tag_options}</select></div>
            <div><label for="observed">Observed</label>
              <select id="observed" name="observed">
                <option value="">all</option>
                <option value="1"{obs}>only operations seen in traffic</option>
              </select></div>
          </div>
          <p style="margin-top:14px"><button type="submit">Filter</button></p>
        </form></div>
        <p class="muted">Showing {shown} of {matched} matching operation(s).</p>
        {table}
        {import_form}
        <div class="panel"><form method="post" action="/proxies/{id}/openapi/forget">
          <button type="submit">Forget this specification</button>
        </form></div>
        <p><a class="btn" href="/proxies/{id}">Back</a></p>"#,
        title = esc(&spec.title),
        ver = esc(&spec.version),
        fmt = esc(&spec.format),
        n = spec.operations.len(),
        at = esc(&imported_at),
        warnings = warnings,
        read = counts.get("read").copied().unwrap_or(0),
        write = counts.get("write").copied().unwrap_or(0),
        destructive = counts.get("destructive").copied().unwrap_or(0),
        credential = counts.get("credential").copied().unwrap_or(0),
        deny_block = deny_block,
        q = esc(q.get("q").map(|s| s.as_str()).unwrap_or("")),
        r_read = if want_risk == "read" { " selected" } else { "" },
        r_write = if want_risk == "write" { " selected" } else { "" },
        r_destr = if want_risk == "destructive" { " selected" } else { "" },
        r_cred = if want_risk == "credential" { " selected" } else { "" },
        tag_options = tag_options,
        obs = if only_observed { " selected" } else { "" },
        shown = shown,
        matched = filtered.len(),
        table = table,
        import_form = import_form,
        id = esc(&id),
    );

    Html(view::page("API specification", Some(scope.tenant_id()), &body)).into_response()
}

#[derive(serde::Deserialize)]
struct SpecForm {
    spec: String,
}

async fn openapi_import(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Form(f): Form<SpecForm>,
) -> Response {
    let Some(scope) = scope_of(&app, &headers) else {
        return Redirect::to("/login").into_response();
    };
    if app.store.get_proxy(&scope, &id).is_err() {
        return err_page(StatusCode::NOT_FOUND, "Not found.");
    }
    if f.spec.trim().is_empty() {
        return err_page(StatusCode::BAD_REQUEST, "No specification was supplied.");
    }

    let spec = match crate::openapi::parse(&f.spec) {
        Ok(s) => s,
        Err(e) => return err_page(StatusCode::BAD_REQUEST, &e.to_string()),
    };
    if let Err(e) = app.store.save_spec(&scope, &id, &spec) {
        return store_err(e);
    }
    Redirect::to(&format!("/proxies/{id}/openapi")).into_response()
}

async fn openapi_forget(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let Some(scope) = scope_of(&app, &headers) else {
        return Redirect::to("/login").into_response();
    };
    if let Err(e) = app.store.delete_spec(&scope, &id) {
        return store_err(e);
    }
    Redirect::to(&format!("/proxies/{id}/openapi")).into_response()
}

async fn openapi_approve(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Form(form): Form<HashMap<String, String>>,
) -> Response {
    let Some(scope) = scope_of(&app, &headers) else {
        return Redirect::to("/login").into_response();
    };
    let p = match app.store.get_proxy(&scope, &id) {
        Ok(p) => p,
        Err(e) => return store_err(e),
    };

    let mut approved: Vec<ApprovedCandidate> = Vec::new();
    for key in form.keys().filter(|k| k.starts_with("sel.")) {
        let idx = &key[4..];
        let (Some(method), Some(template)) =
            (form.get(&format!("m.{idx}")), form.get(&format!("t.{idx}")))
        else {
            continue;
        };
        approved.push(ApprovedCandidate {
            method: method.clone(),
            template: template.clone(),
            path_params: BTreeMap::new(),
            subjects: vec!["agent".to_string()],
        });
    }

    if approved.is_empty() {
        return err_page(StatusCode::BAD_REQUEST, "No operations were selected.");
    }

    let current = match app.store.get_policy_version(&scope, &id, p.current_version) {
        Ok(v) => v,
        Err(e) => return store_err(e),
    };
    let mode = Mode::parse(&p.mode).unwrap_or(Mode::Learn);
    let next = p.current_version as u64 + 1;

    let yaml = match lifecycle::apply_candidates(&current.yaml, &approved, next, mode) {
        Ok(y) => y,
        Err(e) => return err_page(StatusCode::BAD_REQUEST, &e.to_string()),
    };
    let v = match app.store.add_policy_version(
        &scope,
        &id,
        &yaml,
        mode.as_str(),
        "console",
        Some(&format!(
            "approved {} operation(s) from the imported specification",
            approved.len()
        )),
    ) {
        Ok(v) => v,
        Err(e) => return store_err(e),
    };
    if let Err(e) = app.store.set_current_version(&scope, &id, v) {
        return store_err(e);
    }
    Redirect::to(&format!("/proxies/{id}/policy")).into_response()
}

async fn openapi_deny(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let Some(scope) = scope_of(&app, &headers) else {
        return Redirect::to("/login").into_response();
    };
    let p = match app.store.get_proxy(&scope, &id) {
        Ok(p) => p,
        Err(e) => return store_err(e),
    };
    let Some((spec, _)) = (match app.store.get_spec(&scope, &id) {
        Ok(s) => s,
        Err(e) => return store_err(e),
    }) else {
        return err_page(StatusCode::BAD_REQUEST, "No specification has been imported.");
    };

    let paths = crate::openapi::suggested_deny_paths(&spec);
    if paths.is_empty() {
        return err_page(
            StatusCode::BAD_REQUEST,
            "The specification declares no credential-adjacent operations.",
        );
    }

    let current = match app.store.get_policy_version(&scope, &id, p.current_version) {
        Ok(v) => v,
        Err(e) => return store_err(e),
    };
    let mode = Mode::parse(&p.mode).unwrap_or(Mode::Learn);
    let next = p.current_version as u64 + 1;

    let yaml = match lifecycle::apply_deny_paths(&current.yaml, &paths, next, mode) {
        Ok(y) => y,
        Err(e) => return err_page(StatusCode::BAD_REQUEST, &e.to_string()),
    };
    let v = match app.store.add_policy_version(
        &scope,
        &id,
        &yaml,
        mode.as_str(),
        "console",
        Some(&format!(
            "added {} deny rule(s) from the imported specification",
            paths.len()
        )),
    ) {
        Ok(v) => v,
        Err(e) => return store_err(e),
    };
    if let Err(e) = app.store.set_current_version(&scope, &id, v) {
        return store_err(e);
    }
    Redirect::to(&format!("/proxies/{id}/policy")).into_response()
}
