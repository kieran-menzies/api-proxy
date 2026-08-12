//! Data plane entry point.
//!
//! Startup is fail-closed (section 6.5): if the policy cannot be loaded, the credential
//! cannot be obtained, or required hardening cannot be applied, the process exits rather
//! than serving traffic it cannot prove it is permitted to serve.

use api_proxy::audit::{Auditor, JsonLinesSink};
use api_proxy::config::Config;
use api_proxy::credential::{harden, CredentialBroker};
use api_proxy::policy::Policy;
use api_proxy::proxy::{data_router, ProxyState};
use axum::extract::State;
use axum::routing::get;
use axum::{Json, Router};
use std::sync::Arc;

fn usage() -> ! {
    eprintln!("usage: api-proxy --config <path>");
    std::process::exit(2);
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // Logs go to stderr. With the documented `auditPath: "-"` the audit stream owns
    // stdout, and interleaving log lines into it would corrupt the record stream that
    // the platform's log pipeline consumes.
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info".into()),
        )
        .init();

    let mut args = std::env::args().skip(1);
    let mut config_path: Option<String> = None;
    while let Some(a) = args.next() {
        match a.as_str() {
            "--config" => config_path = args.next(),
            "--help" | "-h" => usage(),
            other => {
                eprintln!("unknown argument: {other}");
                usage();
            }
        }
    }
    let Some(config_path) = config_path else { usage() };

    // Hardening first, before any secret is read into memory.
    let report = harden::apply();
    for w in report.warnings() {
        tracing::warn!("{w}");
    }

    let config_text = std::fs::read_to_string(&config_path)
        .map_err(|e| anyhow::anyhow!("cannot read config {config_path}: {e}"))?;
    let config = Config::from_yaml(&config_text)?;

    if config.require_hardening && !report.all_applied() {
        anyhow::bail!(
            "requireHardening is set but process hardening could not be fully applied: {:?}",
            report.warnings()
        );
    }

    // A client for control plane traffic, separate from the upstream egress client.
    let cp_http = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(15))
        .build()?;

    // The enrolment token authenticates this data plane to the control plane. Read once
    // and removed from the environment, like every other secret.
    let enrol_token: Option<String> = match &config.control_plane {
        Some(cp) => {
            let t = std::env::var(&cp.enrol_token_env).map_err(|_| {
                anyhow::anyhow!("{} is not set", cp.enrol_token_env)
            })?;
            std::env::remove_var(&cp.enrol_token_env);
            Some(t)
        }
        None => None,
    };

    // Signed bundle only. Verification covers signature, expiry, and binding to this
    // tenant and proxy; any failure means the process does not serve traffic (section 6.5).
    let bundle_text = match (&config.control_plane, &config.policy_bundle_path) {
        (Some(cp), _) => {
            let token = enrol_token.as_deref().unwrap_or_default();
            api_proxy::shipper::fetch_bundle(&cp_http, &cp.url, &cp.proxy_id, token)
                .await
                .map_err(|e| anyhow::anyhow!("cannot fetch policy bundle: {e}"))?
        }
        (None, Some(path)) => std::fs::read_to_string(path)
            .map_err(|e| anyhow::anyhow!("cannot read policy bundle {path}: {e}"))?,
        (None, None) => anyhow::bail!("no policy source configured"),
    };
    let bundle = proxy_bundle::SignedBundle::from_json(&bundle_text)
        .map_err(|e| anyhow::anyhow!("policy bundle is malformed: {e}"))?;
    let verifying = proxy_bundle::verifying_key_from_hex(&config.policy_public_key_hex)
        .map_err(|e| anyhow::anyhow!("policyPublicKeyHex is invalid: {e}"))?;
    let expectation = proxy_bundle::Expectation {
        tenant: config.tenant.clone(),
        proxy: config.proxy.clone(),
    };
    let policy_text = bundle
        .verify(&verifying, &expectation, time::OffsetDateTime::now_utc())
        .map_err(|e| anyhow::anyhow!("refusing to start: policy bundle failed verification: {e}"))?;

    let policy = Policy::from_yaml(policy_text)?;

    // A bundle whose declared version disagrees with the policy it carries means the two
    // were assembled inconsistently; refuse rather than pick one to believe.
    if bundle.payload.version != policy.metadata.version {
        anyhow::bail!(
            "bundle version {} does not match policy version {}",
            bundle.payload.version,
            policy.metadata.version
        );
    }
    let bundle_not_after = bundle.payload.not_after.clone();

    for w in policy.lint() {
        tracing::warn!(policy_lint = true, "{w}");
    }

    let (secret, fingerprint_key) = config.take_secrets()?;
    let broker = CredentialBroker::new(config.upstream.auth.scheme()?, secret, &fingerprint_key)?;

    let auditor = match (&config.control_plane, &enrol_token) {
        (Some(cp), Some(token)) => {
            let sink = api_proxy::shipper::start(
                api_proxy::shipper::ShipperConfig {
                    control_plane_url: cp.url.clone(),
                    proxy_id: cp.proxy_id.clone(),
                    enrol_token: token.clone(),
                    queue_capacity: cp.audit_queue_capacity,
                    batch_size: cp.audit_batch_size,
                    flush_interval_ms: cp.audit_flush_interval_ms,
                },
                cp_http.clone(),
            );
            Auditor::new(Box::new(sink))
        }
        _ if config.audit_path == "-" => {
            Auditor::new(Box::new(JsonLinesSink::new(std::io::stdout())))
        }
        _ => {
            let file = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&config.audit_path)?;
            Auditor::new(Box::new(JsonLinesSink::new(file)))
        }
    };

    tracing::info!(
        tenant = %config.tenant,
        proxy = %config.proxy,
        upstream = %config.upstream.base_url,
        mode = ?policy.metadata.mode,
        policy_version = policy.metadata.version,
        credential = %broker.fingerprint(),
        hardened = report.all_applied(),
        bundle_not_after = %bundle_not_after,
        control_plane = %config.control_plane.as_ref().map(|c| c.url.clone()).unwrap_or_else(|| "none (local bundle)".into()),
        "starting data plane"
    );

    let data_addr = config.listen.data.clone();
    let admin_addr = config.listen.admin.clone();
    let state = ProxyState::new(config, policy, broker, auditor)?;

    // The workload listener. Everything arriving here is hostile input.
    let data = data_router(state.clone());

    // Admin listener on a separate port. Candidate rules and chain state must not be
    // readable by the client being constrained.
    let admin = Router::new()
        .route("/health", get(|| async { "ok" }))
        .route("/candidates", get(candidates))
        .route("/policy", get(policy_info))
        .route("/audit/head", get(audit_head))
        .with_state(state.clone());

    let data_listener = tokio::net::TcpListener::bind(&data_addr).await?;
    let admin_listener = tokio::net::TcpListener::bind(&admin_addr).await?;
    tracing::info!(data = %data_addr, admin = %admin_addr, "listening");

    let data_srv = axum::serve(data_listener, data);
    let admin_srv = axum::serve(admin_listener, admin);

    tokio::select! {
        r = data_srv => r?,
        r = admin_srv => r?,
        _ = bundle_expiry_watch(bundle_not_after) => {
            tracing::error!(
                "policy bundle has expired and no replacement arrived; shutting down rather \
                 than serving traffic under a policy that can no longer be vouched for"
            );
        }
        _ = tokio::signal::ctrl_c() => tracing::info!("shutting down"),
    }
    Ok(())
}

/// Fail closed on bundle expiry (section 6.5).
///
/// In production the control plane pushes a refreshed bundle well before expiry, so the
/// TTL is much longer than the refresh interval and this never fires. When it does fire,
/// something is wrong with distribution, and continuing to serve a policy whose validity
/// can no longer be vouched for is the worse of the two failures.
async fn bundle_expiry_watch(not_after: String) {
    let fmt = &time::format_description::well_known::Rfc3339;
    let Ok(deadline) = time::OffsetDateTime::parse(&not_after, fmt) else {
        // Unparseable timestamps are rejected during verification, so reaching here means
        // a logic error rather than bad input. Never fire, rather than shut down wrongly.
        std::future::pending::<()>().await;
        unreachable!()
    };
    loop {
        if time::OffsetDateTime::now_utc() > deadline {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_secs(30)).await;
    }
}

async fn candidates(State(state): State<Arc<ProxyState>>) -> Json<serde_json::Value> {
    let learner = state.learner.lock().unwrap_or_else(|e| e.into_inner());
    Json(serde_json::json!({
        "mode": format!("{:?}", state.policy.metadata.mode).to_lowercase(),
        "observations": learner.len(),
        "candidates": learner.candidates(),
        "note": "Candidates are proposals derived from observed traffic. They record what \
                 happened, not what should be permitted. Review each one before promoting.",
    }))
}

async fn policy_info(State(state): State<Arc<ProxyState>>) -> Json<serde_json::Value> {
    Json(serde_json::json!({
        "proxy": state.policy.metadata.proxy,
        "version": state.policy.metadata.version,
        "mode": format!("{:?}", state.policy.metadata.mode).to_lowercase(),
        "rules": state.policy.spec.rules.len(),
        "lint": state.policy.lint(),
    }))
}

async fn audit_head(State(state): State<Arc<ProxyState>>) -> Json<serde_json::Value> {
    Json(serde_json::json!({ "head": state.auditor.head() }))
}
