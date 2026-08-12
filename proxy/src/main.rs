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
    tracing_subscriber::fmt()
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

    let policy_text = std::fs::read_to_string(&config.policy_path)
        .map_err(|e| anyhow::anyhow!("cannot read policy {}: {e}", config.policy_path))?;
    let policy = Policy::from_yaml(&policy_text)?;

    for w in policy.lint() {
        tracing::warn!(policy_lint = true, "{w}");
    }

    let (secret, fingerprint_key) = config.take_secrets()?;
    let broker = CredentialBroker::new(config.upstream.auth.scheme()?, secret, &fingerprint_key)?;

    let auditor = if config.audit_path == "-" {
        Auditor::new(Box::new(JsonLinesSink::new(std::io::stdout())))
    } else {
        let file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&config.audit_path)?;
        Auditor::new(Box::new(JsonLinesSink::new(file)))
    };

    tracing::info!(
        tenant = %config.tenant,
        proxy = %config.proxy,
        upstream = %config.upstream.base_url,
        mode = ?policy.metadata.mode,
        policy_version = policy.metadata.version,
        credential = %broker.fingerprint(),
        hardened = report.all_applied(),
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
        _ = tokio::signal::ctrl_c() => tracing::info!("shutting down"),
    }
    Ok(())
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
