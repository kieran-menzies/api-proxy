//! Control plane entry point.
//!
//! Subcommands:
//!   serve    run the console and data-plane API
//!   keygen   generate a policy signing keypair
//!   sign     sign a policy file locally (development, without a running control plane)

use api_proxy_control::app::{router, App};
use api_proxy_control::store::Store;
use std::sync::Arc;

fn usage() -> ! {
    eprintln!(
        "usage:
  api-proxy-control serve  [--db <path>] [--listen <addr>] [--bundle-ttl <secs>]
  api-proxy-control provision --db <path> --tenant <id> --proxy <name> \\
                           --upstream <url> [--tenant-name <name>]
  api-proxy-control keygen
  api-proxy-control sign   --policy <path> --tenant <id> --proxy <name> \\
                           --version <n> [--ttl <secs>]

environment:
  CONTROL_ADMIN_TOKEN   required by `serve`; the console sign-in token
  CONTROL_SIGNING_KEY   Ed25519 signing key, hex. Required by `serve` and `sign`."
    );
    std::process::exit(2);
}

fn arg(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1))
        .cloned()
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();

    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(cmd) = args.first().cloned() else { usage() };

    match cmd.as_str() {
        "keygen" => {
            let (sk, vk) = proxy_bundle::generate_keypair();
            println!("CONTROL_SIGNING_KEY={}", hex::encode(sk.to_bytes()));
            println!("policyPublicKeyHex: {}", hex::encode(vk.to_bytes()));
            println!("key id: {}", proxy_bundle::key_id(&vk));
            Ok(())
        }

        "sign" => {
            let (Some(policy_path), Some(tenant), Some(proxy), Some(version)) = (
                arg(&args, "--policy"),
                arg(&args, "--tenant"),
                arg(&args, "--proxy"),
                arg(&args, "--version"),
            ) else {
                usage()
            };
            let ttl: i64 = arg(&args, "--ttl")
                .and_then(|s| s.parse().ok())
                .unwrap_or(3600);
            let key_hex = std::env::var("CONTROL_SIGNING_KEY")
                .map_err(|_| anyhow::anyhow!("CONTROL_SIGNING_KEY is not set"))?;
            let sk = proxy_bundle::signing_key_from_hex(&key_hex)
                .map_err(|e| anyhow::anyhow!("CONTROL_SIGNING_KEY is invalid: {e}"))?;

            let policy = std::fs::read_to_string(&policy_path)?;
            // Validate before signing: signing an unparseable policy just moves the
            // failure to the data plane, where it is harder to diagnose.
            api_proxy::policy::Policy::from_yaml(&policy)
                .map_err(|e| anyhow::anyhow!("policy is not valid: {e}"))?;

            let bundle = proxy_bundle::sign(
                proxy_bundle::payload(&tenant, &proxy, version.parse()?, &policy, ttl),
                &sk,
            );
            println!("{}", bundle.to_json());
            Ok(())
        }

        // Non-interactive bootstrap: creates a tenant (if needed) and a proxy with its
        // starter policy, and prints the credentials once as JSON. This is the seam
        // automation uses — the console does exactly the same thing behind its form.
        "provision" => {
            let (Some(db), Some(tenant), Some(proxy), Some(upstream)) = (
                arg(&args, "--db"),
                arg(&args, "--tenant"),
                arg(&args, "--proxy"),
                arg(&args, "--upstream"),
            ) else {
                usage()
            };
            let tenant_name = arg(&args, "--tenant-name").unwrap_or_else(|| tenant.clone());
            let key_hex = std::env::var("CONTROL_SIGNING_KEY")
                .map_err(|_| anyhow::anyhow!("CONTROL_SIGNING_KEY is not set; run `keygen`"))?;
            let signing = proxy_bundle::signing_key_from_hex(&key_hex)
                .map_err(|e| anyhow::anyhow!("CONTROL_SIGNING_KEY is invalid: {e}"))?;

            let store = Store::open(&db)?;
            let scope = match store.scope(&tenant)? {
                Some(s) => s,
                None => store.create_tenant(&tenant, &tenant_name)?,
            };

            let created = store.create_proxy(&scope, &proxy, &upstream, "bearer", None, None)?;

            let client_token = format!("pxy_{}", uuid::Uuid::new_v4().simple());
            let client_hash =
                hex::encode(<sha2::Sha256 as sha2::Digest>::digest(client_token.as_bytes()));
            store.add_client(&scope, &created.id, "t-agent", &client_hash)?;

            let starter = api_proxy_control::lifecycle::starter_policy(&proxy, "t-agent");
            store.add_policy_version(
                &scope,
                &created.id,
                &starter,
                "learn",
                "provision",
                Some("initial"),
            )?;
            store.set_current_version(&scope, &created.id, 1)?;

            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "tenant": tenant,
                    "proxyId": created.id,
                    "proxyName": proxy,
                    "enrolToken": created.enrol_token,
                    "clientToken": client_token,
                    "policyPublicKeyHex": hex::encode(signing.verifying_key().to_bytes()),
                }))?
            );
            Ok(())
        }

        "serve" => {
            let db = arg(&args, "--db").unwrap_or_else(|| "control.db".to_string());
            let listen = arg(&args, "--listen").unwrap_or_else(|| "127.0.0.1:8081".to_string());
            let bundle_ttl: i64 = arg(&args, "--bundle-ttl")
                .and_then(|s| s.parse().ok())
                .unwrap_or(3600);

            let admin_token = std::env::var("CONTROL_ADMIN_TOKEN")
                .map_err(|_| anyhow::anyhow!("CONTROL_ADMIN_TOKEN is not set"))?;
            if admin_token.len() < 16 {
                anyhow::bail!("CONTROL_ADMIN_TOKEN must be at least 16 characters");
            }
            let key_hex = std::env::var("CONTROL_SIGNING_KEY")
                .map_err(|_| anyhow::anyhow!("CONTROL_SIGNING_KEY is not set; run `keygen`"))?;
            let signing = proxy_bundle::signing_key_from_hex(&key_hex)
                .map_err(|e| anyhow::anyhow!("CONTROL_SIGNING_KEY is invalid: {e}"))?;

            let store = Store::open(&db)?;
            let app = Arc::new(App { store, signing, admin_token, bundle_ttl_secs: bundle_ttl });

            tracing::info!(
                db = %db,
                listen = %listen,
                public_key = %app.public_key_hex(),
                bundle_ttl_secs = bundle_ttl,
                "starting control plane"
            );
            tracing::warn!(
                "console auth is a single shared token with no user accounts or RBAC; \
                 do not expose this beyond a trusted network"
            );

            let listener = tokio::net::TcpListener::bind(&listen).await?;
            axum::serve(listener, router(app)).await?;
            Ok(())
        }

        _ => usage(),
    }
}
