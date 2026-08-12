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
  api-proxy-control import-openapi --db <path> --tenant <id> --proxy <name> \\
                           (--file <path> | --url <https-url>) [--add-deny]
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
        // Logs go to stderr so stdout carries only machine-readable output: the JSON
        // printed by `provision` and `import-openapi` is meant to be piped.
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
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

        // Import an upstream's published specification. `--url` lives here rather than in
        // the console: a web form that fetches arbitrary URLs is a request-forgery
        // primitive reachable by anyone holding the admin token, whereas running this is
        // a deliberate act on the control plane host.
        "import-openapi" => {
            let (Some(db), Some(tenant), Some(proxy)) = (
                arg(&args, "--db"),
                arg(&args, "--tenant"),
                arg(&args, "--proxy"),
            ) else {
                usage()
            };

            let text = match (arg(&args, "--file"), arg(&args, "--url")) {
                (Some(_), Some(_)) => anyhow::bail!("pass either --file or --url, not both"),
                (Some(path), None) => std::fs::read_to_string(&path)
                    .map_err(|e| anyhow::anyhow!("cannot read {path}: {e}"))?,
                (None, Some(url)) => {
                    if !url.starts_with("https://") {
                        anyhow::bail!("--url must be https");
                    }
                    let client = reqwest::Client::builder()
                        .timeout(std::time::Duration::from_secs(60))
                        .build()?;
                    let resp = client.get(&url).send().await?;
                    if !resp.status().is_success() {
                        anyhow::bail!("fetching the specification returned {}", resp.status());
                    }
                    resp.text().await?
                }
                (None, None) => usage(),
            };

            let spec = api_proxy_control::openapi::parse(&text)?;

            let store = Store::open(&db)?;
            let scope = store
                .scope(&tenant)?
                .ok_or_else(|| anyhow::anyhow!("no such tenant `{tenant}`"))?;
            let target = store
                .list_proxies(&scope)?
                .into_iter()
                .find(|p| p.name == proxy)
                .ok_or_else(|| anyhow::anyhow!("no proxy named `{proxy}` in tenant `{tenant}`"))?;

            if let Some(m) = api_proxy_control::openapi::prefix_mismatch(&spec, &target.upstream_base_url) {
                // Not fatal: the operator may be importing a specification whose server
                // block is simply wrong. But silently writing rules that cannot match is
                // the worst outcome, so it is said loudly.
                tracing::warn!("{m}");
            }
            for w in &spec.warnings {
                tracing::warn!("{w}");
            }

            store.save_spec(&scope, &target.id, &spec)?;

            let deny_paths = api_proxy_control::openapi::suggested_deny_paths(&spec);
            let mut added_deny = 0usize;
            if args.iter().any(|a| a == "--add-deny") && !deny_paths.is_empty() {
                let current = store.get_policy_version(&scope, &target.id, target.current_version)?;
                let mode = api_proxy_control::lifecycle::Mode::parse(&target.mode)
                    .unwrap_or(api_proxy_control::lifecycle::Mode::Learn);
                let next = target.current_version as u64 + 1;
                let yaml = api_proxy_control::lifecycle::apply_deny_paths(
                    &current.yaml,
                    &deny_paths,
                    next,
                    mode,
                )?;
                let v = store.add_policy_version(
                    &scope,
                    &target.id,
                    &yaml,
                    mode.as_str(),
                    "import-openapi",
                    Some(&format!("added {} deny rule(s) from specification", deny_paths.len())),
                )?;
                store.set_current_version(&scope, &target.id, v)?;
                added_deny = deny_paths.len();
            }

            let by_risk = |r: api_proxy_control::openapi::Risk| {
                spec.operations.iter().filter(|o| o.risk == r).count()
            };
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "title": spec.title,
                    "specVersion": spec.version,
                    "format": spec.format,
                    "serverPrefix": spec.server_prefix,
                    "operations": spec.operations.len(),
                    "read": by_risk(api_proxy_control::openapi::Risk::Read),
                    "write": by_risk(api_proxy_control::openapi::Risk::Write),
                    "destructive": by_risk(api_proxy_control::openapi::Risk::Destructive),
                    "credentialAdjacent": by_risk(api_proxy_control::openapi::Risk::CredentialAdjacent),
                    "suggestedDenyPaths": deny_paths,
                    "denyRulesAdded": added_deny,
                    "warnings": spec.warnings,
                    "note": "Operations are proposals. Approve the ones this workload needs \
                             in the console; nothing is allowed automatically.",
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
