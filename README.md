# api-proxy

A multi-tenant API proxy that constrains what an autonomous workload can do with a
third-party API credential.

The workload calls the proxy instead of the upstream. The proxy authenticates the
workload, evaluates the request against policy, injects the upstream credential, forwards
it, and records an auditable event. **The workload never holds the upstream credential**,
so harvesting a token from the agent's environment yields nothing beyond what policy
already permits.

- [Architectural design](docs/architecture.md) — threat model, tenancy and isolation,
  credential custody, policy lifecycle, deployment topology, control framework mapping.

## Quick start

```bash
cd proxy && cargo build && cd ..
./scripts/demo.sh
```

The demo runs the real proxy against a mock upstream and shows a permitted request, four
kinds of blocked request, credential redaction, the audit log, and learning mode deriving
candidate rules from traffic.

To run it yourself:

```bash
export UPSTREAM_TOKEN='<your upstream API token>'
export FINGERPRINT_KEY="$(openssl rand -hex 32)"
docker compose up --build
```

Configuration lives in `deploy/config.example.yaml`, policy in
`deploy/policy.example.yaml`. No secret is ever written to either file — they name
environment variables, and the proxy removes those from its own environment once read.

## How a request is handled

```
workload ──▶ authenticate ──▶ canonicalise ──▶ policy ──▶ inject credential ──▶ upstream
                  │                │              │              │                  │
                401              400            403         (never the           filter
                                                            client's token)      response
```

Every step runs against the canonical form, and the upstream request is **rebuilt** from
it rather than relayed. Matching a canonical form while forwarding original bytes
reintroduces every parser-differential bypass canonicalisation exists to prevent.

## Policy

Deny-by-default. Deny rules are evaluated first and always win.

```yaml
rules:
  - id: never-touch-actions-secrets
    subjects: ["*"]
    paths: ["/repos/**/actions/secrets/**"]
    action: deny

  - id: read-issues
    subjects: [ci-agent]
    methods: [GET]
    paths: ["/repos/{owner}/{repo}/issues"]
    constraints:
      pathParams:
        owner: { equals: "acme-corp" }      # without this, ANY repo is readable
        repo:  { in: ["service-a"] }
    action: allow
```

Three modes, promoted by a human in order. There is no automatic promotion: an attacker
who can generate traffic during a learning window would otherwise be authoring policy.

| Mode | Blocks | Use |
|---|---|---|
| `learn` | deny rules only | Observe real traffic; derive candidate rules |
| `dry-run` | nothing | Record would-be denials until coverage gaps stop appearing |
| `enforce` | everything outside policy | Production |

## Implementation status

The design document describes the full platform. This repository currently contains the
Phase 1 data plane. What is built and tested:

| Capability | Status |
|---|---|
| Canonicalisation, request rebuilding | Built, 22 unit tests |
| Deny-by-default policy engine, param constraints, deny precedence | Built, 21 unit tests |
| Three modes (`learn` / `dry-run` / `enforce`) | Built, tested end to end |
| Credential injection; client `Authorization` stripped | Built, tested end to end |
| Response credential redaction and secret scanning | Built |
| Hash-chained tamper-evident audit log | Built, tamper detection tested |
| Learning-mode path clustering with evidence and cautions | Built, 12 unit tests |
| Rate limiting, fail-closed startup, policy linting | Built |
| Process hardening (mlock, core dumps, ptrace) | Built, reports honestly when unavailable |
| Hardened container image and compose deployment | Written, **not yet built or run** — no Docker daemon in the development environment |

Designed but **not** implemented — do not assume these behaviours exist yet:

| Gap | Consequence today |
|---|---|
| Credential broker runs in-process, not as a separate process | A memory-disclosure bug in request parsing could reach the plaintext credential. §7.3 describes the intended split; the module interface is narrow so the split is mechanical. |
| No control plane, UI, or database | Config and policy are local files. Single tenant per process. |
| Policy bundles are not signed | §8.2 requires signature verification before a proxy serves traffic. Today the file is trusted. |
| mTLS client authentication | Only proxy tokens are implemented. |
| Per-tenant KMS keys, envelope encryption, RLS | The isolation model in §9 is unimplemented; this is a single-tenant POC. |
| Credential brokering / token exchange | Only static long-lived credentials. §7.3 identifies short-lived downscoped credentials as the *primary* control against token theft. |
| Metering and billing pipeline | Audit records are emitted; nothing aggregates them. |

## The load-bearing caveat

**The proxy is only a security control if the workload cannot reach the upstream
directly.** If an agent can open a socket to `api.github.com`, the proxy is advisory — a
compromised or prompt-injected agent simply bypasses it. Enforcement depends on network
egress control in the deployment environment (sidecar with a restricted network
namespace, egress firewall, or a managed agent runtime). That is outside this codebase.
See §13.4 for the deployment patterns and §16.1 for why this is the principal residual
risk.

Related, and equally worth stating plainly: "tokens are encrypted in memory" cannot be
fully true for bearer tokens, because the plaintext must exist when it is written to the
upstream socket. §7.3 sets out what is actually achieved and what remains exposed.

## Layout

```
docs/architecture.md      design document
proxy/src/canon.rs        canonicalisation (§6.2)
proxy/src/policy.rs       policy model and evaluation (§8)
proxy/src/credential.rs   credential custody and hardening (§7)
proxy/src/audit.rs        audit events and hash chain (§10)
proxy/src/learn.rs        learning-mode clustering (§8.4)
proxy/src/proxy.rs        request lifecycle (§6)
proxy/tests/              end-to-end tests against a mock upstream
deploy/                   example config and policy
scripts/demo.sh           runnable end-to-end demonstration
```

## Tests

```bash
cd proxy && cargo test
```

105 tests. The integration suite is the one that matters for the product claim: it proves
the guardrail holds when a hostile client talks to a live proxy — traversal and
double-encoding cannot smuggle a request past policy, denied requests never reach the
upstream, the client's own `Authorization` header never reaches the upstream, a credential
returned by the upstream is redacted before the workload sees it, and tampering with an
audit record is detectable.
