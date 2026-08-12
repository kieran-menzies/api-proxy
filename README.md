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
cargo build --workspace

./scripts/demo.sh          # the guardrail: allow, deny, traversal, redaction, audit
./scripts/demo-control.sh  # the full loop: import → policy → promotion → enforcement
```

`demo-control.sh` runs a real control plane and a real data plane against a mock upstream
and walks the whole lifecycle: provision a proxy, fetch and verify its signed policy
bundle, generate traffic, ship audit back, derive candidate rules, approve them, and
promote through the modes — with both lifecycle guardrails refusing to be skipped.

## Getting a head start on the ruleset

Most upstreams publish an OpenAPI or Swagger document, already using `{param}` templates —
the same shape the policy engine matches on. Import one and a ruleset can be drafted before
any traffic has been observed:

```bash
api-proxy-control import-openapi --db control.db --tenant acme --proxy github-prod \
  --url https://example.com/openapi.json --add-deny
```

The import is a **source of proposals, not of permissions**. A specification says what the
API offers, not what this workload should be allowed to do — GitHub's declares roughly a
thousand operations, and allowing all of them would produce a proxy that permits everything
while appearing to have a policy. So nothing is selected by default, and the console has no
"allow all".

What *is* automatic is the opposite: operations touching credentials, tokens, keys or auth
configuration are excluded from approval entirely and proposed as deny rules covering every
method on the path. That is the part of an import worth automating, because it is the part
where the specification knows something the operator might not.

Once a proxy has run in learn or dry-run mode, the console cross-references the
specification against real traffic using the data plane's own template matcher, so you can
permit what is both *declared* and *actually used*:

```
credential   GET     /repos/{owner}/{repo}/actions/secrets/{secret_name}  2x
destructive  DELETE  /repos/{owner}/{repo}/issues/{number}                —
read         GET     /repos/{owner}/{repo}/issues/{number}                9x
read         GET     /users/{user_id}/profile                            6x
```

URL fetching lives in the CLI rather than the console: a web form that fetches arbitrary
URLs is a request-forgery primitive available to anyone holding console credentials. Remote
`$ref` pointers are not followed, for the same reason.

## How a request is handled

```
workload ─▶ authenticate ─▶ canonicalise ─▶ policy ─▶ inject credential ─▶ upstream
                 │               │             │              │                │
               401             400           403         (never the         filter
                                                        client's token)     response
```

Every step runs against the canonical form, and the upstream request is **rebuilt** from
it rather than relayed. Matching a canonical form while forwarding original bytes
reintroduces every parser-differential bypass canonicalisation exists to prevent.

## How policy gets made

```
learn ──────────▶ dry-run ──────────▶ enforce
  │                  │                   │
  │ records traffic  │ evaluates policy, │ blocks anything
  │ deny rules still │ records would-be  │ outside policy
  │ enforced         │ denials, blocks   │
  │                  │ nothing           │
  └──────────────────┴───────────────────┘
        candidate rules → human approval → new signed policy version
```

Deny-by-default; deny rules are evaluated first and always win.

```yaml
rules:
  - id: never-touch-actions-secrets
    subjects: ["*"]
    paths: ["/repos/**/actions/secrets/**"]
    action: deny

  - id: read-issues
    subjects: [agent]
    methods: [GET]
    paths: ["/repos/{owner}/{repo}/issues"]
    constraints:
      pathParams:
        owner: { equals: "acme-corp" }      # without this, ANY repo is readable
        repo:  { in: ["service-a"] }
    action: allow
```

Two guardrails are enforced by the control plane, not left to discipline:

- **`learn` cannot be promoted straight to `enforce`.** Observation records what happened;
  it has no idea what *should* happen. Dry-run exists so coverage gaps surface without an
  outage.
- **Promoting to `enforce` with outstanding would-denials requires explicit
  acknowledgement**, with the count and affected paths shown first.

Policy is distributed as an Ed25519-signed bundle. A data plane verifies the signature,
the expiry, and that the bundle is bound to its own tenant and proxy — and refuses to
start if any check fails. There is deliberately no option to load an unsigned policy.

## Layout

```
bundle/                  signed policy bundle format, sign and verify (§8.2)
proxy/                   data plane
  src/canon.rs             canonicalisation (§6.2)
  src/policy.rs            policy model and evaluation (§8)
  src/credential.rs        credential custody and process hardening (§7)
  src/audit.rs             audit events and hash chain (§10)
  src/learn.rs             learning-mode clustering (§8.4)
  src/proxy.rs             request lifecycle (§6)
  src/shipper.rs           audit shipping, fail-closed backpressure (§5.3, §11)
control/                 control plane
  src/store.rs             persistence with type-enforced tenant scoping (§9)
  src/lifecycle.rs         mode transitions and candidate promotion (§8.3, §8.5, §12)
  src/openapi.rs           specification import and risk classification (§8.6)
  src/app.rs               console and data-plane API
  src/view.rs              server-rendered HTML
deploy/                  example config and policy
scripts/                 runnable demonstrations
```

## Tests

```bash
cargo test --workspace
```

211 tests. The ones that matter for the product claim are the end-to-end suites: traversal
and double-encoding cannot smuggle a request past policy, denied requests never reach the
upstream, the client's own `Authorization` never reaches the upstream, a credential
returned by the upstream is redacted before the workload sees it, tampering with an audit
record is detectable, a proxy refuses to start on any bundle verification failure, and one
tenant's credentials cannot read, write, or inject into another tenant — at the query
layer and through the HTTP API.

## Implementation status

Built and tested:

| Capability | Notes |
|---|---|
| Canonicalisation, request rebuilding | 22 unit tests covering the bypass classes |
| Deny-by-default policy engine, parameter constraints, deny precedence | Startup linting for unconstrained leading parameters |
| Three modes with enforced promotion order | Guardrails tested end to end |
| Credential injection; client `Authorization` stripped | Tested against a live upstream |
| Response credential redaction and secret scanning | Flagged as audit findings |
| Hash-chained tamper-evident audit | Alteration, deletion and reordering all detected |
| Ed25519-signed policy bundles | Signature, expiry and tenant/proxy binding verified before serving |
| Learning-mode clustering with evidence and cautions | Derived from traffic policy does not yet permit |
| Control plane: proxies, policy versions, rollback, audit, usage | SQLite; tenant scope required by every query |
| Console UI | Server-rendered, no build step, output escaped |
| Audit shipping with fail-closed backpressure | Idempotent on decision id |
| OpenAPI 3.x / Swagger 2.0 import | Risk classification, deny-rule suggestion, traffic cross-reference |
| Rate limiting, fail-closed startup, session correlation | |
| Process hardening (mlock, core dumps, ptrace) | Reports honestly when unavailable |
| Hardened container images and compose deployment | **Written, never built** — no Docker daemon in the development environment |

Designed but **not** implemented — do not assume these behaviours exist yet:

| Gap | Consequence today |
|---|---|
| Credential broker runs in-process, not as a separate process | A memory-disclosure bug in request parsing could reach the plaintext credential. §7.3 describes the intended split; the module interface is narrow so the split is mechanical. |
| SQLite, not Postgres with row-level security | Tenant scoping is enforced by a type every query requires, which makes omission impossible — but the database itself does not refuse cross-tenant rows the way §9 specifies. |
| Console auth is a single shared token | No user accounts, no RBAC, no per-user tenant membership, no session rotation, no CSRF tokens beyond `SameSite=Strict`. Not suitable for internet exposure. |
| Per-tenant KMS keys and envelope encryption | The credential never reaches the control plane, but §7.1 envelope encryption is not implemented. |
| mTLS client authentication | Only proxy tokens. |
| Credential brokering / token exchange | Only static long-lived credentials. §7.3 identifies short-lived downscoped credentials as the *primary* control against token theft. |
| Bundle refresh while running | Fetched at startup; the proxy shuts down when its bundle expires rather than pulling a new one. |
| Billing beyond usage counters | Requests and bytes are aggregated per proxy; there is no rating, invoicing, or metering pipeline. |
| Terraform / IaC | §14 describes the module layout; none of it is written. |
| Specification-derived parameter constraints | Enum values from the specification are shown to reviewers but not yet offered as one-click constraints; approving from an import currently writes unconstrained rules, which the policy linter then flags. |

## The load-bearing caveat

**The proxy is only a security control if the workload cannot reach the upstream
directly.** If an agent can open a socket to `api.github.com`, the proxy is advisory — a
compromised or prompt-injected agent simply bypasses it. Enforcement depends on network
egress control in the deployment environment (sidecar with a restricted network namespace,
egress firewall, or a managed agent runtime). That is outside this codebase. See §13.4 for
the deployment patterns and §16.1 for why this is the principal residual risk.

Related, and equally worth stating plainly: "tokens are encrypted in memory" cannot be
fully true for bearer tokens, because the plaintext must exist when it is written to the
upstream socket. §7.3 sets out what is actually achieved and what remains exposed.
