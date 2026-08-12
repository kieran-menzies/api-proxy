# API Proxy Platform — Architectural Design

**Status:** Draft for review
**Audience:** Engineering, security, and commercial stakeholders
**Scope:** Reference architecture for a containerised, multi-tenant API proxy delivered as SaaS

---

## Table of contents

1. [Purpose and scope](#1-purpose-and-scope)
2. [Executive summary](#2-executive-summary)
3. [Core concepts](#3-core-concepts)
4. [Threat model](#4-threat-model)
5. [System architecture](#5-system-architecture)
6. [Data plane: request lifecycle](#6-data-plane-request-lifecycle)
7. [Credential custody](#7-credential-custody)
8. [Policy model and lifecycle](#8-policy-model-and-lifecycle)
9. [Multi-tenancy and isolation](#9-multi-tenancy-and-isolation)
10. [Audit logging and tamper evidence](#10-audit-logging-and-tamper-evidence)
11. [Metering and billing](#11-metering-and-billing)
12. [User interface](#12-user-interface)
13. [Deployment topology](#13-deployment-topology)
14. [Infrastructure as code](#14-infrastructure-as-code)
15. [Control framework mapping](#15-control-framework-mapping)
16. [Residual risks and open problems](#16-residual-risks-and-open-problems)
17. [Delivery roadmap](#17-delivery-roadmap)
18. [Decisions required](#18-decisions-required)

---

## 1. Purpose and scope

This document describes the architecture for a multi-tenant API proxy platform whose primary
purpose is to **constrain what an autonomous or semi-autonomous workload can do with a
third-party API credential**.

A tenant registers an upstream API (say, GitHub, Jira, Salesforce, or an internal service),
supplies a credential for it, and defines a policy describing which operations are permitted.
The platform issues the tenant a proxy endpoint. Workloads — typically LLM agents — are
configured to call the proxy instead of the upstream. The proxy authenticates the workload,
evaluates the request against policy, injects the upstream credential, forwards the request,
and records an auditable event.

The value proposition is that **the workload never holds the upstream credential**, and
therefore cannot exceed the policy by calling the upstream directly with a harvested token.

### In scope

Reference architecture, threat model, data flows, tenancy and isolation model, policy
lifecycle, credential handling, audit and metering design, deployment topology from local
container through to scale-to-zero cloud, and control framework alignment.

### Out of scope for this document

Implementation, Terraform modules, UI visual design, pricing model, and the commercial
go-to-market. Section 17 sequences these.

### A note on scope creep in the security claims

Several requirements in the brief — "tokens encrypted in memory", "agentic platforms cannot
escape", "follow ACSC / NIST / CIS / ISO 27001" — are easy to *assert* in a design document and
considerably harder to make true. This document distinguishes throughout between controls that
are genuinely enforced by the architecture and controls that are best-effort hardening with
meaningful residual risk. Section 16 states the residual risks plainly. A design document for a
security product that omits its own weak points is worse than no document, because it
manufactures confidence that the implementation will not earn.

---

## 2. Executive summary

The architecture separates into three planes:

- **Control plane** — tenant management, proxy configuration, policy authoring, credential
  enrolment, UI and API. Shared infrastructure, always-on but small.
- **Data plane** — the proxy itself. One isolated instance per tenant-proxy, scale-to-zero,
  holds credentials, evaluates policy, forwards traffic. Never shared between tenants.
- **Metering and audit plane** — append-only event ingestion, tamper-evident audit storage,
  billing aggregation. Write-heavy, read-rarely.

Three design decisions carry most of the security weight:

**1. Credentials are injected, never proxied.** The workload authenticates to the proxy with a
proxy-scoped credential that is worthless upstream. The upstream credential exists only inside
the data plane. Any client-supplied `Authorization` header is stripped, not forwarded.

**2. Isolation is enforced by key management, not by application code.** Each tenant has its own
KMS key encrypting its credentials. A cross-tenant data leak requires cross-tenant *key* access,
which is IAM-enforced. This means a query-scoping bug in the control plane cannot by itself
decrypt another tenant's secrets. Application-level `tenant_id` filtering is defence in depth,
not the primary control.

**3. Short-lived downscoped credentials beat memory encryption.** Where the upstream supports
token exchange (AWS STS, GCP downscoped tokens, GitHub fine-grained tokens, RFC 8693), the
platform brokers a narrowly-scoped, short-TTL credential per session rather than holding a
long-lived one. This reduces the value of a stolen token far more than any in-memory encryption
scheme does. Memory hygiene is defence in depth on top of this, not a substitute for it.

### The load-bearing assumption

**The proxy is only a security control if the workload cannot reach the upstream API directly.**

If an agent can open a socket to `api.github.com`, the proxy is advisory — a compromised or
prompt-injected agent simply bypasses it. Enforcement therefore depends on network egress
control in the customer's environment (egress firewall, network policy, or running the agent in
a namespace whose only route out is the proxy). This is *outside* the product boundary and must
be stated explicitly in customer-facing material. Selling the proxy as an escape-proof guardrail
without this caveat would be misleading, and would not survive a competent customer security
review. Section 13.4 describes deployment patterns that close this gap; Section 16.1 treats it as
the principal residual risk.

---

## 3. Core concepts

| Concept | Description |
|---|---|
| **Tenant** | The customer organisation. The top-level isolation boundary. Owns everything below. |
| **Upstream** | A registered third-party API: base URL, TLS expectations, auth scheme. |
| **Proxy** | A tenant-owned deployed instance fronting exactly one upstream. Has its own endpoint, credential binding, and policy. The unit the user spins up in the UI. |
| **Credential** | The upstream secret. Encrypted with a tenant-scoped KMS key. Never leaves the data plane in plaintext. |
| **Client identity** | The workload calling the proxy. Authenticated by mTLS certificate or proxy-issued token. Distinct from the upstream credential. |
| **Policy** | A versioned, signed ruleset binding client identities to permitted operations on an upstream. |
| **Mode** | One of `learn`, `dry-run`, `enforce`. See Section 8.3. |
| **Session** | A bounded run of a workload against a proxy. The correlation key for audit and the scope unit for brokered credentials. |

A proxy fronts exactly one upstream. This is deliberate: it keeps the policy surface
comprehensible, makes the credential binding unambiguous, and means a compromise of one proxy
instance exposes one credential rather than a tenant's whole portfolio.

---

## 4. Threat model

### 4.1 What makes this unusual

A conventional API gateway assumes the client is trusted and protects the upstream from
outsiders. Here the assumption is inverted: **the client is the primary adversary**. An agentic
workload may be prompt-injected, may have been given objectives its operator did not intend, or
may be actively malicious. The platform's job is to protect the upstream API and the credential
*from the workload it is serving*.

This inversion invalidates several habits carried over from gateway design — notably any pattern
that forwards client-supplied auth headers, trusts client-supplied routing hints, or treats the
request body as well-formed.

### 4.2 Assets

| Asset | Sensitivity | Impact if compromised |
|---|---|---|
| Upstream credentials | Critical | Full unconstrained access to the tenant's third-party API |
| Policy definitions | High | Attacker learns the guardrail shape; tampering removes guardrails |
| Audit log | High | Loss of forensic record; billing disputes; compliance failure |
| Tenant metadata / config | Medium | Reconnaissance; tenant enumeration |
| Metering records | Medium | Revenue loss or customer overcharging |

### 4.3 Adversaries

| Adversary | Capability | Primary mitigations |
|---|---|---|
| **Compromised or injected agent** | Full control of request content to the proxy; may attempt path traversal, smuggling, SSRF, credential extraction via response | Canonicalisation, deny-by-default policy, credential injection, response filtering, egress pinning |
| **Malicious tenant** | Legitimate account; attempts to reach other tenants | Per-tenant KMS keys, per-tenant data plane instances, RLS, no shared credential cache |
| **Network attacker** | Observes or intercepts traffic | TLS 1.3 externally, mTLS internally, certificate pinning to upstream where feasible |
| **Compromised data plane instance** | Code execution in a proxy process | Blast radius = one credential, one tenant; short-lived credentials; no lateral key access |
| **Malicious or careless insider** | Platform operator access | No plaintext credential access path for operators, break-glass with dual authorisation, tamper-evident audit |
| **Compromised control plane** | Broad configuration access | Cannot decrypt tenant credentials without per-tenant KMS grant; policy changes are signed and audited |

### 4.4 Trust boundaries

```mermaid
graph TB
    subgraph UNTRUSTED["Untrusted — customer workload environment"]
        AGENT["Agentic workload"]
    end

    subgraph DP["Data plane — per tenant-proxy, isolated"]
        LISTENER["TLS listener + client authN"]
        CANON["Canonicaliser"]
        PDP["Policy decision point"]
        BROKER["Credential broker process"]
        EGRESS["Egress client"]
    end

    subgraph SHARED["Shared platform services"]
        CP["Control plane"]
        KMS["KMS — per-tenant keys"]
        AUDIT["Audit + metering sink"]
    end

    subgraph EXT["Third-party"]
        UP["Upstream API"]
    end

    AGENT -->|"mTLS / proxy token"| LISTENER
    LISTENER --> CANON
    CANON --> PDP
    PDP -->|"permit"| BROKER
    BROKER --> EGRESS
    EGRESS -->|"TLS + injected credential"| UP
    PDP -.->|"decision events"| AUDIT
    CP -.->|"signed policy bundle"| PDP
    KMS -.->|"decrypt grant"| BROKER

    classDef untrusted fill:#3b1f1f,stroke:#b45252,color:#f5e6e6
    classDef trusted fill:#1f2f3b,stroke:#5288b4,color:#e6eef5
    class UNTRUSTED,AGENT untrusted
    class DP,SHARED,LISTENER,CANON,PDP,BROKER,EGRESS,CP,KMS,AUDIT trusted
```

The critical boundary is between the workload and the listener. Everything crossing it is
hostile input. The secondary boundary — and one that is easy to overlook — is between the
*upstream response* and the workload: an upstream API may itself return credentials (an OAuth
token endpoint, a secrets manager API, a CI system exposing environment variables), and
forwarding that response verbatim hands the agent exactly what the platform exists to withhold.

### 4.5 Explicit non-goals

The platform does **not**:

- Prevent prompt injection. It constrains blast radius after injection occurs.
- Determine whether an agent's *intent* is legitimate. It enforces that operations fall within a
  declared envelope. An agent authorised to delete issues that is tricked into deleting the wrong
  issue is acting within policy.
- Replace upstream authorisation. It is an additional constraint, never the only one.
- Provide data loss prevention on response content beyond credential-shaped redaction.
- Enforce egress control in the customer's network. See Section 16.1.

---

## 5. System architecture

```mermaid
graph LR
    subgraph CONTROL["Control plane — always on, shared, small"]
        UI["Web UI"]
        API["Management API"]
        PDB[("Config DB<br/>Postgres + RLS")]
        SIGNER["Policy signer"]
    end

    subgraph DATA["Data plane — per tenant-proxy, scale to zero"]
        P1["Proxy: tenant A / github"]
        P2["Proxy: tenant A / jira"]
        P3["Proxy: tenant B / github"]
    end

    subgraph METER["Audit + metering plane"]
        Q["Event queue"]
        AUD[("Audit store<br/>append-only")]
        AGG["Billing aggregator"]
        COLD[("Cold archive")]
    end

    UI --> API
    API --> PDB
    API --> SIGNER
    SIGNER -.->|"signed bundles"| P1 & P2 & P3
    P1 & P2 & P3 -->|"events"| Q
    Q --> AUD
    AUD --> AGG
    AUD --> COLD
```

### 5.1 Control plane

Stateless application servers behind the management API, backed by PostgreSQL. Responsibilities:
tenant and user lifecycle, proxy CRUD, credential enrolment, policy authoring and promotion,
policy signing, and read APIs over audit and usage.

The control plane is shared infrastructure and is therefore the largest cross-tenant blast
radius in the system. It is hardened accordingly: row-level security enforced in the database
rather than the ORM, no ambient credentials for tenant KMS keys, all policy mutations signed and
recorded, and no code path that returns a decrypted credential — enrolment is write-only, and
the UI displays only a fingerprint.

### 5.2 Data plane

The proxy. One instance per tenant-proxy, scaling to zero when idle. This is the significant
cost decision in the architecture and it is made deliberately in favour of isolation: a shared
multi-tenant proxy process holding many tenants' credentials in one address space means a single
memory-disclosure bug is a cross-tenant credential breach. Per-tenant instances make that class
of bug a single-tenant incident. Scale-to-zero makes the cost of that isolation approximately
zero at rest.

**Language choice.** Rust is recommended for the data plane. The reasoning is specific rather
than fashionable: memory safety removes the bug class most likely to leak credentials across
request boundaries, and the absence of a tracing GC means `zeroize`-style scrubbing of secret
buffers actually works. A garbage-collected runtime may copy a secret during collection, leaving
copies the application cannot reach or erase — which materially undermines the "encrypted in
memory" requirement. Go or TypeScript remain reasonable for the control plane, where no
long-lived plaintext secrets are held.

### 5.3 Metering and audit plane

Proxies emit structured events to a durable queue. A consumer writes them to append-only audit
storage and derives billing aggregates. Deliberately decoupled: audit ingestion must not be able
to stall request handling, and billing correctness must not depend on the data plane staying up.

---

## 6. Data plane: request lifecycle

```mermaid
sequenceDiagram
    participant W as Workload
    participant L as Listener
    participant C as Canonicaliser
    participant P as Policy engine
    participant B as Credential broker
    participant U as Upstream
    participant A as Audit sink

    W->>L: Request (mTLS / proxy token)
    L->>L: Authenticate client identity
    L->>L: Strip client Authorization + hop-by-hop headers
    L->>C: Raw request
    C->>C: Decode, normalise, reject ambiguity
    C->>P: Canonical request
    P->>P: Evaluate against signed policy
    alt Denied (enforce mode)
        P-->>W: 403 + decision id
        P->>A: DENY event
    else Permitted
        P->>B: Permit + session context
        B->>B: Decrypt / broker credential
        B->>U: Reconstructed request + injected credential
        U-->>B: Response
        B->>B: Zeroise credential buffer
        B->>B: Scan response for credential material
        B-->>W: Filtered response
        P->>A: ALLOW event
    end
```

### 6.1 Client authentication

Two supported schemes. **mTLS** is preferred: the workload presents a client certificate issued
by a per-tenant intermediate CA, with short validity and automated rotation. **Proxy tokens** are
supported for environments that cannot do mTLS — random high-entropy values, stored as hashes,
scoped to a single proxy, with configurable TTL.

Either way, the client identity is distinct from and worthless against the upstream. This is the
central property of the design: harvesting the workload's own credential from its environment
yields nothing beyond what the workload could already do through the proxy.

### 6.2 Canonicalisation

Path-based policy matching against non-canonical input is a well-worn source of authorisation
bypass. Before any policy evaluation, the request is normalised:

- Reject non-UTF-8 sequences and null bytes in the path.
- Percent-decode exactly once; if a second decode changes the string, reject as double-encoded
  rather than decoding again.
- Resolve `.` and `..` segments; reject if resolution escapes the path root.
- Collapse duplicate slashes.
- Apply Unicode NFC normalisation and reject confusable-normalisation mismatches.
- Reject requests carrying both `Content-Length` and `Transfer-Encoding`, and duplicate
  occurrences of headers defined as singular. This closes the common request-smuggling shapes.
- Lowercase the host for comparison; preserve path case, since upstream paths are case-sensitive.

**The request forwarded upstream is reconstructed from the canonical parsed form, not relayed as
raw bytes.** This is the single most important detail in this section: matching on a canonical
form while forwarding the original bytes reintroduces every parser-differential bypass that
canonicalisation was meant to prevent.

### 6.3 Egress constraints

- The destination host is fixed by proxy configuration. No client input influences routing.
- Redirects are **not** followed by default. A `3xx` is returned to the client as-is. Following
  redirects turns the proxy into an SSRF primitive with a credential attached.
- Upstream TLS is verified against the system trust store, with optional certificate or public
  key pinning per upstream.
- Per-request timeouts, body size limits, and concurrency caps are enforced per proxy.

### 6.4 Response handling

Responses are scanned for credential-shaped material before being returned: the injected
credential itself (exact match, always redacted), and configurable patterns for common token
formats. Detections are redacted, and the event is flagged as a high-severity audit finding —
an upstream returning credential material to a constrained agent is a policy design error worth
surfacing loudly.

This scanning is pattern-based and therefore incomplete. It catches the obvious cases; it will
not catch a credential the upstream returns in an unusual encoding. The durable control is
policy: do not permit agents to reach upstream endpoints that mint or return credentials.

### 6.5 Failure behaviour

The proxy **fails closed**. If the policy bundle cannot be loaded or verified, if the signature
is invalid or expired, or if the credential cannot be decrypted, the proxy returns `503` and
serves no traffic. A proxy that cannot prove what it is permitted to do must not guess.

The one deliberate exception is audit backpressure. If the audit queue is unavailable, the proxy
buffers to a bounded local queue and continues serving. If that buffer fills, it fails closed —
serving traffic that cannot be recorded defeats the platform's purpose and breaks billing
integrity. The buffer size is the tunable trade-off between availability and auditability, and
should default conservatively.

---

## 7. Credential custody

This section addresses the "all tokens encrypted in memory" requirement directly, including
where it cannot be fully met.

### 7.1 At rest

Envelope encryption. Each tenant has a dedicated KMS customer-managed key. Credentials are
encrypted with a per-credential data encryption key, itself wrapped by the tenant KMS key. The
ciphertext lives in the config database; the database never holds anything decryptable with
database access alone.

Consequences worth stating: a full database compromise yields no credentials. A control plane
compromise yields credentials only for tenants whose KMS grant the compromised component holds
— which is why the control plane holds no such grants, and only data plane instances do.

### 7.2 In transit

TLS 1.3 externally with modern cipher suites only. mTLS between platform components. Credentials
never appear in URLs, query strings, log output, or error responses.

### 7.3 In memory — what is achievable, and what is not

**The honest position: a bearer token must exist in plaintext in some process's memory at the
moment it is written to the upstream TLS socket. This is unavoidable for bearer-token schemes.
Claims of "encrypted in memory" that imply otherwise are false.**

What the architecture actually does:

**Process isolation of secret material.** The credential broker runs as a separate process from
the request handler. The request handler parses hostile input and never holds plaintext
credential material; the broker holds it, performs injection, and exposes only a narrow IPC
interface. A parser bug — the most likely place for a memory-disclosure vulnerability, since it
touches attacker-controlled bytes — therefore does not sit in the same address space as the
plaintext secret.

**Minimised plaintext window.** Ciphertext is held at rest in the broker. Decryption occurs
per-request, the plaintext is used, and the buffer is zeroised immediately. The plaintext
lifetime is microseconds rather than the process lifetime.

**Memory hygiene.** `mlock` on secret pages to prevent swap to disk. Core dumps disabled
(`RLIMIT_CORE = 0`). `prctl(PR_SET_DUMPABLE, 0)` to block `ptrace` attachment. No debug or
introspection endpoints in production builds. Secrets held in `Zeroizing` wrappers so scrubbing
occurs on drop, including on unwind.

**Reduced token value.** Where the upstream supports it, the platform brokers short-lived
downscoped credentials — AWS STS `AssumeRole` with session policies, GCP downscoped tokens,
GitHub fine-grained tokens, or RFC 8693 token exchange — rather than holding a long-lived
credential. A token valid for five minutes and scoped to the operations policy already permits is
worth very little to an attacker who extracts it.

**What remains exposed.** An attacker with arbitrary code execution inside the broker process,
root on the host, or hypervisor-level access can recover the plaintext during its use window.
Memory encryption does not change this, because the process must be able to decrypt in order to
function, so the key must be equally reachable. Confidential computing (AMD SEV-SNP, Intel TDX)
raises the bar against host and hypervisor adversaries and is a credible later enhancement, but
it does not defend against code execution *inside* the workload itself.

**This is the correct hierarchy of controls, in descending order of actual effectiveness:**
short-lived downscoped credentials, then process isolation, then minimised plaintext window,
then memory hygiene. Marketing this as "tokens are encrypted in memory and cannot be extracted"
would be an overstatement. "The workload never receives the credential, and a compromise of the
proxy yields a short-lived credential scoped to operations the workload was already permitted"
is both accurate and a stronger claim commercially, because it survives scrutiny.

### 7.4 Operator access

There is no product feature that returns a decrypted credential to any human, tenant or
operator. Enrolment is write-only; the UI shows an HMAC fingerprint for identification.
Break-glass access to KMS requires dual authorisation and emits a high-severity audit event to
both the tenant and the platform security team.

---

## 8. Policy model and lifecycle

### 8.1 Structure

Policies are deny-by-default. A request is permitted only by an explicit matching allow rule with
no matching deny rule; deny takes precedence.

```yaml
apiVersion: proxy.policy/v1
kind: Policy
metadata:
  proxy: github-prod
  version: 14
  mode: enforce
spec:
  defaultAction: deny

  subjects:
    - id: ci-agent
      match: { clientCertCN: "ci-agent.tenant-a" }

  rules:
    - id: read-issues
      subjects: [ci-agent]
      methods: [GET]
      paths:
        - "/repos/{owner}/{repo}/issues"
        - "/repos/{owner}/{repo}/issues/{number}"
      constraints:
        pathParams:
          owner: { equals: "acme-corp" }
          repo:   { in: ["service-a", "service-b"] }
      action: allow

    - id: comment-on-issues
      subjects: [ci-agent]
      methods: [POST]
      paths: ["/repos/{owner}/{repo}/issues/{number}/comments"]
      constraints:
        pathParams:
          owner: { equals: "acme-corp" }
        bodySize: { maxBytes: 65536 }
      rateLimit: { requests: 60, per: 1m }
      action: allow

    - id: never-touch-actions-secrets
      subjects: ["*"]
      paths: ["/repos/**/actions/secrets/**"]
      action: deny
```

Path templates use named parameters, and parameters can carry constraints. This matters: an
allow rule of `/repos/{owner}/{repo}/issues` without an `owner` constraint permits the agent to
read issues from *any* repository on the platform, which is almost never the intent. The policy
authoring UI should warn on unconstrained parameters in the first path segments.

### 8.2 Distribution

Policies are compiled to a bundle, signed by the control plane's signing key, and pulled by data
plane instances. Bundles carry a version and a not-after timestamp. A proxy refuses to start
with an unsigned, invalid, or expired bundle. Policy changes are therefore tamper-evident
end-to-end: the control plane cannot silently push an unrecorded change, and a compromised
distribution channel cannot forge one.

### 8.3 The three modes

The brief asked for learning mode and deny mode. A third mode between them is strongly
recommended, because promoting directly from observation to enforcement is where this class of
system typically breaks production.

**`learn`** — All requests permitted; every request recorded and clustered into candidate rules.
Note carefully: learning mode still enforces the upstream host binding and the deny rules for
credential-adjacent paths. It is permissive about *paths*, not about everything.

**`dry-run`** — The candidate policy is evaluated on every request, and would-be denials are
recorded as `WOULD_DENY` events, but nothing is blocked. This is where coverage gaps surface
without an outage. A proxy should run in dry-run until `WOULD_DENY` events reach approximately
zero across a representative period, including monthly and quarterly workloads.

**`enforce`** — Denials are enforced and return `403`.

Transitions are explicit, recorded, and require a human actor. There is no automatic promotion
from learn to enforce: automatic promotion means an attacker who can generate traffic during the
learning window can author policy, which inverts the entire control.

### 8.4 Learning: turning traffic into rules

Raw path logging produces unusable policy — a million distinct `/users/{id}` paths rather than
one rule. The learner clusters observed paths into templates by identifying variable segments:
numeric identifiers, UUIDs, hex and base64-like strings, and segments whose cardinality across
the observation window greatly exceeds their siblings'. Each candidate rule carries the
supporting evidence: observation count, distinct sessions, first and last seen, and distinct
client identities.

**Three properties of learning mode need to be stated plainly to customers**, because each is a
way the feature can produce false confidence:

*Learning records behaviour, not correctness.* If the workload was already compromised or
misconfigured during the learning window, the platform learns the attack as normal and will
codify it. Human review before promotion is mandatory, and the UI must present candidate rules
as proposals requiring approval rather than as a discovered ground truth.

*Absence of evidence is not evidence of absence.* A path not observed may simply not have run
yet — quarter-end reporting, incident response paths, failure handling. This is precisely what
dry-run mode exists to catch, and why the recommended dry-run window is at least one full
business cycle.

*Learning mode runs with a live credential.* An agent compromised during learning can exfiltrate
through the proxy, because that is what learning mode permits. Learning windows should be
bounded, monitored, and ideally run against non-production upstream credentials where the
upstream supports it.

### 8.5 Versioning and rollback

Every policy version is immutable and retained with its author, timestamp, diff, and approval
record. Rollback is a first-class one-click operation that creates a new version restoring prior
content, rather than mutating history.

---

### 8.6 Importing an API specification

Most upstreams publish an OpenAPI or Swagger document. It declares every path, method and
parameter the API offers, already expressed as `{param}` templates — the same shape this
policy engine matches on. Importing one lets a tenant draft a ruleset immediately, without
waiting out a learning window to discover what exists.

The import is a **second source of candidates**, not a second path to permission. It feeds
the same human approval flow as learning, and nothing is selected by default. This matters
more than it might appear:

**A specification says what the API offers, not what this workload should do.** Those are
different questions. GitHub's specification declares roughly a thousand operations;
importing them as allow rules would produce a proxy that permits everything while
appearing to have a policy — the precise failure this platform exists to prevent. Any
import UI that offers "allow all" is mis-designed.

**The highest-value output is deny rules, not allow rules.** Operations whose path,
operation id or tags indicate credentials, tokens, keys or auth configuration are
classified as credential-adjacent, excluded from approval entirely, and proposed as deny
rules covering every method on the path. There is no version of "read the secret" that is
safe to permit. This is the part of an import worth automating, because it is the part
where a specification knows something the operator might not.

**Classification must not cry wolf.** A classifier that flags everything trains reviewers
to approve without reading, which is worse than one that occasionally misses. Unambiguous
markers (`secret`, `oauth`, `password`) are matched as substrings; ambiguous ones (`key`,
`auth`, `session`) are matched only as whole path segments, so `/user/keys` is flagged
while `/monkeys` and `/authors` are not.

**Two silent failure modes are worth guarding explicitly.** A specification whose server
URL carries a path prefix (`https://api.example.com/v3`) produces rules matching `/v3/...`
against requests that arrive as `/...`; every rule then fails to match and the proxy looks
broken for no visible reason. The import compares the specification's server prefix with
the proxy's configured upstream URL and says so when they disagree. Separately, paths the
policy engine cannot express — two parameters sharing a segment, as in
`/files/{id}.{format}` — are shown and marked unusable rather than silently dropped, since
a quietly missing rule is indistinguishable from one that was never needed.

**Cross-referencing with observed traffic is what makes an import safe to act on.** Once a
proxy has run in learning or dry-run mode, each specification operation can be matched
against real requests using the data plane's own template matcher. A reviewer can then
permit what is both *declared* and *actually used*, which is a far smaller and better
justified set than either source alone.

Specifications are fetched by an explicit operator action on the control plane host, not
by the console. A web form that fetches arbitrary URLs is a server-side request forgery
primitive available to anyone holding console credentials; the console therefore accepts a
pasted document, and URL fetching lives in the CLI. Remote `$ref` pointers are not
followed for the same reason.

## 9. Multi-tenancy and isolation

The requirement is no cross-tenant visibility of any kind. Isolation is layered so that no single
control failure is sufficient to breach it.

| Layer | Control | Failure mode if breached alone |
|---|---|---|
| Compute | One data plane instance per tenant-proxy; no shared process memory | None — instance holds one tenant's data only |
| Cryptography | Per-tenant KMS key; per-credential DEK | Data unreadable; IAM grant still required |
| Data | Postgres row-level security keyed on session tenant context | Second layer: application filtering |
| Identity | Tenant-scoped IAM roles; no ambient cross-tenant credentials | Access denied at cloud IAM |
| Network | Per-tenant service identity; default-deny mesh policy | Connection refused |
| Audit | Separate logical stream per tenant | Read path denied by IAM |

The key insight is in row two. Application-level `WHERE tenant_id = ?` filtering is one forgotten
clause away from a cross-tenant leak, and that clause is easy to forget in a hurry. Per-tenant
encryption keys mean that even a query returning another tenant's rows returns ciphertext the
requesting context has no grant to decrypt. **Isolation is enforced by IAM and cryptography;
application code is the outer layer, not the load-bearing one.**

Row-level security is enabled on every tenant-scoped table with `FORCE ROW LEVEL SECURITY`, so
the policy applies to table owners too, and the application connects as a non-superuser role
that cannot bypass it. Tenant context is set per transaction from the authenticated session, not
from any request-supplied parameter.

### 9.1 Noisy neighbours

Per-tenant data plane instances make compute isolation straightforward. Shared components — the
control plane and the audit ingest path — carry per-tenant rate limits and quotas so that one
tenant cannot degrade another's service or exhaust the shared queue.

---

## 10. Audit logging and tamper evidence

### 10.1 What is recorded

Every request produces one event: timestamp, tenant, proxy, session, client identity, method,
canonical path, matched path template, policy version, rule id, decision (`ALLOW` / `DENY` /
`WOULD_DENY`), upstream status, byte counts, latency, and a decision id returned to the client
for correlation.

### 10.2 What is never recorded

Credential values, `Authorization` headers in any form, and — by default — request and response
bodies. Bodies may be enabled per proxy for debugging, with a mandatory expiry on that setting,
because a body-logging switch left on indefinitely turns the audit store into the highest-value
target in the system.

Redaction happens at the point of emission in the data plane, not downstream in the pipeline. A
secret that reaches the log pipeline before redaction has already been written somewhere.
Credentials are identified in logs by HMAC fingerprint, which supports "which credential was
used" analysis without storing the credential.

### 10.3 Tamper evidence

Audit records are append-only and hash-chained per tenant: each record includes the hash of its
predecessor, and its own hash covers its canonical serialisation plus that predecessor hash.
Periodic checkpoints are signed with a KMS key that the audit writer can use for signing but
cannot use to rewrite history, and checkpoints are published to the tenant.

This makes retrospective modification detectable: altering any record invalidates every
subsequent hash, and the signed checkpoints pin the chain at known points in time. Combined with
object-lock retention on the cold archive, this gives an audit trail that satisfies the
integrity expectations of the frameworks in Section 15.

### 10.4 Retention

Hot storage for interactive search over a recent window; cold object storage under object-lock
for the contracted retention period. Retention is tenant-configurable within platform minimums,
with deletion itself an audited event.

---

## 11. Metering and billing

### 11.1 Approach

Billing derives from the audit event stream rather than from a separate counter, so the invoice
and the audit trail cannot disagree — a customer disputing a bill can be shown the underlying
events.

Billable dimensions, initially: requests processed, bytes transferred, active proxy count, and
audit retention volume. Policy evaluations and requests are one-to-one, so they are not billed
separately.

### 11.2 Correctness

Every event carries a unique id assigned at the data plane. Aggregation is idempotent on that id,
so at-least-once queue delivery cannot double-bill. Aggregates are computed into immutable
per-period buckets; a late-arriving event lands in the period it occurred in, and the affected
bucket is recomputed and versioned rather than mutated.

The queue is the durability boundary. Blocking each request until its audit event is durably
committed would add latency to every call for a benefit that idempotent reconciliation already
provides.

### 11.3 Zero cost at rest

Aggregation runs as a scheduled job rather than a continuously-running consumer, so the metering
plane costs nothing while idle. This suits the scale-to-zero posture: an idle tenant should cost
approximately storage only.

---

## 12. User interface

The interface should make the common path — stand up a proxy, watch it learn, promote it —
short and obvious, and make the dangerous actions deliberate.

**Proxy creation**, four steps: choose upstream (templates for common APIs plus custom), enrol
credential (write-only, with an immediate validation call to confirm it works), choose starting
mode (defaults to `learn`), deploy. The endpoint URL and client credential are issued at the end.

**Proxy detail**: current mode with prominent state, live request feed, denial and would-deny
counts, policy version, and the promotion control.

**Policy review**: candidate rules from learning presented as proposals with their supporting
evidence, individually approvable. Unconstrained path parameters flagged inline as warnings.
Diff view between versions. One-click rollback.

**Audit explorer**: filterable event search, decision-id lookup, export.

Two interface principles carry security weight. Mode promotion to `enforce` requires explicit
confirmation showing the number of requests that would have been denied over the preceding
period — promoting a policy that would have blocked 40% of traffic should be visibly alarming.
And a proxy in `learn` mode is displayed with a persistent warning indicator, because learning
mode is a permissive state and silently leaving a proxy in it is the most likely way a customer
ends up unprotected while believing otherwise.

---

## 13. Deployment topology

### 13.1 Phase 1 — POC container

A single Docker image containing the data plane, with `docker compose` bringing up the proxy,
control plane, and Postgres. Credentials encrypted with a local key for development only, with
the compose file explicitly labelled non-production. This validates the request path, policy
evaluation, learning, and the UI without cloud dependencies.

Image hardening from day one, since these are difficult to retrofit: distroless or scratch base,
non-root user, read-only root filesystem, no shell in the runtime image, dropped capabilities,
multi-stage build, pinned base digests, SBOM generated at build, and image signing. This aligns
with the CIS Docker Benchmark and costs far less to do now than later.

### 13.2 Phase 2 — cloud, scale to zero

The data plane is a stateless container with a startup dependency on a signed policy bundle and
a KMS grant, which makes it a natural fit for serverless container runtimes. Reference target:
**Google Cloud Run** (mature scale-to-zero, per-service identity, low cold start). Azure
Container Apps and AWS App Runner or ECS Fargate are equivalent in architecture; the design
avoids provider-specific primitives beyond KMS and IAM so the choice is not load-bearing.

| Component | Service | At-rest cost |
|---|---|---|
| Data plane | Cloud Run, min instances 0 | Zero |
| Control plane | Cloud Run, min instances 0 or 1 | Near zero |
| Config DB | Managed Postgres, smallest tier | Low fixed |
| Audit hot store | Managed Postgres or BigQuery | Storage only |
| Audit cold store | Object storage with object lock | Storage only |
| Queue | Managed pub/sub | Per-message |
| KMS | Managed KMS | Per-key, per-operation |
| Aggregation | Scheduled job | Per-run |

The unavoidable fixed cost is the config database. Everything else approaches zero when idle.

**Cold starts** are the trade-off. A scaled-to-zero proxy must start, fetch and verify its policy
bundle, and obtain its credential before serving. Mitigations: keep the image small, cache the
verified bundle in the image layer where the version allows, and offer a paid "warm" tier with
minimum instances for latency-sensitive tenants. Note the pleasant side effect — scaling to zero
discards the in-memory credential entirely, so an idle proxy holds no plaintext secret at all.

### 13.3 Scaling

Horizontal, per tenant-proxy, driven by concurrent requests. Per-tenant maximum instance caps
bound both cost and blast radius. Since instances are stateless apart from the credential and
policy bundle, scaling is unconstrained by coordination.

### 13.4 Closing the egress gap

Because the platform's guarantee depends on the workload being unable to bypass the proxy
(Section 2), the product should ship guidance and tooling for the enforcement patterns customers
can actually deploy:

- **Sidecar deployment** — the proxy runs beside the agent, with the agent's network namespace
  permitting egress only to the sidecar. Strongest available pattern, and the one to lead with.
- **Egress firewall / network policy** — customer network permits outbound only to the proxy.
- **Managed agent runtime** — if the customer runs agents on the platform, egress is controlled
  by construction. The strongest option, and a plausible future product direction.
- **Advisory** — the agent is merely configured to use the proxy. Provides audit and convenience
  but **no enforcement**, and must be labelled as such in the UI.

The UI should display which posture a proxy is operating under and avoid presenting advisory
deployments as enforced. Selling an advisory deployment as a guardrail is the single most likely
way this product creates a security incident for a customer.

---

## 14. Infrastructure as code

All infrastructure defined in **Terraform** (OpenTofu-compatible), with no manual console
changes in any environment. Proposed module layout:

```
infra/
  modules/
    tenant/            # per-tenant KMS key, IAM, DB provisioning
    proxy-instance/    # data plane service, identity, scaling config
    control-plane/     # API, UI, database
    audit-pipeline/    # queue, hot store, cold store, retention locks
    observability/     # metrics, alerts, dashboards
  envs/
    dev/ staging/ prod/
```

Tenant provisioning is itself a Terraform operation executed by the control plane through a
constrained automation identity — provisioning a tenant creates its KMS key, IAM bindings, and
database schema declaratively, so tenant isolation is reviewable as code rather than being the
product of an imperative script.

Supporting practices: remote state with locking and per-environment isolation; plan output
reviewed on pull request and applied only through CI; policy-as-code checks (Checkov, tfsec, or
Conftest) enforcing encryption, network, and IAM invariants; drift detection on a schedule; and
no long-lived cloud credentials in CI — federated OIDC only.

---

## 15. Control framework mapping

**How to read this section.** These mappings state *design intent*: the architecture is built to
satisfy these control objectives. They are not evidence of compliance, and none of them
constitutes certification. Specific control identifiers should be verified against the current
published release of each framework before use in any customer-facing compliance material, as
numbering changes between revisions. Where a framework's control identifiers are not reproduced
below, that is deliberate — an incorrect control reference in a compliance document is worse than
a topical one.

### NIST SP 800-53

| Control | Objective | Implementation |
|---|---|---|
| AC-3 | Access enforcement | Deny-by-default policy engine |
| AC-4 | Information flow enforcement | Path and parameter constraints; egress pinning |
| AC-6 | Least privilege | Downscoped brokered credentials; per-tenant IAM |
| AU-2 | Event logging | Every request produces an audit event |
| AU-9 | Protection of audit information | Hash chain, signed checkpoints, object lock |
| IA-5 | Authenticator management | Encrypted credentials, rotation, no plaintext retrieval |
| SC-7 | Boundary protection | Proxy as controlled egress point |
| SC-12 / SC-13 | Key management and cryptographic protection | Per-tenant KMS keys, envelope encryption |
| SC-28 | Protection of information at rest | Envelope encryption of all credential material |

### ISO/IEC 27001:2022 Annex A

| Control | Objective | Implementation |
|---|---|---|
| A.5.15 | Access control | Policy engine, tenant RBAC |
| A.8.2 | Privileged access rights | No operator plaintext access; dual-authorised break-glass |
| A.8.15 | Logging | Comprehensive audit events |
| A.8.16 | Monitoring activities | Denial alerting, anomaly detection |
| A.8.24 | Use of cryptography | TLS 1.3, envelope encryption, signed policy bundles |
| A.8.28 | Secure coding | Memory-safe data plane, SAST, dependency scanning |

### CIS

- **CIS Controls v8** — Control 3 (data protection), Control 6 (access control management),
  Control 8 (audit log management) map to Sections 7, 9, and 10 respectively.
- **CIS Docker Benchmark** — applied to container build and runtime configuration per
  Section 13.1.
- **CIS Kubernetes Benchmark** — applicable if a Kubernetes deployment option is offered later.

### ACSC

- **Essential Eight** — the platform contributes directly to *restrict administrative privileges*
  (constraining what automated identities can do with API credentials) and *application control*
  by analogy at the API layer. Patch management, backups, and MFA are addressed by platform
  operational practice rather than by the product itself.
- **ACSC Information Security Manual** — the design targets the ISM's guidance on cryptographic
  protection, system monitoring and event logging, and gateway and boundary controls. Specific
  ISM control numbers are intentionally not cited here; they should be mapped against the current
  quarterly ISM release during a formal compliance exercise rather than reproduced from memory.

### Australian data residency

Given an Australian customer base, tenants should be able to pin their data plane, audit store,
and KMS keys to an Australian region. This is a common procurement requirement and materially
easier to design for now than to retrofit. It should be treated as a launch requirement rather
than a later feature.

---

## 16. Residual risks and open problems

These are the honest gaps. Each is a place where the architecture does not fully deliver what a
reader might assume from the sections above.

**16.1 Egress control is outside the product boundary.** *(Highest severity.)* If the workload
can reach the upstream directly, the proxy is advisory. The platform cannot enforce this from
inside itself. Mitigation: ship the sidecar pattern as the default deployment, display the
enforcement posture in the UI, and never describe an advisory deployment as a guardrail in
marketing or documentation.

**16.2 Plaintext credential window.** As Section 7.3 sets out, code execution in the broker
process, host root, or hypervisor access can recover a credential during use. Mitigated by
process isolation, short-lived downscoped credentials, and window minimisation. Not eliminated.
Confidential computing narrows it further but does not close it.

**16.3 Learning mode can learn malicious behaviour.** The learner has no notion of whether
observed traffic was legitimate. Mandatory human review before promotion is the control, and it
depends on the reviewer actually reading the proposals.

**16.4 Path-level policy cannot express semantic authorisation.** "May update its own tickets"
is not expressible when ownership is determined by upstream state. Parameter constraints help;
they do not close the gap. Some authorisation decisions can only be made by the upstream, which
is why Section 4.5 states the platform never replaces upstream authorisation.

**16.5 The confused deputy problem is unsolved.** The proxy authenticates the workload, not the
human intent behind a request. A prompt-injected agent making a policy-permitted request is
indistinguishable from a legitimate one. This is inherent to the model and should be stated to
customers rather than glossed over.

**16.6 The control plane is a shared blast radius.** It is the one genuinely multi-tenant
component. Per-tenant KMS keys mean its compromise does not directly yield credentials, but it
does yield configuration, policy content, and the ability to author policy changes — which is a
serious incident even without credential access.

**16.7 Response-side credential leakage is best-effort.** Pattern scanning catches common token
shapes. It will miss unusual encodings. The durable control is policy design.

**16.8 Denial responses leak information.** Distinguishing "denied by policy" from "upstream
404" tells a probing agent which paths exist. Uniform responses reduce the leak but make
legitimate debugging harder. Recommendation: uniform client-facing responses with a decision id,
and full detail available only in the tenant's audit log.

**16.9 Cold starts under scale-to-zero.** First request after idle incurs startup, bundle
verification, and credential fetch. Acceptable for most agentic workloads, potentially not for
latency-sensitive ones. The warm tier is both the mitigation and a revenue opportunity.

**16.10 Per-tenant instance sprawl.** Isolation via per-tenant instances scales well at zero cost
when idle, but management overhead — deployment, upgrade, certificate rotation across thousands
of instances — grows linearly. This needs a deliberate fleet management design before scale, not
after.

---

## 17. Delivery roadmap

**Phase 1 — POC (containerised).** Single-tenant Docker deployment. Core proxy path,
canonicalisation, static policy evaluation, credential injection, audit emission, minimal UI.
Goal: prove the request path and the guardrail concept end to end.

**Phase 2 — Policy lifecycle.** Learning mode, path clustering, dry-run mode, candidate rule
review UI, versioning and rollback. Goal: prove the learn → dry-run → enforce workflow on real
traffic.

**Phase 3 — Multi-tenancy.** Tenant model, per-tenant KMS keys, RLS, per-tenant data plane
instances, tenant provisioning as code. Goal: safe onboarding of a second customer.

**Phase 4 — Cloud and scale.** Terraform modules, scale-to-zero deployment, audit pipeline,
metering aggregation, billing integration. Goal: production launch.

**Phase 5 — Hardening and assurance.** Confidential computing evaluation, third-party
penetration test, SOC 2 or ISO 27001 readiness, credential brokering for major upstream APIs.

Security work that must land in Phase 1 rather than being deferred: deny-by-default, credential
injection (never pass-through), canonicalisation before matching, request reconstruction, and
audit redaction at source. Each of these is structural, and retrofitting any of them means
rewriting the request path.

---

## 18. Decisions required

These need a decision before implementation begins; each materially affects the build.

1. **Cloud provider.** Reference design assumes GCP Cloud Run. AWS and Azure are architecturally
   equivalent here — the choice should follow commercial and customer-residency considerations
   rather than technical ones.
2. **Data plane language.** Rust is recommended (Section 5.2). Go is a reasonable alternative if
   team familiarity outweighs the memory-scrubbing argument; the trade-off should be made
   consciously rather than by default.
3. **Enforcement posture at launch.** Whether to ship the sidecar pattern in Phase 1 or accept
   advisory-only for the POC. This determines whether early customers get a real guardrail or an
   audit tool.
4. **Billing dimensions.** Per-request, per-proxy, per-seat, or hybrid. Affects the metering
   schema, which is easier to settle before the audit pipeline is built.
5. **Initial upstream coverage.** Which APIs get first-class templates and credential brokering
   support. Brokering is substantially more valuable than static credentials but requires
   per-upstream implementation work.
6. **Data residency commitment.** Whether Australian residency is a launch requirement
   (recommended, per Section 15) or a later addition.
