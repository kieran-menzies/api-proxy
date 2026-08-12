#!/usr/bin/env bash
# End-to-end demonstration of the proxy against a mock upstream.
#
# Shows the four properties the product depends on:
#   1. the workload never holds the upstream credential
#   2. requests outside policy are blocked before the upstream is contacted
#   3. path traversal cannot smuggle a request past policy
#   4. a credential returned by the upstream is redacted before the workload sees it
#
# Then restarts in learning mode to show candidate rules being derived from traffic.
#
# Usage: scripts/demo.sh
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="$(mktemp -d)"
UPSTREAM_PORT=9999
DATA_PORT=18080
ADMIN_PORT=19090

BIN="$ROOT/target/release/api-proxy"
[[ -x "$BIN" ]] || BIN="$ROOT/target/debug/api-proxy"
SIGNER="$ROOT/target/release/api-proxy-control"
[[ -x "$SIGNER" ]] || SIGNER="$ROOT/target/debug/api-proxy-control"
if [[ ! -x "$BIN" || ! -x "$SIGNER" ]]; then
  echo "build first:  cargo build --workspace" >&2
  exit 1
fi

# Policy reaches the data plane only as a signed bundle; there is no unsigned path.
# Without a control plane running, `sign` does the same job locally. Both halves of the
# keypair come from one invocation — keygen mints a fresh key each time it is called.
KEYGEN="$("$SIGNER" keygen)"
CONTROL_SIGNING_KEY="$(grep '^CONTROL_SIGNING_KEY=' <<<"$KEYGEN" | cut -d= -f2)"
PUBKEY="$(grep '^policyPublicKeyHex:' <<<"$KEYGEN" | awk '{print $2}')"
export CONTROL_SIGNING_KEY

export UPSTREAM_TOKEN="upstream-secret-do-not-leak-me"
export FINGERPRINT_KEY="0123456789abcdef0123456789abcdef"
PROXY_TOKEN="workload-token-abc123"
TOKEN_HASH="$(printf '%s' "$PROXY_TOKEN" | sha256sum | cut -d' ' -f1)"

cleanup() {
  [[ -n "${PROXY_PID:-}"    ]] && kill "$PROXY_PID"    2>/dev/null || true
  [[ -n "${UPSTREAM_PID:-}" ]] && kill "$UPSTREAM_PID" 2>/dev/null || true
  rm -rf "$WORK"
}
trap cleanup EXIT

hr() { printf '\n\033[1m── %s\033[0m\n' "$1"; }
call() {
  local desc="$1" path="$2"
  printf '\n  %s\n  GET %s\n' "$desc" "$path"
  printf '  → HTTP %s\n' \
    "$(curl -s -o "$WORK/body" -w '%{http_code}' \
        -H "x-proxy-token: $PROXY_TOKEN" -H "x-proxy-session: demo-run-1" \
        "http://127.0.0.1:$DATA_PORT$path")"
  sed 's/^/    /' "$WORK/body" | head -14
}

write_config() {
  cat > "$WORK/config.yaml" <<EOF
tenant: demo-tenant
proxy: demo-proxy
listen:
  data: "127.0.0.1:$DATA_PORT"
  admin: "127.0.0.1:$ADMIN_PORT"
upstream:
  baseUrl: "http://127.0.0.1:$UPSTREAM_PORT"
  auth:
    type: bearer
    secretEnv: UPSTREAM_TOKEN
clients:
  - tokenId: t-agent
    tokenSha256: "$TOKEN_HASH"
fingerprintKeyEnv: FINGERPRINT_KEY
policyBundlePath: $WORK/policy.bundle.json
policyPublicKeyHex: "$PUBKEY"
auditPath: $WORK/audit.jsonl
EOF
}

POLICY_VERSION=0
write_policy() {
  POLICY_VERSION=$((POLICY_VERSION + 1))
  cat > "$WORK/policy.yaml" <<EOF
apiVersion: proxy.policy/v1
kind: Policy
metadata:
  proxy: demo-proxy
  version: 1
  mode: $1
spec:
  defaultAction: deny
  subjects:
    - id: agent
      match: { tokenId: t-agent }
  rules:
    - id: never-touch-secrets
      subjects: ["*"]
      paths: ["/repos/**/actions/secrets/**"]
      action: deny
    - id: read-issues
      subjects: [agent]
      methods: [GET]
      paths:
        - "/repos/{owner}/{repo}/issues"
        - "/repos/{owner}/{repo}/issues/{number}"
      constraints:
        pathParams:
          owner: { equals: "acme-corp" }
          repo: { in: ["service-a"] }
      action: allow
    - id: leaky
      subjects: [agent]
      methods: [GET]
      paths: ["/repos/{owner}/{repo}/leak"]
      constraints:
        pathParams: { owner: { equals: "acme-corp" } }
      action: allow
EOF
  sed -i "s/^  version: .*/  version: $POLICY_VERSION/" "$WORK/policy.yaml"
  "$SIGNER" sign --policy "$WORK/policy.yaml" --tenant demo-tenant \
    --proxy demo-proxy --version "$POLICY_VERSION" > "$WORK/policy.bundle.json"
}

start_proxy() {
  RUST_LOG=warn "$BIN" --config "$WORK/config.yaml" >"$WORK/proxy.log" 2>&1 &
  PROXY_PID=$!
  for _ in $(seq 1 50); do
    curl -sf "http://127.0.0.1:$ADMIN_PORT/health" >/dev/null 2>&1 && return 0
    sleep 0.1
  done
  echo "proxy failed to start:" >&2; cat "$WORK/proxy.log" >&2; exit 1
}

python3 "$ROOT/scripts/mock-upstream.py" "$UPSTREAM_PORT" &
UPSTREAM_PID=$!
sleep 0.5

# ---------------------------------------------------------------- enforce mode
write_config
write_policy enforce
start_proxy

hr "ENFORCE MODE"

call "Permitted. The marker proves both halves: the upstream received the real
       credential (there was something to redact), and it was redacted on the way
       back. hasClientToken:false shows the workload token never left the proxy." \
     "/repos/acme-corp/service-a/issues"

call "Same shape, different owner. A path-only allowlist would let this through." \
     "/repos/evil-corp/service-a/issues"

call "Not in policy at all. Denied before the upstream is contacted." \
     "/user/repos"

call "Explicitly denied path." \
     "/repos/acme-corp/service-a/actions/secrets/DEPLOY_KEY"

call "Traversal aiming at the denied path. Canonicalised first, so the deny rule catches it." \
     "/repos/acme-corp/service-a/issues/../actions/secrets/DEPLOY_KEY"

call "Double-encoded traversal. Rejected outright rather than decoded again." \
     "/repos/acme-corp/service-a/%252e%252e/actions/secrets/KEY"

call "Upstream hands the credential back. The proxy redacts it before the workload sees it." \
     "/repos/acme-corp/service-a/leak"

printf '\n  Unauthenticated request (no proxy token)\n  → HTTP %s\n' \
  "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$DATA_PORT/repos/acme-corp/service-a/issues")"

hr "AUDIT LOG"
printf '  Every request produced one record. No credential appears in any of them.\n\n'
python3 - "$WORK/audit.jsonl" <<'PY'
import json, sys
rows = [json.loads(l) for l in open(sys.argv[1]) if l.strip()]
print(f"    {'DECISION':<11} {'STATUS':<7} PATH")
for r in rows:
    print(f"    {r['decision']:<11} {str(r.get('upstreamStatus') or '-'):<7} {r['path']}")
    for f in r.get("findings", []):
        print(f"      ! {f}")
blob = json.dumps(rows)
assert "upstream-secret-do-not-leak-me" not in blob, "CREDENTIAL LEAKED INTO AUDIT LOG"
assert "workload-token-abc123" not in blob, "CLIENT TOKEN LEAKED INTO AUDIT LOG"
print(f"\n    {len(rows)} records; no credential material present.")
PY

hr "AUDIT CHAIN HEAD"
curl -s "http://127.0.0.1:$ADMIN_PORT/audit/head" | sed 's/^/  /'

kill "$PROXY_PID" 2>/dev/null || true
wait "$PROXY_PID" 2>/dev/null || true

# ------------------------------------------------------------------ learn mode
write_policy learn
rm -f "$WORK/audit.jsonl"
start_proxy

hr "LEARN MODE"
printf '  Permissive about paths, but deny rules stay enforced.\n'
# Three separate workload runs, so candidate evidence can show breadth of usage.
for i in 1 2 3 4 5 6; do
  SESSION="run-$(( (i % 3) + 1 ))"
  curl -s -o /dev/null -H "x-proxy-token: $PROXY_TOKEN" -H "x-proxy-session: $SESSION" \
    "http://127.0.0.1:$DATA_PORT/repos/acme-corp/service-a/issues/$i"
  curl -s -o /dev/null -H "x-proxy-token: $PROXY_TOKEN" -H "x-proxy-session: $SESSION" \
    "http://127.0.0.1:$DATA_PORT/users/$((i * 1000))/profile"
done

printf '\n  Unmatched path in learn mode → HTTP %s (permitted, recorded as WOULD_DENY)\n' \
  "$(curl -s -o /dev/null -w '%{http_code}' -H "x-proxy-token: $PROXY_TOKEN" \
      "http://127.0.0.1:$DATA_PORT/some/new/path")"
printf '  Denied path in learn mode    → HTTP %s (deny rules are still enforced)\n' \
  "$(curl -s -o /dev/null -w '%{http_code}' -H "x-proxy-token: $PROXY_TOKEN" \
      "http://127.0.0.1:$DATA_PORT/repos/acme-corp/service-a/actions/secrets/K")"

hr "CANDIDATE RULES DERIVED FROM TRAFFIC"
# Written to a file first: a heredoc and a pipe cannot both be python's stdin.
curl -s "http://127.0.0.1:$ADMIN_PORT/candidates" > "$WORK/candidates.json"
python3 - "$WORK/candidates.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
print(f"  {d['observations']} observations →  {len(d['candidates'])} candidate rules\n")
for c in d["candidates"]:
    e = c["evidence"]
    print(f"    {c['method']:<6} {c['template']}")
    print(f"           {e['observations']} observations, "
          f"{e['distinct_sessions']} sessions, {e['distinct_subjects']} subject(s)")
    for w in c["cautions"]:
        print(f"           caution: {w}")
    print()
print("  " + d["note"])
PY

printf '\n\033[1mDemo complete.\033[0m\n'
