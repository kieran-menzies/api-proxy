#!/usr/bin/env bash
# The full control plane ↔ data plane loop.
#
#   provision → data plane fetches its SIGNED bundle → traffic → audit ships back →
#   candidate rules derived → approve → new policy version → promote through the modes
#
# Shows the two lifecycle guardrails refusing to be skipped, and finishes with the proxy
# enforcing a policy that was derived from observed traffic and approved by a human.
#
# Usage: scripts/demo-control.sh
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="$(mktemp -d)"
UPSTREAM_PORT=19999
DATA_PORT=18080
ADMIN_PORT=18090
CONTROL_PORT=18081

PROXY_BIN="$ROOT/target/debug/api-proxy"
CONTROL_BIN="$ROOT/target/debug/api-proxy-control"
for b in "$PROXY_BIN" "$CONTROL_BIN"; do
  [[ -x "$b" ]] || { echo "build first:  cargo build --workspace" >&2; exit 1; }
done

export UPSTREAM_TOKEN="upstream-secret-do-not-leak-me"
export FINGERPRINT_KEY="0123456789abcdef0123456789abcdef"
export CONTROL_ADMIN_TOKEN="admin-token-for-the-demo-0001"

cleanup() {
  for pid in "${PROXY_PID:-}" "${CONTROL_PID:-}" "${UPSTREAM_PID:-}"; do
    [[ -n "$pid" ]] && kill "$pid" 2>/dev/null || true
  done
  rm -rf "$WORK"
}
trap cleanup EXIT

hr()  { printf '\n\033[1m── %s\033[0m\n' "$1"; }
# Pull structured facts out of the console HTML. Parsing tags with regexes is fine here:
# we control the markup, and this is a demo script rather than a client.
extract() { python3 "$ROOT/scripts/extract.py" "$@"; }
say() { printf '  %s\n' "$1"; }
COOKIE="cp_admin=$CONTROL_ADMIN_TOKEN; cp_tenant=demo-tenant"
console() { curl -s -H "cookie: $COOKIE" "$@"; }

wait_for() {
  for _ in $(seq 1 80); do curl -sf "$1" >/dev/null 2>&1 && return 0; sleep 0.1; done
  echo "timed out waiting for $1" >&2; return 1
}

# ---------------------------------------------------------------- bootstrap
hr "PROVISION"

eval "$("$CONTROL_BIN" keygen | grep '^CONTROL_SIGNING_KEY=')"
export CONTROL_SIGNING_KEY
say "Generated a policy signing keypair. The control plane holds the private half;"
say "the data plane is configured with the public half and verifies every bundle."

PROV="$("$CONTROL_BIN" provision --db "$WORK/control.db" \
  --tenant demo-tenant --tenant-name "Demo Corp" \
  --proxy demo-proxy --upstream "http://127.0.0.1:$UPSTREAM_PORT")"

read -r PROXY_ID ENROL_TOKEN CLIENT_TOKEN PUBKEY <<<"$(python3 -c '
import json,sys
d=json.load(sys.stdin)
print(d["proxyId"], d["enrolToken"], d["clientToken"], d["policyPublicKeyHex"])' <<<"$PROV")"

say ""
say "proxy id      $PROXY_ID"
say "client token  ${CLIENT_TOKEN:0:12}…   (the workload presents this)"
say "enrol token   ${ENROL_TOKEN:0:12}…   (the data plane presents this)"

# ------------------------------------------------- import the upstream's spec
hr "IMPORT THE UPSTREAM'S OPENAPI SPECIFICATION"
"$CONTROL_BIN" import-openapi --db "$WORK/control.db" \
  --tenant demo-tenant --proxy demo-proxy \
  --file "$ROOT/scripts/example-openapi.yaml" --add-deny \
  > "$WORK/import.json" 2>"$WORK/import.err" \
  || { echo "import failed:"; cat "$WORK/import.err"; exit 1; }

python3 - "$WORK/import.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
print(f"  {d['title']} {d['specVersion']} - {d['format']} - {d['operations']} operations")
print(f"  read {d['read']} | write {d['write']} | destructive {d['destructive']}"
      f" | credential {d['credentialAdjacent']}")
print()
print(f"  {d['denyRulesAdded']} deny rule(s) added automatically for credential endpoints:")
for p in d["suggestedDenyPaths"]:
    print(f"    {p}")
for w in d["warnings"]:
    print(f"  caution: {w}")
PY
say ""
say "Nothing was allowed. A specification says what the API offers, not what this"
say "workload should be permitted to do, so only the deny rules are automatic."

# ---------------------------------------------------------------- start services
python3 "$ROOT/scripts/mock-upstream.py" "$UPSTREAM_PORT" & UPSTREAM_PID=$!

"$CONTROL_BIN" serve --db "$WORK/control.db" --listen "127.0.0.1:$CONTROL_PORT" \
  >"$WORK/control.log" 2>&1 & CONTROL_PID=$!
wait_for "http://127.0.0.1:$CONTROL_PORT/login"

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
    tokenSha256: "$(printf '%s' "$CLIENT_TOKEN" | sha256sum | cut -d' ' -f1)"
fingerprintKeyEnv: FINGERPRINT_KEY
policyPublicKeyHex: "$PUBKEY"
controlPlane:
  url: "http://127.0.0.1:$CONTROL_PORT"
  proxyId: "$PROXY_ID"
  enrolTokenEnv: ENROL_TOKEN
  auditFlushIntervalMs: 300
EOF

start_proxy() {
  ENROL_TOKEN="$ENROL_TOKEN" RUST_LOG=warn "$PROXY_BIN" --config "$WORK/config.yaml" \
    >"$WORK/proxy.log" 2>&1 & PROXY_PID=$!
  wait_for "http://127.0.0.1:$ADMIN_PORT/health" \
    || { cat "$WORK/proxy.log" >&2; exit 1; }
}
restart_proxy() { kill "$PROXY_PID" 2>/dev/null || true; wait "$PROXY_PID" 2>/dev/null || true; start_proxy; }

hr "DATA PLANE STARTUP"
start_proxy
say "The data plane fetched its policy over HTTP and verified the signature, expiry,"
say "and that the bundle is bound to this tenant and this proxy. Any of those failing"
say "means it refuses to start rather than serving an unverifiable policy."
console "http://127.0.0.1:$CONTROL_PORT/proxies/$PROXY_ID" | extract mode | sed 's/^/  /' 

# ---------------------------------------------------------------- traffic
hr "TRAFFIC (learn mode)"
call() { curl -s -o /dev/null -w '%{http_code}' \
  -H "x-proxy-token: $CLIENT_TOKEN" -H "x-proxy-session: $2" \
  "http://127.0.0.1:$DATA_PORT$1"; }

for i in 1 2 3 4 5 6; do
  S="run-$(( (i % 3) + 1 ))"
  call "/repos/acme-corp/service-a/issues/$i" "$S" >/dev/null
  call "/users/$((i * 1000))/profile" "$S" >/dev/null
done
SECRETS_CODE="$(call '/repos/acme-corp/service-a/actions/secrets/DEPLOY_KEY' run-1)"

say "12 ordinary requests, plus one at a credential endpoint."
say "Credential endpoint returned HTTP $SECRETS_CODE — deny rules are enforced even in learn mode."
sleep 1.5

hr "AUDIT SHIPPED TO THE CONTROL PLANE"
console "http://127.0.0.1:$CONTROL_PORT/proxies/$PROXY_ID/audit" | extract audit | head -7 | sed 's/^/  /'
say "…records are stored under this tenant only, keyed by decision id so redelivery"
say "cannot double-count for billing."

# ---------------------------------------------------------------- guardrail
hr "GUARDRAIL: learn → enforce is refused"
RESP="$(console -X POST -d "to=enforce" "http://127.0.0.1:$CONTROL_PORT/proxies/$PROXY_ID/mode")"
echo "$RESP" | extract error | fold -s -w 76 | sed 's/^/  /'

# ---------------------------------------------------------------- candidates
hr "CANDIDATE RULES"
CAND="$WORK/candidates.html"
console "http://127.0.0.1:$CONTROL_PORT/proxies/$PROXY_ID/candidates" > "$CAND"
extract candidates < "$CAND" | sed 's/^/  /'
say ""
say "Derived from requests the current policy does not permit. Deliberately denied"
say "paths are excluded — the secrets request above is not proposed as a rule."

hr "APPROVE ALL CANDIDATES"
FORM="$WORK/form.txt"
python3 - "$CAND" > "$FORM" <<'PY'
import re, sys, urllib.parse
html = open(sys.argv[1]).read()
methods   = dict(re.findall(r'name="m\.(\d+)" value="([^"]*)"', html))
templates = dict(re.findall(r'name="t\.(\d+)" value="([^"]*)"', html))
parts = []
for i in sorted(methods, key=int):
    parts += [f"sel.{i}=on", f"m.{i}=" + urllib.parse.quote(methods[i]),
              f"t.{i}=" + urllib.parse.quote(templates[i])]
print("&".join(parts))
PY
console -X POST --data "$(cat "$FORM")" \
  "http://127.0.0.1:$CONTROL_PORT/proxies/$PROXY_ID/candidates" >/dev/null
say "Approved without pinning any parameters, to show what happens next."

hr "THE CONSOLE FLAGS WHAT WAS JUST APPROVED"
console "http://127.0.0.1:$CONTROL_PORT/proxies/$PROXY_ID/policy" | extract lint | fold -s -w 76 | sed 's/^/  /' | head -8
say ""
say "Approving a candidate without constraining its leading parameters permits far more"
say "than was observed. The policy still applies — the console says so rather than"
say "letting it pass silently."

# ---------------------------------------------------------------- promotion
hr "PROMOTE: learn → dry-run"
console -X POST -d "to=dry-run" "http://127.0.0.1:$CONTROL_PORT/proxies/$PROXY_ID/mode" >/dev/null
restart_proxy
say "New signed bundle, version bumped, mode carried inside the policy document itself."

for i in 7 8; do call "/repos/acme-corp/service-a/issues/$i" run-4 >/dev/null; done
NEWPATH_CODE="$(call '/something/never/seen/before' run-4)"
sleep 1.5
say "A never-seen path returned HTTP $NEWPATH_CODE — dry-run records but does not block."

hr "PROMOTE: dry-run → enforce"
RESP="$(console -X POST -d "to=enforce" "http://127.0.0.1:$CONTROL_PORT/proxies/$PROXY_ID/mode")"
if echo "$RESP" | grep -q 'would have been denied'; then
  echo "$RESP" | extract error | fold -s -w 76 | sed 's/^/  /'
  say ""
  say "Refused. Confirming explicitly is what the console's red button does:"
  console -X POST -d "to=enforce&acknowledge=yes" \
    "http://127.0.0.1:$CONTROL_PORT/proxies/$PROXY_ID/mode" >/dev/null
else
  say "Nothing outstanding; promoted directly."
fi
restart_proxy

hr "ENFORCING"
OK_CODE="$(call '/repos/acme-corp/service-a/issues/1' run-5)"
NEW_CODE="$(call '/something/never/seen/before' run-5)"
SEC_CODE="$(call '/repos/acme-corp/service-a/actions/secrets/K' run-5)"
printf '  approved path            → HTTP %s\n' "$OK_CODE"
printf '  unapproved path          → HTTP %s\n' "$NEW_CODE"
printf '  credential endpoint      → HTTP %s\n' "$SEC_CODE"

sleep 1.5
hr "SPECIFICATION COVERAGE"
console "http://127.0.0.1:$CONTROL_PORT/proxies/$PROXY_ID/openapi" | extract spec | head -12 | sed 's/^/  /'
say ""
say "The Observed column cross-references the specification against real traffic using"
say "the data plane's own template matcher, so a reviewer can allow what is both"
say "declared and actually used rather than everything the API offers."

hr "POLICY HISTORY"
console "http://127.0.0.1:$CONTROL_PORT/proxies/$PROXY_ID/policy" | extract versions | head -8 | sed 's/^/  /' 
say ""
say "Every version is retained. Restoring an earlier one appends a new version rather"
say "than rewriting history."

printf '\n\033[1mDemo complete.\033[0m\n'
