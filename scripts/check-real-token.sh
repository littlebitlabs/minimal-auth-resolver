#!/bin/sh
# Checks a guide's resolver.json snippet against a REAL token.
#
# Usage: scripts/check-real-token.sh <guide> <token-file>
#   <guide>       auth0, okta, entra-id, cognito, google, clerk, keycloak,
#                 github-actions, gitlab-ci or kubernetes — the file name in
#                 docs/providers/ or docs/workload/, without ".md".
#   <token-file>  a file holding the raw JWT; "-" reads it from stdin.
#
# What it does: reads the snippet OUT OF the guide (the same block
# internal/oidc/guides_test.go proves), rewrites only the tenant-specific
# values (issuer, audience, role_map key, tenant id) in a TEMP copy to match
# the real token's claims, runs a resolver built from this source against the
# issuer's real keys, and checks:
#   1. the real token is accepted with the guide's mapped role,
#   2. a workspace the token is not scoped to is refused,
#   3. a tampered copy of the token is refused.
# The claim LOCATIONS and the config SHAPE stay the guide's, verbatim — if
# the provider puts roles, tenant or audience somewhere else than the guide
# says, this fails. That is the point.
#
# The token stays on this machine: it lives in memory and in a mode-0700
# temp dir removed on exit, is never written into the repo, and is sent
# nowhere — the resolver only fetches the issuer's public JWKS.
#
# Env: CHECK_JWKS_URL overrides key discovery (the self-test,
#      e2e/harness/run.sh, points it at a locally served JWKS).
#      CHECK_LISTEN overrides the resolver's listen address (default
#      127.0.0.1:18794) so two checks can run at the same time.
# Needs Go and python3. Exit code 0 = every check passed.
set -eu
cd "$(dirname "$0")/.."

[ $# -eq 2 ] || { echo "usage: scripts/check-real-token.sh <guide> <token-file>" >&2; exit 2; }
guide=$1
for f in "docs/providers/$guide.md" "docs/workload/$guide.md"; do
  [ -f "$f" ] && GUIDE_FILE=$f
done
[ -n "${GUIDE_FILE:-}" ] || { echo "no guide named '$guide' in docs/providers or docs/workload" >&2; exit 2; }

WORK=$(mktemp -d)
LISTEN=${CHECK_LISTEN:-127.0.0.1:18794}
fails=0
cleanup() {
  if [ -n "${RESOLVER_PID:-}" ]; then
    kill "$RESOLVER_PID" 2>/dev/null || true
    wait "$RESOLVER_PID" 2>/dev/null || true
  fi
  rm -rf "$WORK"
}
trap cleanup EXIT

if [ "$2" = "-" ]; then TOKEN=$(cat); else TOKEN=$(cat "$2"); fi
TOKEN=$(printf '%s' "$TOKEN" | tr -d '[:space:]')

# The guide's own snippet (the block guides_test.go proves), rewritten for
# the real tenant. Everything structural is checked and reported by python;
# it leaves resolver.json, workspaces.json, auth-header and env in $WORK.
awk '/^```json$/ { f = 1; next } /^```$/ { f = 0 } f' "$GUIDE_FILE" > "$WORK/snippet.json"
printf '%s' "$TOKEN" > "$WORK/token"
python3 - "$WORK" "${CHECK_JWKS_URL:-}" <<'PY'
import base64, json, shlex, sys, time

work, jwks_url = sys.argv[1], sys.argv[2]
token = open(f"{work}/token").read().strip()

def part(i, what):
    try:
        p = token.split(".")[i]
        return json.loads(base64.urlsafe_b64decode(p + "=" * (-len(p) % 4)))
    except Exception as e:
        sys.exit(f"token-file does not hold a JWT ({what}: {e})")

def lookup(claims, name):  # mirrors internal/oidc lookup: exact name wins
    if name in claims:
        return claims[name]
    cur = claims
    for p in name.split("."):
        if not isinstance(cur, dict) or p not in cur:
            return None
        cur = cur[p]
    return cur

claims = part(1, "claims")
part(0, "header")
exp = claims.get("exp")
if isinstance(exp, (int, float)) and exp < time.time():
    sys.exit(f"token expired {int(time.time() - exp)}s ago — mint a fresh one")

doc = json.load(open(f"{work}/snippet.json"))
cfg = doc["oidc"][0]

iss = claims.get("iss")
if not isinstance(iss, str) or not iss:
    sys.exit("token carries no iss claim")

aud_claim = cfg.get("audience_claim", "aud")
aud = lookup(claims, aud_claim)
if isinstance(aud, list) and aud:
    aud = aud[0]
if not isinstance(aud, str) or not aud:
    sys.exit(f"token carries no {aud_claim} claim — the guide says what to request")

user = lookup(claims, cfg.get("user_claim", "sub"))
if not isinstance(user, str) or not user:
    sys.exit(f"token carries no {cfg.get('user_claim', 'sub')} claim (the guide's user_claim)")

roles_val = lookup(claims, cfg["roles_claim"])
if isinstance(roles_val, list) and roles_val:
    roles_val = roles_val[0]
if not isinstance(roles_val, str) or not roles_val:
    sys.exit(f"token carries no {cfg['roles_claim']} claim — "
             "see the guide's 'Watch out' for how to put it there")
want_role = next(iter(cfg["role_map"].values()))

# The rewrite: real issuer and audience, the token's own role value mapped
# to the guide's first Minimal role. Claim names and structure stay as is.
cfg["issuer"] = iss
cfg["audience"] = aud
cfg["role_map"] = {roles_val: want_role}
cfg["jwks_url"] = jwks_url  # empty = the issuer's own discovery document

ws = {"org_id": "ORG-ACME", "project_id": "P", "space_id": "S", "feature_id": "F"}
other = {"org_id": "ORG-STRANGER", "project_id": "P", "space_id": "S", "feature_id": "F"}
if cfg.get("tenant_claim"):
    tenant = lookup(claims, cfg["tenant_claim"])
    if not isinstance(tenant, str) or not tenant:
        sys.exit(f"token carries no {cfg['tenant_claim']} claim (the guide's tenant_claim)")
    ws["tenants"] = {cfg["name"]: tenant}
    other["tenants"] = {cfg["name"]: "tenant-of-someone-else"}
    wrong_reason = "no_role_in_workspace" if not cfg.get("workspaces") else "workspace_not_bound"
else:
    wrong_reason = "workspace_not_bound"  # "stranger" is not in the guide's list

json.dump(doc, open(f"{work}/resolver.json", "w"))
json.dump({"slugs": {"acme": ws, "stranger": other}}, open(f"{work}/workspaces.json", "w"))
open(f"{work}/auth-header", "w").write(f"Authorization: Bearer {token}")
open(f"{work}/env", "w").write(
    f"ISS={shlex.quote(iss)}\nEXPECT_USER={shlex.quote(user)}\n"
    f"EXPECT_ROLE={shlex.quote(want_role)}\nWRONG_REASON={wrong_reason}\n")
PY
. "$WORK/env"
echo "guide:  $GUIDE_FILE"
echo "issuer: $ISS"

echo "building and starting the resolver..."
go build -o "$WORK/resolver" ./cmd/resolver
RESOLVER_CONFIG="$WORK/resolver.json" WORKSPACES_FILE="$WORK/workspaces.json" \
  RESOLVER_LISTEN="$LISTEN" "$WORK/resolver" 2>"$WORK/resolver.log" &
RESOLVER_PID=$!
i=0
until curl -fsS -o /dev/null "http://$LISTEN/healthz" 2>/dev/null; do
  i=$((i + 1))
  if [ "$i" -gt 30 ]; then echo "resolver did not come up"; cat "$WORK/resolver.log"; exit 1; fi
  sleep 1
done

expect() { # <name> <slug> <header-file> <status> <text in headers or body>...
  name=$1 slug=$2 hdr=$3 want=$4
  shift 4
  got=$(curl -sS -o "$WORK/body" -D "$WORK/headers" -w '%{http_code}' -X POST \
    -H "X-Trial-Slug: $slug" -H @"$hdr" "http://$LISTEN/auth/verify")
  ok=1
  [ "$got" = "$want" ] || ok=0
  for text in "$@"; do
    grep -qiF -- "$text" "$WORK/headers" "$WORK/body" || ok=0
  done
  if [ "$ok" = 1 ]; then
    echo "ok    $name"
  else
    echo "FAIL  $name: status $got, want $want with: $*"
    cat "$WORK/headers" "$WORK/body"; echo
    echo "resolver log tail:"; tail -5 "$WORK/resolver.log"
    fails=$((fails + 1))
  fi
}

printf 'Authorization: Bearer %sAAAAA' "${TOKEN%?????}" > "$WORK/tampered-header"

expect "the real token gets in with the guide's mapped role" acme "$WORK/auth-header" 200 \
  "X-User-Roles: $EXPECT_ROLE" "X-User-ID: $EXPECT_USER" "X-Org-ID: ORG-ACME"
expect "a workspace the token is not scoped to" stranger "$WORK/auth-header" 403 "$WRONG_REASON"
expect "a tampered copy of the token" acme "$WORK/tampered-header" 401 invalid_token

if [ "$fails" -gt 0 ]; then echo "$fails check(s) failed"; exit 1; fi
echo "all checks passed: $GUIDE_FILE verified against a real token from $ISS"
