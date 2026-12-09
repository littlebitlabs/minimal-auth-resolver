#!/bin/sh
# Proves the Kubernetes workload-identity guide (docs/workload/kubernetes.md)
# against a real cluster: a throwaway k3s in Docker mints projected
# service-account tokens, and a resolver built from this source judges them
# through the guide's own config snippet. Needs Docker, Go and python3.
# Exit code 0 = every check passed. Nothing is published to any network.
set -eu
cd "$(dirname "$0")"
WORK=$(mktemp -d)
K3S=resolver-e2e-k3s
LISTEN=127.0.0.1:18790
KEYS=127.0.0.1:18791
fails=0

cleanup() {
  docker rm -f -v "$K3S" >/dev/null 2>&1 || true
  for pid in "${RESOLVER_PID:-}" "${JWKS_PID:-}"; do
    [ -n "$pid" ] || continue
    kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
  done
  rm -rf "$WORK"
}
trap cleanup EXIT

echo "starting a throwaway k3s..."
docker rm -f -v "$K3S" >/dev/null 2>&1 || true
docker run -d --name "$K3S" --privileged rancher/k3s:v1.33.4-k3s1 server \
  --disable=traefik,servicelb,metrics-server >/dev/null
kc() { docker exec "$K3S" kubectl "$@"; }
i=0
until kc get serviceaccount default >/dev/null 2>&1; do
  i=$((i + 1))
  if [ "$i" -gt 90 ]; then echo "k3s did not come up"; exit 1; fi
  sleep 2
done

# The tokens, minted the way the guide shows.
kc create namespace ci >/dev/null
kc -n ci create serviceaccount deployer >/dev/null
TOKEN=$(kc -n ci create token deployer --audience=minimal-api --duration=10m)
WRONG_AUD=$(kc -n ci create token deployer --audience=somebody-else --duration=10m)
OTHER_SA=$(kc create token default --audience=minimal-api --duration=10m)

# The cluster's issuer, read from a token as the guide says.
ISS=$(printf '%s' "$TOKEN" | cut -d. -f2 | python3 -c '
import base64, json, sys
s = sys.stdin.read().strip()
print(json.loads(base64.urlsafe_b64decode(s + "=" * (-len(s) % 4)))["iss"])')
echo "cluster issuer: $ISS"

# The cluster's keys, served the way an out-of-cluster resolver is given them.
kc get --raw /openid/v1/jwks > "$WORK/jwks.json"
python3 -m http.server "${KEYS##*:}" -b 127.0.0.1 -d "$WORK" >/dev/null 2>&1 &
JWKS_PID=$!

# The guide's own snippet, with the cluster's real issuer and our key copy.
awk '/^```json$/ { f = 1; next } /^```$/ { f = 0 } f' ../../docs/workload/kubernetes.md > "$WORK/resolver.json"
python3 - "$WORK/resolver.json" "$ISS" "http://$KEYS/jwks.json" <<'PY'
import json, sys
path, iss, jwks = sys.argv[1:]
doc = json.load(open(path))
doc["oidc"][0]["issuer"] = iss
doc["oidc"][0]["jwks_url"] = jwks
json.dump(doc, open(path, "w"))
PY
cat > "$WORK/workspaces.json" <<'JSON'
{"slugs": {"acme": {"org_id": "ORG-ACME", "project_id": "P", "space_id": "S", "feature_id": "F"}}}
JSON

echo "building and starting the resolver..."
(cd ../.. && go build -o "$WORK/resolver" ./cmd/resolver)
RESOLVER_CONFIG="$WORK/resolver.json" WORKSPACES_FILE="$WORK/workspaces.json" \
  RESOLVER_LISTEN="$LISTEN" "$WORK/resolver" 2>"$WORK/resolver.log" &
RESOLVER_PID=$!
i=0
until curl -fsS -o /dev/null "http://$LISTEN/healthz" 2>/dev/null; do
  i=$((i + 1))
  if [ "$i" -gt 30 ]; then echo "resolver did not come up"; cat "$WORK/resolver.log"; exit 1; fi
  sleep 1
done

expect() { # <name> <bearer> <status> <text in headers or body>...
  name=$1 bearer=$2 want=$3
  shift 3
  got=$(curl -sS -o "$WORK/body" -D "$WORK/headers" -w '%{http_code}' -X POST \
    -H "X-Trial-Slug: acme" -H "Authorization: Bearer $bearer" "http://$LISTEN/auth/verify")
  ok=1
  [ "$got" = "$want" ] || ok=0
  for text in "$@"; do
    grep -qi -- "$text" "$WORK/headers" "$WORK/body" || ok=0
  done
  if [ "$ok" = 1 ]; then
    echo "ok    $name"
  else
    echo "FAIL  $name: status $got, want $want with: $*"
    cat "$WORK/headers" "$WORK/body"; echo
    fails=$((fails + 1))
  fi
}

expect "a real cluster token gets in as editor" "$TOKEN" 200 \
  "X-User-Roles: editor" "X-User-ID: system:serviceaccount:ci:deployer" "X-Org-ID: ORG-ACME"
expect "a token for another audience"           "$WRONG_AUD" 401 invalid_token
expect "another service account maps to nothing" "$OTHER_SA" 403 no_role_in_workspace
expect "a tampered token"                        "${TOKEN%?????}AAAAA" 401 invalid_token

if [ "$fails" -gt 0 ]; then echo "$fails check(s) failed"; exit 1; fi
echo "all checks passed"
