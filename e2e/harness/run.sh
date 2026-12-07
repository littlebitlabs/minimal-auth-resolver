#!/bin/sh
# Proves scripts/check-real-token.sh itself, so a pass against a real
# provider means something: mints a local token in a guide's documented
# claim shape, serves its JWKS on localhost, and expects the harness to
# pass — once for a workspaces-list guide (google) and once for a
# tenant-bound one (clerk). Needs Go and python3. Nothing leaves the machine.
# Exit code 0 = both harness runs passed all their checks.
set -eu
cd "$(dirname "$0")"
WORK=$(mktemp -d)
KEYS=127.0.0.1:18795
cleanup() {
  if [ -n "${JWKS_PID:-}" ]; then
    kill "$JWKS_PID" 2>/dev/null || true
    wait "$JWKS_PID" 2>/dev/null || true
  fi
  rm -rf "$WORK"
}
trap cleanup EXIT

exp=$(($(date +%s) + 600))

echo "=== google (scoped by a workspaces list) ==="
go run . "$WORK" >"$WORK/token" <<JSON
{"iss": "https://harness.selftest.invalid", "aud": "selftest-client", "exp": $exp,
 "sub": "109selftest", "email": "ops@selftest.example", "email_verified": true}
JSON
python3 -m http.server "${KEYS##*:}" -b 127.0.0.1 -d "$WORK" >/dev/null 2>&1 &
JWKS_PID=$!
CHECK_JWKS_URL="http://$KEYS/jwks.json" ../../scripts/check-real-token.sh google "$WORK/token"

echo "=== clerk (bound by a tenant claim) ==="
go run . "$WORK" >"$WORK/token" <<JSON
{"iss": "https://harness.selftest.invalid", "aud": "minimal-api", "exp": $exp,
 "sub": "user_selftest", "o": {"id": "org_selftest", "rol": "admin", "slg": "acme"}}
JSON
CHECK_JWKS_URL="http://$KEYS/jwks.json" ../../scripts/check-real-token.sh clerk "$WORK/token"

echo "harness self-test: ok"
