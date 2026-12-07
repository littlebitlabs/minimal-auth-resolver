#!/bin/sh
# Runs the Keycloak end-to-end test and cleans up. Needs Docker.
# Exit code 0 = every check passed.
set -u
cd "$(dirname "$0")"
docker compose up --build --abort-on-container-exit --exit-code-from test
code=$?

# the resolver's log, checked from outside: audit lines, and no credential
logs=$(docker compose logs --no-log-prefix resolver 2>&1)
if ! printf '%s\n' "$logs" | grep -q 'listening'; then
  echo "FAIL  the resolver never started, so its log was not checked"; code=1
else
  if printf '%s\n' "$logs" | grep -q '"msg":"audit".*"rung":"jwt".*"reason":"ok"'; then
    echo "ok    audit lines are written"
  else
    echo "FAIL  no audit line for an accepted sign-in"; code=1
  fi
  if printf '%s\n' "$logs" | grep -Eq 'mk_[A-Za-z0-9]{20}|eyJ[A-Za-z0-9_-]{20}'; then
    echo "FAIL  a credential is in the resolver's log"; code=1
  else
    echo "ok    no credential in the resolver's log"
  fi
fi

docker compose down --volumes --remove-orphans >/dev/null 2>&1
exit $code
