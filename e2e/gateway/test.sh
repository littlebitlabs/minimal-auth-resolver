#!/bin/sh
# Runs on the public network: the gateway is the only thing it can reach.
# Sends requests the way a client would and checks what the stub engine saw.
# The tokens and the two addresses come from run.sh.
set -u
: "${VIEWER_TOKEN:?start this test with run.sh}" "${REVOKED_TOKEN:?}" "${RESOLVER_IP:?}" "${ENGINE_IP:?}"
GATEWAY=http://gateway:9080
fails=0
let_in=0 # requests the checks expected to reach the engine

wait_for() { # <url>  -> returns once it answers, whatever the answer
  i=0
  until curl -sS -o /dev/null "$1" 2>/dev/null; do
    i=$((i + 1))
    if [ "$i" -gt 60 ]; then echo "timed out waiting for $1"; exit 1; fi
    sleep 1
  done
}

request() { # <workspace> [curl args...]  -> $status; the answer is in /tmp/body
  host=$1.api.localhost
  shift
  status=$(curl -sS -o /tmp/body -w '%{http_code}' -H "Host: $host" "$@" "$GATEWAY/echo")
}

forged() { # like request, plus the client's own copy of every header the engine trusts
  request "$@" -H "X-Org-ID: victim" -H "X-Project-ID: victim" -H "X-Space-ID: victim" \
    -H "X-Feature-ID: victim" -H "X-User-ID: victim" -H "X-User-Role: admin" -H "X-User-Roles: admin"
}

expect() { # <name> <status> <text>...  -> judges the last request; "!text" must be absent
  name=$1 want=$2
  shift 2
  ok=1
  [ "$status" = "$want" ] || ok=0
  [ "$want" = 200 ] && let_in=$((let_in + 1))
  for text in "$@"; do
    case $text in
      !*) if grep -qiF -- "${text#!}" /tmp/body; then ok=0; fi ;;
      *) grep -qiF -- "$text" /tmp/body || ok=0 ;;
    esac
  done
  if [ "$ok" = 1 ]; then
    echo "ok    $name"
  else
    echo "FAIL  $name: status $status, want $want with: $*"
    cat /tmp/body; echo
    fails=$((fails + 1))
  fi
}

unreachable() { # <name> <url>  -> passes only if the connection fails
  if curl -sS -o /dev/null --connect-timeout 2 "$2" 2>/dev/null; then
    echo "FAIL  $1: $2 answered"
    fails=$((fails + 1))
  else
    echo "ok    $1"
  fi
}

echo "waiting for the gateway..."
wait_for "$GATEWAY/"

# who gets in, and as what
request acme -H "LB-Access-Token: $VIEWER_TOKEN"
expect "viewer token gets in as viewer of its workspace" 200 "X-User-Roles: viewer" "X-Org-ID: ORG-ACME"
request acme -H "Authorization: Bearer $VIEWER_TOKEN" -d '{"n":1}'
expect "a request body still reaches the engine" 200 "engine: POST" "body-bytes: 7"
request acme -H "Authorization: Bearer $VIEWER_TOKEN"
expect "the credential is passed on to the engine as well" 200 "Authorization: Bearer $VIEWER_TOKEN"

# what a client cannot forge
forged acme
expect "forged identity headers, no credential" 401 no_credential
forged acme -H "LB-Access-Token: $VIEWER_TOKEN"
expect "forged identity headers, viewer token: the engine sees the resolver's seven" 200 \
  "X-Org-ID: ORG-ACME" "X-Project-ID: PROJ-ACME" "X-Space-ID: SPACE-ACME" "X-Feature-ID: FEAT-ACME" \
  "X-User-ID: token-cli" "X-User-Role: viewer" "X-User-Roles: viewer" "!admin" "!victim"
request acme -H "LB-Access-Token: $VIEWER_TOKEN" -H "X_User_Roles: admin" -H "X_Org_ID: victim"
expect "identity headers spelled with underscores are dropped" 200 "X-User-Roles: viewer" "!admin" "!victim"
request acme -H "LB-Access-Token: $VIEWER_TOKEN" -H "X-Trial-Slug: other"
expect "forged workspace header: the host name decides" 200 "X-Trial-Slug: acme" "X-Org-ID: ORG-ACME" "!other"
request acme -H "LB-Access-Token: $VIEWER_TOKEN" -H "X-Pitstop-Client-Addr: 10.9.8.7" -H "X-Forwarded-For: 10.9.8.7"
expect "forged client address never reaches the engine" 200 "X-Pitstop-Client-Addr: " "!10.9.8.7"

# who does not get in, and why
request other -H "LB-Access-Token: $VIEWER_TOKEN"
expect "token used on another workspace's host" 401 token_never_issued
request acme -G -d "lb-access-token=$VIEWER_TOKEN"
expect "credential in the query string" 401 deprecated_credential
request acme -H "LB-Access-Token: $VIEWER_TOKEN" -G -d "pwt=legacy-token"
expect "legacy query credential next to a valid token" 401 deprecated_credential
request acme -H "LB-Access-Token: $VIEWER_TOKEN" -G -d "access_token=other-token"
expect "second credential in the query string next to a valid token" 401 deprecated_credential
request acme -H "LB-Access-Token: $VIEWER_TOKEN" -H "X-Power-Token: legacy-token"
expect "legacy credential header next to a valid token" 401 deprecated_credential
request acme -H "LB-Access-Token: $VIEWER_TOKEN" -G -d "PWT=legacy-token"
expect "query credential in another case" 401 deprecated_credential
request acme -H "LB-Access-Token: $VIEWER_TOKEN" -G -d "%70wt=legacy-token"
expect "query credential with a %-encoded name" 401 deprecated_credential
many=$(i=0; while [ "$i" -lt 150 ]; do printf 'a%d=1&' "$i"; i=$((i + 1)); done)
request acme -H "LB-Access-Token: $VIEWER_TOKEN" -G -d "${many}pwt=legacy-token"
expect "query credential after 150 other arguments" 401 deprecated_credential
request acme -H "LB-Access-Token: $REVOKED_TOKEN"
expect "revoked token, and the reason reaches the client" 401 token_revoked "this token was revoked"

# a refusal stops at the gateway: the engine counts what it served
request acme -H "LB-Access-Token: $VIEWER_TOKEN"
expect "refused requests never reached the engine" 200 "served: $((let_in + 1)) requests"

# no way around the gateway
unreachable "resolver cannot be reached by name" http://resolver:8788/healthz
unreachable "resolver cannot be reached by address" "http://$RESOLVER_IP:8788/healthz"
unreachable "engine cannot be reached by name" http://engine:8080/healthz
unreachable "engine cannot be reached by address" "http://$ENGINE_IP:8080/healthz"

# junk flood, last: it spends this client's budget (RESOLVER_ADDR_RATE)
request acme -H "LB-Access-Token: mk_junk0"
expect "junk token is refused by name" 401 token_never_issued
n=0
while [ "$status" != 429 ] && [ "$n" -lt 40 ]; do
  n=$((n + 1))
  request acme -H "LB-Access-Token: mk_junk$n"
done
expect "junk flood runs out of budget" 429 rate_limited
for n in 1 2 3; do
  request acme -H "LB-Access-Token: mk_junk" -H "X-Pitstop-Client-Addr: 10.9.8.$n" -H "X-Forwarded-For: 10.9.8.$n"
  expect "a made-up client address does not buy a new budget ($n)" 429 rate_limited
done

if [ "$fails" -gt 0 ]; then echo "$fails check(s) failed"; exit 1; fi
echo "all checks passed"
