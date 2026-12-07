#!/bin/sh
# Runs inside the compose network. Gets real tokens from Keycloak and asks the
# resolver about each one, the way an API gateway would.
set -u
KC=http://keycloak:8080
RESOLVER=http://resolver:8788
ADMIN=http://resolver:8789/admin/workspaces
fails=0

wait_for() { # <url>
  i=0
  until curl -fsS -o /dev/null "$1" 2>/dev/null; do
    i=$((i + 1))
    if [ "$i" -gt 90 ]; then echo "timed out waiting for $1"; exit 1; fi
    sleep 2
  done
}

token() { # <realm> <client> <user>  -> a real access token (password login)
  curl -fsS "$KC/realms/$1/protocol/openid-connect/token" \
    -d grant_type=password -d client_id="$2" -d username="$3" -d password="$3-test-pw" |
    sed -n 's/.*"access_token":"\([^"]*\)".*/\1/p'
}

verify() { # <slug> <bearer or empty>  -> status code; headers and body in /tmp
  auth=""
  [ -n "$2" ] && auth="Bearer $2"
  # curl drops a header whose value is empty, so no token = no Authorization
  curl -sS -o /tmp/body -D /tmp/headers -w '%{http_code}' -X POST \
    -H "X-Trial-Slug: $1" -H "Authorization: $auth" "$RESOLVER/auth/verify"
}

call() { # <method> <url> <bearer> [json body]  -> $got; answer in /tmp/headers, /tmp/body
  set -- "$1" "$2" "$3" "${4-}"
  if [ -n "$4" ]; then
    got=$(curl -sS -o /tmp/body -D /tmp/headers -w '%{http_code}' -X "$1" \
      -H "Authorization: Bearer $3" -H 'Content-Type: application/json' -d "$4" "$2")
  else
    got=$(curl -sS -o /tmp/body -D /tmp/headers -w '%{http_code}' -X "$1" -H "Authorization: Bearer $3" "$2")
  fi
}

expect() { # <name> <slug> <bearer> <status> <text in headers or body>...
  name=$1 slug=$2 bearer=$3
  shift 3
  got=$(verify "$slug" "$bearer")
  judge "$name" "$@"
}

judge() { # <name> <status> <pattern in headers or body>...  -> judges the last request ($got); patterns are grep regexes
  name=$1 want=$2
  shift 2
  ok=1
  [ "$got" = "$want" ] || ok=0
  for text in "$@"; do
    grep -qi -- "$text" /tmp/headers /tmp/body || ok=0
  done
  if [ "$ok" = 1 ]; then
    echo "ok    $name"
  else
    echo "FAIL  $name: status $got, want $want with: $*"
    cat /tmp/headers /tmp/body; echo
    fails=$((fails + 1))
  fi
}

echo "waiting for Keycloak and the resolver..."
wait_for "$KC/realms/acme/.well-known/openid-configuration"
wait_for "$KC/realms/stranger/.well-known/openid-configuration"
wait_for "$RESOLVER/healthz"

alice=$(token acme minimal-cli alice)
bob=$(token acme minimal-cli bob)
carol=$(token acme minimal-cli carol)
wrong_aud=$(token acme other-app alice)
mallory=$(token stranger minimal-cli mallory)
for t in "$alice" "$bob" "$carol" "$wrong_aud" "$mallory"; do
  if [ -z "$t" ]; then echo "FAIL  could not get a token from Keycloak"; exit 1; fi
done

# who gets in, and as what
expect "editor gets in as editor"        acme "$alice" 200 "X-User-Roles: editor" "X-Org-ID: ORG-ACME" "X-User-ID: ."
expect "viewer gets in as viewer"        acme "$bob"   200 "X-User-Roles: viewer"
# who does not
expect "user with no mapped role"        acme "$carol" 403 no_role_in_workspace
expect "workspace the provider does not serve" other "$alice" 403 workspace_not_bound
expect "token meant for another app"     acme "$wrong_aud" 401 invalid_token
expect "token from an untrusted realm"   acme "$mallory" 401 unknown_issuer
expect "tampered token"                  acme "${alice%?????}AAAAA" 401 invalid_token
expect "another user's signature on alice's claims" acme "${alice%.*}.${bob##*.}" 401 invalid_token
expect "no credential"                   acme "" 401 no_credential
expect "unknown workspace"               nope "$alice" 401 unknown_workspace

# workspace tokens over the admin API: only a signed-in owner manages them
olga=$(token acme minimal-cli olga)
if [ -z "$olga" ]; then echo "FAIL  could not get olga's token from Keycloak"; exit 1; fi
call POST "$ADMIN/acme/tokens" "$olga" '{"roles":["viewer"],"expires":"1d"}'
judge "owner mints a viewer token"          201 '"token":"mk_' '"roles":\["viewer"\]' "Cache-Control: no-store"
minted=$(sed -n 's/.*"token":"\([^"]*\)".*/\1/p' /tmp/body)
id=$(sed -n 's/.*"id":\([0-9]*\).*/\1/p' /tmp/body)
expect "the minted token gets in as viewer" acme "$minted" 200 "X-User-Roles: viewer"
call GET "$ADMIN/acme/tokens" "$olga"
judge "the list shows it, without the secret" 200 '"state":"live"'
if [ -n "$minted" ] && grep -qF "$minted" /tmp/body; then echo "FAIL  the list shows the token itself"; fails=$((fails + 1)); fi
call POST "$ADMIN/acme/tokens" "$alice" '{"roles":["viewer"]}'
judge "an editor cannot mint"               403 not_token_admin
call POST "$ADMIN/acme/tokens" "$minted" '{"roles":["viewer"]}'
judge "a token cannot mint a token"         403 tokens_cannot_manage_tokens
call POST "$ADMIN/acme/tokens" "$olga" '{"roles":["owner"]}'
judge "the owner role cannot be minted"     403 role_not_mintable
call POST "$ADMIN/other/tokens" "$olga" '{"roles":["viewer"]}'
judge "not in a workspace the provider does not serve" 403 workspace_not_bound
call DELETE "$ADMIN/acme/tokens/$id" "$olga"
judge "owner revokes it"                    204
expect "the revoked token is refused"       acme "$minted" 401 token_revoked

# what an operator sees
got=$(curl -sS -o /tmp/body -D /tmp/headers -w '%{http_code}' http://resolver:8790/metrics)
judge "metrics count accepted sign-ins"     200 'resolver_verifies_total{rung="jwt",reason="ok"} [1-9]'
judge "metrics count the revoked token"     200 'resolver_verifies_total{rung="token",reason="token_revoked"} 1'
judge "metrics report latency"              200 'resolver_verify_duration_seconds_count{rung="jwt"} [1-9]'
got=$(curl -sS -o /tmp/body -D /tmp/headers -w '%{http_code}' "$RESOLVER/metrics")
judge "the verify port serves no metrics"   404

if [ "$fails" -gt 0 ]; then echo "$fails check(s) failed"; exit 1; fi
echo "all checks passed"
