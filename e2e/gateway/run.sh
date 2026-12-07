#!/bin/sh
# Runs the gateway end-to-end test and cleans up. Needs Docker.
# Exit code 0 = every check passed.
set -eu
cd "$(dirname "$0")"
cleanup() { docker compose down --volumes --remove-orphans >/dev/null 2>&1; }
trap cleanup EXIT
cleanup # start clean, also after an interrupted run

# APISIX, the resolver, the stub engine and Postgres
docker compose up --build --detach --wait gateway

# Workspace tokens, minted the way an operator does: with the resolver's CLI.
resolver() { docker compose run --rm -T --no-deps resolver "$@"; }
VIEWER_TOKEN=$(resolver token mint --slug acme --roles viewer)
REVOKED_TOKEN=$(resolver token mint --slug acme --roles viewer)
# the list is in mint order, so the token to revoke is its last line
id=$(resolver token list --slug acme | awk 'END { print $1 }')
resolver token revoke --slug acme --id "$id"

# The test tries these directly, to prove it cannot get around the gateway.
address() { docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$(docker compose ps -q "$1")"; }
RESOLVER_IP=$(address resolver)
ENGINE_IP=$(address engine)

export VIEWER_TOKEN REVOKED_TOKEN RESOLVER_IP ENGINE_IP
docker compose run --rm test
