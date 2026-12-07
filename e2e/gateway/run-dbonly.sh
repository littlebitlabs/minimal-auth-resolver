#!/bin/sh
# The DB-first gateway end-to-end test: same gateway, same checks as
# run.sh, but NO workspaces.json is mounted — the resolver starts on
# Postgres alone (empty), and the workspaces are provisioned the way a
# DB-first operator does it: with `resolver workspace add`. Needs Docker.
# Exit code 0 = every check passed.
set -eu
cd "$(dirname "$0")"
export COMPOSE_FILE=docker-compose.yml:dbonly.yml
cleanup() { docker compose down --volumes --remove-orphans >/dev/null 2>&1; }
trap cleanup EXIT
cleanup # start clean, also after an interrupted run

# APISIX, the resolver (DB-only), the stub engine and Postgres
docker compose up --build --detach --wait gateway

resolver() { docker compose run --rm -T --no-deps resolver "$@"; }

# What workspaces.json used to declare, provisioned at runtime instead —
# no restart between add and serve.
resolver workspace add --slug acme --org-id ORG-ACME --project-id PROJ-ACME \
  --space-id SPACE-ACME --feature-id FEAT-ACME
resolver workspace add --slug other --org-id ORG-OTHER --project-id PROJ-OTHER \
  --space-id SPACE-OTHER --feature-id FEAT-OTHER
resolver workspace list

# Workspace tokens, minted the way an operator does: with the resolver's CLI.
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
