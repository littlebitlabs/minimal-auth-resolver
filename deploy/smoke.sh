#!/bin/sh
# Proves deploy/docker-compose.yml actually deploys: stands it up, provisions
# one workspace DB-first, sends one verify through the gateway and checks it
# is refused with its named reason (no identity provider needed — a named
# refusal proves client -> gateway -> resolver -> Postgres), then tears down.
# Free and local; needs Docker. Exit code 0 = passed.
set -eu
cd "$(dirname "$0")"

# Own project name: never the volumes or containers of a real deployment.
export COMPOSE_PROJECT_NAME=resolver-deploy-smoke
# Own secrets too: a real deployment's deploy/secrets is never read or written.
SECRETS_DIR=$(mktemp -d)
export SECRETS_DIR
cleanup() { docker compose down --volumes --remove-orphans >/dev/null 2>&1; }
trap 'cleanup; rm -rf "$SECRETS_DIR"' EXIT
./setup.sh "$SECRETS_DIR" >/dev/null
cleanup # start clean, also after an interrupted run

docker compose up --build --detach --wait gateway

docker compose run --rm -T --no-deps resolver workspace add --slug acme \
  --org-id 01ORG --project-id 01PROJ --space-id 01SPACE --feature-id 01FEAT

# A made-up workspace token, through the gateway, must come back refused
# with its named reason — and the refusal is the resolver's own answer.
answer=$(curl -sS -H "Host: acme.api.localhost" \
  -H "LB-Access-Token: mk_not_a_real_token" http://127.0.0.1:9080/)
echo "gateway answered: $answer"
echo "$answer" | grep -q '"token_never_issued"'

echo "smoke: ok"
