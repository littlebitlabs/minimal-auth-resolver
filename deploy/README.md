# deploy/ — the compose you copy

A minimal real deployment: gateway (APISIX) + resolver + Postgres.
The full guide is [docs/deploy.md](../docs/deploy.md).

```bash
./setup.sh
```

```bash
docker compose up --build -d
```

```bash
docker compose run --rm --no-deps resolver workspace add --slug acme \
  --org-id 01ORG --project-id 01PROJ --space-id 01SPACE --feature-id 01FEAT
```

## What to edit before real use

| Where | What |
|---|---|
| `secrets/` | Nothing: `./setup.sh` writes `pg_password` (random) and `database_url` (same password) once, and never overwrites. They are not committed, and the compose does not start without them |
| `../gateway/apisix/apisix.yaml` | The values marked `yours`: your API domain (`hosts`), your engine (`upstream.nodes`) |
| `docker-compose.yml` | Your engine service on the `private` network; TLS on or in front of the gateway |
| `resolver.json` (optional) | Your identity provider — see the README's OIDC section; mount it and set `RESOLVER_CONFIG` |

- The only published port is the gateway's (`9080`). The resolver, the engine
  and Postgres stay on the internal network — never expose them.
- Workspaces are rows in Postgres (`resolver workspace add|bind|list`), not a file.

## Smoke test

[`smoke.sh`](smoke.sh) stands this compose up, provisions one workspace,
proves a bad credential is refused through the gateway with its named
reason, and tears everything down. Free and local; needs Docker. It uses
its own compose project name and volumes, so it never touches a real
deployment's data.
