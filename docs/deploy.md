# Deploying the resolver

How to run this in production. A ready-to-copy compose is in
[deploy/](../deploy/); this page is the few rules that make any
deployment of it safe.

## Topology

The full picture with the identity provider and every supported gateway is
in [architecture.md](architecture.md); this is the deployment view.

```mermaid
flowchart LR
    C[Client] -->|TLS| G[API gateway]
    subgraph private network
        G -->|POST /auth/verify| R[resolver]
        G -->|request + identity headers| E[Minimal engine]
        R --> P[(Postgres)]
    end
```

- Clients reach the **gateway only**. The resolver, the engine and
  Postgres live on a private network and are never exposed — the engine
  trusts the identity headers, so whoever can reach it directly can be
  anyone.
- The gateway's duties (strip, set, refuse, overwrite) are in the
  README's [What the gateway must do](../README.md#what-the-gateway-must-do);
  a tested APISIX config is in [gateway/apisix](../gateway/apisix/README.md).

## Run it

With the compose in [deploy/](../deploy/) (edit list in its README):

```bash
cd deploy && ./setup.sh   # once: random Postgres password and matching URL
docker compose up --build -d
```

To run the published image instead of building it
([registry](https://artifacts.littlebitlabs.com/littlebitlabs/-/packages/container/minimal-auth-resolver),
pulls are anonymous), add the override; `RESOLVER_VERSION` pins a release:

```bash
cd deploy && RESOLVER_VERSION=0.4.8 docker compose \
  -f docker-compose.yml -f docker-compose.published.yml up -d
```

Or plain `docker run`, after `docker build -t minimal-auth-resolver .`
(or `docker pull artifacts.littlebitlabs.com/littlebitlabs/minimal-auth-resolver:0.4.8`):

```bash
docker run -d --name resolver --network my-private-net \
  -e DATABASE_URL_FILE=/run/secrets/database_url \
  -v /srv/resolver/database_url:/run/secrets/database_url:ro \
  minimal-auth-resolver
```

- Secrets go in files named by the `_FILE` variants (`DATABASE_URL_FILE`,
  `ZITADEL_ISSUER_FILE`, `ZITADEL_PROJECT_ID_FILE`), never on the command
  line or in the compose file itself.
- Provision workspaces as rows, no restart:
  `docker compose run --rm --no-deps resolver workspace add …`
  (all commands: the README's [Workspaces](../README.md#workspaces) section;
  provider-to-workspace scoping: [docs/tenancy.md](tenancy.md)).

## Using your own gateway

The compose ships APISIX only as the tested reference. The resolver is a
plain HTTP service on `:8788`, so any proxy that can ask an auth endpoint
before forwarding a request can sit in front of it (nginx `auth_request`,
Traefik `forwardAuth`, Envoy `ext_authz`, Caddy `forward_auth`, Kong).
Only the APISIX setup is tested here; the others you translate yourself
from [gateway/apisix/apisix.yaml](../gateway/apisix/apisix.yaml).

**The contract.** On every request, before the engine sees it, the gateway
calls `POST /auth/verify` on the resolver:

| | |
|---|---|
| Send | `X-Trial-Slug` (the workspace), the client's `Authorization` and/or `LB-Access-Token`, and `X-Pitstop-Client-Addr` (the real client address) |
| `200` | Let the request through, copying `X-Org-ID`, `X-Project-ID`, `X-Space-ID`, `X-Feature-ID`, `X-User-ID`, `X-User-Roles` onto it |
| Anything else | Do not call the engine. Return the resolver's status and JSON body (`error` is the named reason, `detail` the explanation) to the client. Statuses used: `400`, `401`, `403`, `429`, `501`, `503` |
| No answer | Refuse the request. A resolver that is down must never mean "let it through" |

**Checklist before you trust it.** The engine believes the identity
headers, so these are not optional:

- Delete the client's own `X-Org-ID`, `X-Project-ID`, `X-Space-ID`,
  `X-Feature-ID`, `X-User-ID`, `X-User-Role`, `X-User-Roles` from every
  request, before the call and again before the engine.
- Set `X-Trial-Slug` yourself, from the host name. Never take it from a
  client header.
- Overwrite the client-address header with the real connection address.
  The per-address rate limit trusts it.
- Refuse credentials in the URL (`?pwt=`, `?access_token=`,
  `?lb-access-token=`) and the old `X-Power-Token` header.
- Keep the resolver and the engine off the public network.

The full reasons are in the README's
[What the gateway must do](../README.md#what-the-gateway-must-do).
Without these duties anyone who can reach the engine can claim to be
anyone. If you skip the gateway entirely, nothing enforces the resolver's
answers.

## TLS and ports

| Port | Faces | Rule |
|---|---|---|
| gateway `9080` | the internet | The only published port. Terminate TLS here (APISIX `ssl`) or in a load balancer in front |
| resolver `8788` | gateway only | Private network only. Plain HTTP is fine there |
| resolver `8789`/`8790` (admin API, metrics) | your admin UI / Prometheus only | Off by default; if enabled, keep them private — metrics has no authentication |
| Postgres `5432` | resolver only | Private network only |

- The resolver trusts the client-address header only from
  `RESOLVER_TRUSTED_PROXIES` (default: loopback and private addresses).
  If anything besides your gateway can reach it from such an address,
  list the gateway's address instead.

## Postgres backup

Postgres holds the workspaces and the minted-token hashes — back it up like
any small Postgres: `docker compose exec postgres pg_dump -U postgres postgres > backup.sql`,
on a schedule, kept off the host.

## Upgrades

1. Get the new image: build it (`docker build …` or `docker compose build resolver`),
   or pull it (`RESOLVER_VERSION=X.Y.Z` with the published override, as above).
2. Restart the resolver (`docker compose up -d resolver`).

Schema migrations run automatically at start: the SQL files embedded in
[internal/pgstore](../internal/pgstore/) are applied in file-name order and
are idempotent — re-running them is a no-op, and an old binary is never
broken by a newer schema's extra tables. No migration step, no downtime
beyond the restart.

## Prove it works

[`deploy/smoke.sh`](../deploy/smoke.sh) stands the deploy compose up,
provisions a workspace DB-first, sends one verify through the gateway and
checks it is refused with its named reason, then tears down. It is free
and local (needs Docker only) and is separate from `scripts/check.sh`, so
the regular checks never need Docker. Run it after changing anything under
`deploy/` or `gateway/`.
