# minimal-auth-resolver

The auth door for Minimal. One small Go binary that answers one question
for your API gateway, on every request: **who is calling?**

The problem it solves: the Minimal engine trusts identity headers
(`X-User-ID`, `X-User-Roles`, …) and contains no auth code — on purpose.
Auth is gnarly (JWT signatures, key rotation, multi-tenancy, revocation,
rate limits) and mistakes are catastrophic, so all of it lives in one
small, testable place instead of being smeared across the app. The
gateway asks the resolver (`POST /auth/verify`); the resolver answers
`200` plus identity headers, or a refusal with a named reason
(`token_expired`, `unknown_workspace`, …). The engine never sees a
credential.

```mermaid
flowchart LR
    C[Client] -->|credential| G[API gateway]
    G -->|POST /auth/verify| R[resolver]
    R -->|200 + identity headers| G
    G -->|request + identity headers| E[Minimal engine]
```

**Who this is for.** You run (or are about to run) Minimal and need
sign-in in front of it:

- Your users sign in with the identity provider you already have — any
  OpenID Connect provider. Configuration, not code; each supported
  provider has its own step-by-step guide
  ([below](#supported-identity-providers)).
- Your CI jobs and in-cluster services sign in with the platform's own
  OIDC token, no stored secret — [docs/workload](docs/workload/) walks
  GitHub Actions, GitLab CI and Kubernetes.
- Your scripts and agents hold a static workspace token (`mk_…`),
  minted and revoked with a CLI.
- Your home-grown auth (legacy sessions, your own API keys) keeps
  working: a webhook asks your endpoint, your endpoint decides.

**What it is not.** Not an identity provider (bring your own). Not a
gateway (bring your own — a tested APISIX config ships in
[gateway/apisix](gateway/apisix/README.md)). It does exactly one thing:
judge a credential, fail closed, write identity headers.

**What you get for free:** every check fails closed (no roles, unknown
workspace, any doubt = refused, with a named reason); boring ops (one
static binary, one Postgres, migrations run themselves, one audit line
per request, Prometheus metrics); and nothing here is claimed without a
test — the e2e suites run the real thing (real Keycloak, real APISIX,
real Kubernetes).

Deploy in ten minutes: [deploy/](deploy/). Everything else below is
reference.

## Supported identity providers

Each guide walks the provider's console and ends in a proven
`resolver.json` snippet:

| Provider | Guide |
|---|---|
| Keycloak | [docs/providers/keycloak.md](docs/providers/keycloak.md) |
| Auth0 | [docs/providers/auth0.md](docs/providers/auth0.md) |
| Okta | [docs/providers/okta.md](docs/providers/okta.md) |
| Amazon Cognito | [docs/providers/cognito.md](docs/providers/cognito.md) |
| Google | [docs/providers/google.md](docs/providers/google.md) |
| Clerk | [docs/providers/clerk.md](docs/providers/clerk.md) |
| Zitadel | built in — two env vars, see [Configuration](#configuration) |
| Microsoft Entra ID | [docs/providers/entra-id.md](docs/providers/entra-id.md) |
| Any other OIDC provider | same configuration shape: [docs/providers](docs/providers/README.md) |

Workload identity — CI jobs and in-cluster services sign in with the
platform's own token, no stored secret:
[GitHub Actions](docs/workload/github-actions.md) ·
[GitLab CI](docs/workload/gitlab-ci.md) ·
[Kubernetes](docs/workload/kubernetes.md)

## Contents

- [Supported identity providers](#supported-identity-providers)
- [Credentials it accepts today](#credentials-it-accepts-today)
- [Quick start](#quick-start)
- [Deploy](#deploy)
- [Bring your own identity provider (OIDC)](#bring-your-own-identity-provider-oidc)
- [Tokens that are not JWTs (introspection)](#tokens-that-are-not-jwts-introspection)
- [Your own endpoint (webhook)](#your-own-endpoint-webhook)
- [Choosing how callers sign in](#choosing-how-callers-sign-in)
- [Which verifier gets a credential](#which-verifier-gets-a-credential)
- [Configuration](#configuration)
- [Workspaces](#workspaces)
- [Workspace tokens](#workspace-tokens)
- [Metrics and audit log](#metrics-and-audit-log)
- [What the gateway must do](#what-the-gateway-must-do)
- [Identity headers written on success](#identity-headers-written-on-success)
- [Adding a new credential type (code)](#adding-a-new-credential-type-code)
- [End-to-end test](#end-to-end-test)
- [Contributing and security](#contributing-and-security)

Guides, by task:

| You want to | Read |
|---|---|
| See how gateway, identity provider, resolver and Minimal fit together | [docs/architecture.md](docs/architecture.md) |
| Deploy it (topology, TLS, backup, upgrades) | [docs/deploy.md](docs/deploy.md) and [deploy/](deploy/) |
| Connect your identity provider, step by step | [docs/providers](docs/providers/) |
| Scope which provider's tokens enter which workspace | [docs/tenancy.md](docs/tenancy.md) |
| Let CI jobs and cluster workloads sign in without secrets | [docs/workload](docs/workload/) |
| Put a gateway in front (tested APISIX config) | [gateway/apisix](gateway/apisix/README.md) |

## Credentials it accepts today

| Credential | How to send it | Verified by |
|---|---|---|
| Workspace token (`mk_…`) | `LB-Access-Token: mk_…` or `Authorization: Bearer mk_…` | sha256 lookup in Postgres |
| Access token (JWT) from any OpenID Connect provider | `Authorization: Bearer ey…` | signature (RS256, ES256 or EdDSA), issuer, expiry, audience, tenant, mapped roles |
| Zitadel access token (JWT) | `Authorization: Bearer ey…` | signature (RS256), issuer, expiry, audience, roles granted in the workspace's org |
| Opaque access token (not a JWT) | `Authorization: Bearer …` | asking the provider (token introspection) |
| Anything your own system issues | `Authorization: Bearer …` | asking your own endpoint (webhook) |

- Credentials are **header only**. Query-string credentials are refused.
- Every check **fails closed**: no roles, unknown workspace, or any doubt = refused.
- Several identity providers can be trusted at once: each token goes to the verifier configured for its issuer.

## Quick start

```bash
go build -o resolver ./cmd/resolver
```

```bash
go test ./...
```

Describe your workspaces in a JSON file:

```json
{
  "slugs": {
    "acme": {
      "org_id": "01ORG",
      "project_id": "01PROJ",
      "space_id": "01SPACE",
      "feature_id": "01FEAT",
      "zitadel_org_id": "Z-ORG-1"
    }
  }
}
```

- `zitadel_org_id` is needed only for Zitadel sign-in. A workspace that uses only workspace tokens can leave it out; the Zitadel path then refuses it (`workspace_not_bound`).

Run it with your own identity provider (`resolver.json` is described below):

```bash
RESOLVER_CONFIG=./resolver.json WORKSPACES_FILE=./workspaces.json ./resolver
```

Or with Zitadel:

```bash
ZITADEL_ISSUER=https://auth.example.com ZITADEL_PROJECT_ID=123456 WORKSPACES_FILE=./workspaces.json ./resolver
```

- The resolver refuses to start unless at least one credential type is configured: an OIDC provider, a webhook, Zitadel, or `DATABASE_URL` for workspace tokens.

Or DB-first, with no workspace file at all — Postgres carries the workspaces:

```bash
DATABASE_URL=postgres://… RESOLVER_CONFIG=./resolver.json ./resolver
```

```bash
./resolver workspace add --slug acme --org-id 01ORG --project-id 01PROJ --space-id 01SPACE --feature-id 01FEAT
```

- With `DATABASE_URL` set and `WORKSPACES_FILE` unset (or set to `none`), the resolver runs on Postgres alone: a workspace is a row, created with [`resolver workspace`](#workspaces) — no file, no restart. A named `WORKSPACES_FILE` next to `DATABASE_URL` still works: it seeds Postgres at start and answers while Postgres is down.

Or with Docker:

```bash
docker build -t minimal-auth-resolver .
```

Or pull the published image (anonymous):
`docker pull artifacts.littlebitlabs.com/littlebitlabs/minimal-auth-resolver`.

## Deploy

<img alt="The production stack: callers, gateway, identity provider, auth resolver, Minimal Core, Postgres" src="docs/img/production-stack-light.svg">

A ready-to-copy compose — gateway + resolver + Postgres, DB-first,
secrets in files, nothing but the gateway exposed — is in
[deploy/](deploy/), and the operations guide (topology, TLS and ports,
backup, upgrades) is [docs/deploy.md](docs/deploy.md).
[`deploy/smoke.sh`](deploy/smoke.sh) proves the compose end to end,
locally, with Docker alone.

## Bring your own identity provider (OIDC)

Any OpenID Connect provider that issues signed JWTs is meant to work from configuration alone: Keycloak, Auth0, Okta, Entra ID, Cognito, Google, Clerk and others.

- Status: proven end to end against a real Keycloak (see [End-to-end test](#end-to-end-test)). Per-provider guides with ready config snippets are in [docs/providers](docs/providers/); every snippet is proven against a locally signed token in that provider's claim shape, and real-token checks are tracked in issue #12.

`resolver.json`:

```json
{
  "oidc": [
    {
      "name": "keycloak",
      "issuer": "https://sso.example.com/realms/acme",
      "audience": "minimal-api",
      "roles_claim": "realm_access.roles",
      "role_map": { "minimal-editors": "editor", "minimal-viewers": "viewer" },
      "workspaces": ["acme"]
    }
  ]
}
```

| Field | Required | Meaning |
|---|---|---|
| `name` | yes | Your label for the provider (lowercase). Also the key in a workspace's `tenants` |
| `issuer` | yes | Must equal the token's `iss` exactly |
| `audience` | yes | Who the token must be meant for: your API's identifier at the provider |
| `roles_claim` | yes | Where the provider's roles or groups are: a claim name, or a dotted path |
| `role_map` | yes | Provider role or group -> Minimal role. Only mapped roles count |
| `workspaces` | one of these two | Workspace slugs this provider serves. `["*"]` = every workspace |
| `tenant_claim` | one of these two | Claim holding the token's tenant (org) id; it must equal the workspace's `tenants.<name>` |
| `jwks_url` | no | Signing keys. Default: found through OIDC discovery at the issuer |
| `algorithms` | no | Default `["RS256"]`. Also `ES256`, `EdDSA` |
| `user_claim` | no | Claim stamped into `X-User-ID`. Default `sub` |
| `audience_claim` | no | Default `aud`. Some providers use another claim (Cognito access tokens: `client_id`) |

Which workspaces a provider's tokens may enter is never implied. You must say it — every combination (single tenant, shared multi-tenant provider, several providers per workspace, both checks at once) is walked in [docs/tenancy.md](docs/tenancy.md):

- **By list** (`workspaces`): one company, one provider, named workspaces.
- **By tenant** (`tenant_claim`): many customers on one provider. Bind each workspace to its tenant — DB-first with `resolver workspace bind --slug acme --provider entra --tenant <acme's tenant id>`, or in the workspace file:

```json
{ "slugs": { "acme": { "org_id": "…", "project_id": "…", "space_id": "…", "feature_id": "…",
                       "tenants": { "entra": "<acme's tenant id>" } } } }
```

What gets refused, and how it reads:

| Reason | Status | When |
|---|---|---|
| `unknown_issuer` | 401 | No provider is configured for the token's `iss`, and no fallback is. With a fallback, [it judges the token instead](#which-verifier-gets-a-credential) |
| `invalid_token` | 401 | Bad signature, wrong audience, expired, no usable user id, or your fallback refused it |
| `workspace_not_bound` | 403 | The provider does not serve this workspace, or the workspace has no tenant binding |
| `no_role_in_workspace` | 403 | Genuine token, but no mapped role, or another tenant's token |
| `verifier_unavailable` | 503 | The provider or your endpoint did not answer (introspection, webhook), or the provider's signing keys could not be fetched and none were cached |

- User ids from different providers share one space in the engine. If you trust two providers, make sure their `user_claim` values cannot collide.
- A claim whose name contains dots (URL-shaped claims, as Auth0 uses) is matched by its exact name first.

## Tokens that are not JWTs (introspection)

Some providers issue access tokens that are just random strings. The resolver can ask the provider about each one (RFC 7662). Add these to the provider in `resolver.json`:

```json
"introspection_url": "https://sso.example.com/oauth2/introspect",
"client_id": "minimal-resolver",
"client_secret_file": "/run/secrets/idp_client_secret",
"cache_seconds": 30
```

- The answer is judged by the same rules as a signed token: `audience`, `role_map`, `workspaces` / `tenant_claim`.
- Only `"active": true` is a yes. A provider that does not answer refuses the request (`503 verifier_unavailable`).
- `cache_seconds` (default 0, at most 300): a token revoked at the provider keeps working here until its entry ends. Never past the token's own expiry.
- Status: tested with a stand-in endpoint, not yet against a real provider.

## Your own endpoint (webhook)

For auth that is not OIDC at all: home-grown tokens, legacy API keys, sessions. Your endpoint decides; the resolver asks.

```json
{
  "webhook": {
    "url": "https://auth.internal.example.com/minimal/verify",
    "secret_file": "/run/secrets/resolver_webhook_secret",
    "timeout_ms": 2000,
    "cache_seconds": 0
  }
}
```

The resolver sends:

```http
POST /minimal/verify
Authorization: Bearer <the secret in secret_file>
Content-Type: application/json

{"version": 1, "workspace": "acme", "credential": "<what the caller sent>"}
```

Your endpoint answers:

| Answer | Meaning |
|---|---|
| `200` `{"user_id": "u-1", "roles": ["editor"]}` | The caller is this user, with these Minimal roles |
| `200` `{"user_id": "u-1", "roles": []}` | Known user, no role in this workspace (`403 no_role_in_workspace`) |
| `401` or `403` | Not a valid credential (`401 invalid_token`) |
| anything else, or no answer in time | The request is refused (`503 verifier_unavailable`) |

- Your endpoint must check the secret: without it, anyone who can reach the endpoint can test credentials against it.
- The caller sends the credential as `Authorization: Bearer <credential>`.
- Your endpoint is asked about every bearer token no other verifier claims: opaque keys, and also JWTs from issuers you have not configured. Refuse (`401`) what it does not recognise; a well-formed token proves nothing.
- Redirects are never followed. Use https unless the endpoint is on a private network.
- `cache_seconds` (default 0, at most 300) keeps a positive answer; a credential you revoke keeps working here until its entry ends.

## Choosing how callers sign in

| Your situation | Use | Guide |
|---|---|---|
| Your identity provider issues signed JWTs (Keycloak, Auth0, Okta, Entra ID, Google, Clerk, …) | an `oidc` entry in `resolver.json` | [docs/providers](docs/providers/) |
| The provider's access tokens are opaque strings, not `ey…` | the same entry plus `introspection_url` | [Introspection](#tokens-that-are-not-jwts-introspection) |
| The caller is a CI job or an in-cluster service (GitHub Actions, GitLab CI, Kubernetes) | the platform's own OIDC token — no stored secret | [docs/workload](docs/workload/) |
| The caller is a script or agent that can only hold a static secret | a minted workspace token (`mk_…`) | [Workspace tokens](#workspace-tokens) |
| Your auth is home-grown: legacy sessions, your own API keys | your own endpoint decides | [Webhook](#your-own-endpoint-webhook) |

Take the first row that fits each kind of caller; they combine freely, except that the webhook and an introspection provider cannot both be the fallback. Whatever the sign-in, the workspace itself is provisioned with [`resolver workspace`](#workspaces) (DB-first) or the workspace file, and [docs/tenancy.md](docs/tenancy.md) walks every provider-to-workspace scoping combination in detail.

## Which verifier gets a credential

| The caller sends | Goes to |
|---|---|
| `LB-Access-Token`, or `Bearer mk_…` | Workspace tokens |
| `Bearer <JWT>` from a configured issuer | That provider (signature check) |
| Any other `Bearer` token, including a JWT from an issuer you have not configured | The fallback: the webhook, or the one provider with `introspection_url` |
| Nothing | `401 no_credential` |

- Only one fallback can be configured. A webhook and an introspection provider together refuse to start: such a token carries nothing that says where it came from.
- Without a fallback, a JWT from an unconfigured issuer is refused `unknown_issuer`, and any other bearer token `no_credential`. With one, the fallback receives the credential and its verdict is the answer: a stranger's JWT it rejects reads `invalid_token`, and the audit line says `rung: fallback`.

## Configuration

| Variable | Required | Meaning |
|---|---|---|
| `RESOLVER_CONFIG` | no | JSON file with OIDC providers and the webhook (above). A misspelled field stops the start |
| `ZITADEL_ISSUER` | no | Zitadel's public issuer URL; must equal the token's `iss` |
| `ZITADEL_PROJECT_ID` | with Zitadel | Pins the token audience and the roles claim |
| `WORKSPACES_FILE` | without `DATABASE_URL` | Workspace file (default `/etc/resolver/workspaces.json`). With `DATABASE_URL` it is optional: unset or `none` = Postgres alone; a named file seeds Postgres at start and answers while Postgres is down. A file that is named but missing or empty stops the start |
| `DATABASE_URL` | no | The resolver's own Postgres: the primary store for workspaces, and the minted-token registry. Without it: file only, JWT only |
| `JWKS_URL` | no | Zitadel's signing keys. Default `<issuer>/oauth/v2/keys` |
| `RESOLVER_LISTEN` | no | Default `:8788` |
| `RESOLVER_METRICS_LISTEN` | no | Serve [metrics](#metrics-and-audit-log) here, for example `:8790`. Off by default |
| `RESOLVER_TOKEN_RATE` | no | Verified token calls per workspace per minute (default 600, 0 = unlimited) |
| `RESOLVER_ADDR_RATE` | no | All verifies per client address per minute (default 600, 0 = unlimited) |
| `RESOLVER_CLIENT_ADDR_HEADER` | no | Header your gateway stamps with the client's address. Default `X-Pitstop-Client-Addr` |
| `RESOLVER_TRUSTED_PROXIES` | no | Peers allowed to name the client address in a header: comma-separated IPs or CIDRs, or `none`. Default: loopback and private addresses |

- `ZITADEL_ISSUER`, `ZITADEL_PROJECT_ID` and `DATABASE_URL` also accept a `_FILE` variant that names a file holding the value.

## Workspaces

With `DATABASE_URL`, workspaces are rows in the resolver's own Postgres, managed with the resolver's CLI — no hand-written SQL, no restart:

```bash
resolver workspace add --slug acme --org-id 01ORG --project-id 01PROJ --space-id 01SPACE --feature-id 01FEAT
```

```bash
resolver workspace bind --slug acme --provider entra --tenant <acme's tenant id>
```

```bash
resolver workspace suspend --slug acme
```

```bash
resolver workspace list
```

- `add` upserts the identity coordinates (`--zitadel-org-id` pins Zitadel sign-in). It never touches `status`, but it does set the bindings to exactly what the flags say — `bind` again after re-adding a bound workspace.
- `bind` is the CLI spelling of the [`tenants` binding](#bring-your-own-identity-provider-oidc): which tenant a provider's tokens must carry for this workspace. All the scoping combinations are in [docs/tenancy.md](docs/tenancy.md).
- `suspend` makes every verify refuse `workspace_suspended` until `resume`. A suspension is never lifted by a seed, an import, a re-add or a restart.
- In a compose install, prefix with `docker compose run --rm --no-deps resolver`.

### Migrating from workspaces.json

1. Point `DATABASE_URL` at the resolver's Postgres and either start once with `WORKSPACES_FILE` still set (the file seeds Postgres) or run `resolver workspace import ./workspaces.json` once.
2. Drop `WORKSPACES_FILE` (or set it to `none`) and restart: the resolver now runs DB-only, and the file never has to be mounted again.
3. Or keep the file mounted as an outage fallback: with both set, Postgres stays primary and the file answers only while Postgres is down — it can neither resurrect a suspended workspace nor serve a slug Postgres refused.

Without the file fallback, a Postgres outage refuses `503 verifier_unavailable` — fail closed, and the status says whose fault it is.

## Workspace tokens

Static tokens for callers that can only send a fixed header (agent frameworks, scripts, CI). The workspace must exist first ([`resolver workspace add`](#workspaces), a seed or an import):

```bash
resolver token mint --slug acme --roles editor --expires 90d
```

```bash
resolver token list --slug acme
```

```bash
resolver token revoke --slug acme --id 1
```

- The raw token is printed **once**. Only its sha256 hash is stored.
- Tokens expire after 90 days unless you say `--expires never`.
- A token carries exactly the roles given at mint. It is never an owner by default.

### Over HTTP (admin API)

For a screen such as "API keys". Off unless you switch it on:

| Variable | Meaning |
|---|---|
| `RESOLVER_ADMIN_LISTEN` | Where the API listens, for example `:8789`. Its own listener: expose it only where your admin UI needs it |
| `RESOLVER_ADMIN_ROLE` | Required. The role a user needs in a workspace to manage its tokens, for example `owner` |
| `RESOLVER_ADMIN_TOKEN_ROLES` | Required. The only roles a token minted here may carry, for example `viewer,editor` |
| `RESOLVER_ADMIN_RATE` | Calls per client address per minute (default 60, 0 = unlimited) |

- Needs `DATABASE_URL` and at least one identity provider. A missing setting stops the start.
- The caller is a **signed-in user**: `Authorization: Bearer <access token from your identity provider>`, holding `RESOLVER_ADMIN_ROLE` in that workspace.
- **A workspace token can never manage tokens**, not even next to a valid user token (`403 tokens_cannot_manage_tokens`).

Mint (the token is in the answer once; only its hash is stored):

```http
POST /admin/workspaces/acme/tokens
Authorization: Bearer <owner's access token>
Content-Type: application/json

{"roles": ["viewer"], "expires": "90d"}
```

```json
{"id": 3, "token": "mk_…", "roles": ["viewer"], "minted_by": "<owner's user id>", "expires_at": "…"}
```

- `expires`: `<n>d` or `<n>h`, default `90d`, at most `365d`. Tokens minted over HTTP always expire.
- The token acts as the user who minted it, with exactly the roles given.

List (metadata only: never a token, never a hash) and revoke:

```http
GET /admin/workspaces/acme/tokens
DELETE /admin/workspaces/acme/tokens/3
```

| Refusal | Status | When |
|---|---|---|
| `no_credential` / `invalid_token` | 401 | No user token, or it did not verify |
| `tokens_cannot_manage_tokens` | 403 | A workspace token was sent |
| `not_token_admin` | 403 | The user lacks `RESOLVER_ADMIN_ROLE` in this workspace |
| `role_not_mintable` | 403 | A role outside `RESOLVER_ADMIN_TOKEN_ROLES` was asked for |
| `bad_roles` / `bad_expiry` / `bad_request` / `bad_id` | 400 | The request does not fit |
| `no_such_token` | 404 | No live token with that id in this workspace |
| `rate_limited` | 429 | Over `RESOLVER_ADMIN_RATE` |

- Every mint and revoke is logged with the workspace, token id, roles and the user who did it. Never the token.
- No cookies and no CORS headers: call it from a server, or put it behind your gateway and add CORS there.

## Metrics and audit log

### Audit log

Every `/auth/verify` request and every admin API call leaves one JSON line on stderr:

```json
{"time":"…","level":"INFO","msg":"audit","workspace":"acme","rung":"jwt","user":"01USER…","reason":"ok"}
```

| Field | Meaning |
|---|---|
| `workspace` | The slug the request named. `(not a slug)` when the value does not look like one |
| `rung` | Who judged the credential: `token`, `jwt` (a configured provider), `fallback` (the webhook or introspection endpoint, which also judges any JWT no provider claims), `deprecated`, `none`. `admin` for the admin API |
| `user` | Who was identified. Empty when nobody was: a refused credential names nobody |
| `reason` | `ok`, or the refusal's name |

- Never the credential, a hash of it, the URL or a header value.
- One line per request, also during a flood. Plan your log retention for that.

### Metrics

Off unless `RESOLVER_METRICS_LISTEN` is set. `GET /metrics` answers in the Prometheus text format. It has no authentication: keep the port private.

| Metric | Type | Meaning |
|---|---|---|
| `resolver_verifies_total{rung,reason}` | counter | Verify requests by credential kind and outcome |
| `resolver_verify_duration_seconds{rung}` | histogram | Time to answer a verify request |
| `resolver_jwks_fetch_errors_total` | counter | Failed fetches of an identity provider's signing keys |
| `resolver_workspace_store_errors_total` | counter | Workspace lookups Postgres could not answer (only with `DATABASE_URL`) |

What to watch:

- Floods: `reason="rate_limited"`. `rung="none"` is the per-address limit, `rung="token"` the per-workspace one.
- Postgres down: `reason="token_store_unavailable"` and the workspace store errors.
- Your webhook or introspection endpoint down: `reason="verifier_unavailable"`.
- Identity provider down: the JWKS errors. With no key cached, callers get `verifier_unavailable`; a key cached within the last hour keeps verifying.
- The counts cover `/auth/verify`, not the admin API. They restart from zero with the resolver.
- Status: the format is checked by tests, not yet scraped by a real Prometheus.

## What the gateway must do

The engine trusts the identity headers. So the gateway is part of the security boundary:

- **Strip** these headers from every inbound client request: `X-Org-ID`, `X-Project-ID`, `X-Space-ID`, `X-Feature-ID`, `X-User-ID`, `X-User-Role`, `X-User-Roles`.
- **Set** `X-Trial-Slug` (the workspace slug, usually from the host name) before calling the resolver.
- **Refuse** credentials in the URL (`?pwt=`, `?access_token=`, `?lb-access-token=`) and the legacy `X-Power-Token` header. The resolver never judges them, but the engine would receive them.
- **Never** expose the resolver or the engine directly to clients.
- **Overwrite** `X-Pitstop-Client-Addr` (or the header named in `RESOLVER_CLIENT_ADDR_HEADER`) with the real client address on every request (and never pass a client's own `X-Forwarded-For` through). The resolver keys its per-address rate limit on it.
  - The resolver believes these headers only from a trusted proxy (`RESOLVER_TRUSTED_PROXIES`). Any other caller is rate limited by its own connection address, whatever headers it sends.
  - Default: callers on loopback or private addresses are trusted. If anything other than your gateway can reach the resolver from such an address, list the gateway's address instead.
  - The resolver cannot tell whether a trusted gateway overwrote the header or passed a client's copy through. If it passes one through, that client can dodge the limit or spend someone else's.
  - Without the header the resolver uses the last `X-Forwarded-For` entry; if neither holds an IP address, the gateway's own address (one shared limit for all its clients).

A tested reference setup for Apache APISIX is in [gateway/apisix](gateway/apisix/README.md).

## Identity headers written on success

`X-Org-ID`, `X-Project-ID`, `X-Space-ID`, `X-Feature-ID`, `X-User-ID`, `X-User-Roles` (comma-separated).

## Adding a new credential type (code)

Most setups need no code: OIDC providers and the webhook are configuration. A new credential type is one small interface (`internal/credential`):

```go
type Verifier interface {
    Verify(ctx context.Context, ws *workspace.Record, raw string) (*Identity, error)
}
```

- Input: the workspace and the raw credential.
- Output: a user id and the roles that user holds in that workspace.
- Four implementations ship today: `internal/token` (workspace tokens), `internal/oidc` (any OIDC provider, signed tokens and introspection), `internal/zitadel` (Zitadel JWTs) and `internal/webhook` (your own endpoint).
- JWT verifiers share `internal/jwt` (signatures, key cache, standard claim checks) and are routed by issuer.
- Run `scripts/check.sh` before every commit: gofmt, build, vet, race tests.

## End-to-end test

A real Keycloak issues tokens and the resolver judges them (needs Docker):

```bash
e2e/keycloak/run.sh
```

- Starts Keycloak with two seeded realms and the resolver built from this source, runs the checks inside that network, then removes everything.
- Checks: the metrics count what happened, and the resolver's log holds audit lines and no credential.
- Checks: an owner mints a workspace token over the admin API, and that token gets in, is listed without its secret, cannot mint, and is refused once revoked; an editor and a viewer get in with the right roles; a user with no mapped role, a workspace the provider does not serve, a token meant for another app, a token from an untrusted realm, a tampered token and a missing credential are each refused with their named reason.
- Signing keys are found through OIDC discovery, as in a real deployment.
- [e2e/keycloak/resolver.json](e2e/keycloak/resolver.json) is a working Keycloak config to copy from.

A real Kubernetes cluster's service-account token, proven through the
workload-identity guide (needs Docker and Go):

```bash
e2e/kubernetes/run.sh
```

- Starts a throwaway k3s, mints projected tokens, and judges them with the
  resolver built from this source through the guide's own config: the right
  service account gets in as editor; a wrong audience, another service
  account and a tampered token are each refused with their named reason.

The gateway duties, proven through a real APISIX (needs Docker):

```bash
e2e/gateway/run.sh
```

- Runs the reference config from `gateway/apisix/` in front of the resolver, Postgres and a stand-in engine that echoes what it receives.
- Checks: forged identity headers never reach the engine (with or without a credential, also spelled with underscores); the workspace comes from the host name; the client address cannot be forged; refusals reach the client with their reason and never reach the engine; the resolver and the engine cannot be reached directly; a junk-token flood hits `429` even with a made-up client address on every request.

## Contributing and security

- How to build, test and add a verifier: [CONTRIBUTING.md](CONTRIBUTING.md).
- How to report a vulnerability, and the security rules this component keeps: [SECURITY.md](SECURITY.md).

## From our blog

- [Inside the auth stack](https://littlebitlabs.github.io/agents-vs-databases/posts/inside-the-auth-stack/)
- [The auth stack: the resolver](https://littlebitlabs.github.io/agents-vs-databases/posts/auth-stack-resolver/)
- [Adding authentication to Minimal](https://littlebitlabs.github.io/agents-vs-databases/posts/adding-authentication-to-minimal/)
- [All posts: Agents vs Databases](https://littlebitlabs.github.io/agents-vs-databases/)

## Licence

MIT — see [LICENSE](LICENSE). Minimal itself is a separate, commercially licensed product.
