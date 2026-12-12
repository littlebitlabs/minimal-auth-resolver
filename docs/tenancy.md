# Tenancy: every way to scope who gets into which workspace

Two independent choices shape a deployment, and any combination of them
works:

1. **How each provider's trust is scoped** — per `oidc` entry in
   `resolver.json`: a `workspaces` list, a `tenant_claim`, or both.
2. **Where workspaces live** — the JSON file, the resolver's own Postgres,
   or both (see [Migrating from workspaces.json](../README.md#migrating-from-workspacesjson)).

This guide walks every combination of the first choice and shows each
binding in both spellings: the workspace-file fragment and the DB-first
CLI (`resolver workspace`). Fragments here are illustrative (`jsonc`); the
tested, copy-ready provider snippets live in [docs/providers](providers/).

## The scoping rules, exactly

For every verify, the provider configured for the token's issuer checks:

- `workspaces` (when set): the request's slug must be in the list, or the
  list is `["*"]`.
- `tenant_claim` (when set): the workspace must carry a binding for this
  provider (`tenants[<name>]`), **and** the token's claim must equal that
  binding exactly. A token without the claim never matches.
- At least one of the two must be set — "every workspace, any tenant" is
  not a configuration the resolver accepts. When **both** are set, both
  must hold.

Fail closed, with the reason named:

| Misconfiguration or mismatch | Refusal |
|---|---|
| Slug not in the provider's `workspaces` list | `403 workspace_not_bound` |
| `tenant_claim` set, workspace has no `tenants[<name>]` binding | `403 workspace_not_bound` |
| Workspace bound, but the token carries another tenant's id | `403 no_role_in_workspace` (genuine token, not yours) |
| Token from an issuer no entry claims | `401 unknown_issuer` (with a webhook or introspection fallback, that fallback judges it instead) |
| Zitadel rung, workspace has no `zitadel_org_id` | `403 workspace_not_bound` |

## 1. One provider, named workspaces (single tenant)

One company, its own identity provider. List the workspaces; no tenant
binding anywhere.

```jsonc
{ "oidc": [ { "name": "keycloak", "issuer": "https://sso.acme.example/realms/acme",
              "audience": "minimal-api", "roles_claim": "realm_access.roles",
              "role_map": { "minimal-editors": "editor" },
              "workspaces": ["acme", "acme-staging"] } ] }
```

The workspaces themselves need no provider field at all:

```bash
resolver workspace add --slug acme --org-id 01ORG --project-id 01PROJ --space-id 01SPACE --feature-id 01FEAT
```

Adding a workspace to the provider's list is a config edit and a restart;
adding the workspace itself is not.

## 2. One provider, every workspace

The same, for an internal deployment where the provider *is* the company
and every workspace trusts it:

```jsonc
{ "oidc": [ { "name": "okta", "issuer": "https://acme.okta.example",
              "audience": "minimal-api", "roles_claim": "groups",
              "role_map": { "minimal-editors": "editor" },
              "workspaces": ["*"] } ] }
```

New workspaces are serveable the moment `resolver workspace add` returns —
nothing to edit, nothing to restart. The role map is still the gate: a
signed-in user with no mapped group gets `403 no_role_in_workspace`.

## 3. One provider shared by many customers (multi-tenant)

Many customers sign in through the same provider (Entra ID, Auth0
Organizations, Clerk, …). The token says which tenant it belongs to;
each workspace is bound to its tenant, and only that tenant's tokens
enter it.

```jsonc
{ "oidc": [ { "name": "entra", "issuer": "https://login.microsoftonline.com/common/v2.0",
              "audience": "api://minimal", "roles_claim": "roles",
              "role_map": { "Minimal.Editor": "editor" },
              "tenant_claim": "tid" } ] }
```

Bind each workspace — DB-first:

```bash
resolver workspace bind --slug acme --provider entra --tenant 11111111-2222-3333-4444-555555555555
```

or in the workspace file:

```jsonc
{ "slugs": { "acme": { "org_id": "…", "project_id": "…", "space_id": "…", "feature_id": "…",
                       "tenants": { "entra": "11111111-2222-3333-4444-555555555555" } } } }
```

Onboarding a customer is two commands (`workspace add`, `workspace bind`)
and zero restarts. An unbound workspace refuses that provider's tokens
(`workspace_not_bound`); another tenant's token refuses
`no_role_in_workspace` — a mismatch is never softened into a lookup
somewhere else.

## 4. List and tenant together (belt and braces)

`workspaces` and `tenant_claim` on the same entry mean **both** checks
apply: the slug must be listed and the tenant must match. Use it when a
multi-tenant provider should only ever reach a known subset of
workspaces:

```jsonc
{ "oidc": [ { "name": "auth0", "issuer": "https://acme.auth0.example/",
              "audience": "https://api.minimal.example", "roles_claim": "permissions",
              "role_map": { "minimal:edit": "editor" },
              "workspaces": ["acme", "beta"], "tenant_claim": "org_id" } ] }
```

A workspace outside the list refuses even with a correct binding.

## 5. One workspace, several providers

Trust several providers at once — employees through the company IdP,
customers through a multi-tenant one. Each token routes to the entry
matching its `iss`; two entries can never share an issuer or a name.

```jsonc
{ "oidc": [
  { "name": "okta",  "issuer": "https://corp.okta.example",  "audience": "minimal-api",
    "roles_claim": "groups", "role_map": { "minimal-ops": "owner" }, "workspaces": ["*"] },
  { "name": "entra", "issuer": "https://login.microsoftonline.com/common/v2.0", "audience": "api://minimal",
    "roles_claim": "roles", "role_map": { "Minimal.Editor": "editor" }, "tenant_claim": "tid" }
] }
```

A workspace's `tenants` map holds one entry per tenant-matched provider,
so bind each one separately:

```bash
resolver workspace bind --slug acme --provider entra --tenant 11111111-2222-3333-4444-555555555555
```

```bash
resolver workspace bind --slug acme --provider auth0 --tenant org_a1B2c3D4e5F6g7H8
```

`resolver workspace list` shows the result in one line per workspace
(`PROVIDERS` column). Mind that user ids from different providers share
one space in the engine — pick `user_claim`s that cannot collide.

## 6. Zitadel next to everything else

Zitadel is its own rung with its own binding: the workspace's
`zitadel_org_id` pins which org's role grants count. Empty means the
Zitadel rung refuses that workspace (`workspace_not_bound`); other
credential types are unaffected.

```bash
resolver workspace add --slug acme --org-id 01ORG --project-id 01PROJ --space-id 01SPACE --feature-id 01FEAT --zitadel-org-id Z-ORG-1
```

## 7. Workspace tokens, orthogonal to all of it

Minted `mk_` tokens ([README](../README.md#workspace-tokens)) are per
workspace and ignore tenancy entirely — they need `DATABASE_URL` and an
existing workspace, nothing else. A workspace that uses only tokens needs
no provider binding at all; every JWT rung then refuses it, and that is
the point.

## 8. Opaque tokens and the webhook

Introspection (`introspection_url` on one provider) or the webhook judge
bearer tokens that are not JWTs. Only one of them may be the fallback —
two candidates refuse to start. Their workspace scoping is the same
`workspaces`/`tenant_claim` of the entry (webhook: your endpoint
decides), so every combination above applies unchanged.

## Picking a combination

| Your situation | Combination |
|---|---|
| One company, one IdP | 1 (or 2 for every workspace) |
| SaaS: many customers, one shared IdP | 3 |
| Shared IdP but only some workspaces may use it | 4 |
| Employees and customers sign in differently | 5 |
| Zitadel for humans, tokens for machines | 6 + 7 |
| Legacy or home-grown auth | 8 |

Every combination works file-only, DB-only, or file-seeding-DB — the
binding data is the same record either way, and `resolver workspace
import` carries it from the file into Postgres unchanged.
