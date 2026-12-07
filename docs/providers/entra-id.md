# Microsoft Entra ID (Azure AD)

## At Entra

- Register an application for your API (**App registrations**). Its
  *Application (client) ID* is the `audience` below.
- Roles: define **App roles** on that registration and assign users or
  groups to them. v2.0 access tokens then carry them in a top-level
  `roles` list.
- The user's tenant is in `tid`; the stable user id is `oid` (a GUID),
  not `sub`.

## resolver.json

```json
{
  "oidc": [
    {
      "name": "entra",
      "issuer": "https://login.microsoftonline.com/11111111-2222-3333-4444-555555555555/v2.0",
      "audience": "33333333-4444-5555-6666-777777777777",
      "user_claim": "oid",
      "roles_claim": "roles",
      "role_map": {
        "Minimal.Editor": "editor",
        "Minimal.Viewer": "viewer"
      },
      "tenant_claim": "tid"
    }
  ]
}
```

Bind each workspace to its tenant:

```jsonc
{ "slugs": { "acme": { "…": "…",
                       "tenants": { "entra": "11111111-2222-3333-4444-555555555555" } } } }
```

DB-first, the same binding is one command: `resolver workspace bind --slug acme --provider entra --tenant 11111111-2222-3333-4444-555555555555`.

## Watch out

- **The issuer differs per tenant** (the GUID is in the URL). Serving several
  tenants from the common endpoint means several issuers — one `oidc` entry
  each, never a wildcard.
- Make sure your app requests **v2.0** tokens (`accessTokenAcceptedVersion`:
  2): v1.0 tokens use `https://sts.windows.net/<tenant>/` as the issuer and
  a different audience form (`api://<client-id>`).

## Step by step

From Microsoft's documentation — this is the one guide not yet walked
through against a real tenant (#12), so expect to double-check each
screen.

1. **Register the API app** — Entra admin center → App registrations →
   New registration. Its *Application (client) ID* is the snippet's
   `audience`.
2. **Ask for v2.0 tokens** — the registration's Manifest:
   `accessTokenAcceptedVersion: 2` (v1.0 tokens have a different issuer
   and audience form; see Watch out).
3. **Define the app roles** — the registration → App roles → Create app
   role: display name free, *value* is what the token carries
   (`Minimal.Editor`, `Minimal.Viewer`), member type Users/Groups.
4. **Assign people to the roles** — Enterprise applications → the same
   app → Users and groups → Add user/group, picking the role.
5. **Request a token** for this API (scope
   `api://<client-id>/.default` or a defined scope) and check it:
   `scripts/check-real-token.sh entra-id <token-file>` — roles should sit
   top-level in `roles`, the tenant GUID in `tid`.

## Status

- Snippet proven against a locally signed token in Entra's documented claim
  shape (`internal/oidc/guides_test.go`). Not yet checked against a real
  Entra token (#12).
