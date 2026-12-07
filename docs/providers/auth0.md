# Auth0

## At Auth0

- Create an **API** (Applications → APIs). Its *identifier* is the `audience`
  below; your apps request tokens with `audience=` that value.
- Roles: enable **RBAC** on that API and switch on **Add Permissions in the
  Access Token**. The token then carries a `permissions` list — map those.
  (A custom roles claim added by an Action works the same way; point
  `roles_claim` at its full, URL-shaped name.)
- Multi-tenant (Auth0 **Organizations**): tokens carry the organization in
  `org_id`; bind each workspace to its organization (below).

## resolver.json

```json
{
  "oidc": [
    {
      "name": "auth0",
      "issuer": "https://acme.eu.auth0.com/",
      "audience": "https://minimal.acme.example/api",
      "roles_claim": "permissions",
      "role_map": {
        "minimal:edit": "editor",
        "minimal:view": "viewer"
      },
      "tenant_claim": "org_id"
    }
  ]
}
```

Bind each workspace to its Auth0 organization in the workspace file:

```jsonc
{ "slugs": { "acme": { "org_id": "…", "project_id": "…", "space_id": "…", "feature_id": "…",
                       "tenants": { "auth0": "org_a1B2c3D4e5F6g7H8" } } } }
```

DB-first, the same binding is one command: `resolver workspace bind --slug acme --provider auth0 --tenant org_a1B2c3D4e5F6g7H8`.

Single tenant (no Organizations)? Drop `tenant_claim` and list the
workspaces: `"workspaces": ["acme"]`.

## Watch out

- **The issuer ends with a slash.** Auth0's `iss` is `https://<tenant>/` —
  copy it exactly or every token refuses with `invalid_token`.
- A token without `audience=` set is an *opaque* token for the userinfo
  endpoint, not a JWT for your API. The resolver refuses it; request the
  audience.
- A claim name that is a URL (custom claims must be) is matched by its exact
  name, dots included.
- With `scope=openid` the token's `aud` is an **array** (your API identifier
  plus the tenant's `/userinfo`); the resolver matches `audience` against
  any element, so the snippet needs no change.
- **Organizations needs the New Universal Login** experience (a tenant-wide
  switch), and the role must be assigned on the organization's **Members**
  tab — a tenant-level role assignment alone leaves `permissions` empty for
  an organization login.

## Step by step

Done click for click on a free tenant (2026-12-06); the token this setup
mints passed `scripts/check-real-token.sh auth0`.

1. **Create the API** — Applications → APIs → Create API. The *identifier*
   you choose is the snippet's `audience`; apps must request tokens with
   `audience=` set to it.

   ![Create the API](img/auth0/01-create-api.png)

2. **Turn on RBAC** — the API's Settings tab, RBAC Settings: switch on both
   **Enable RBAC** and **Add Permissions in the Access Token**.

   ![RBAC settings](img/auth0/02-rbac-settings.png)

3. **Define the permissions** — the API's Permissions tab: add the values
   the snippet maps (`minimal:edit`, `minimal:view`).

   ![Permissions](img/auth0/03-permissions.png)

4. **Create a role that carries them** — User Management → Roles → Create
   role, then its Permissions tab → Add Permissions, picked off this API.

   ![Role permissions](img/auth0/04-role.png)

5. **Multi-tenant only: create the organization** — Organizations →
   Create. Its Organization ID (`org_…`) is what the workspace file binds.
   Organizations needs the **New Universal Login** (Branding → Universal
   Login), a tenant-wide switch.

   ![Organization](img/auth0/05-organization.png)

6. **Check the app's grant types** — the application's Settings → Advanced
   Settings → Grant Types. Apps used by organization members may only use
   Implicit, Authorization Code, Refresh Token, Client Credentials,
   Passkey and MFA.

   ![Grant types](img/auth0/06-app-grant-types.png)

7. **Add the member and the role inside the organization** — the
   organization's **Members** tab: add the user, then assign the role
   right there. A tenant-level role assignment alone leaves `permissions`
   empty on an organization login.

   ![Role on the organization's Members tab](img/auth0/08-org-member-role.png)

8. **Log in through the organization** — the authorize request carries
   `organization=org_…` and `audience=` your API identifier; Auth0 shows
   the organization's login page, and the token comes back with `org_id`
   and `permissions` where the snippet expects them.

   ![Organization login](img/auth0/07-authorize-login.png)

## Status

- Snippet proven against a locally signed token in Auth0's documented claim
  shape (`internal/oidc/guides_test.go`).
- Checked against a real Auth0 token (2026-12-06): an organization login on
  a free tenant; `scripts/check-real-token.sh auth0` accepted it with the
  mapped role and refused the wrong workspace and a tampered copy. The real
  claims sat exactly where this guide says — `permissions` list, top-level
  `org_id`, slash-ended issuer (#12).
