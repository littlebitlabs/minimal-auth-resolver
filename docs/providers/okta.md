# Okta

## At Okta

- Use an **authorization server** (the default one is
  `https://<org>.okta.com/oauth2/default`); its *audience* setting is the
  `audience` below (default: `api://default`).
- Roles: add a **groups claim** to access tokens (Authorization server →
  Claims → add `groups`, value type *Groups*, filter matching your groups).
  Okta does not include groups unless you do this.

## resolver.json

```json
{
  "oidc": [
    {
      "name": "okta",
      "issuer": "https://acme.okta.com/oauth2/default",
      "audience": "api://default",
      "roles_claim": "groups",
      "role_map": {
        "minimal-editors": "editor",
        "minimal-viewers": "viewer"
      },
      "workspaces": ["acme"]
    }
  ]
}
```

## Watch out

- No groups claim in the token = no roles = `403 no_role_in_workspace`, even
  for a perfectly good login. The claim must be configured at Okta.
- The org URL (`https://acme.okta.com`) and the authorization server URL
  differ; the `issuer` is the authorization server's.
- A fresh org's default authorization server has **no access policy**:
  every token request fails with `access_denied` until you add a policy
  and a rule (Security → API → default → Access Policies).
- A `Matches regex .*` group filter also puts the built-in `Everyone`
  group into the claim — harmless (unmapped groups are ignored), but never
  map `Everyone` in `role_map`.

## Step by step

Done click for click on a free Integrator org (2026-12-06); the token this
setup mints passed `scripts/check-real-token.sh okta`.

1. **Create the group** — Directory → Groups → Add group (here
   `minimal-editors`), then open it and add your user.

   ![Create the group](img/okta/01-create-group.png)

2. **Add the groups claim** — Security → API → default → Claims → Add
   claim: name `groups`, include in **Access** tokens, value type
   **Groups**, filter `Matches regex` `.*`. Without this step no token
   carries groups at all.

   ![Groups claim on the default authorization server](img/okta/02-groups-claim.png)

3. **Add an access policy** — same screen, Access Policies tab: Add New
   Access Policy, then Add rule. A fresh org ships with none, and until a
   policy and rule exist every token request fails with `access_denied`.

   ![Access policy and rule](img/okta/03-access-policy.png)

4. **Create an app to request tokens with** — Applications → Create App
   Integration (a SPA here). Leave **Proof of possession (DPoP)**
   unchecked — the wizard pre-checks it, and with it on a plain bearer
   request is refused.

   ![App general settings](img/okta/04-spa-app.png)

5. **Set the sign-in redirect URI** to wherever your app receives the
   callback.

   ![Redirect URI](img/okta/05-spa-app-redirect-uri.png)

6. **Request the token** from the authorization server (issuer
   `https://<org>.okta.com/oauth2/default`, default audience
   `api://default`): the access token carries the top-level `groups` the
   snippet maps.

## Status

- Snippet proven against a locally signed token in Okta's documented claim
  shape (`internal/oidc/guides_test.go`).
- Checked against a real Okta token (2026-12-06): minted from a free
  Integrator org's default authorization server;
  `scripts/check-real-token.sh okta` accepted it with the mapped role and
  refused the wrong workspace and a tampered copy. The real claims sat
  exactly where this guide says — top-level `groups`, string `aud`
  `api://default`, authorization-server issuer (#12).
