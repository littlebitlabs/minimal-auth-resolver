# Google

Google ID tokens prove *who* someone is, but carry **no roles or groups**.
The role map is therefore an allow-list by email: only the people you name
get in. Fine for a small team; for group-based access put Google behind
Keycloak or another IdP instead.

## At Google

- Create an **OAuth client** (Cloud console → Credentials). Its client id is
  the `audience` below; your app obtains ID tokens with it.

## resolver.json

```json
{
  "oidc": [
    {
      "name": "google",
      "issuer": "https://accounts.google.com",
      "audience": "123456789012-abcdefghij.apps.googleusercontent.com",
      "user_claim": "email",
      "roles_claim": "email",
      "role_map": {
        "ops@acme.example": "owner",
        "dev@acme.example": "editor"
      },
      "workspaces": ["acme"]
    }
  ]
}
```

## Watch out

- Every allowed person is one `role_map` line. Removing access = removing
  the line and restarting the resolver.
- Verify **ID tokens**: Google's access tokens are opaque and carry no
  claims to map.
- The web authorization-code flow mints `iss` **with** the scheme
  (`https://accounts.google.com`), as the snippet has it. Some other
  flows — notably older Android/iOS sign-in libraries — use the
  scheme-less `accounts.google.com`; the resolver matches exactly, so
  check a real token's `iss` first.
- The resolver does not check `email_verified`: the allow-list is only
  as strong as Google's verification of those addresses.

## Step by step: see a real token in two minutes

The OAuth 2.0 Playground mints a real Google ID token with no setup (it
was used for the 2026-12-06 check). For production, create your own OAuth
client and use its id as `audience`.

1. Open <https://developers.google.com/oauthplayground>. In **Step 1**,
   type `openid email profile` into *Input your own scopes* and click
   **Authorize APIs**; sign in and allow.

   ![Scopes and Authorize APIs](img/google/01-scopes-authorize.png)

2. Back from the redirect, **Step 2** opens — click **Exchange
   authorization code for tokens**.

   ![Step 2](img/google/02-exchange-step.png)

   ![Exchange authorization code for tokens](img/google/03-exchange-button.png)

3. The JSON response holds `id_token` — the thing the resolver verifies
   (the access token is opaque). Check your guide against it:
   `scripts/check-real-token.sh google <token-file>`. Afterwards, revoke
   the Playground's access at myaccount.google.com → Security →
   Third-party access.

## Status

- Snippet proven against a locally signed token in Google's documented claim
  shape (`internal/oidc/guides_test.go`).
- Checked against a real Google token (2026-12-06):
  `scripts/check-real-token.sh google` accepted it with the mapped role
  and refused the wrong workspace and a tampered copy. The snippet was
  right as written (#12).
