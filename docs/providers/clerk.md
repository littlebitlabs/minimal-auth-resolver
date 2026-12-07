# Clerk

## At Clerk

- The issuer is your instance's **Frontend API URL** (custom domain, or
  `https://<slug>.clerk.accounts.dev`).
- Clerk session tokens carry no audience by default: create a **JWT
  template** that sets `aud` (here `minimal-api`) and have your app request
  tokens with it.
- The template must also add the organization claims — a template token
  does **not** inherit the session token's `o` object:

  ```jsonc
  { "aud": "minimal-api",
    "o": { "id": "{{org.id}}", "rol": "{{org.role}}", "slg": "{{org.slug}}" } }
  ```
- With **Organizations** on, version 2 *session* tokens carry the active
  organization in `o`: its id in `o.id`, the member's role in `o.rol`
  (without the `org:` prefix). The `{{org.role}}` template shortcode,
  though, renders the **prefixed** form (`org:admin`) — the snippet below
  maps those, matching what the template emits.

## resolver.json

```json
{
  "oidc": [
    {
      "name": "clerk",
      "issuer": "https://clerk.acme.example",
      "audience": "minimal-api",
      "roles_claim": "o.rol",
      "role_map": {
        "org:admin": "owner",
        "org:member": "editor"
      },
      "tenant_claim": "o.id"
    }
  ]
}
```

Bind each workspace to its Clerk organization:

```jsonc
{ "slugs": { "acme": { "…": "…",
                       "tenants": { "clerk": "org_2w9IfBrPmcpi0IeBVaKtA7R94W" } } } }
```

DB-first, the same binding is one command: `resolver workspace bind --slug acme --provider clerk --tenant org_2w9IfBrPmcpi0IeBVaKtA7R94W`.

## Watch out

- **Token version matters**: version 1 session tokens keep the role in
  `org_role` (with an `org:` prefix) and the org in `org_id`. Check a real
  token and point `roles_claim`/`tenant_claim` at what it actually carries.
- Without a JWT template there is no `aud`, and the resolver refuses the
  token (`invalid_token`).
- A template without the `o` claims above mints tokens that carry **no
  organization at all** (`403 no_role_in_workspace`), even when an
  organization is active in the session.
- `role_map` keys must match what *your* token carries: `org:admin` from a
  template's `{{org.role}}`, bare `admin` from a v2 session token's `o.rol`.
- Template tokens live **60 seconds** by default — mint, use, re-mint;
  don't store them.

## Step by step

Done click for click on a free dev instance (2026-12-06); the token this
setup mints passed `scripts/check-real-token.sh clerk`.

1. **Create the application** — pick type **B2B**: that alone switches
   Organizations on, no separate configuration step.

   ![Create application, type B2B](img/clerk/01-create-application.png)

   ![Organizations enabled by the wizard](img/clerk/02-enable-organizations.png)

2. **Create the JWT template** — Developer → JWT templates → New template
   (here `minimal`). The form shows your issuer (the Frontend API URL) and
   the JWKS endpoint; default lifetime is 60 seconds. An `aud`-only
   template is **not enough** — it mints tokens with no organization
   claims at all:

   ![aud-only template — mints tokens without org claims](img/clerk/04-jwt-template.png)

   Set the claims to the full shape instead (the working configuration):

   ![Template with the org claims — the working one](img/clerk/06-jwt-template-org-claims.png)

3. **Organizations** — you can create one in the dashboard (Organizations
   → Create organization) and assign a creator…

   ![Create organization dialog](img/clerk/03-create-org.png)

   …but note the Account Portal's B2B onboarding walks each first user
   through creating **their own** organization and makes them its
   `org:admin`; a dashboard-made org they are not in stays unused.

4. **App users sign up at the Account Portal**
   (`https://<slug>.accounts.dev/sign-up` on a dev instance):

   ![Account Portal sign-up](img/clerk/05-account-portal-signup.png)

5. **Mint a token** from a signed-in session with
   `session.getToken({ template: "minimal" })` — and re-mint rather than
   store it: it lives 60 seconds.

## Status

- Snippet proven against a locally signed token in Clerk's documented v2
  claim shape (`internal/oidc/guides_test.go`).
- Checked against a real Clerk token (2026-12-06): minted from a JWT
  template on a free dev instance; `scripts/check-real-token.sh clerk`
  accepted it with the mapped role and refused the wrong workspace and a
  tampered copy. Reality fixed this guide: a template without the `o`
  claims mints tokens with no organization claims at all, and
  `{{org.role}}` renders the prefixed `org:admin` — the template JSON and
  the prefixed `role_map` keys above come from that check (#12).
