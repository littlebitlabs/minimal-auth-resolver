# Keycloak

Proven end to end: `e2e/keycloak/run.sh` runs this setup against a real
Keycloak. [e2e/keycloak/resolver.json](../../e2e/keycloak/resolver.json) is a
live copy to compare against.

## At Keycloak

- Create a client for your API (here `minimal-api`); your apps request tokens
  with that audience. In Keycloak, add an **audience mapper** to the client
  scope so access tokens carry `"aud": "minimal-api"`.
- Put users into **realm roles** or groups whose names you map below (here
  `minimal-editors`, `minimal-viewers`).

## resolver.json

```json
{
  "oidc": [
    {
      "name": "keycloak",
      "issuer": "https://sso.acme.example/realms/acme",
      "audience": "minimal-api",
      "roles_claim": "realm_access.roles",
      "role_map": {
        "minimal-editors": "editor",
        "minimal-viewers": "viewer",
        "minimal-owners": "owner"
      },
      "workspaces": ["acme"]
    }
  ]
}
```

- `issuer` is the realm URL, exactly as Keycloak prints it in
  `…/.well-known/openid-configuration` (no trailing slash).
- Signing keys are found through OIDC discovery; no `jwks_url` needed.

## Watch out

- **Client roles** do not live in `realm_access.roles`: they sit under
  `resource_access.<client>.roles`. Point `roles_claim` there if you use them.
- One realm = one issuer. A second realm is a second `oidc` entry.

## Step by step

Every step below is config-as-code in
[e2e/keycloak](../../e2e/keycloak/) — `run.sh` stands up a real Keycloak
with this exact setup and proves the snippet against it, so when in doubt,
read the seeded realm file there.

1. **Create the realm** (here `acme`) — its URL is the snippet's `issuer`.
2. **Create the client** `minimal-api` (Clients → Create client; no login
   flows needed — it only names the audience).
3. **Add an audience mapper** — Client scopes → the scope your login
   client uses (or a dedicated one) → Mappers → Add mapper → *Audience*,
   included in the access token, audience `minimal-api`. Without it
   `aud` never says `minimal-api` and every token refuses.
4. **Create the realm roles** `minimal-editors`, `minimal-viewers` (Realm
   roles → Create role) and assign them to users (Users → the user → Role
   mapping). They arrive in `realm_access.roles`.
5. **Verify**: log a user in with your login client and run
   `scripts/check-real-token.sh keycloak <token-file>` — or just run
   `e2e/keycloak/run.sh`, which does all of the above in Docker.
