# Provider guides

One guide per identity provider: what to set up there, a `resolver.json` to
copy, where roles and tenants live, and a click-by-click **Step by step**
with screenshots from a real setup. Every snippet is proven by
`internal/oidc/guides_test.go`, which reads the snippet out of the guide and
verifies a locally signed token in that provider's documented claim shape
through it — a guide cannot drift from what the code accepts.

## How it fits together

Whichever provider you pick, the shape is the same: your app signs in at
the provider and brings a JWT; the gateway asks the resolver about every
request; the resolver checks the token against the provider's published
signing keys and answers with identity headers — your engine never parses
a token.

```mermaid
flowchart LR
    A[Your app] -- "1&nbsp;·&nbsp;sign in" --> P[Identity provider]
    P -- "2 · JWT" --> A
    A -- "3 · request + Bearer JWT" --> G[Gateway]
    G -- "4 · POST /auth/verify" --> R[Resolver]
    R -. "5 · JWKS fetch, cached" .-> P
    R -- "6 · identity headers, or a refusal" --> G
    G -- "7 · request + X-User-ID / X-User-Roles / X-Org-ID" --> E[Engine]
```

And per request, in order:

```mermaid
sequenceDiagram
    participant App as Your app
    participant GW as Gateway
    participant R as Resolver
    participant IdP as Identity provider

    App->>GW: request, Authorization: Bearer JWT
    GW->>R: POST /auth/verify (workspace slug + the headers)
    Note over R: issuer known? signature good?<br/>audience right? roles mapped?<br/>tenant bound to this workspace?
    R-->>IdP: fetch signing keys (first time, then cached)
    alt token checks out
        R->>GW: 200 · X-User-ID, X-User-Roles, X-Org-ID
        GW->>App: the engine's answer
    else anything off
        R->>GW: 401/403 · one-word reason
        GW->>App: refused
    end
```

| Provider | Guide | Checked against a real token? |
|---|---|---|
| Keycloak | [keycloak.md](keycloak.md) | **Yes** — a real Keycloak issues the tokens in `e2e/keycloak` |
| Auth0 | [auth0.md](auth0.md) | **Yes** — checked against a real token (2026-12-06; #12) |
| Okta | [okta.md](okta.md) | **Yes** — checked against a real token (2026-12-06; #12) |
| Entra ID | [entra-id.md](entra-id.md) | Not yet (#12): claim shape from Microsoft's docs |
| Cognito | [cognito.md](cognito.md) | **Yes** — checked against a real token (2026-12-06; #12) |
| Google | [google.md](google.md) | **Yes** — checked against a real token (2026-12-06; #12) |
| Clerk | [clerk.md](clerk.md) | **Yes** — checked against a real token (2026-12-06; #12) |

Have a real token from one of these? One command checks its guide against
it (the token never leaves your machine and is never kept):

```bash
scripts/check-real-token.sh auth0 token.txt
```

The harness takes the guide's own snippet, rewrites only the
tenant-specific values to your token's, and runs the real resolver — so
claim *locations* are checked, not assumed:

```mermaid
flowchart LR
    S[Guide's own snippet] -- "only issuer, audience,<br/>role-map key rewritten" --> C[Temp config]
    T[Your real token] --> H[check-real-token.sh]
    C --> H
    H --> R[Local resolver]
    R -. "real JWKS fetch" .-> P[Provider]
    R --> V["3 checks: accepted with the mapped role ·<br/>wrong workspace refused · tampered copy refused"]
```

Workload identity (GitHub Actions, GitLab CI, Kubernetes) has its own
guides in [docs/workload](../workload/).
