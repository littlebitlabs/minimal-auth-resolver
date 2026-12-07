# How the pieces fit

Four parts, each swappable except the resolver and Minimal itself:

- **Identity provider** — where your users, CI jobs and services get a
  token. Pick any: Keycloak, Auth0, Okta, Entra ID, Cognito, Google,
  Clerk, Zitadel, GitHub Actions, GitLab CI, Kubernetes, or your own
  system.
- **Gateway** — the only thing the internet reaches. Pick any proxy that
  can ask an auth endpoint first: APISIX (tested), nginx, Traefik, Envoy,
  Caddy, Kong.
- **Resolver** — this repo. Judges every credential and answers *who is
  calling*.
- **Minimal engine** — trusts the identity headers the gateway passes on
  and has no auth code of its own.

## The whole picture

```mermaid
flowchart LR
    subgraph outside["Outside: the internet"]
        U["Client<br/>browser, CI job, service"]
        IDP["Your identity provider<br/>Keycloak, Auth0, Okta, Entra ID,<br/>Cognito, Google, Clerk, Zitadel,<br/>GitHub Actions, GitLab CI, Kubernetes"]
    end

    subgraph edge["Edge: the only public port"]
        GW["Gateway<br/>APISIX, nginx, Traefik,<br/>Envoy, Caddy, Kong"]
    end

    subgraph private["Private network: never exposed"]
        R["Resolver"]
        DB[("Postgres<br/>workspaces, token hashes")]
        E["Minimal engine"]
    end

    U -. "1. sign in, get a token" .-> IDP
    U -- "2. request + token" --> GW
    GW -- "3. POST /auth/verify" --> R
    R -- "4. signing keys / introspection" --> IDP
    R --- DB
    R -- "5. 200 + identity headers" --> GW
    GW -- "6. request + identity headers" --> E
```

Read it left to right:

1. The client signs in at your identity provider and gets a token. The
   resolver is not part of sign-in.
2. The client calls your API through the gateway, token in a header.
3. Before anything reaches Minimal, the gateway asks the resolver
   `POST /auth/verify`.
4. The resolver checks the token: it fetches the provider's signing keys
   (cached), or asks the provider or your own endpoint to confirm an
   opaque token. Workspaces and workspace tokens are looked up in
   Postgres.
5. The resolver answers `200` with identity headers, or a refusal with a
   named reason.
6. On `200` the gateway forwards the request to Minimal with those
   headers. On a refusal the gateway returns the reason to the client and
   Minimal never sees the request.

## One request, in order

```mermaid
sequenceDiagram
    participant C as Client
    participant G as Gateway
    participant R as Resolver
    participant I as Identity provider
    participant E as Minimal engine

    C->>G: request, Authorization header
    G->>G: strip client identity headers, set workspace and client address
    G->>R: POST /auth/verify
    R->>I: signing keys (cached after the first fetch)
    I-->>R: keys
    R->>R: signature, issuer, expiry, audience, workspace, roles
    alt accepted
        R-->>G: 200 + X-Org-ID, X-User-ID, X-User-Roles ...
        G->>E: request + identity headers
        E-->>C: response
    else refused
        R-->>G: 401/403/429/503 + named reason
        G-->>C: the same refusal, engine never called
    end
```

## What each arrow needs

| Arrow | Rule |
|---|---|
| Client → gateway | The only public port. TLS ends here or just in front |
| Gateway → resolver | Private network. Contract and gateway duties: [deploy.md](deploy.md#using-your-own-gateway) |
| Resolver → identity provider | **Outbound HTTPS from the resolver**, to fetch signing keys (or introspect). With no outbound access, and no keys cached yet, verification fails closed with `verifier_unavailable` |
| Resolver → Postgres | Private network. Holds workspaces and minted-token hashes; back it up |
| Gateway → engine | Private network, identity headers added. The engine must not be reachable any other way |

## Where to go next

- Run it: [deploy.md](deploy.md) and the compose in [deploy/](../deploy/).
- Connect your identity provider: [providers](providers/).
- CI jobs and cluster workloads: [workload](workload/).
- Which provider's tokens enter which workspace: [tenancy.md](tenancy.md).
