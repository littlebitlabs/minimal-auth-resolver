# Reference gateway: Apache APISIX

A working APISIX setup in front of the resolver and the Minimal engine.
Copy the two files, change the values marked `yours`, and run APISIX in
standalone mode (no etcd).

- `config.yaml` — tells APISIX to read its routes from `apisix.yaml`.
- `apisix.yaml` — one route that cleans every request, asks the resolver, and only then calls the engine.
- Tested: `e2e/gateway/run.sh` runs these exact files against the resolver and a stand-in engine.
- Pinned in that test: `apache/apisix:3.21.0-debian`.

## Why the gateway matters

- The engine trusts the identity headers it receives (`X-Org-ID`, `X-User-Roles`, …).
- So whoever can put those headers on a request can be anyone.
- The gateway is what makes sure only the resolver puts them there.

## What each part does

| Duty | Where | Why |
|---|---|---|
| Refuse credentials in the URL and the legacy `X-Power-Token` header | the `if … then return 401` block at the top | The resolver only sees the headers listed in `request_headers`, so it never judges these; the engine would still receive them. Refused even next to a valid token |
| Drop the client's own identity headers | `serverless-pre-function`, the loop over seven `X-…` names | A client must never choose its own user, workspace or roles |
| Drop the client's `X-Forwarded-For` | same loop | The client must not choose the address it is rate limited by |
| Drop headers spelled with underscores (`X_User_Roles`) | `config.yaml`, `underscores_in_headers: "off"` | Some frameworks read `X_User_Roles` as `X-User-Roles` |
| Set the workspace from the host name | `X-Trial-Slug` line | `acme.api.example.com` → `acme`. Never from a client header |
| Overwrite the client address | `X-Pitstop-Client-Addr` line | The resolver's per-address rate limit keys on it |
| Ask the resolver about every request | `forward-auth` | A refusal goes back to the client with its reason; the engine is not called |
| Pass only the resolver's identity headers on | `forward-auth.upstream_headers` | The engine gets the seven headers the resolver wrote, nothing else |

## Values to change

- `hosts` — your API domain, with the workspace as the first label: `*.api.example.com`.
- `forward-auth.uri` — where the resolver listens, on a private network.
- `upstream.nodes` — where the engine listens, on a private network.
- If your resolver uses `RESOLVER_CLIENT_ADDR_HEADER`, use the same name in the pre-function and in `request_headers`.

## What the network must do

- Clients reach the gateway only. The resolver and the engine must not be reachable from outside.
- The resolver believes the client-address header only from trusted peers (`RESOLVER_TRUSTED_PROXIES`, default: private and loopback addresses). The gateway must be one of them, and nothing a client controls may be.

## Things to know

- `forward-auth` already replaces the seven headers it lists with the resolver's values. The explicit strip is still needed: it is what stops a client's copy of any header that is NOT in `upstream_headers`. Tested: drop `X-User-Role` from that list and remove the strip, and a client's `X-User-Role: admin` reaches the engine; keep the strip, and it does not.
- The order matters: the pre-function runs before `forward-auth` (APISIX runs it first by priority), so the resolver never sees a client's copy of these headers either.
- A host that has no workspace label (`api.example.com`) does not match the route; a request that reaches the resolver without a slug is refused (`missing_slug`).
- The credential (`Authorization`, `LB-Access-Token`) is passed on to the engine as well (pinned by the e2e). If your engine must not see it, remove it after `forward-auth` has run (for example with the `proxy-rewrite` plugin's `headers.remove`; not covered by the test). Removing it in the pre-function would hide it from the resolver too.
