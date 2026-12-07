# Kubernetes

A pod proves which service account it runs as with a projected service
account token — minted by the cluster, short-lived, audience-bound. The
`role_map` turns exactly that service account into a role.

Proven against a real cluster: `e2e/kubernetes/run.sh` mints a token in a
throwaway k3s and verifies it through this very config (needs Docker and Go).

## In the cluster

```yaml
# the pod mounts a token minted for your API's audience
volumes:
  - name: minimal-token
    projected:
      sources:
        - serviceAccountToken:
            audience: minimal-api
            expirationSeconds: 600
            path: token
```

(For a quick test: `kubectl -n ci create token deployer --audience=minimal-api`.)

## resolver.json

```json
{
  "oidc": [
    {
      "name": "kubernetes",
      "issuer": "https://kubernetes.default.svc.cluster.local",
      "jwks_url": "https://kubernetes.default.svc.cluster.local/openid/v1/jwks",
      "audience": "minimal-api",
      "roles_claim": "sub",
      "role_map": {
        "system:serviceaccount:ci:deployer": "editor"
      },
      "workspaces": ["acme"]
    }
  ]
}
```

- `sub` is `system:serviceaccount:<namespace>:<serviceaccount>` — the
  scoping claim. Any other service account, `default` included, maps to
  nothing and refuses.
- `issuer` must equal the cluster's `--service-account-issuer` exactly:
  read it from a token's `iss` (`kubectl create token … | cut -d. -f2 |
  base64 -d`).

## Watch out

- **Where are the keys?** A resolver *inside* the cluster can often read
  `/openid/v1/jwks` as above (RBAC permitting: bind
  `system:service-account-issuer-discovery`). A resolver *outside* must be
  given the keys another way: point `jwks_url` at a copy you serve, and
  re-serve it on key rotation.
- Default tokens mounted without a `projected` volume carry the Kubernetes
  API server's audience, not yours: set `audience: minimal-api`.

## Step by step

The whole flow is config-as-code in [e2e/kubernetes](../../e2e/kubernetes/)
— `run.sh` does all of this in a throwaway k3s; mirror it on your cluster:

1. **Create the service account** your workload runs as
   (`kubectl -n ci create serviceaccount deployer`).
2. **Mint a token for your API's audience** — either the `projected`
   volume above, or for a quick test
   `kubectl -n ci create token deployer --audience=minimal-api > token.txt`.
3. **Read the issuer out of that token** (`cut -d. -f2 | base64 -d`) and
   put it in the snippet verbatim; decide how the resolver reaches the
   JWKS (see Watch out).
4. **Check it**: `scripts/check-real-token.sh kubernetes token.txt` — the
   mapped service account gets in as `editor`; any other, `default`
   included, refuses.

## Status

- Proven against a real k3s-minted token end to end
  (`e2e/kubernetes/run.sh`), and the snippet against a locally signed token
  in the same shape (`internal/oidc/guides_test.go`).
