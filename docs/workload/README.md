# Workload identity

CI jobs and in-cluster services can prove who they are with the short-lived
OIDC token their platform mints — no stored secret to leak or rotate. Each
guide maps the claim that scopes the token (the repository, project or
service account) to a Minimal role; a token from anywhere else maps to
nothing and refuses with `403 no_role_in_workspace`.

```mermaid
flowchart LR
    J["CI job / pod"] -- "1 · mints an OIDC token<br/>(no stored secret)" --> T[Platform token service]
    T -- "2 · short-lived JWT, scoped to<br/>repo / project / service account" --> J
    J -- "3 · request + Bearer JWT" --> G[Gateway]
    G -- "4 · POST /auth/verify" --> R[Resolver]
    R -. "5 · platform's public JWKS" .-> T
    R -- "6 · X-User-ID names the repo / ref /<br/>service account that acted" --> G
    G -- "7 · request + identity headers" --> E[Engine]
```

| Platform | Guide | Checked against a real token? |
|---|---|---|
| Kubernetes | [kubernetes.md](kubernetes.md) | **Yes** — `e2e/kubernetes/run.sh` proves it against a real cluster (k3s) |
| GitHub Actions | [github-actions.md](github-actions.md) | **Yes** — checked against a real workflow token (2026-12-06, one-run throwaway repo; #18) |
| GitLab CI | [gitlab-ci.md](gitlab-ci.md) | Not yet (#18): needs a pipeline run; claim shape from GitLab's docs |

Every snippet is proven by `internal/oidc/guides_test.go` against a locally
signed token in the platform's documented claim shape, including the refusal
when the scoping claim names someone else.

Have a real token from a CI run? One command checks its guide against it
(the token never leaves your machine and is never kept):

```bash
scripts/check-real-token.sh github-actions token.txt
```
