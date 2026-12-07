# GitLab CI

A job declares an `id_tokens` block and sends the minted token as the
bearer. The token names the project and ref; the `role_map` turns exactly
your project into a role.

## In .gitlab-ci.yml

```yaml
deploy:
  id_tokens:
    MINIMAL_TOKEN:
      aud: minimal-api
  script:
    - curl -H "Authorization: Bearer $MINIMAL_TOKEN" https://api.acme.example/…
```

## resolver.json

```json
{
  "oidc": [
    {
      "name": "gitlab-ci",
      "issuer": "https://gitlab.com",
      "audience": "minimal-api",
      "roles_claim": "project_path",
      "role_map": {
        "acme-group/api": "editor"
      },
      "workspaces": ["acme"]
    }
  ]
}
```

- Self-managed GitLab: the issuer is your instance's URL.
- `X-User-ID` is the token's `sub`
  (`project_path:acme-group/api:ref_type:branch:ref:main`): project and ref
  in the engine's records.

## Watch out

- A fresh free gitlab.com account cannot run shared-runner pipelines at
  all until **identity verification** (phone + SMS, or a credit card) —
  every pipeline fails instantly with "we need to verify your account",
  which gates this whole `id_tokens` flow (seen 2026-12-06).

## Pin a branch, not just a project

```jsonc
"roles_claim": "sub",
"role_map": { "project_path:acme-group/api:ref_type:branch:ref:main": "editor" }
```

## Step by step

The 2026-12-06 attempt, up to gitlab.com's wall:

1. **Create a project** (private is fine — the runner, not the
   visibility, is what matters):

   ![Create blank project](img/gitlab/01-new-project.png)

2. **Commit the `id_tokens` job** from the top of this guide as
   `.gitlab-ci.yml`, writing the token to `token.txt` with
   `artifacts: { paths: [token.txt], expire_in: 30 min }`:

   ![Committing .gitlab-ci.yml](img/gitlab/02-ci-yml.png)

3. **Run it** (Build → Pipelines). On a fresh free account every pipeline
   fails instantly until identity verification — this wall, not a config
   error:

   ![The identity-verification wall](img/gitlab/03-account-verification-required.png)

4. Once a pipeline runs: the job page → Browse artifacts → `token.txt`,
   then `scripts/check-real-token.sh gitlab-ci token.txt` within the
   token's lifetime.

## Status

- Snippet proven against a locally signed token in GitLab's documented claim
  shape, and gitlab.com's real discovery document and JWKS answer as
  configured. A real pipeline token still needs a run on GitLab (#18).
