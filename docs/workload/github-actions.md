# GitHub Actions

A workflow asks GitHub for an OIDC token and sends it as the bearer. The
token names the repository and ref it was minted for; the `role_map` turns
exactly your repository into a role — any other repository maps to nothing.

## In the workflow

```yaml
permissions:
  id-token: write
steps:
  - name: call minimal
    run: |
      TOKEN=$(curl -sS -H "Authorization: Bearer $ACTIONS_ID_TOKEN_REQUEST_TOKEN" \
        "$ACTIONS_ID_TOKEN_REQUEST_URL&audience=minimal-api" | jq -r .value)
      curl -H "Authorization: Bearer $TOKEN" https://api.acme.example/…
```

## resolver.json

```json
{
  "oidc": [
    {
      "name": "github-actions",
      "issuer": "https://token.actions.githubusercontent.com",
      "audience": "minimal-api",
      "roles_claim": "repository",
      "role_map": {
        "octo-org/api": "editor"
      },
      "workspaces": ["acme"]
    }
  ]
}
```

- Signing keys come from GitHub's public discovery document; no `jwks_url`.
- `X-User-ID` is the token's `sub` (for example
  `repo:octo-org@123456/api@7890123:ref:refs/heads/main` — real tokens
  embed the owner's and repository's numeric ids), so the engine's records
  say which repository and ref acted.

## Pin a branch, not just a repository

Map the `sub` claim instead — it carries repository and ref in one string.
Copy the value out of a real token rather than building it from names: it
embeds the owner's and repository's numeric ids, which pin the exact
repository through renames:

```jsonc
"roles_claim": "sub",
"role_map": { "repo:octo-org@123456/api@7890123:ref:refs/heads/main": "editor" }
```

## Watch out

- Request the token **with `audience=minimal-api`**: the default audience is
  the repository owner's URL and will not match.
- A fork's pull-request run gets `repository` = the fork — it maps to
  nothing, which is exactly right.

## Step by step

How the 2026-12-06 real-token check ran, reusable as-is:

1. **Add the mint job** to a workflow (the snippet at the top, plus
   `workflow_dispatch:` under `on:` if you want to trigger it by hand).
   The job needs nothing but `permissions: id-token: write` — no secret,
   no app registration.
2. **Do not print the token**: GitHub masks it in job logs (it comes out
   as `***`). To get it out of a test run, write it to a file and upload
   a short-lived artifact instead:

   ```yaml
   - uses: actions/upload-artifact@v4
     with: { name: token, path: token.txt, retention-days: 1 }
   ```

3. **Run the workflow**, download the artifact, and check it within its
   5-minute lifetime: `scripts/check-real-token.sh github-actions
   token.txt`. Delete the artifact after.
4. **Pin tighter if you want**: copy the `sub` out of that real token for
   the pin-a-branch map above — it embeds the owner's and repository's
   numeric ids, which survive renames.

## Status

- Snippet proven against a locally signed token in GitHub's documented claim
  shape, and the issuer's real discovery document and JWKS answer as
  configured.
- Checked against a real workflow token (2026-12-06): a one-run throwaway
  public repo minted it with `audience=minimal-api`, and
  `scripts/check-real-token.sh github-actions` accepted it with the mapped
  role and refused the wrong workspace and a tampered copy (#18). What the
  real claims taught us: `sub` embeds owner and repository ids (the shape
  the examples above now show), and GitHub masks the minted token in job
  logs, so the run handed it over as a short-lived artifact instead.
