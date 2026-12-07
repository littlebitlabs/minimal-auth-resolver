# Contributing

## Before you start

- Small, pointed changes. One logical change per commit.
- Simple code over clever code. Short functions. Comments say *why*.
- This is an auth component: every change that touches a decision needs a test for the refusal, not only for the success.

## Build and check

```bash
scripts/check.sh
```

- Runs gofmt, build, vet and the race tests. It must pass before every commit.
- Go 1.22 or newer.

Postgres store tests need a throwaway database (they drop the resolver's tables):

```bash
docker run -d --rm --name resolver-test-pg -e POSTGRES_PASSWORD=pw -p 127.0.0.1:55432:5432 postgres:16-alpine
```

```bash
RESOLVER_TEST_DATABASE_URL='postgres://postgres:pw@127.0.0.1:55432/postgres?sslmode=disable' go test -p 1 ./internal/pgstore/
```

End-to-end test against a real Keycloak (needs Docker):

```bash
e2e/keycloak/run.sh
```

## Branches and commits

- Work on a branch: `<type>/<scope>-<short-description>`, for example `fix/oidc-audience-check`.
- Commit message: `<type>(<scope>): <summary, present tense, 72 characters or fewer>`. The body explains why.
- Types: `feat`, `fix`, `refactor`, `docs`, `test`, `chore`, `perf`.
- Scopes: the package or area — `credential`, `jwt`, `oidc`, `webhook`, `zitadel`, `token`, `workspace`, `pgstore`, `httpapi`, `resolver`, `e2e`, `ci`.
- Update `CHANGELOG.md` under `[Unreleased]` with the change.

## The rules a change must keep

- **Fail closed.** When in doubt, refuse. Never read "not configured" as "allow".
- **Header-only credentials.** No query strings.
- **Named refusals.** Add a reason to the handler rather than reusing a vague one; never reveal how close a guess was.
- **Bad configuration stops the start.** A setting that would make a verifier guess is an error, not a warning.
- **No secrets in the repository.** Secrets come from files named in configuration.
- **Standard library first.** A new dependency needs a strong reason.

## Adding a way to verify a credential

Most providers need no code: an OIDC provider or a webhook is configuration (see the [README](README.md)).

For a genuinely new credential type:

- Implement `credential.Verifier` in its own package under `internal/`:

```go
type Verifier interface {
    Verify(ctx context.Context, ws *workspace.Record, raw string) (*Identity, error)
}
```

- Return `credential.ErrNoRoles`, `ErrNotBound` or `ErrUnavailable` where they fit, so the handler can name the refusal.
- Check user ids and roles with `credential.ValidUser` and `credential.ValidRole` before returning them: they go into headers.
- Validate configuration in a `New` function and name the offending setting in the error.
- Wire it in `cmd/resolver/config.go` and route it in `internal/httpapi/verify.go`.
- Document it in the README: how to configure it, and every refusal it can cause.

## Releases

- `VERSION` holds the current version (semver: patch for fixes, minor for features, major for breaking changes). The binary and the Docker image stamp it at build; a plain `go build` prints `dev`:

```bash
go build -ldflags "-X main.version=$(cat VERSION)" -o resolver ./cmd/resolver
```

- To release, on `main`: bump `VERSION`, promote the changelog's `[Unreleased]` to `[X.Y.Z] - YYYY-MM-DD` with a fresh empty `[Unreleased]` above it, commit as `chore(release): bump version to vX.Y.Z [YYYY-MM-DD]`, then tag and push:

```bash
git tag -a "vX.Y.Z-YYYY-MM-DD" -m "resolver X.Y.Z"
```

```bash
git push origin main --follow-tags
```

- Then publish the image from the tag (needs Docker with buildx and a registry token with `write:package`, exported as `REGISTRY_USER` and `REGISTRY_TOKEN`, or a prior `docker login artifacts.littlebitlabs.com`):

```bash
scripts/publish.sh --dry-run   # build and check, push nothing
scripts/publish.sh             # pushes :X.Y.Z and :latest, amd64 + arm64
```

- Published images: `artifacts.littlebitlabs.com/littlebitlabs/minimal-auth-resolver`.

## Reporting a security problem

Not here, and not in a public issue: see [SECURITY.md](SECURITY.md).
