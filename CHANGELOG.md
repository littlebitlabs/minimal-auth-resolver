# CHANGELOG.md — Keep a Changelog (https://keepachangelog.com)

## [Unreleased]
### Added
### Changed
### Fixed

## [0.4.8] - 2026-12-12
### Added
### Changed
- The README and `docs/tenancy.md` state the routing: a JWT from an issuer you have not configured goes to the fallback when there is one, and is refused `unknown_issuer` only without one. The webhook section says the webhook is asked about such tokens too, and the `rung` field is described by who judged the credential.
### Fixed
- A JWT no configured provider claims, judged by the webhook or introspection fallback, is audited and counted with `rung: fallback`. It used to say `jwt`, which hid that the fallback had seen the credential.

## [0.4.7] - 2026-12-09
### Added
- `deploy/setup.sh` writes the deploy compose's secrets: a random Postgres password and the matching database URL. It never overwrites existing files.
- `scripts/check-version-refs.sh`: fails if the changelog's newest release is not `VERSION`, or any file still pins another version (`RESOLVER_VERSION=`, image tags, `resolver X.Y.Z`, release tags). `scripts/publish.sh` runs it on the tag and refuses to publish on a failure.
- A mandatory release checklist in CONTRIBUTING.md: the version-reference check, what the script cannot see (prose, other repositories, skills and notes that quote the version), and the checks after publishing.
### Changed
- `deploy/secrets/` is no longer committed (git-ignored). The compose does not start until `./setup.sh` has run, so a copy of `deploy/` can no longer ship with the `change-me` password. `smoke.sh` generates its own secrets in a temp directory.
- `scripts/mirror-sync.sh` reads the strings that must not survive from a file outside the repo (`$MIRROR_SCRUB_FILE`, default `~/.config/minimal-auth-resolver/mirror-scrub`; no file stops the sync) and is no longer part of the public export.
### Fixed
- `e2e/kubernetes/run.sh` removes the throwaway k3s with its anonymous volumes (`docker rm -f -v`); each run used to leave four behind.
- The pinned examples in `docs/deploy.md` and `deploy/docker-compose.published.yml` still said 0.4.5; they say 0.4.6.

## [0.4.6] - 2026-12-07
### Added
- `scripts/publish.sh`: builds the image from a release tag (any checkout) and
  pushes `minimal-auth-resolver:X.Y.Z` and `:latest` (amd64 + arm64) to the
  Littlebit Labs registry; `--dry-run` builds and checks only. Release steps
  are in CONTRIBUTING.md.
- `deploy/docker-compose.published.yml`: override that runs the published
  image instead of building it (`RESOLVER_VERSION` pins a release).

## [0.4.5] - 2026-12-07
### Changed
- CI runs on push and pull request now that the public copy is live (free for public repositories).
- `scripts/mirror-sync.sh` also fails the sync if a local path, the private account name or the owner's initials survive in the export, or if `MEMORY.md`, `PLAN.md` or `.claude` is still in it.
- Production-stack architecture diagram (light SVG shown; dark variant
  kept in `docs/img`) in the README's Deploy section, adapted from the
  minimal-skill-chain repo: subtitle generalized, identity-header list
  corrected to all six headers.

## [0.4.4] - 2026-12-07
### Added
- `scripts/mirror-sync.sh`: syncs the public copy
  (littlebitlabs/minimal-auth-resolver) from main — drops MEMORY/PLAN,
  rewrites the module path to `github.com/littlebitlabs/…`, proves the
  scrubbed tree builds and tests green, then appends one squashed
  Littlebit Labs-authored commit. No-ops when the mirror already matches.
### Changed
- Guide screenshots scrubbed of personal and account details before the
  public mirror: the owner's name and Okta org id, Auth0 tenant name and
  resource ids, Clerk workspace name and instance subdomain, Cognito pool and
  client ids, GitLab username. Replaced with placeholders in matching type;
  re-framed afterwards. An OCR sweep of all 26 files finds none of the
  original strings.
- `LICENSE` names the contributors under the copyright line. The year stays
  2026: the first commit of this code is from 2026, so a 2025 start would
  claim a year it did not exist.

## [0.4.3] - 2026-12-06
### Added
- `docs/architecture.md`: one picture of how the gateway (any of the
  supported ones), identity provider (any of them), resolver, Postgres and
  Minimal fit together, a per-request sequence diagram, and what each
  connection needs (including the resolver's outbound access to the
  provider). Linked from the README and `docs/deploy.md`.
- `docs/deploy.md` "Using your own gateway": the forward-auth contract
  (what to send, what 200 and refusals look like, fail closed when the
  resolver does not answer) and a checklist of gateway duties, for
  proxies other than the tested APISIX reference.

## [0.4.2] - 2026-12-06
### Changed
- Guide screenshots (26) re-framed in the Pitstop style: transparent margin,
  soft drop shadow, grey title bar, hairline border. Re-framed from the
  original screenshots, not on top of the earlier plain frame.
  `scripts/frame-screenshot.py` now uses that recipe and marks framed PNGs
  with a `framed=1` text chunk so re-runs skip them.

## [0.4.1] - 2026-12-06
### Added
- `scripts/frame-screenshot.py`: bakes a browser-window frame (title bar,
  dots, border, rounded corners) into a screenshot, in place and
  idempotent. GitHub strips CSS, so white-background screenshots melted
  into the page; the frame has to be in the PNG.
### Changed
- README opens with who this is for, the problem it solves and what it
  is not, then a "Supported identity providers" table linking every
  per-provider guide (and the workload-identity guides), a table of
  contents and a by-task guide table before any reference material. No
  section content changed.
- All 26 guide screenshots under `docs/providers/img` and
  `docs/workload/img` now carry the browser frame.
### Fixed

## [0.4.0] - 2026-12-06
### Added
- Deployment story (#30): `docs/deploy.md` (topology, `docker run`, TLS
  and ports, Postgres backup, upgrades), `deploy/docker-compose.yml` — a
  minimal real-use compose (APISIX + resolver + Postgres, DB-first,
  secrets via `*_FILE` files, only the gateway published) with its own
  README, a README "Deploy" section after Quick start, and
  `deploy/smoke.sh` proving the compose end to end locally (provision a
  workspace DB-first, one refused verify through the gateway, teardown).
  `scripts/check.sh` stays Docker-free.
### Changed
### Fixed

## [0.3.1] - 2026-12-06
### Added
- Gateway e2e pins that the credential (`Authorization`) is passed on to
  the engine — the behaviour `gateway/apisix/README.md` documents (strip
  it after `forward-auth` if your engine must not see it) was observed in
  the real-token full-chain check but never asserted.

## [0.3.0] - 2026-12-06
### Added
- `scripts/check-real-token.sh <guide> <token-file>`: checks any provider
  or workload guide against a real token — the guide's own snippet with
  only the tenant-specific values (issuer, audience, role-map key, tenant
  id) rewritten to the token's; the claim locations stay the guide's, so
  a provider that puts roles or tenant elsewhere fails the check. Verifies
  accept-with-mapped-role, wrong-workspace refusal and tampered-copy
  refusal. The token never leaves the machine and is never kept.
- `e2e/harness/run.sh`: proves the harness itself with locally minted
  tokens, once for a workspaces-list guide and once for a tenant-bound one.
- Step-by-step setup walkthroughs in every provider and workload guide:
  numbered dashboard steps with screenshots from the real 2026-12-06
  setups (Auth0, Okta, Clerk, Google, Cognito, GitLab), paste-ready
  CloudShell / CLI paths where no clicking is needed (Cognito,
  Kubernetes, GitHub Actions), and architecture diagrams (Mermaid) in
  the provider and workload READMEs: the end-to-end flow, the verify
  sequence, the workload-identity variant, and how the real-token
  harness checks a guide.
- DB-first workspace store (epic #25). With `DATABASE_URL` set,
  `WORKSPACES_FILE` is optional: unset or `none` starts the resolver on
  Postgres alone — empty seed, no chain, no file read (#26). A file that
  is named but missing, unreadable or empty stays fatal, and neither env
  set stays the startup error. Without the file fallback, a workspace-store
  outage refuses `503 verifier_unavailable` (never a 401): pgstore
  classifies every could-not-answer as `token.ErrStoreUnavailable` and the
  verify path maps exactly that; other store failures stay `500
  store_error`.
- `resolver workspace` CLI (#27): `add`, `bind`, `suspend`, `resume`,
  `list` — direct Postgres, no new HTTP surface, mirroring `resolver
  token`. In pgstore: `Upsert` (factored from the seed loop, which now
  reuses it), `SetStatus`, `List`. Upserts never touch `status`, so a
  suspension survives seeds, imports, re-adds and restarts.
- One-shot `resolver workspace import <file>` (#28): same reader as the
  seed (missing/unreadable/empty refuses before writing), same upsert,
  `status` never touched. Migration path: seed once or import once, then
  drop `WORKSPACES_FILE`.
- `e2e/gateway/run-dbonly.sh` + `dbonly.yml` (#29): the gateway e2e with
  NO workspaces.json mounted; workspaces provisioned with `resolver
  workspace add`. All checks pass.
- README (#29): DB-first quickstart, `Workspaces` section (CLI +
  migration), env table marks `WORKSPACES_FILE` optional-with-`DATABASE_URL`.
- `docs/tenancy.md`: every provider-to-workspace scoping combination in
  detail — single tenant, `["*"]`, shared multi-tenant provider, list and
  tenant together, several providers per workspace, Zitadel, workspace
  tokens, introspection/webhook — each binding in both spellings (file
  fragment and `resolver workspace` CLI), with the exact refusal for
  every mismatch.
### Changed
- Auth0 and Okta guides: checked against real tokens (2026-12-06, a free
  Auth0 tenant and a free Okta Integrator org). The real claims matched
  both guides exactly; each gained Watch outs reality taught — Auth0:
  `aud` is an array with `scope=openid`, Organizations needs the New
  Universal Login and in-organization role assignment; Okta: a fresh
  default authorization server has no access policy, and a `.*` groups
  filter includes `Everyone` (never map it).
- Cognito guide: checked against a real access token (2026-12-06, a
  throwaway Lite-tier pool, deleted after). The real claims matched the
  guide exactly — no `aud`, `client_id` and `cognito:groups` top-level.
  New Watch outs from the run: new pools default to the billed Essentials
  tier (Lite is the free one) and M2M app clients are billed per client;
  a user in no groups gets no `cognito:groups` claim at all; `username`
  is a readable alternative to the opaque `sub`.
- Google guide: checked against a real token (2026-12-06, minted through
  Google's OAuth 2.0 Playground). The snippet was right as written. The
  issuer Watch out now says it positively — the web authorization-code
  flow carries the scheme, older mobile-library flows may not — and a new
  note records that the resolver does not check `email_verified`.
- Clerk guide: checked against a real token (2026-12-06, a JWT template on
  a free dev instance). Reality fixed the guide twice: a template without
  explicit `o` claims mints tokens carrying no organization at all, and
  the `{{org.role}}` shortcode renders the prefixed `org:admin` — the
  guide now shows the full template JSON and maps the prefixed roles, and
  the lockstep test mints that shape.
- GitHub Actions guide: checked against a real workflow token
  (2026-12-06, one-run throwaway public repo, removed after). The real
  `sub` embeds owner and repository ids
  (`repo:owner@id/name@id:ref:…`); the guide's `sub` examples and the
  lockstep test now show that shape — the old name-only pin-a-branch
  example could never match a real token. Mapping the `repository` claim,
  the snippet's default, was right as documented.
- Schema DDL moved out of Go into embedded numbered files
  (`internal/pgstore/sql/*.sql`), run in name order at start, each
  idempotent: an upgrade is a new file, never a code edit (owner request).
- `resolver token mint`'s unknown-workspace error points at `resolver
  workspace add` instead of workspaces.json.
### Fixed

## [0.2.0] - 2026-12-06
### Added
- README: "Choosing how callers sign in" — a decision table from the kind
  of caller to the credential type and its guide.
- Provider guides (`docs/providers/`): Keycloak, Auth0, Okta, Entra ID,
  Cognito, Google, Clerk. Every guide's config snippet is read out of the
  guide and proven by `internal/oidc/guides_test.go` against a locally
  signed token in that provider's documented claim shape, including the
  refusal of someone else's claims. Keycloak's is also proven against a
  real Keycloak (`e2e/keycloak`); real-token checks for the hosted
  providers are tracked in #12.
- Workload-identity guides (`docs/workload/`): GitHub Actions, GitLab CI,
  Kubernetes — CI jobs and in-cluster services sign in with their
  platform's own OIDC token, scoped by repository / project / service
  account; no stored secret. GitHub's and GitLab's real discovery
  documents and JWKS were checked against the snippets (RS256, exact
  issuer); real CI tokens need a paid run and stay open in #18.
- `e2e/kubernetes`: the Kubernetes guide proven against a real cluster — a
  throwaway k3s mints projected service-account tokens and the resolver
  judges them through the guide's own snippet (right service account in as
  editor; wrong audience, other service account, tampered each refused).
### Changed
### Fixed

## [0.1.0] - 2026-12-06

### Added
- `VERSION` file (semver). The Dockerfile stamps it into the binary by
  default, and `resolver --version` prints it; release steps are documented
  in CONTRIBUTING.md. No image is published yet.
- Resolver source, lifted from the Pitstop resolver (0.4.0 behaviour):
  `POST /auth/verify` forward-auth target, Zitadel JWT rung, minted `mk_`
  workspace-token rung, file + Postgres workspace stores, `resolver token
  mint|list|revoke` CLI, per-address and per-workspace rate limits.
- MIT licence.
- Dockerfile that builds the resolver from source.
- `internal/credential`: one `Verifier` interface that every credential type
  implements. A new identity provider is a new `Verifier`.
- README: what the resolver does, configuration, gateway duties.
- `RESOLVER_TRUSTED_PROXIES`: which peers may name the client address in a
  header (IPs / CIDRs, or `none`; default loopback and private addresses).
- `scripts/check.sh`: gofmt, build, vet and race tests in one command.
- CI workflow (GitHub Actions) with the same checks on Go 1.22 and stable,
  plus a Docker image build. Parked: manual trigger only until the
  repository is public.

- `internal/jwt`: shared JWT and JWKS code for every JWT verifier, with
  ES256 and EdDSA next to RS256. The token's algorithm must be allowed by
  the caller, match the key's declared algorithm and fit the key's type.

- Workspaces can carry `tenants`: a binding per identity provider (verifier
  name -> tenant id). Stored in a new `tenants` column, added in place to
  existing databases.
- Tests for the Postgres store (run with `RESOLVER_TEST_DATABASE_URL`).

- `internal/oidc`: a config-driven verifier for any OpenID Connect provider
  (issuer, audience, role claim path, role map, tenant binding or workspace
  list). Bring your own identity provider without writing code.
- `RESOLVER_CONFIG`: a JSON file listing OIDC providers. Unknown fields,
  duplicate names or issuers, and unsafe settings stop the start.
- Several JWT issuers at once, routed by issuer (`credential.ByIssuer`); a
  token from an unconfigured issuer is refused as `401 unknown_issuer`.
- OIDC discovery for signing keys when no `jwks_url` is given.
- `e2e/keycloak`: an end-to-end test against a real Keycloak (Docker
  Compose, one command), with seeded realms and a working provider config.
- `internal/webhook`: a deployment's own HTTP endpoint can judge a
  credential (home-grown tokens, legacy keys) under a small versioned
  contract with a mandatory shared secret.
- Token introspection (RFC 7662) for OIDC providers whose access tokens are
  not signed JWTs: `introspection_url`, `client_id`, `client_secret_file`.
- A fallback rung: a bearer token that is neither `mk_` nor a JWT from a
  configured issuer goes to the webhook or the introspection provider (one
  of them, never both). Refusal `503 verifier_unavailable` when that
  service does not answer.
- Optional short cache of positive answers for the webhook and
  introspection (`cache_seconds`, default off).
- `RESOLVER_CLIENT_ADDR_HEADER`: the name of the header the gateway stamps
  with the client's address (default unchanged).
- Admin API for workspace tokens (`RESOLVER_ADMIN_LISTEN`): mint, list and
  revoke over HTTP, for a signed-in user holding `RESOLVER_ADMIN_ROLE`; a
  workspace token can never manage tokens. Minted roles are limited to
  `RESOLVER_ADMIN_TOKEN_ROLES`, lifetimes to 365 days.
- `SECURITY.md` (how to report, the rules kept, known limits) and
  `CONTRIBUTING.md` (build, test, commit format, adding a verifier).
- `gateway/apisix`: a reference Apache APISIX setup (standalone, no etcd)
  that strips client identity headers, takes the workspace from the host,
  overwrites the client address and asks the resolver on every request.
- `e2e/gateway`: an end-to-end test of the gateway duties through a real
  APISIX, with a stand-in engine that echoes what it receives.
- Audit log: one line per verify request and admin call (workspace,
  credential kind, user id, reason), never the credential or a hash of it.
- Metrics (`RESOLVER_METRICS_LISTEN`, off by default): Prometheus text with
  verifies by credential kind and reason, latency, signing-key fetch errors
  and workspace store errors. No new dependency.

### Changed
- Zitadel is optional: `ZITADEL_ISSUER` is needed only when Zitadel is used.
  The resolver refuses to start when no credential type is configured.
- Refusal texts no longer mention Zitadel or a Pitstop gateway route.
- A workspace no longer needs a `zitadel_org_id`. Without one the Zitadel
  path refuses it with `403 workspace_not_bound` (was `500
  workspace_misconfigured` for every credential type); workspace tokens work.
- Module path is now `github.com/littlebitlabs/minimal-auth-resolver`.
- Dependencies come from `go.mod` / `go.sum`; the vendored copy was dropped.
- Comments no longer point at private repositories or issue numbers.
- The Zitadel verifier uses the shared `internal/jwt` package (still RS256
  only). `exp` / `nbf` may be fractional numbers; out-of-range dates refuse.
- Zitadel is now one implementation of `credential.Verifier`, no longer wired
  into the HTTP handler. The workspace-token verifier implements it too.
- The JWT rung now looks up the workspace before verifying the token (the
  token rung always did). A junk JWT sent to an unknown workspace now reads
  `unknown_workspace` instead of `invalid_token`; both are still `401`.

### Fixed
- An identity provider outage read as the caller's fault: with no cached
  signing key, a good token got `401 invalid_token`. It is now
  `503 verifier_unavailable`, so an app never reads an outage as a bad
  login. A key cached within the last hour keeps verifying as before, and
  an unknown `kid` from a reachable issuer still refuses as `invalid_token`.
- A webhook answer with an unusable role is no longer quoted in the log: an
  endpoint that echoed the credential there would have written it out.
- Reference gateway: credentials in the URL (`pwt`, `access_token`,
  `lb-access-token`, `lb_access_token`) and the legacy `X-Power-Token` header
  are refused at the gateway (`401 deprecated_credential`). Before, they never
  reached the resolver but did reach the engine, even next to a valid token.
  Argument names are matched in any case (`?PWT=` too).
- A workspace suspended or deleted in Postgres is no longer served from the
  file seed while Postgres is down: the store chain remembers Postgres's
  refusals and repeats them through an outage.
- Rate-limit bypass: `X-Pitstop-Client-Addr` / `X-Forwarded-For` are believed
  only from a trusted proxy, and only their last entry counts. Any other
  caller is rate limited by its own connection address.
- README: the gateway must overwrite `X-Pitstop-Client-Addr`; the first draft
  called it optional, which would let clients dodge the rate limit.
