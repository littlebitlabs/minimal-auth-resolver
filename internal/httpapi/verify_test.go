package httpapi

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/littlebitlabs/minimal-auth-resolver/internal/jwt"
	"github.com/littlebitlabs/minimal-auth-resolver/internal/token"
	"github.com/littlebitlabs/minimal-auth-resolver/internal/workspace"
	"github.com/littlebitlabs/minimal-auth-resolver/internal/zitadel"
)

const (
	issuer  = "http://auth.localhost"
	pin     = "PROJ-1"
	pinRole = "urn:zitadel:iam:org:project:" + pin + ":roles"
)

type fixture struct {
	key *rsa.PrivateKey
	zv  *zitadel.Verifier // the JWT rung's concrete verifier, for direct tests
	h   *Handler
}

func newFixture(t testing.TB, projectPin string) *fixture {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	// JWKS endpoint serving the test key.
	jwks := map[string]any{"keys": []map[string]string{{
		"kid": "k1", "kty": "RSA", "alg": "RS256",
		"n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
		"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes()),
	}}}
	jwksSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(jwks)
	}))
	t.Cleanup(jwksSrv.Close)

	// Workspace file with one slug, org-pinned.
	dir := t.TempDir()
	wsPath := filepath.Join(dir, "workspaces.json")
	ws := `{"slugs":{"acme":{"org_id":"01ORG","project_id":"01PROJ","space_id":"01SPACE","feature_id":"01FEAT","zitadel_org_id":"Z-ORG-1"}}}`
	if err := os.WriteFile(wsPath, []byte(ws), 0o600); err != nil {
		t.Fatal(err)
	}
	store, err := workspace.NewFileStore(wsPath)
	if err != nil {
		t.Fatal(err)
	}

	zv := &zitadel.Verifier{
		Issuer: issuer, ProjectID: projectPin,
		Keys: jwt.NewKeySet(jwksSrv.URL), Skew: 30 * time.Second,
	}
	return &fixture{key: key, zv: zv, h: &Handler{
		Store: store,
		JWT:   zv,
		Log:   slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError})),
	}}
}

func b64(v any) string {
	b, _ := json.Marshal(v)
	return base64.RawURLEncoding.EncodeToString(b)
}

// sign builds an RS256 JWT with the fixture key.
func (f *fixture) sign(t testing.TB, claims map[string]any) string {
	t.Helper()
	head := b64(map[string]string{"alg": "RS256", "kid": "k1", "typ": "JWT"})
	payload := b64(claims)
	input := head + "." + payload
	h := sha256.Sum256([]byte(input))
	sig, err := rsa.SignPKCS1v15(rand.Reader, f.key, 5 /* crypto.SHA256 */, h[:])
	if err != nil {
		t.Fatal(err)
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func (f *fixture) call(t testing.TB, slug, bearer string, extra map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/auth/verify", nil)
	if slug != "" {
		req.Header.Set("X-Trial-Slug", slug)
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	for k, v := range extra {
		req.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	f.h.Routes().ServeHTTP(w, req)
	return w
}

// validClaims is a token minted for the PINNED project, with the roles in
// that project's own claim — exactly what the live Zitadel emits.
func validClaims() map[string]any {
	return map[string]any{
		"iss": issuer, "sub": "zit-sub-1", "exp": time.Now().Add(time.Hour).Unix(),
		"aud":             []string{pin},
		"minimal_user_id": "01USERULID0000000000000000",
		pinRole: map[string]map[string]string{
			"member":  {"Z-ORG-1": "acme.auth.localhost"},
			"premium": {"Z-OTHER": "other.example"},
		},
	}
}

func wantCode(t *testing.T, w *httptest.ResponseRecorder, want int) {
	t.Helper()
	if w.Code != want {
		t.Fatalf("code = %d, want %d (body %s)", w.Code, want, w.Body.String())
	}
}

// The contract an outage taught: the PLURAL X-User-Roles header is what
// the engine reads; missing it = engine 400. And roles are filtered to the
// workspace's org, so a role granted elsewhere never leaks in.
func TestVerifyHappyPathPluralRolesOrgFiltered(t *testing.T) {
	f := newFixture(t, pin)
	w := f.call(t, "acme", f.sign(t, validClaims()), nil)
	wantCode(t, w, http.StatusOK)
	for k, want := range map[string]string{
		"X-Org-ID": "01ORG", "X-Project-ID": "01PROJ", "X-Space-ID": "01SPACE",
		"X-Feature-ID": "01FEAT", "X-User-ID": "01USERULID0000000000000000",
		"X-User-Roles": "member", // premium filtered: granted in Z-OTHER only
		"X-User-Role":  "member",
	} {
		if got := w.Header().Get(k); got != want {
			t.Errorf("%s = %q, want %q", k, got, want)
		}
	}
}

func TestVerifyMissingSlugIs400(t *testing.T) {
	f := newFixture(t, pin)
	wantCode(t, f.call(t, "", f.sign(t, validClaims()), nil), http.StatusBadRequest)
}

func TestVerifyUnknownSlugIs401(t *testing.T) {
	f := newFixture(t, pin)
	wantCode(t, f.call(t, "ghost", f.sign(t, validClaims()), nil), http.StatusUnauthorized)
}

func TestVerifyTamperedTokenIs401(t *testing.T) {
	f := newFixture(t, pin)
	tok := f.sign(t, validClaims())
	wantCode(t, f.call(t, "acme", tok[:len(tok)-3]+"xxx", nil), http.StatusUnauthorized)
}

// Non-canonical base64url (same signature bytes, different string) must be
// refused: found live when swapping the last signature char still verified.
func TestVerifyNonCanonicalSignatureEncodingIs401(t *testing.T) {
	f := newFixture(t, pin)
	tok := f.sign(t, validClaims())
	last := tok[len(tok)-1:]
	// A 256-byte RS256 signature ends in a char with 4 unused trailing bits;
	// try the alphabet until one differs yet decodes to the same bytes.
	alphabet := "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	refused := 0
	for _, c := range alphabet {
		if string(c) == last {
			continue
		}
		w := f.call(t, "acme", tok[:len(tok)-1]+string(c), nil)
		if w.Code == http.StatusOK {
			t.Fatalf("variant %q verified: encoding is malleable", string(c))
		}
		refused++
	}
	if refused == 0 {
		t.Fatal("no variants exercised")
	}
}

// Go's Strict() decoder still ignores CR/LF: a newline-padded token must not
// verify as its clean twin (review finding on the F35 claim).
func TestVerifyNewlineInTokenIs401(t *testing.T) {
	f := newFixture(t, pin)
	tok := f.sign(t, validClaims())
	parts := strings.Split(tok, ".")
	for name, bad := range map[string]string{
		"in signature": parts[0] + "." + parts[1] + "." + parts[2][:10] + "\n" + parts[2][10:],
		"in payload":   parts[0] + "." + parts[1][:10] + "\r" + parts[1][10:] + "." + parts[2],
		"trailing":     tok + "\n",
	} {
		// httptest headers cannot carry a raw newline, so drive the verifier
		// directly: the HTTP layer would never see one but the library must not rely on that
		if _, err := f.zv.VerifyToken(bad); err == nil {
			t.Errorf("%s: newline-padded token verified", name)
		}
	}
}

func TestVerifyExpiredTokenIs401(t *testing.T) {
	f := newFixture(t, pin)
	cl := validClaims()
	cl["exp"] = time.Now().Add(-time.Hour).Unix()
	wantCode(t, f.call(t, "acme", f.sign(t, cl), nil), http.StatusUnauthorized)
}

// exp is mandatory: a signed token without one must not be "valid forever".
func TestVerifyMissingOrZeroExpIs401(t *testing.T) {
	f := newFixture(t, pin)
	cl := validClaims()
	delete(cl, "exp")
	wantCode(t, f.call(t, "acme", f.sign(t, cl), nil), http.StatusUnauthorized)
	cl["exp"] = 0
	wantCode(t, f.call(t, "acme", f.sign(t, cl), nil), http.StatusUnauthorized)
}

func TestVerifyWrongIssuerIs401(t *testing.T) {
	f := newFixture(t, pin)
	cl := validClaims()
	cl["iss"] = "http://evil.localhost"
	wantCode(t, f.call(t, "acme", f.sign(t, cl), nil), http.StatusUnauthorized)
}

func TestVerifyAudiencePinRefusesForeignProject(t *testing.T) {
	f := newFixture(t, pin)
	cl := validClaims()
	cl["aud"] = []string{"SOMEONE-ELSE"}
	wantCode(t, f.call(t, "acme", f.sign(t, cl), nil), http.StatusUnauthorized)
	cl["aud"] = []string{"SOMEONE-ELSE", pin} // among several: accepted
	wantCode(t, f.call(t, "acme", f.sign(t, cl), nil), http.StatusOK)
	cl["aud"] = pin // Zitadel may emit a plain string
	wantCode(t, f.call(t, "acme", f.sign(t, cl), nil), http.StatusOK)
	delete(cl, "aud")
	wantCode(t, f.call(t, "acme", f.sign(t, cl), nil), http.StatusUnauthorized)
}

// An unpinned verifier would accept a token minted for ANY project: the
// library itself must refuse, not rely on main.go to never build one.
func TestVerifyUnpinnedVerifierFailsClosed(t *testing.T) {
	f := newFixture(t, "")
	wantCode(t, f.call(t, "acme", f.sign(t, validClaims()), nil), http.StatusUnauthorized)
}

func TestVerifyNoRoleInWorkspaceOrgIs403(t *testing.T) {
	f := newFixture(t, pin)
	cl := validClaims()
	cl[pinRole] = map[string]map[string]string{"premium": {"Z-OTHER": "d"}}
	wantCode(t, f.call(t, "acme", f.sign(t, cl), nil), http.StatusForbidden)
}

// THE blocker: the aggregate claim spans every project the user holds roles
// in. With the pin set, a token that has the right audience but NO pinned
// roles used to fall through to it — another project's `admin` became ours.
func TestVerifyIgnoresAggregateRolesClaim(t *testing.T) {
	f := newFixture(t, pin)
	cl := validClaims()
	delete(cl, pinRole)
	cl["urn:zitadel:iam:org:project:roles"] = map[string]map[string]string{"admin": {"Z-ORG-1": "acme.auth.localhost"}}
	wantCode(t, f.call(t, "acme", f.sign(t, cl), nil), http.StatusForbidden)

	// also when the pinned claim is present but empty or unparseable
	cl[pinRole] = map[string]map[string]string{}
	wantCode(t, f.call(t, "acme", f.sign(t, cl), nil), http.StatusForbidden)
	cl[pinRole] = "not-a-role-map"
	wantCode(t, f.call(t, "acme", f.sign(t, cl), nil), http.StatusForbidden)
}

func TestVerifyIgnoresAnotherProjectsRolesClaim(t *testing.T) {
	f := newFixture(t, pin)
	cl := validClaims()
	delete(cl, pinRole)
	cl["urn:zitadel:iam:org:project:OTHER-PROJ:roles"] = map[string]map[string]string{"admin": {"Z-ORG-1": "d"}}
	wantCode(t, f.call(t, "acme", f.sign(t, cl), nil), http.StatusForbidden)
}

// A role whose org map is empty/absent must not match "every org".
func TestVerifyEmptyOrgMapRoleFailsClosed(t *testing.T) {
	f := newFixture(t, pin)
	cl := validClaims()
	cl[pinRole] = map[string]map[string]string{"admin": {}, "member": {"Z-ORG-1": "d"}}
	w := f.call(t, "acme", f.sign(t, cl), nil)
	wantCode(t, w, http.StatusOK)
	if got := w.Header().Get("X-User-Roles"); got != "member" {
		t.Fatalf("X-User-Roles = %q, want only the org-bound role", got)
	}
}

// X-User-Roles is a comma list the engine splits: a role KEY carrying a comma
// (or whitespace) must never be forwarded as several roles.
func TestVerifyRoleKeysWithSeparatorsAreDropped(t *testing.T) {
	f := newFixture(t, pin)
	cl := validClaims()
	cl[pinRole] = map[string]map[string]string{
		"member":        {"Z-ORG-1": "d"},
		"viewer,admin":  {"Z-ORG-1": "d"},
		"ops admin":     {"Z-ORG-1": "d"},
		"x\ny":          {"Z-ORG-1": "d"},
		"":              {"Z-ORG-1": "d"},
		"valid.key-1_a": {"Z-ORG-1": "d"},
	}
	w := f.call(t, "acme", f.sign(t, cl), nil)
	wantCode(t, w, http.StatusOK)
	if got := w.Header().Get("X-User-Roles"); got != "member,valid.key-1_a" {
		t.Fatalf("X-User-Roles = %q", got)
	}
}

// A workspace needs no Zitadel org to exist (it may use only workspace tokens
// or another provider). But the Zitadel rung must fail closed on it: with no
// org to filter by, "any role in any org" must never be the reading.
func TestWorkspaceWithoutZitadelOrg(t *testing.T) {
	f := newFixture(t, pin)
	p := filepath.Join(t.TempDir(), "w.json")
	if err := os.WriteFile(p, []byte(`{"slugs":{"loose":{"org_id":"O","project_id":"P","space_id":"S","feature_id":"F"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	st, err := workspace.NewFileStore(p)
	if err != nil {
		t.Fatal(err)
	}
	f.h.Store = st

	// a genuine Zitadel token, roles and all: refused by name
	w := f.call(t, "loose", f.sign(t, validClaims()), nil)
	wantCode(t, w, http.StatusForbidden)
	if !strings.Contains(w.Body.String(), "workspace_not_bound") {
		t.Fatalf("body = %s, want workspace_not_bound", w.Body.String())
	}

	// a workspace token for the same workspace works
	raw := "mk_" + strings.Repeat("a", 43)
	withTokens(f, fakeReg{byHash: map[string]*token.Row{"loose/" + token.Hash(raw): {Roles: "editor", MintedBy: "u1"}}}, 0)
	w = f.call(t, "loose", "", map[string]string{"LB-Access-Token": raw})
	wantCode(t, w, http.StatusOK)
	if got := w.Header().Get("X-User-Roles"); got != "editor" {
		t.Fatalf("X-User-Roles = %q", got)
	}
}

// The roles check itself fails closed too: an empty org id yields no roles.
func TestRolesCSVEmptyOrgFailsClosed(t *testing.T) {
	id := &zitadel.Identity{RolesByOrg: map[string]map[string]bool{"admin": {"Z-ORG-1": true}}}
	if got := id.RolesCSV(""); got != "" {
		t.Fatalf("RolesCSV(\"\") = %q, want none", got)
	}
}

func TestVerifyWorkspaceTokenPathIs501(t *testing.T) {
	f := newFixture(t, pin)
	wantCode(t, f.call(t, "acme", "", map[string]string{"LB-Access-Token": "lb-x"}), http.StatusNotImplemented)
}

func TestVerifyNoCredentialIs401(t *testing.T) {
	f := newFixture(t, pin)
	wantCode(t, f.call(t, "acme", "", nil), http.StatusUnauthorized)
}

// The JWT rung resolves the workspace before judging the token (a verifier
// judges a credential FOR a workspace), so an unknown slug is named even when
// the token is junk — the same order the token rung always had.
func TestVerifyJWTLooksUpWorkspaceFirst(t *testing.T) {
	f := newFixture(t, pin)
	w := f.call(t, "nope", "eyJunk.x.y", nil)
	wantCode(t, w, http.StatusUnauthorized)
	if !strings.Contains(w.Body.String(), "unknown_workspace") {
		t.Fatalf("body = %s, want unknown_workspace", w.Body.String())
	}
}

// An identity provider outage is the issuer's fault, not the caller's: with
// no signing key cached, a good token refuses 503 verifier_unavailable —
// never 401 invalid_token, which an app would read as a bad login.
func TestIssuerOutageIs503NotInvalidToken(t *testing.T) {
	f := newFixture(t, pin)
	tok := f.sign(t, validClaims())
	f.zv.Keys = jwt.NewKeySet("http://127.0.0.1:1/keys") // nothing listens; nothing cached
	w := f.call(t, "acme", tok, nil)
	wantCode(t, w, http.StatusServiceUnavailable)
	wantReason(t, w, "verifier_unavailable")
}

// A DB-only deployment has no file fallback: a workspace store that cannot
// answer is an outage, not a verdict. The refusal must be 503
// verifier_unavailable — never a 401 that blames the caller's credential.
// This is the no-chain test for #26: the store below IS the pgstore error,
// with nothing in front of it.
type downStore struct{}

func (downStore) Lookup(string) (*workspace.Record, error) {
	return nil, fmt.Errorf("%w: lookup acme: dial tcp 10.0.0.1:5432: connect: connection refused", token.ErrStoreUnavailable)
}

func TestVerifyDBOnlyOutageIs503(t *testing.T) {
	f := newFixture(t, pin)
	f.h.Store = downStore{}
	w := f.call(t, "acme", f.sign(t, validClaims()), nil)
	wantCode(t, w, http.StatusServiceUnavailable)
	wantReason(t, w, "verifier_unavailable")
}

// Only the classified outage maps to 503: any other store failure stays
// the generic 500, fail closed.
type brokenStore struct{}

func (brokenStore) Lookup(string) (*workspace.Record, error) {
	return nil, errors.New("pgstore: lookup acme: tenants: invalid character")
}

func TestVerifyOtherStoreFailureStays500(t *testing.T) {
	f := newFixture(t, pin)
	f.h.Store = brokenStore{}
	w := f.call(t, "acme", f.sign(t, validClaims()), nil)
	wantCode(t, w, http.StatusInternalServerError)
	wantReason(t, w, "store_error")
}
