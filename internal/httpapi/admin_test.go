package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/littlebitlabs/minimal-auth-resolver/internal/token"
)

// memTokens is an in-memory token registry. It serves both the admin API
// (mint, list, revoke) and the verify path (token.Registry), so a minted
// token can be used end to end in these tests.
type memTokens struct {
	mu   sync.Mutex
	rows []token.Row
	err  error
}

func (m *memTokens) MintToken(_ context.Context, slug, hash, by, roles string, exp *time.Time) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.err != nil {
		return 0, m.err
	}
	id := int64(len(m.rows) + 1)
	m.rows = append(m.rows, token.Row{ID: id, Slug: slug, Hash: hash, MintedBy: by, Roles: roles, ExpiresAt: exp, CreatedAt: time.Now()})
	return id, nil
}

func (m *memTokens) ListTokens(_ context.Context, slug string) ([]token.Row, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []token.Row
	for _, r := range m.rows {
		if r.Slug == slug {
			out = append(out, r)
		}
	}
	return out, m.err
}

func (m *memTokens) RevokeToken(_ context.Context, slug string, id int64) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i, r := range m.rows {
		if r.Slug == slug && r.ID == id && r.RevokedAt == nil {
			now := time.Now()
			m.rows[i].RevokedAt = &now
			return true, nil
		}
	}
	return false, m.err
}

func (m *memTokens) Lookup(_ context.Context, slug, hash string) (*token.Row, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, r := range m.rows {
		if r.Slug == slug && r.Hash == hash {
			return &r, nil
		}
	}
	return nil, token.ErrNeverIssued
}

// adminFixture: the verify fixture's workspace and Zitadel verifier, an
// admin API on top, and one registry shared by both.
func adminFixture(t *testing.T) (*fixture, *Admin, *memTokens) {
	t.Helper()
	f := newFixture(t, pin)
	mem := &memTokens{}
	f.h.Tokens = &token.Verifier{Reg: mem}
	a := &Admin{
		Store: f.h.Store, JWT: f.h.JWT, Tokens: mem, Log: f.h.Log,
		Role: "owner", Mintable: map[string]bool{"viewer": true, "editor": true},
	}
	return f, a, mem
}

// owner is a token for a user holding "owner" in acme's own org.
func (f *fixture) owner(t *testing.T) string {
	t.Helper()
	cl := validClaims()
	cl[pinRole] = map[string]map[string]string{"owner": {"Z-ORG-1": "acme.auth.localhost"}}
	return f.sign(t, cl)
}

func adminCall(t *testing.T, a *Admin, method, path, bearer, body string, extra map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	for k, v := range extra {
		req.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	a.Routes().ServeHTTP(w, req)
	return w
}

const tokensPath = "/admin/workspaces/acme/tokens"

func wantRefusal(t *testing.T, name string, w *httptest.ResponseRecorder, code int, reason string) {
	t.Helper()
	if w.Code != code || !strings.Contains(w.Body.String(), reason) {
		t.Errorf("%s: %d %s, want %d %s", name, w.Code, strings.TrimSpace(w.Body.String()), code, reason)
	}
}

// The whole life of a token: an owner mints it, it works on the verify path,
// it is listed without its secret, it is revoked, and then it refuses.
func TestAdminTokenLifecycle(t *testing.T) {
	f, a, mem := adminFixture(t)
	owner := f.owner(t)

	w := adminCall(t, a, http.MethodPost, tokensPath, owner, `{"roles":["viewer","viewer"],"expires":"30d"}`, nil)
	if w.Code != http.StatusCreated || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("mint: %d %s (Cache-Control %q)", w.Code, w.Body.String(), w.Header().Get("Cache-Control"))
	}
	var minted struct {
		ID       int64      `json:"id"`
		Token    string     `json:"token"`
		Roles    []string   `json:"roles"`
		MintedBy string     `json:"minted_by"`
		Expires  *time.Time `json:"expires_at"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &minted); err != nil {
		t.Fatal(err)
	}
	if !token.IsShape(minted.Token) || minted.ID != 1 || len(minted.Roles) != 1 || minted.Roles[0] != "viewer" ||
		minted.MintedBy != "01USERULID0000000000000000" || minted.Expires == nil {
		t.Fatalf("mint answer = %+v", minted)
	}
	if d := time.Until(*minted.Expires); d < 29*24*time.Hour || d > 30*24*time.Hour {
		t.Fatalf("expires in %v, want 30 days", d)
	}
	// only the hash is stored
	if mem.rows[0].Hash != token.Hash(minted.Token) || strings.Contains(mem.rows[0].Hash, minted.Token) {
		t.Fatal("the store did not get the token's hash")
	}

	// the minted token works where tokens are used
	v := f.call(t, "acme", "", map[string]string{"LB-Access-Token": minted.Token})
	wantCode(t, v, http.StatusOK)
	if v.Header().Get("X-User-Roles") != "viewer" {
		t.Fatalf("minted token's roles = %q", v.Header().Get("X-User-Roles"))
	}

	// the list shows metadata, never the token or its hash
	w = adminCall(t, a, http.MethodGet, tokensPath, owner, "", nil)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"state":"live"`) ||
		strings.Contains(w.Body.String(), minted.Token) || strings.Contains(w.Body.String(), mem.rows[0].Hash) {
		t.Fatalf("list: %d %s", w.Code, w.Body.String())
	}

	w = adminCall(t, a, http.MethodDelete, tokensPath+"/1", owner, "", nil)
	if w.Code != http.StatusNoContent {
		t.Fatalf("revoke: %d %s", w.Code, w.Body.String())
	}
	wantRefusal(t, "revoked token on the verify path", f.call(t, "acme", "", map[string]string{"LB-Access-Token": minted.Token}),
		http.StatusUnauthorized, "token_revoked")
	wantRefusal(t, "revoke twice", adminCall(t, a, http.MethodDelete, tokensPath+"/1", owner, "", nil), http.StatusNotFound, "no_such_token")
	if w = adminCall(t, a, http.MethodGet, tokensPath, owner, "", nil); !strings.Contains(w.Body.String(), `"state":"revoked"`) {
		t.Fatalf("list after revoke: %s", w.Body.String())
	}
}

// A workspace token must never mint, list or revoke tokens — not even one
// that carries the admin role.
func TestAdminTokenCannotManageTokens(t *testing.T) {
	f, a, _ := adminFixture(t)
	a.Mintable["owner"] = true // even a token minted WITH the admin role
	w := adminCall(t, a, http.MethodPost, tokensPath, f.owner(t), `{"roles":["owner"]}`, nil)
	var minted struct{ Token string }
	if w.Code != http.StatusCreated || json.Unmarshal(w.Body.Bytes(), &minted) != nil {
		t.Fatalf("mint: %d %s", w.Code, w.Body.String())
	}
	for _, c := range []struct{ method, path string }{
		{http.MethodPost, tokensPath}, {http.MethodGet, tokensPath}, {http.MethodDelete, tokensPath + "/1"},
	} {
		wantRefusal(t, c.method+" with LB-Access-Token",
			adminCall(t, a, c.method, c.path, "", `{"roles":["viewer"]}`, map[string]string{"LB-Access-Token": minted.Token}),
			http.StatusForbidden, "tokens_cannot_manage_tokens")
		wantRefusal(t, c.method+" with Bearer mk_",
			adminCall(t, a, c.method, c.path, minted.Token, `{"roles":["viewer"]}`, nil),
			http.StatusForbidden, "tokens_cannot_manage_tokens")
		// a valid owner JWT does not make a token next to it acceptable
		wantRefusal(t, c.method+" with a JWT and a token",
			adminCall(t, a, c.method, c.path, f.owner(t), `{"roles":["viewer"]}`, map[string]string{"LB-Access-Token": minted.Token}),
			http.StatusForbidden, "tokens_cannot_manage_tokens")
	}
}

func TestAdminWhoMayManage(t *testing.T) {
	f, a, _ := adminFixture(t)
	elsewhere := validClaims()
	elsewhere[pinRole] = map[string]map[string]string{"owner": {"Z-OTHER": "other.example"}}

	for name, c := range map[string]struct {
		path, bearer string
		code         int
		reason       string
	}{
		"no credential":                  {tokensPath, "", http.StatusUnauthorized, "no_credential"},
		"opaque bearer":                  {tokensPath, "abc123", http.StatusUnauthorized, "no_credential"},
		"broken JWT":                     {tokensPath, "eyJunk.x.y", http.StatusUnauthorized, "invalid_token"},
		"member, not owner":              {tokensPath, f.sign(t, validClaims()), http.StatusForbidden, "not_token_admin"},
		"owner of another org":           {tokensPath, f.sign(t, elsewhere), http.StatusForbidden, "no_role_in_workspace"},
		"unknown workspace":              {"/admin/workspaces/nope/tokens", f.owner(t), http.StatusUnauthorized, "unknown_workspace"},
		"owner, wrong workspace in path": {"/admin/workspaces/nope/tokens", f.sign(t, validClaims()), http.StatusUnauthorized, "unknown_workspace"},
	} {
		wantRefusal(t, name, adminCall(t, a, http.MethodGet, c.path, c.bearer, "", nil), c.code, c.reason)
	}
}

func TestAdminMintChecksTheRequest(t *testing.T) {
	f, a, mem := adminFixture(t)
	owner := f.owner(t)
	for name, c := range map[string]struct {
		body   string
		code   int
		reason string
	}{
		"not JSON":             {`roles=viewer`, http.StatusBadRequest, "bad_request"},
		"unknown field":        {`{"roles":["viewer"],"minted_by":"someone-else"}`, http.StatusBadRequest, "bad_request"},
		"too big":              {`{"roles":["viewer"],"expires":"` + strings.Repeat("9", 5000) + `d"}`, http.StatusBadRequest, "bad_request"},
		"no roles":             {`{"roles":[]}`, http.StatusBadRequest, "bad_roles"},
		"role with a comma":    {`{"roles":["viewer,owner"]}`, http.StatusBadRequest, "bad_roles"},
		"role not mintable":    {`{"roles":["viewer","owner"]}`, http.StatusForbidden, "role_not_mintable"},
		"never expires":        {`{"roles":["viewer"],"expires":"never"}`, http.StatusBadRequest, "bad_expiry"},
		"longer than 365 days": {`{"roles":["viewer"],"expires":"366d"}`, http.StatusBadRequest, "bad_expiry"},
		"unreadable expiry":    {`{"roles":["viewer"],"expires":"soon"}`, http.StatusBadRequest, "bad_expiry"},
	} {
		wantRefusal(t, name, adminCall(t, a, http.MethodPost, tokensPath, owner, c.body, nil), c.code, c.reason)
	}
	if len(mem.rows) != 0 {
		t.Fatalf("a refused request minted %d token(s)", len(mem.rows))
	}

	// no expiry asked for: 90 days
	w := adminCall(t, a, http.MethodPost, tokensPath, owner, `{"roles":["editor"]}`, nil)
	if w.Code != http.StatusCreated || mem.rows[0].ExpiresAt == nil ||
		time.Until(*mem.rows[0].ExpiresAt) < 89*24*time.Hour || time.Until(*mem.rows[0].ExpiresAt) > 90*24*time.Hour {
		t.Fatalf("default expiry: %d %s", w.Code, w.Body.String())
	}
	// 365 days is allowed, exactly
	wantCode(t, adminCall(t, a, http.MethodPost, tokensPath, owner, `{"roles":["viewer"],"expires":"365d"}`, nil), http.StatusCreated)
}

func TestAdminRevokeChecksTheID(t *testing.T) {
	f, a, _ := adminFixture(t)
	for _, id := range []string{"abc", "0", "-1", "1.5", "99999999999999999999"} {
		wantRefusal(t, "id "+id, adminCall(t, a, http.MethodDelete, tokensPath+"/"+id, f.owner(t), "", nil),
			http.StatusBadRequest, "bad_id")
	}
	wantRefusal(t, "never minted", adminCall(t, a, http.MethodDelete, tokensPath+"/7", f.owner(t), "", nil),
		http.StatusNotFound, "no_such_token")
}

// A token belongs to its workspace: another workspace's admin cannot see or
// revoke it, even by id.
func TestAdminTokensStayInTheirWorkspace(t *testing.T) {
	f, a, mem := adminFixture(t)
	if _, err := mem.MintToken(context.Background(), "other", "h", "u", "viewer", nil); err != nil {
		t.Fatal(err)
	}
	w := adminCall(t, a, http.MethodGet, tokensPath, f.owner(t), "", nil)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"tokens":[]`) {
		t.Fatalf("acme's list shows another workspace's token: %s", w.Body.String())
	}
	wantRefusal(t, "revoke another workspace's token", adminCall(t, a, http.MethodDelete, tokensPath+"/1", f.owner(t), "", nil),
		http.StatusNotFound, "no_such_token")
	if mem.rows[0].RevokedAt != nil {
		t.Fatal("another workspace's token was revoked")
	}
}

func TestAdminStoreDown(t *testing.T) {
	f, a, mem := adminFixture(t)
	mem.err = errors.New("dial tcp: connection refused")
	for _, c := range []struct{ method, path, body string }{
		{http.MethodPost, tokensPath, `{"roles":["viewer"]}`}, {http.MethodGet, tokensPath, ""}, {http.MethodDelete, tokensPath + "/1", ""},
	} {
		wantRefusal(t, c.method, adminCall(t, a, c.method, c.path, f.owner(t), c.body, nil),
			http.StatusServiceUnavailable, "token_store_unavailable")
	}
}

// The admin limit is charged before anything else, refused or not.
func TestAdminRateLimit(t *testing.T) {
	_, a, _ := adminFixture(t)
	a.Limit = token.NewAddrLimiter(2)
	for i := 0; i < 2; i++ {
		wantCode(t, adminCall(t, a, http.MethodGet, tokensPath, "", "", nil), http.StatusUnauthorized)
	}
	wantRefusal(t, "third call", adminCall(t, a, http.MethodGet, tokensPath, "", "", nil), http.StatusTooManyRequests, "rate_limited")
}
