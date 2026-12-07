package oidc

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/littlebitlabs/minimal-auth-resolver/internal/credential"
	"github.com/littlebitlabs/minimal-auth-resolver/internal/workspace"
)

// idp is a fake RFC 7662 endpoint: answer is what it says about any token.
type idp struct {
	srv    *httptest.Server
	calls  atomic.Int32
	status int
	answer map[string]any
	gotID  string
	gotPW  string
	gotTok string
}

func newIDP(t *testing.T, answer map[string]any) *idp {
	t.Helper()
	p := &idp{status: http.StatusOK, answer: answer}
	p.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.calls.Add(1)
		p.gotID, p.gotPW, _ = r.BasicAuth()
		p.gotTok = r.FormValue("token")
		w.WriteHeader(p.status)
		_ = json.NewEncoder(w).Encode(p.answer)
	}))
	t.Cleanup(p.srv.Close)
	return p
}

func (p *idp) introspector(t *testing.T, mutate func(*Config)) credential.Verifier {
	t.Helper()
	secret := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(secret, []byte("client-secret-value\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := Config{
		Name: "okta", Issuer: issuer, Audience: "minimal-api",
		RolesClaim: "groups", RoleMap: map[string]string{"minimal-editors": "editor"},
		Workspaces:       []string{"acme"},
		IntrospectionURL: p.srv.URL, ClientID: "resolver", ClientSecretFile: secret,
	}
	if mutate != nil {
		mutate(&cfg)
	}
	in := mustNew(t, cfg).Introspector()
	if in == nil {
		t.Fatal("no introspector for a config with introspection_url")
	}
	return in
}

func active(extra map[string]any) map[string]any {
	a := map[string]any{
		"active": true, "iss": issuer, "sub": "user-1", "aud": "minimal-api",
		"exp": time.Now().Add(time.Hour).Unix(), "groups": []string{"minimal-editors"},
	}
	for k, v := range extra {
		if v == nil {
			delete(a, k)
		} else {
			a[k] = v
		}
	}
	return a
}

func TestIntrospectActiveToken(t *testing.T) {
	p := newIDP(t, active(nil))
	id, err := p.introspector(t, nil).Verify(context.Background(), acme, "opaque-token-1")
	if err != nil || id.UserID != "user-1" || id.Roles != "editor" {
		t.Fatalf("identity = %+v, %v", id, err)
	}
	// the provider was asked about this token, with our client credentials
	if p.gotTok != "opaque-token-1" || p.gotID != "resolver" || p.gotPW != "client-secret-value" {
		t.Fatalf("request: token %q, client %q/%q", p.gotTok, p.gotID, p.gotPW)
	}
}

func TestIntrospectRefusals(t *testing.T) {
	for name, c := range map[string]struct {
		answer map[string]any
		status int
		want   error // nil = refused, but not as unavailable
	}{
		"inactive":           {map[string]any{"active": false}, 200, nil},
		"active missing":     {map[string]any{"sub": "user-1"}, 200, nil},
		"active not a bool":  {active(map[string]any{"active": "true"}), 200, nil},
		"wrong audience":     {active(map[string]any{"aud": "another-app"}), 200, nil},
		"no audience":        {active(map[string]any{"aud": nil}), 200, nil},
		"another issuer":     {active(map[string]any{"iss": "https://evil.example"}), 200, nil},
		"expired":            {active(map[string]any{"exp": time.Now().Add(-time.Hour).Unix()}), 200, nil},
		"no user id":         {active(map[string]any{"sub": nil}), 200, nil},
		"no mapped role":     {active(map[string]any{"groups": []string{"other"}}), 200, credential.ErrNoRoles},
		"provider error":     {active(nil), 500, credential.ErrUnavailable},
		"our client refused": {active(nil), 401, credential.ErrUnavailable},
	} {
		p := newIDP(t, c.answer)
		p.status = c.status
		id, err := p.introspector(t, nil).Verify(context.Background(), acme, "tok")
		switch {
		case err == nil:
			t.Errorf("%s: verified as %+v", name, id)
		case c.want != nil && !errors.Is(err, c.want):
			t.Errorf("%s: err = %v, want %v", name, err, c.want)
		case c.want == nil && errors.Is(err, credential.ErrUnavailable):
			t.Errorf("%s: a refusal was reported as unavailable", name)
		}
	}
}

// The workspace rules are the provider's, whichever way the token is judged.
func TestIntrospectHonoursWorkspaceScope(t *testing.T) {
	p := newIDP(t, active(nil))
	in := p.introspector(t, nil)
	if _, err := in.Verify(context.Background(), &workspace.Record{Slug: "other"}, "tok"); !errors.Is(err, credential.ErrNotBound) {
		t.Fatalf("unlisted workspace: err = %v, want ErrNotBound", err)
	}
	if p.calls.Load() != 0 {
		t.Fatal("the provider was asked about a workspace it does not serve")
	}
}

// A cached "active" answer is reused, but never past the token's own expiry.
func TestIntrospectCache(t *testing.T) {
	p := newIDP(t, active(nil))
	in := p.introspector(t, func(c *Config) { c.CacheSeconds = 60 })
	for i := 0; i < 3; i++ {
		if _, err := in.Verify(context.Background(), acme, "tok"); err != nil {
			t.Fatal(err)
		}
	}
	if n := p.calls.Load(); n != 1 {
		t.Fatalf("provider asked %d times with a cache, want 1", n)
	}

	short := newIDP(t, active(map[string]any{"exp": time.Now().Add(-10 * time.Second).Unix()})) // inside the skew, already past
	in = short.introspector(t, func(c *Config) { c.CacheSeconds = 60 })
	for i := 0; i < 2; i++ {
		if _, err := in.Verify(context.Background(), acme, "tok"); err != nil {
			t.Fatal(err)
		}
	}
	if n := short.calls.Load(); n != 2 {
		t.Fatalf("an entry outlived the token's expiry: %d calls, want 2", n)
	}
}

func TestIntrospectionConfig(t *testing.T) {
	p := newProvider(t, "RS256")
	if mustNew(t, p.keycloak()).Introspector() != nil {
		t.Fatal("a provider without introspection_url offers introspection")
	}
	secret := filepath.Join(t.TempDir(), "s")
	if err := os.WriteFile(secret, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*Config){
		"url not http(s)": func(c *Config) { c.IntrospectionURL = "ftp://x" },
		"no client id":    func(c *Config) { c.IntrospectionURL = "https://x/i"; c.ClientSecretFile = secret },
		"no secret file":  func(c *Config) { c.IntrospectionURL = "https://x/i"; c.ClientID = "c" },
		"missing secret file": func(c *Config) {
			c.IntrospectionURL = "https://x/i"
			c.ClientID = "c"
			c.ClientSecretFile = secret + "-nope"
		},
		"client id without url": func(c *Config) { c.ClientID = "c" },
		"cache without url":     func(c *Config) { c.CacheSeconds = 30 },
		"huge cache": func(c *Config) {
			c.IntrospectionURL = "https://x/i"
			c.ClientID = "c"
			c.ClientSecretFile = secret
			c.CacheSeconds = 9999
		},
	} {
		c := p.keycloak()
		mutate(&c)
		if _, err := New(c); err == nil {
			t.Errorf("%s: config accepted", name)
		}
	}
}
