package oidc

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/littlebitlabs/minimal-auth-resolver/internal/credential"
	"github.com/littlebitlabs/minimal-auth-resolver/internal/jwt/jwttest"
	"github.com/littlebitlabs/minimal-auth-resolver/internal/workspace"
)

const issuer = "https://idp.example/realms/acme"

// provider is a fake identity provider: one key, served as a JWKS.
type provider struct {
	key *jwttest.Key
	url string
}

func newProvider(t *testing.T, alg string) *provider {
	t.Helper()
	key := jwttest.New(t, alg, "k1")
	srv := httptest.NewServer(jwttest.JWKS(t, key))
	t.Cleanup(srv.Close)
	return &provider{key: key, url: srv.URL}
}

// keycloak is a Keycloak-shaped config: nested roles, every workspace listed.
func (p *provider) keycloak() Config {
	return Config{
		Name: "keycloak", Issuer: issuer, JWKSURL: p.url, Audience: "minimal-api",
		RolesClaim: "realm_access.roles",
		RoleMap:    map[string]string{"kc-editor": "editor", "kc-viewer": "viewer"},
		Workspaces: []string{"acme"},
	}
}

func claims(extra map[string]any) map[string]any {
	c := map[string]any{
		"iss": issuer, "sub": "user-1", "aud": "minimal-api",
		"exp":          time.Now().Add(time.Hour).Unix(),
		"realm_access": map[string]any{"roles": []string{"kc-editor", "offline_access"}},
	}
	for k, v := range extra {
		if v == nil {
			delete(c, k)
		} else {
			c[k] = v
		}
	}
	return c
}

var acme = &workspace.Record{Slug: "acme"}

func mustNew(t *testing.T, c Config) *Verifier {
	t.Helper()
	v, err := New(c)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestVerifyKeycloakShape(t *testing.T) {
	for _, alg := range []string{"RS256", "ES256", "EdDSA"} {
		p := newProvider(t, alg)
		cfg := p.keycloak()
		cfg.Algorithms = []string{alg}
		id, err := mustNew(t, cfg).Verify(context.Background(), acme, p.key.Sign(t, claims(nil)))
		if err != nil {
			t.Fatalf("%s: %v", alg, err)
		}
		// only the mapped role survives; offline_access is nothing here
		if id.UserID != "user-1" || id.Roles != "editor" {
			t.Fatalf("%s: identity = %+v", alg, id)
		}
	}
}

// Entra-shaped: roles at the top level, tenant in `tid`, and the workspace
// bound to that tenant.
func TestVerifyTenantBinding(t *testing.T) {
	p := newProvider(t, "RS256")
	v := mustNew(t, Config{
		Name: "entra", Issuer: issuer, JWKSURL: p.url, Audience: "minimal-api",
		UserClaim: "oid", RolesClaim: "roles", RoleMap: map[string]string{"Minimal.Editor": "editor"},
		TenantClaim: "tid",
	})
	tok := func(tid any) string {
		return p.key.Sign(t, claims(map[string]any{"oid": "obj-1", "roles": []string{"Minimal.Editor"}, "tid": tid}))
	}
	bound := &workspace.Record{Slug: "acme", Tenants: map[string]string{"entra": "tenant-A"}}

	id, err := v.Verify(context.Background(), bound, tok("tenant-A"))
	if err != nil || id.UserID != "obj-1" || id.Roles != "editor" {
		t.Fatalf("own tenant: %+v, %v", id, err)
	}
	// a genuine token with the right role, from someone else's tenant
	if _, err := v.Verify(context.Background(), bound, tok("tenant-B")); !errors.Is(err, credential.ErrNoRoles) {
		t.Fatalf("other tenant: err = %v, want ErrNoRoles", err)
	}
	// no tenant claim at all never matches
	if _, err := v.Verify(context.Background(), bound, tok(nil)); !errors.Is(err, credential.ErrNoRoles) {
		t.Fatalf("no tenant claim: err = %v, want ErrNoRoles", err)
	}
	// a workspace with no binding is refused outright, never "any tenant"
	for name, ws := range map[string]*workspace.Record{
		"no tenants":     {Slug: "acme"},
		"other provider": {Slug: "acme", Tenants: map[string]string{"okta": "tenant-A"}},
	} {
		if _, err := v.Verify(context.Background(), ws, tok("tenant-A")); !errors.Is(err, credential.ErrNotBound) {
			t.Fatalf("%s: err = %v, want ErrNotBound", name, err)
		}
	}
}

func TestVerifyWorkspaceList(t *testing.T) {
	p := newProvider(t, "RS256")
	tok := p.key.Sign(t, claims(nil))
	other := &workspace.Record{Slug: "other"}

	if _, err := mustNew(t, p.keycloak()).Verify(context.Background(), other, tok); !errors.Is(err, credential.ErrNotBound) {
		t.Fatalf("unlisted workspace: err = %v, want ErrNotBound", err)
	}
	all := p.keycloak()
	all.Workspaces = []string{"*"}
	if _, err := mustNew(t, all).Verify(context.Background(), other, tok); err != nil {
		t.Fatalf(`"*" must serve every workspace: %v`, err)
	}
}

func TestVerifyRefusals(t *testing.T) {
	p := newProvider(t, "RS256")
	v := mustNew(t, p.keycloak())
	stranger := jwttest.New(t, "RS256", "k1") // same kid, not the provider's key

	for name, c := range map[string]struct {
		tok  string
		want error // nil = any error
	}{
		"wrong audience":        {p.key.Sign(t, claims(map[string]any{"aud": "another-app"})), nil},
		"no audience":           {p.key.Sign(t, claims(map[string]any{"aud": nil})), nil},
		"wrong issuer":          {p.key.Sign(t, claims(map[string]any{"iss": "https://evil.example"})), nil},
		"expired":               {p.key.Sign(t, claims(map[string]any{"exp": time.Now().Add(-time.Hour).Unix()})), nil},
		"no exp":                {p.key.Sign(t, claims(map[string]any{"exp": nil})), nil},
		"forged signature":      {stranger.Sign(t, claims(nil)), nil},
		"no user id":            {p.key.Sign(t, claims(map[string]any{"sub": nil})), nil},
		"user id with a comma":  {p.key.Sign(t, claims(map[string]any{"sub": "a,b"})), nil},
		"user id not a string":  {p.key.Sign(t, claims(map[string]any{"sub": 42})), nil},
		"no roles claim":        {p.key.Sign(t, claims(map[string]any{"realm_access": nil})), credential.ErrNoRoles},
		"only unmapped roles":   {p.key.Sign(t, claims(map[string]any{"realm_access": map[string]any{"roles": []string{"admin"}}})), credential.ErrNoRoles},
		"roles of another type": {p.key.Sign(t, claims(map[string]any{"realm_access": map[string]any{"roles": map[string]any{"kc-editor": true}}})), credential.ErrNoRoles},
		"roles claim a number":  {p.key.Sign(t, claims(map[string]any{"realm_access": 7})), credential.ErrNoRoles},
	} {
		id, err := v.Verify(context.Background(), acme, c.tok)
		if err == nil {
			t.Errorf("%s: verified as %+v", name, id)
			continue
		}
		if c.want != nil && !errors.Is(err, c.want) {
			t.Errorf("%s: err = %v, want %v", name, err, c.want)
		}
	}
}

// Roles: several mapped ones come out sorted and de-duplicated; a single
// string claim counts as one role.
func TestRoleMapping(t *testing.T) {
	p := newProvider(t, "RS256")
	cfg := p.keycloak()
	cfg.RolesClaim = "groups"
	cfg.RoleMap = map[string]string{"g-view": "viewer", "g-edit": "editor", "g-edit-2": "editor"}
	v := mustNew(t, cfg)
	for name, c := range map[string]struct {
		groups any
		want   string
	}{
		"list":          {[]string{"g-view", "g-edit", "g-edit-2", "noise"}, "editor,viewer"},
		"single string": {"g-view", "viewer"},
	} {
		id, err := v.Verify(context.Background(), acme, p.key.Sign(t, claims(map[string]any{"groups": c.groups})))
		if err != nil || id.Roles != c.want {
			t.Errorf("%s: %+v, %v (want roles %q)", name, id, err, c.want)
		}
	}
}

// A claim whose NAME contains dots (URL-shaped, as Auth0's) is found by its
// exact name before the name is tried as a path.
func TestLookupPrefersExactName(t *testing.T) {
	all := map[string]any{
		"https://acme.example/roles": []any{"exact"},
		"a":                          map[string]any{"b": "nested"},
	}
	if got, _ := lookup(all, "https://acme.example/roles").([]any); len(got) != 1 {
		t.Fatalf("exact name not found: %v", got)
	}
	if lookup(all, "a.b") != "nested" {
		t.Fatal("dotted path not followed")
	}
	if lookup(all, "a.b.c") != nil || lookup(all, "x.y") != nil {
		t.Fatal("a missing path must be nil")
	}
}

// Providers that carry the client id outside `aud` (Cognito access tokens).
func TestAudienceInAnotherClaim(t *testing.T) {
	p := newProvider(t, "RS256")
	cfg := p.keycloak()
	cfg.AudienceClaim = "client_id"
	v := mustNew(t, cfg)
	ok := p.key.Sign(t, claims(map[string]any{"aud": nil, "client_id": "minimal-api"}))
	if _, err := v.Verify(context.Background(), acme, ok); err != nil {
		t.Fatalf("client_id audience refused: %v", err)
	}
	// `aud` is no longer what counts
	bad := p.key.Sign(t, claims(map[string]any{"client_id": "another-app"}))
	if _, err := v.Verify(context.Background(), acme, bad); err == nil {
		t.Fatal("wrong client_id verified")
	}
}

// With no jwks_url the keys are found through OIDC discovery, and a document
// that names another issuer is not believed.
func TestDiscovery(t *testing.T) {
	key := jwttest.New(t, "RS256", "k1")
	docIssuer := ""
	mux := http.NewServeMux()
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	mux.Handle("/jwks", jwttest.JWKS(t, key))
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"issuer": docIssuer, "jwks_uri": srv.URL + "/jwks"})
	})
	cfg := Config{Name: "disc", Issuer: srv.URL, Audience: "minimal-api",
		RolesClaim: "roles", RoleMap: map[string]string{"r": "editor"}, Workspaces: []string{"*"}}
	tok := key.Sign(t, claims(map[string]any{"iss": srv.URL, "roles": []string{"r"}}))

	docIssuer = "https://someone-else.example"
	if _, err := mustNew(t, cfg).Verify(context.Background(), acme, tok); err == nil {
		t.Fatal("a discovery document for another issuer was believed")
	}
	docIssuer = srv.URL
	if _, err := mustNew(t, cfg).Verify(context.Background(), acme, tok); err != nil {
		t.Fatalf("discovery: %v", err)
	}
}

// A config that would make the verifier guess must not start.
func TestNewRefusesUnsafeConfig(t *testing.T) {
	good := (&provider{url: "https://idp.example/jwks"}).keycloak()
	if _, err := New(good); err != nil {
		t.Fatalf("the base config must be valid: %v", err)
	}
	for name, mutate := range map[string]func(*Config){
		"no name":              func(c *Config) { c.Name = "" },
		"bad name":             func(c *Config) { c.Name = "Has Space" },
		"no issuer":            func(c *Config) { c.Issuer = "" },
		"issuer not a URL":     func(c *Config) { c.Issuer = "idp.example" },
		"bad jwks_url":         func(c *Config) { c.JWKSURL = "ftp://x/y" },
		"no audience":          func(c *Config) { c.Audience = "" },
		"unknown algorithm":    func(c *Config) { c.Algorithms = []string{"HS256"} },
		"alg none":             func(c *Config) { c.Algorithms = []string{"none"} },
		"no roles claim":       func(c *Config) { c.RolesClaim = "" },
		"no role map":          func(c *Config) { c.RoleMap = nil },
		"role with a comma":    func(c *Config) { c.RoleMap = map[string]string{"g": "editor,admin"} },
		"empty mapped role":    func(c *Config) { c.RoleMap = map[string]string{"g": ""} },
		"no workspace scope":   func(c *Config) { c.Workspaces = nil },
		"empty workspace slug": func(c *Config) { c.Workspaces = []string{""} },
	} {
		c := good
		mutate(&c)
		if _, err := New(c); err == nil {
			t.Errorf("%s: config accepted", name)
		} else if !strings.Contains(err.Error(), "oidc") {
			t.Errorf("%s: error does not name the provider: %v", name, err)
		}
	}
}
