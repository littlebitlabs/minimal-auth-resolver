// Package oidc is the generic verifier for any OpenID Connect provider
// (Keycloak, Auth0, Okta, Entra ID, Cognito, …). Configuration, not code,
// says where a token keeps its user id, roles and tenant.
//
// Every rule fails closed: a token is refused unless it verifies, is meant
// for us (audience), may enter this workspace, and maps to at least one role.
package oidc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/littlebitlabs/minimal-auth-resolver/internal/credential"
	"github.com/littlebitlabs/minimal-auth-resolver/internal/jwt"
	"github.com/littlebitlabs/minimal-auth-resolver/internal/workspace"
)

// Config describes one identity provider.
type Config struct {
	// Name identifies this provider in logs and in a workspace's `tenants`.
	Name string `json:"name"`
	// Issuer must equal the token's iss, character for character.
	Issuer string `json:"issuer"`
	// JWKSURL is where the signing keys are. Empty = OIDC discovery.
	JWKSURL string `json:"jwks_url"`
	// Audience (required) is who the token must be meant for: your API's
	// identifier at the provider. Without it, a token the provider issued for
	// any other application would be accepted.
	Audience string `json:"audience"`
	// AudienceClaim is where to read it. Default "aud"; some providers put
	// the client id in another claim (Cognito access tokens: "client_id").
	AudienceClaim string `json:"audience_claim"`
	// Algorithms the provider signs with. Default ["RS256"].
	Algorithms []string `json:"algorithms"`
	// UserClaim holds the user id stamped into X-User-ID. Default "sub".
	UserClaim string `json:"user_claim"`
	// RolesClaim holds the provider's roles or groups: a list of strings, or
	// one string. A claim of exactly this name wins; otherwise the name is a
	// dotted path ("realm_access.roles").
	RolesClaim string `json:"roles_claim"`
	// RoleMap (required) turns a provider role or group into a Minimal role.
	// Only mapped roles count: a provider group named "admin" is nothing
	// here unless it is mapped.
	RoleMap map[string]string `json:"role_map"`

	// Which workspaces these tokens may enter. At least one of the two must
	// be set; with both, both must hold.

	// TenantClaim holds the token's tenant (org) id. The workspace must be
	// bound to that exact value: its `tenants[Name]`.
	TenantClaim string `json:"tenant_claim"`
	// Workspaces lists the workspace slugs this provider serves. ["*"] says
	// "every workspace" out loud.
	Workspaces []string `json:"workspaces"`

	// Token introspection (RFC 7662), for providers whose access tokens are
	// not signed JWTs. When IntrospectionURL is set, a bearer token that no
	// other rule claims is sent there, with the client credentials below.

	IntrospectionURL string `json:"introspection_url"`
	ClientID         string `json:"client_id"`
	// ClientSecretFile names a file holding the client secret.
	ClientSecretFile string `json:"client_secret_file"`
	// CacheSeconds keeps an "active" answer this long (never past the token's
	// own expiry). Default 0: ask every time. At most 300. A token revoked
	// at the provider keeps working here until its entry ends.
	CacheSeconds int `json:"cache_seconds"`
}

var nameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)

// validate fills the defaults and refuses anything that would make the
// verifier guess. A bad config must stop the resolver at start.
func (c *Config) validate() error {
	if !nameRe.MatchString(c.Name) {
		return fmt.Errorf("name %q: want lowercase letters, digits, _ or -, at most 32", c.Name)
	}
	if !isURL(c.Issuer) {
		return fmt.Errorf("issuer %q: want an http(s) URL", c.Issuer)
	}
	if c.JWKSURL != "" && !isURL(c.JWKSURL) { // empty = discovered
		return fmt.Errorf("jwks_url %q: want an http(s) URL", c.JWKSURL)
	}
	if c.Audience == "" {
		return errors.New("audience is required: without it a token issued for any other application would be accepted")
	}
	if c.AudienceClaim == "" {
		c.AudienceClaim = "aud"
	}
	if len(c.Algorithms) == 0 {
		c.Algorithms = []string{jwt.RS256}
	}
	for _, a := range c.Algorithms {
		if !jwt.Supported(a) {
			return fmt.Errorf("algorithm %q is not supported (RS256, ES256, EdDSA)", a)
		}
	}
	if c.UserClaim == "" {
		c.UserClaim = "sub"
	}
	if c.RolesClaim == "" {
		return errors.New("roles_claim is required")
	}
	if len(c.RoleMap) == 0 {
		return errors.New("role_map is required: only mapped roles count")
	}
	for from, to := range c.RoleMap {
		if from == "" || !credential.ValidRole(to) {
			return fmt.Errorf("role_map %q -> %q: not a usable role (letters, digits, _.:- up to 64)", from, to)
		}
	}
	if c.TenantClaim == "" && len(c.Workspaces) == 0 {
		return errors.New("say which workspaces this provider serves: set tenant_claim, or workspaces (a list of slugs, or [\"*\"] for all)")
	}
	if slices.Contains(c.Workspaces, "") {
		return errors.New("workspaces: empty slug")
	}
	return c.validateIntrospection()
}

// validateIntrospection: all of it or none of it. Half a setting is a typo,
// and a typo must not silently switch introspection off.
func (c *Config) validateIntrospection() error {
	if c.IntrospectionURL == "" {
		if c.ClientID != "" || c.ClientSecretFile != "" || c.CacheSeconds != 0 {
			return errors.New("client_id, client_secret_file and cache_seconds need introspection_url")
		}
		return nil
	}
	if !isURL(c.IntrospectionURL) {
		return fmt.Errorf("introspection_url %q: want an http(s) URL", c.IntrospectionURL)
	}
	if c.ClientID == "" || c.ClientSecretFile == "" {
		return errors.New("introspection needs client_id and client_secret_file")
	}
	if c.CacheSeconds < 0 || c.CacheSeconds > 300 {
		return errors.New("cache_seconds must be between 0 and 300")
	}
	return nil
}

func isURL(s string) bool {
	u, err := url.Parse(s)
	return err == nil && (u.Scheme == "https" || u.Scheme == "http") && u.Host != ""
}

// Verifier implements credential.Verifier for one provider.
type Verifier struct {
	cfg  Config
	Keys *jwt.KeySet
	Skew time.Duration

	// introspection only
	secret string
	client *http.Client
	cache  *credential.Cache
}

var _ credential.Verifier = (*Verifier)(nil)

// New validates the config and builds the verifier. It does not contact the
// provider: keys are fetched on first use, so a provider that is down at
// start does not stop the resolver.
func New(cfg Config) (*Verifier, error) {
	if err := cfg.validate(); err != nil {
		return nil, fmt.Errorf("oidc %q: %w", cfg.Name, err)
	}
	keys := jwt.NewKeySet(cfg.JWKSURL)
	keys.Issuer = cfg.Issuer
	v := &Verifier{cfg: cfg, Keys: keys, Skew: 30 * time.Second}
	if cfg.IntrospectionURL != "" {
		if err := v.setUpIntrospection(); err != nil {
			return nil, fmt.Errorf("oidc %q: %w", cfg.Name, err)
		}
	}
	return v, nil
}

// Issuer is the issuer this verifier answers for.
func (v *Verifier) Issuer() string { return v.cfg.Issuer }

// Verify authorizes a signed token for the workspace. Order: may this provider
// enter the workspace at all, then the token itself, then its claims.
func (v *Verifier) Verify(_ context.Context, ws *workspace.Record, raw string) (*credential.Identity, error) {
	if !v.serves(ws) {
		return nil, credential.ErrNotBound
	}
	payload, err := v.Keys.Verify(raw, v.cfg.Algorithms...)
	if err != nil {
		return nil, err
	}
	var std jwt.Claims
	var all map[string]any
	if err := json.Unmarshal(payload, &std); err != nil {
		return nil, fmt.Errorf("token: claims: %w", err)
	}
	if err := json.Unmarshal(payload, &all); err != nil {
		return nil, fmt.Errorf("token: claims: %w", err)
	}
	if err := std.Check(v.cfg.Issuer, v.Skew, time.Now()); err != nil {
		return nil, err
	}
	return v.judge(ws, std, all)
}

// judge decides what a genuine set of claims amounts to in this workspace:
// meant for us (audience), this tenant's, a usable user, at least one mapped
// role. Shared by signed tokens and introspection answers.
func (v *Verifier) judge(ws *workspace.Record, std jwt.Claims, all map[string]any) (*credential.Identity, error) {
	if !v.audienceOK(std, all) {
		return nil, fmt.Errorf("token: not issued for audience %q", v.cfg.Audience)
	}
	if !v.tenantOK(ws, all) {
		return nil, credential.ErrNoRoles // genuine token, another tenant's
	}
	user, _ := lookup(all, v.cfg.UserClaim).(string)
	if !credential.ValidUser(user) {
		return nil, fmt.Errorf("token: no usable user id in claim %q", v.cfg.UserClaim)
	}
	roles := v.roles(lookup(all, v.cfg.RolesClaim))
	if roles == "" {
		return nil, credential.ErrNoRoles
	}
	return &credential.Identity{UserID: user, Roles: roles}, nil
}

// serves reports whether this provider may enter the workspace: the slug must
// be listed (when a list is configured), and the workspace must carry a
// tenant binding (when tokens are matched by tenant).
func (v *Verifier) serves(ws *workspace.Record) bool {
	if len(v.cfg.Workspaces) > 0 &&
		!slices.Contains(v.cfg.Workspaces, "*") && !slices.Contains(v.cfg.Workspaces, ws.Slug) {
		return false
	}
	return v.cfg.TenantClaim == "" || ws.Tenants[v.cfg.Name] != ""
}

func (v *Verifier) audienceOK(std jwt.Claims, all map[string]any) bool {
	if v.cfg.AudienceClaim == "aud" {
		return std.Aud.Has(v.cfg.Audience)
	}
	got, _ := lookup(all, v.cfg.AudienceClaim).(string)
	return got == v.cfg.Audience
}

// tenantOK: the token's tenant must be the workspace's, exactly. A token
// without the claim never matches.
func (v *Verifier) tenantOK(ws *workspace.Record, all map[string]any) bool {
	if v.cfg.TenantClaim == "" {
		return true
	}
	got, _ := lookup(all, v.cfg.TenantClaim).(string)
	return got != "" && got == ws.Tenants[v.cfg.Name]
}

// roles maps the provider's roles to Minimal roles: sorted, comma-separated,
// unmapped ones dropped. A claim of any other shape yields nothing — the
// verifier never guesses.
func (v *Verifier) roles(claim any) string {
	var have []any
	switch c := claim.(type) {
	case string:
		have = []any{c}
	case []any:
		have = c
	}
	set := map[string]bool{}
	for _, h := range have {
		if s, ok := h.(string); ok {
			if to, ok := v.cfg.RoleMap[s]; ok {
				set[to] = true
			}
		}
	}
	out := make([]string, 0, len(set))
	for r := range set {
		out = append(out, r)
	}
	sort.Strings(out)
	return strings.Join(out, ",")
}

// lookup finds a claim. A top-level claim with exactly this name wins (claim
// names may contain dots: URL-shaped ones do). Otherwise the name is a dotted
// path into nested objects.
func lookup(claims map[string]any, name string) any {
	if v, ok := claims[name]; ok {
		return v
	}
	var cur any = claims
	for _, part := range strings.Split(name, ".") {
		m, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		cur = m[part]
	}
	return cur
}
