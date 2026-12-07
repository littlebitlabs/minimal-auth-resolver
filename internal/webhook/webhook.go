// Package webhook lets a deployment's own HTTP endpoint judge a credential.
// It is the escape hatch for auth that is not OIDC: home-grown tokens, legacy
// sessions, API keys kept in someone else's system.
//
// The contract (version 1):
//
//	POST <url>
//	Authorization: Bearer <shared secret>
//	Content-Type: application/json
//	{"version": 1, "workspace": "<slug>", "credential": "<what the caller sent>"}
//
//	200 {"user_id": "<id>", "roles": ["editor", ...]}   the caller is this user
//	200 {"user_id": "<id>", "roles": []}                known, but no role here
//	401 or 403                                          not a valid credential
//
// Anything else — another status, a timeout, a body that does not fit —
// refuses the request as "unavailable": the resolver never guesses.
package webhook

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/littlebitlabs/minimal-auth-resolver/internal/credential"
	"github.com/littlebitlabs/minimal-auth-resolver/internal/workspace"
)

// Config describes the endpoint.
type Config struct {
	// URL of the endpoint. Use https unless it is on a private network: the
	// caller's credential and the shared secret travel in the request.
	URL string `json:"url"`
	// SecretFile (required) names a file holding the shared secret the
	// endpoint must check, so that only the resolver can ask it.
	SecretFile string `json:"secret_file"`
	// TimeoutMS bounds one call. Default 2000, at most 10000.
	TimeoutMS int `json:"timeout_ms"`
	// CacheSeconds keeps a positive answer this long. Default 0 (ask every
	// time), at most 300. A credential revoked at the endpoint keeps working
	// here until its entry ends.
	CacheSeconds int `json:"cache_seconds"`
}

// Verifier implements credential.Verifier by asking the endpoint.
type Verifier struct {
	url    string
	secret string
	client *http.Client
	cache  *credential.Cache
}

var _ credential.Verifier = (*Verifier)(nil)

// New validates the config and reads the secret. It does not call the
// endpoint: one that is down at start does not stop the resolver.
func New(cfg Config) (*Verifier, error) {
	u, err := url.Parse(cfg.URL)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return nil, fmt.Errorf("webhook: url %q: want an http(s) URL", cfg.URL)
	}
	if cfg.SecretFile == "" {
		return nil, errors.New("webhook: secret_file is required: without a secret anyone who can reach the endpoint can test credentials against it")
	}
	raw, err := os.ReadFile(cfg.SecretFile)
	if err != nil {
		return nil, fmt.Errorf("webhook: secret_file: %w", err)
	}
	secret := strings.TrimSpace(string(raw))
	if len(secret) < 16 {
		return nil, errors.New("webhook: the secret in secret_file is shorter than 16 characters")
	}
	if cfg.TimeoutMS == 0 {
		cfg.TimeoutMS = 2000
	}
	if cfg.TimeoutMS < 0 || cfg.TimeoutMS > 10_000 {
		return nil, errors.New("webhook: timeout_ms must be between 1 and 10000")
	}
	if cfg.CacheSeconds < 0 || cfg.CacheSeconds > 300 {
		return nil, errors.New("webhook: cache_seconds must be between 0 and 300")
	}
	return &Verifier{
		url:    cfg.URL,
		secret: secret,
		cache:  credential.NewCache(time.Duration(cfg.CacheSeconds) * time.Second),
		client: &http.Client{
			Timeout: time.Duration(cfg.TimeoutMS) * time.Millisecond,
			// Never follow a redirect: it would carry the caller's credential
			// and the shared secret to wherever the endpoint points.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

// Verify asks the endpoint about raw, unless a fresh answer is remembered.
func (v *Verifier) Verify(ctx context.Context, ws *workspace.Record, raw string) (*credential.Identity, error) {
	now := time.Now()
	if id, ok := v.cache.Get(ws.Slug, raw, now); ok {
		return id, nil
	}
	id, err := v.ask(ctx, ws.Slug, raw)
	if err != nil {
		return nil, err
	}
	v.cache.Put(ws.Slug, raw, id, now, time.Time{})
	return id, nil
}

// ask makes one call and turns the response into a verdict.
func (v *Verifier) ask(ctx context.Context, slug, raw string) (*credential.Identity, error) {
	body, _ := json.Marshal(map[string]any{"version": 1, "workspace": slug, "credential": raw})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, v.url, bytes.NewReader(body))
	if err != nil {
		return nil, unavailable("request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+v.secret)
	resp, err := v.client.Do(req)
	if err != nil {
		return nil, unavailable("call: %v", err)
	}
	defer resp.Body.Close()

	switch resp.StatusCode {
	case http.StatusOK:
		return identity(io.LimitReader(resp.Body, 64<<10))
	case http.StatusUnauthorized, http.StatusForbidden:
		return nil, fmt.Errorf("webhook: credential refused (status %d)", resp.StatusCode)
	}
	return nil, unavailable("status %d", resp.StatusCode)
}

// identity reads a 200 answer. The endpoint is trusted to decide, but what it
// returns still goes into headers the engine splits on commas, so every value
// is checked; an answer that does not fit the contract is not half-used.
func identity(body io.Reader) (*credential.Identity, error) {
	var ans struct {
		UserID string   `json:"user_id"`
		Roles  []string `json:"roles"`
	}
	if err := json.NewDecoder(body).Decode(&ans); err != nil {
		return nil, unavailable("answer is not the contract's JSON: %v", err)
	}
	if !credential.ValidUser(ans.UserID) {
		return nil, unavailable("answer has no usable user_id")
	}
	if len(ans.Roles) == 0 {
		return nil, credential.ErrNoRoles
	}
	for _, r := range ans.Roles {
		if !credential.ValidRole(r) {
			// The value is not logged: a broken endpoint might echo the
			// credential back in it.
			return nil, unavailable("answer has an unusable role")
		}
	}
	roles := append([]string(nil), ans.Roles...)
	sort.Strings(roles)
	return &credential.Identity{UserID: ans.UserID, Roles: strings.Join(roles, ",")}, nil
}

// unavailable wraps credential.ErrUnavailable with a reason for the log.
func unavailable(format string, args ...any) error {
	return fmt.Errorf("webhook: %s: %w", fmt.Sprintf(format, args...), credential.ErrUnavailable)
}
