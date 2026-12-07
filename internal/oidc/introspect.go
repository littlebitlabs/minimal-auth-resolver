package oidc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/littlebitlabs/minimal-auth-resolver/internal/credential"
	"github.com/littlebitlabs/minimal-auth-resolver/internal/jwt"
	"github.com/littlebitlabs/minimal-auth-resolver/internal/workspace"
)

// setUpIntrospection reads the client secret and builds the HTTP client.
func (v *Verifier) setUpIntrospection() error {
	raw, err := os.ReadFile(v.cfg.ClientSecretFile)
	if err != nil {
		return fmt.Errorf("client_secret_file: %w", err)
	}
	if v.secret = strings.TrimSpace(string(raw)); v.secret == "" {
		return errors.New("client_secret_file is empty")
	}
	v.cache = credential.NewCache(time.Duration(v.cfg.CacheSeconds) * time.Second)
	v.client = &http.Client{
		Timeout: 3 * time.Second,
		// Never follow a redirect: it would carry the caller's token and
		// the client secret to wherever the endpoint points.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return nil
}

// Introspector returns the verifier for tokens that are not signed JWTs, or
// nil when this provider has no introspection endpoint configured.
func (v *Verifier) Introspector() credential.Verifier {
	if v.cfg.IntrospectionURL == "" {
		return nil
	}
	return introspector{v}
}

// introspector judges a token by asking the provider about it (RFC 7662).
type introspector struct{ v *Verifier }

func (i introspector) Verify(ctx context.Context, ws *workspace.Record, raw string) (*credential.Identity, error) {
	v := i.v
	if !v.serves(ws) {
		return nil, credential.ErrNotBound
	}
	now := time.Now()
	if id, ok := v.cache.Get(ws.Slug, raw, now); ok {
		return id, nil
	}
	std, all, err := v.introspect(ctx, raw)
	if err != nil {
		return nil, err
	}
	// The provider said "active", but its answer is still checked like a
	// token's claims: the issuer when it is named, and the expiry.
	if std.Iss != "" && std.Iss != v.cfg.Issuer {
		return nil, fmt.Errorf("token: introspected iss %q != %q", std.Iss, v.cfg.Issuer)
	}
	var exp time.Time
	if std.Exp > 0 {
		if exp = time.Unix(int64(std.Exp), 0); now.Add(-v.Skew).After(exp) {
			return nil, errors.New("token: expired")
		}
	}
	id, err := v.judge(ws, std, all)
	if err != nil {
		return nil, err
	}
	v.cache.Put(ws.Slug, raw, id, now, exp)
	return id, nil
}

// introspect asks the provider. Only a clear "active": true is a yes; a
// provider that cannot be asked, or answers anything unexpected, is
// "unavailable" — never a guess.
func (v *Verifier) introspect(ctx context.Context, raw string) (jwt.Claims, map[string]any, error) {
	var std jwt.Claims
	form := url.Values{"token": {raw}, "token_type_hint": {"access_token"}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, v.cfg.IntrospectionURL, strings.NewReader(form.Encode()))
	if err != nil {
		return std, nil, unavailable("request: %v", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	req.SetBasicAuth(url.QueryEscape(v.cfg.ClientID), url.QueryEscape(v.secret)) // RFC 6749 §2.3.1 encoding
	resp, err := v.client.Do(req)
	if err != nil {
		return std, nil, unavailable("call: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		// 401 here means OUR client credentials are wrong, not the caller's token.
		return std, nil, unavailable("status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return std, nil, unavailable("read: %v", err)
	}
	var all map[string]any
	if json.Unmarshal(body, &all) != nil || json.Unmarshal(body, &std) != nil {
		return std, nil, unavailable("answer is not introspection JSON")
	}
	if active, _ := all["active"].(bool); !active {
		return std, nil, errors.New("token: not active")
	}
	return std, all, nil
}

// unavailable wraps credential.ErrUnavailable with a reason for the log.
func unavailable(format string, args ...any) error {
	return fmt.Errorf("introspection: %s: %w", fmt.Sprintf(format, args...), credential.ErrUnavailable)
}
