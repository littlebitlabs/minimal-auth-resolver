// Which identity providers this deployment trusts: Zitadel from the
// environment (the original, single-provider setup), and OIDC providers and
// a webhook from an optional JSON config file (RESOLVER_CONFIG).
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/littlebitlabs/minimal-auth-resolver/internal/credential"
	"github.com/littlebitlabs/minimal-auth-resolver/internal/jwt"
	"github.com/littlebitlabs/minimal-auth-resolver/internal/oidc"
	"github.com/littlebitlabs/minimal-auth-resolver/internal/webhook"
	"github.com/littlebitlabs/minimal-auth-resolver/internal/zitadel"
)

// fileConfig is the config file's shape.
type fileConfig struct {
	OIDC    []oidc.Config   `json:"oidc"`
	Webhook *webhook.Config `json:"webhook"`
}

// loadConfig reads the config file; no path means no file. Unknown fields are
// an error: a misspelled security setting must stop the start, not be
// silently ignored.
func loadConfig(path string) (*fileConfig, error) {
	if path == "" {
		return &fileConfig{}, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	defer f.Close()
	dec := json.NewDecoder(f)
	dec.DisallowUnknownFields()
	var c fileConfig
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("config %s: %w", path, err)
	}
	return &c, nil
}

// providers builds the bearer-token verifiers: the JWT verifiers keyed by
// issuer, and the fallback for tokens none of them claims (nil when there is
// none).
func providers() (credential.ByIssuer, credential.Verifier, error) {
	routes := credential.ByIssuer{}
	// env for a fixed deployment, _FILE for one whose issuer is computed at
	// first boot (the deployment's provisioning step writes it to a file)
	if issuer := envOrFile("ZITADEL_ISSUER"); issuer != "" {
		v, err := zitadelVerifier(issuer)
		if err != nil {
			return nil, nil, err
		}
		routes[issuer] = v
	}
	cfg, err := loadConfig(os.Getenv("RESOLVER_CONFIG"))
	if err != nil {
		return nil, nil, err
	}
	fallbacks, err := addOIDC(routes, cfg.OIDC)
	if err != nil {
		return nil, nil, err
	}
	if cfg.Webhook != nil {
		v, err := webhook.New(*cfg.Webhook)
		if err != nil {
			return nil, nil, err
		}
		fallbacks = append(fallbacks, fallback{"the webhook", v})
	}
	fb, err := oneFallback(fallbacks)
	return routes, fb, err
}

// fallback is a verifier that could take the tokens nothing else claims.
type fallback struct {
	name string
	v    credential.Verifier
}

// oneFallback: such a token carries nothing that says where it came from, so
// it can be sent to one place only. Two candidates is a config error, not a
// reason to try them in turn.
func oneFallback(c []fallback) (credential.Verifier, error) {
	switch len(c) {
	case 0:
		return nil, nil
	case 1:
		return c[0].v, nil
	}
	names := make([]string, len(c))
	for i, f := range c {
		names[i] = f.name
	}
	return nil, fmt.Errorf("tokens that no issuer claims can go to one place only, but %s are all configured for them", strings.Join(names, " and "))
}

func zitadelVerifier(issuer string) (*zitadel.Verifier, error) {
	projectID := envOrFile("ZITADEL_PROJECT_ID")
	if projectID == "" {
		// Unpinned audience = ANY valid token from this issuer verifies, whatever
		// client or project it was minted for. That is an authentication bypass
		// for every other app on the instance — refuse to start instead.
		return nil, errors.New("ZITADEL_PROJECT_ID (or ZITADEL_PROJECT_ID_FILE) is required with ZITADEL_ISSUER: it pins the token audience and the roles claim")
	}
	keys := jwt.NewKeySet(env("JWKS_URL", strings.TrimRight(issuer, "/")+"/oauth/v2/keys"))
	if u, err := url.Parse(issuer); err == nil {
		keys.Host = u.Host // Zitadel resolves its instance from Host
	}
	return &zitadel.Verifier{Issuer: issuer, ProjectID: projectID, Keys: keys, Skew: 30 * time.Second}, nil
}

// addOIDC adds one verifier per provider and returns those that also offer
// introspection. Two providers must never share a name (a workspace's tenant
// binding is keyed by it) or an issuer (a token must have exactly one
// verifier).
func addOIDC(routes credential.ByIssuer, providers []oidc.Config) ([]fallback, error) {
	var fallbacks []fallback
	names := map[string]bool{}
	for _, p := range providers {
		v, err := oidc.New(p)
		if err != nil {
			return nil, err
		}
		if names[p.Name] {
			return nil, fmt.Errorf("oidc %q: this name is used twice", p.Name)
		}
		if _, taken := routes[p.Issuer]; taken {
			return nil, fmt.Errorf("oidc %q: issuer %s is already configured", p.Name, p.Issuer)
		}
		names[p.Name] = true
		routes[p.Issuer] = v
		if in := v.Introspector(); in != nil {
			fallbacks = append(fallbacks, fallback{fmt.Sprintf("introspection at %q", p.Name), in})
		}
	}
	return fallbacks, nil
}

// issuers lists the trusted issuers, sorted, for the start-up log line.
func issuers(routes credential.ByIssuer) []string {
	out := make([]string, 0, len(routes))
	for iss := range routes {
		out = append(out, iss)
	}
	sort.Strings(out)
	return out
}
