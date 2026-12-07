package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/littlebitlabs/minimal-auth-resolver/internal/credential"
	"github.com/littlebitlabs/minimal-auth-resolver/internal/oidc"
)

const oneProvider = `{"oidc":[{
  "name":"keycloak","issuer":"https://kc.example/realms/acme","audience":"minimal-api",
  "roles_claim":"realm_access.roles","role_map":{"kc-editor":"editor"},"workspaces":["acme"]}]}`

func writeConfig(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "resolver.json")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoadConfig(t *testing.T) {
	if c, err := loadConfig(""); err != nil || len(c.OIDC) != 0 {
		t.Fatalf("no file: %+v, %v", c, err)
	}
	c, err := loadConfig(writeConfig(t, oneProvider))
	if err != nil || len(c.OIDC) != 1 || c.OIDC[0].RoleMap["kc-editor"] != "editor" {
		t.Fatalf("one provider: %+v, %v", c, err)
	}
	// a misspelled setting must stop the start, not be ignored
	typo := strings.Replace(oneProvider, `"audience"`, `"audiance"`, 1)
	if _, err := loadConfig(writeConfig(t, typo)); err == nil {
		t.Fatal("a config with an unknown field was accepted")
	}
	if _, err := loadConfig(filepath.Join(t.TempDir(), "missing.json")); err == nil {
		t.Fatal("a missing config file was accepted")
	}
}

func TestJWTVerifiersFromEnvAndFile(t *testing.T) {
	t.Setenv("ZITADEL_ISSUER", "https://auth.example")
	t.Setenv("ZITADEL_PROJECT_ID", "123")
	t.Setenv("RESOLVER_CONFIG", writeConfig(t, oneProvider))
	routes, fb, err := providers()
	if err != nil || fb != nil {
		t.Fatalf("err = %v, fallback = %v", err, fb)
	}
	if got := issuers(routes); len(got) != 2 || got[0] != "https://auth.example" || got[1] != "https://kc.example/realms/acme" {
		t.Fatalf("issuers = %v", got)
	}
}

func TestJWTVerifiersRefuseUnsafeSetups(t *testing.T) {
	for name, env := range map[string]map[string]string{
		// an unpinned Zitadel audience accepts tokens minted for any project
		"zitadel without a project pin": {"ZITADEL_ISSUER": "https://auth.example"},
		// the same issuer twice: a token would have two verifiers
		"oidc reuses the zitadel issuer": {"ZITADEL_ISSUER": "https://kc.example/realms/acme", "ZITADEL_PROJECT_ID": "1",
			"RESOLVER_CONFIG": writeConfig(t, oneProvider)},
	} {
		for _, k := range []string{"ZITADEL_ISSUER", "ZITADEL_PROJECT_ID", "RESOLVER_CONFIG"} {
			t.Setenv(k, env[k])
		}
		if _, _, err := providers(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestAddOIDCRefusesDuplicates(t *testing.T) {
	base := oidc.Config{Name: "a", Issuer: "https://a.example", Audience: "api",
		RolesClaim: "roles", RoleMap: map[string]string{"r": "editor"}, Workspaces: []string{"*"}}
	sameName := base
	sameName.Issuer = "https://b.example"
	sameIssuer := base
	sameIssuer.Name = "b"
	for name, second := range map[string]oidc.Config{"same name": sameName, "same issuer": sameIssuer} {
		if _, err := addOIDC(credential.ByIssuer{}, []oidc.Config{base, second}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// an invalid provider stops the start too
	if _, err := addOIDC(credential.ByIssuer{}, []oidc.Config{{Name: "x"}}); err == nil {
		t.Error("an invalid provider was accepted")
	}
}

// fallbackConfig writes a config with a webhook and/or an introspection
// provider, each with its secret file.
func fallbackConfig(t *testing.T, webhook, introspection bool) string {
	t.Helper()
	secret := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(secret, []byte("test-secret-0123456789"), 0o600); err != nil {
		t.Fatal(err)
	}
	provider := `{"name":"okta","issuer":"https://okta.example","audience":"minimal-api",
	  "roles_claim":"groups","role_map":{"g":"editor"},"workspaces":["acme"]`
	if introspection {
		provider += `,"introspection_url":"https://okta.example/introspect","client_id":"c","client_secret_file":"` + secret + `"`
	}
	body := `{"oidc":[` + provider + `}]`
	if webhook {
		body += `,"webhook":{"url":"https://auth.example/verify","secret_file":"` + secret + `"}`
	}
	return writeConfig(t, body+`}`)
}

// A token no issuer claims can go to one place only.
func TestOneFallbackOnly(t *testing.T) {
	for name, c := range map[string]struct {
		webhook, introspection bool
		wantFallback, wantErr  bool
	}{
		"neither":       {false, false, false, false},
		"webhook":       {true, false, true, false},
		"introspection": {false, true, true, false},
		"both":          {true, true, false, true},
	} {
		t.Setenv("ZITADEL_ISSUER", "")
		t.Setenv("RESOLVER_CONFIG", fallbackConfig(t, c.webhook, c.introspection))
		_, fb, err := providers()
		if (err != nil) != c.wantErr || (fb != nil) != c.wantFallback {
			t.Errorf("%s: fallback = %v, err = %v", name, fb != nil, err)
		}
	}
}
