package httpapi

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/littlebitlabs/minimal-auth-resolver/internal/credential"
	"github.com/littlebitlabs/minimal-auth-resolver/internal/jwt/jwttest"
	"github.com/littlebitlabs/minimal-auth-resolver/internal/oidc"
)

const kcIssuer = "https://kc.example/realms/acme"

// withOIDC puts a Keycloak-shaped provider next to the fixture's Zitadel
// verifier, routed by issuer, and returns its signing key.
func withOIDC(t *testing.T, f *fixture) *jwttest.Key {
	t.Helper()
	key := jwttest.New(t, "ES256", "kc1")
	srv := httptest.NewServer(jwttest.JWKS(t, key))
	t.Cleanup(srv.Close)
	v, err := oidc.New(oidc.Config{
		Name: "keycloak", Issuer: kcIssuer, JWKSURL: srv.URL, Audience: "minimal-api",
		Algorithms: []string{"ES256"}, RolesClaim: "realm_access.roles",
		RoleMap: map[string]string{"kc-editor": "editor"}, Workspaces: []string{"acme"},
	})
	if err != nil {
		t.Fatal(err)
	}
	f.h.JWT = credential.ByIssuer{issuer: f.zv, kcIssuer: v}
	return key
}

func kcClaims(iss string) map[string]any {
	return map[string]any{
		"iss": iss, "sub": "kc-user-1", "aud": "minimal-api", "exp": time.Now().Add(time.Hour).Unix(),
		"realm_access": map[string]any{"roles": []string{"kc-editor"}},
	}
}

// Two identity providers at once: each token goes to its own verifier.
func TestTwoIssuersSideBySide(t *testing.T) {
	f := newFixture(t, pin)
	kc := withOIDC(t, f)

	w := f.call(t, "acme", kc.Sign(t, kcClaims(kcIssuer)), nil)
	wantCode(t, w, http.StatusOK)
	if w.Header().Get("X-User-ID") != "kc-user-1" || w.Header().Get("X-User-Roles") != "editor" {
		t.Fatalf("keycloak identity: %v", w.Header())
	}
	w = f.call(t, "acme", f.sign(t, validClaims()), nil)
	wantCode(t, w, http.StatusOK)
	if w.Header().Get("X-User-Roles") != "member" {
		t.Fatalf("zitadel roles = %q", w.Header().Get("X-User-Roles"))
	}
}

// A token signed by one provider but naming the other as issuer is routed to
// the other's verifier, which does not know the key: it never verifies.
func TestTokenNeverVerifiesUnderAnotherIssuer(t *testing.T) {
	f := newFixture(t, pin)
	kc := withOIDC(t, f)

	// Keycloak's key, claiming to be Zitadel (with Zitadel-shaped roles)
	cl := validClaims()
	wantCode(t, f.call(t, "acme", kc.Sign(t, cl), nil), http.StatusUnauthorized)
	// Zitadel's key, claiming to be Keycloak
	wantCode(t, f.call(t, "acme", f.sign(t, kcClaims(kcIssuer)), nil), http.StatusUnauthorized)
}

func TestUnknownIssuerIsNamed(t *testing.T) {
	f := newFixture(t, pin)
	kc := withOIDC(t, f)
	w := f.call(t, "acme", kc.Sign(t, kcClaims("https://stranger.example")), nil)
	wantCode(t, w, http.StatusUnauthorized)
	if !strings.Contains(w.Body.String(), "unknown_issuer") {
		t.Fatalf("body = %s, want unknown_issuer", w.Body.String())
	}
}
