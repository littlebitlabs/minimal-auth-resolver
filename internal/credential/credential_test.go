package credential

import (
	"context"
	"encoding/base64"
	"errors"
	"testing"

	"github.com/littlebitlabs/minimal-auth-resolver/internal/workspace"
)

// named is a verifier that answers with its own name as the user id.
type named string

func (n named) Verify(context.Context, *workspace.Record, string) (*Identity, error) {
	return &Identity{UserID: string(n), Roles: "r"}, nil
}

func tokenFrom(iss string) string {
	enc := base64.RawURLEncoding.EncodeToString
	return enc([]byte(`{"alg":"RS256"}`)) + "." + enc([]byte(`{"iss":"`+iss+`"}`)) + ".sig"
}

func TestByIssuerRoutesToTheMatchingVerifier(t *testing.T) {
	routes := ByIssuer{"https://a.example": named("a"), "https://b.example": named("b")}
	for iss, want := range map[string]string{"https://a.example": "a", "https://b.example": "b"} {
		id, err := routes.Verify(context.Background(), &workspace.Record{}, tokenFrom(iss))
		if err != nil || id.UserID != want {
			t.Errorf("%s: %+v, %v", iss, id, err)
		}
	}
	for name, raw := range map[string]string{
		"unknown issuer": tokenFrom("https://c.example"),
		"near miss":      tokenFrom("https://a.example/"),
		"no issuer":      tokenFrom(""),
		"not a token":    "eyJunk",
	} {
		if _, err := routes.Verify(context.Background(), &workspace.Record{}, raw); !errors.Is(err, ErrUnknownIssuer) {
			t.Errorf("%s: err = %v, want ErrUnknownIssuer", name, err)
		}
	}
}

func TestValidRole(t *testing.T) {
	for role, want := range map[string]bool{
		"editor": true, "org:admin": true, "a.b-c_d": true,
		"": false, "a,b": false, "a b": false, "a\nb": false,
	} {
		if ValidRole(role) != want {
			t.Errorf("ValidRole(%q) = %v, want %v", role, !want, want)
		}
	}
}
