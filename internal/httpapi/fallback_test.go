package httpapi

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/littlebitlabs/minimal-auth-resolver/internal/credential"
	"github.com/littlebitlabs/minimal-auth-resolver/internal/workspace"
)

// stubVerifier answers every credential the same way and records what it saw.
type stubVerifier struct {
	id   *credential.Identity
	err  error
	seen []string
}

func (s *stubVerifier) Verify(_ context.Context, ws *workspace.Record, raw string) (*credential.Identity, error) {
	s.seen = append(s.seen, ws.Slug+"/"+raw)
	return s.id, s.err
}

// A bearer token nothing else claims goes to the fallback: one of no known
// shape, and a JWT from an issuer that is not configured.
func TestFallbackGetsUnclaimedBearerTokens(t *testing.T) {
	f := newFixture(t, pin)
	kc := withOIDC(t, f) // JWT rung routed by issuer
	fb := &stubVerifier{id: &credential.Identity{UserID: "fb-user", Roles: "editor"}}
	f.h.Fallback = fb

	stranger := kc.Sign(t, kcClaims("https://stranger.example"))
	for name, bearer := range map[string]string{"opaque token": "legacy-key-123", "JWT from an unknown issuer": stranger} {
		w := f.call(t, "acme", bearer, nil)
		wantCode(t, w, http.StatusOK)
		if w.Header().Get("X-User-ID") != "fb-user" || w.Header().Get("X-User-Roles") != "editor" {
			t.Fatalf("%s: headers = %v", name, w.Header())
		}
	}
	// it was asked about both, with the workspace and the raw credential
	if len(fb.seen) != 2 || !slices.Contains(fb.seen, "acme/legacy-key-123") || !slices.Contains(fb.seen, "acme/"+stranger) {
		t.Fatalf("fallback saw %v", fb.seen)
	}

	// what another rung claims never reaches the fallback
	wantCode(t, f.call(t, "acme", f.sign(t, validClaims()), nil), http.StatusOK)                  // a configured issuer
	wantCode(t, f.call(t, "acme", "mk_"+strings.Repeat("a", 43), nil), http.StatusNotImplemented) // the token rung
	if len(fb.seen) != 2 {
		t.Fatalf("the fallback was asked about a claimed credential: %v", fb.seen)
	}
}

// A JWT no configured issuer claims is judged by the fallback, so the audit
// line and the metrics say "fallback"; a JWT a provider claims stays "jwt".
func TestUnclaimedJWTIsAuditedAsTheFallbacks(t *testing.T) {
	f := newFixture(t, pin)
	kc := withOIDC(t, f)
	f.h.Fallback = &stubVerifier{err: fmt.Errorf("webhook: credential refused")}
	logs := captureLog(f.h)

	w := f.call(t, "acme", kc.Sign(t, kcClaims("https://stranger.example")), nil)
	wantCode(t, w, http.StatusUnauthorized)
	if !strings.Contains(w.Body.String(), "invalid_token") {
		t.Fatalf("unclaimed JWT, fallback refuses: %s", w.Body.String())
	}
	wantCode(t, f.call(t, "acme", kc.Sign(t, kcClaims(kcIssuer)), nil), http.StatusOK)

	got := auditLines(t, logs)
	if len(got) != 2 || got[0].Rung != "fallback" || got[0].Reason != "invalid_token" ||
		got[1].Rung != "jwt" || got[1].Reason != "ok" {
		t.Fatalf("audit lines = %+v, want fallback/invalid_token then jwt/ok", got)
	}
}

func TestFallbackRefusalsAreNamed(t *testing.T) {
	for name, c := range map[string]struct {
		err    error
		code   int
		reason string
	}{
		"backend down":      {fmt.Errorf("dial: %w", credential.ErrUnavailable), http.StatusServiceUnavailable, "verifier_unavailable"},
		"refused":           {fmt.Errorf("webhook: credential refused"), http.StatusUnauthorized, "invalid_token"},
		"no roles":          {credential.ErrNoRoles, http.StatusForbidden, "no_role_in_workspace"},
		"workspace unbound": {credential.ErrNotBound, http.StatusForbidden, "workspace_not_bound"},
	} {
		f := newFixture(t, pin)
		f.h.Fallback = &stubVerifier{err: c.err}
		w := f.call(t, "acme", "legacy-key-123", nil)
		if w.Code != c.code || !strings.Contains(w.Body.String(), c.reason) {
			t.Errorf("%s: %d %s, want %d %s", name, w.Code, w.Body.String(), c.code, c.reason)
		}
	}
}

// Without a fallback nothing changes: an opaque bearer is no credential, and
// an unknown issuer is named.
func TestNoFallbackKeepsTheOldAnswers(t *testing.T) {
	f := newFixture(t, pin)
	kc := withOIDC(t, f)
	w := f.call(t, "acme", "legacy-key-123", nil)
	if w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), "no_credential") {
		t.Fatalf("opaque bearer: %d %s", w.Code, w.Body.String())
	}
	w = f.call(t, "acme", kc.Sign(t, kcClaims("https://stranger.example")), nil)
	if w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), "unknown_issuer") {
		t.Fatalf("unknown issuer: %d %s", w.Code, w.Body.String())
	}
}
