package httpapi

// The audit line and the metrics: one line per verdict with who and why, and no
// credential, hash or secret anywhere in the log or the scrape.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/littlebitlabs/minimal-auth-resolver/internal/credential"
	"github.com/littlebitlabs/minimal-auth-resolver/internal/metrics"
	"github.com/littlebitlabs/minimal-auth-resolver/internal/oidc"
	"github.com/littlebitlabs/minimal-auth-resolver/internal/token"
	"github.com/littlebitlabs/minimal-auth-resolver/internal/webhook"
)

const (
	hookSecret   = "hook-shared-secret-0123456789"
	clientSecret = "introspection-client-secret-xyz"
)

// captureLog keeps everything the handler logs, at every level.
func captureLog(h *Handler) *bytes.Buffer {
	var logs bytes.Buffer
	h.Log = slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	return &logs
}

type auditLine struct {
	Msg, Workspace, Rung, User, Reason string
}

func auditLines(t *testing.T, logs *bytes.Buffer) []auditLine {
	t.Helper()
	var out []auditLine
	for _, raw := range strings.Split(strings.TrimSpace(logs.String()), "\n") {
		var l auditLine
		if err := json.Unmarshal([]byte(raw), &l); err != nil {
			t.Fatalf("log line is not JSON: %s", raw)
		}
		if l.Msg == "audit" {
			out = append(out, l)
		}
	}
	return out
}

// noSecrets fails if text holds any credential, its sha256, a JWT's payload or
// signature, or a configured secret.
func noSecrets(t *testing.T, where, text string, credentials []string) {
	t.Helper()
	secrets := []string{hookSecret, clientSecret}
	for _, c := range credentials {
		sum := sha256.Sum256([]byte(c))
		secrets = append(secrets, c, hex.EncodeToString(sum[:]))
		if parts := strings.Split(c, "."); len(parts) == 3 {
			secrets = append(secrets, parts[1], parts[2])
		}
	}
	for _, s := range secrets {
		if strings.Contains(text, s) {
			t.Errorf("%s contains a secret (%.12s…)", where, s)
		}
	}
}

func secretFile(t *testing.T, value string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(p, []byte(value), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// echoHook is a webhook that knows "good-…", and misbehaves on request. "echo-…"
// is the hostile case: it sends the credential back as a role.
func echoHook(t *testing.T) credential.Verifier {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var ask struct{ Credential string }
		body, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(body, &ask)
		switch kind, _, _ := strings.Cut(ask.Credential, "-"); kind {
		case "good":
			_, _ = w.Write([]byte(`{"user_id":"hook-user","roles":["editor"]}`))
		case "broken":
			w.WriteHeader(http.StatusInternalServerError)
		case "echo":
			_ = json.NewEncoder(w).Encode(map[string]any{"user_id": "u", "roles": []string{ask.Credential + " x"}})
		default:
			w.WriteHeader(http.StatusUnauthorized)
		}
	}))
	t.Cleanup(srv.Close)
	v, err := webhook.New(webhook.Config{URL: srv.URL, SecretFile: secretFile(t, hookSecret)})
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func mintRaw(t *testing.T) string {
	t.Helper()
	raw, err := token.Mint()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

type auditCase struct {
	name   string
	slug   string
	header map[string]string
	query  string
	want   auditLine
}

func send(h *Handler, c auditCase) {
	req := httptest.NewRequest(http.MethodPost, "/auth/verify"+c.query, nil)
	if c.slug != "" {
		req.Header.Set("X-Trial-Slug", c.slug)
	}
	for k, v := range c.header {
		req.Header.Set(k, v)
	}
	h.Routes().ServeHTTP(httptest.NewRecorder(), req)
}

func bearer(v string) map[string]string { return map[string]string{"Authorization": "Bearer " + v} }
func lb(v string) map[string]string     { return map[string]string{"LB-Access-Token": v} }

func line(slug, rung, user, reason string) auditLine {
	return auditLine{Msg: "audit", Workspace: slug, Rung: rung, User: user, Reason: reason}
}

func TestEveryVerdictIsAuditedAndNoCredentialIsLogged(t *testing.T) {
	f := newFixture(t, pin)
	logs := captureLog(f.h)
	f.h.Metrics = metrics.New()
	f.h.Fallback = echoHook(t)

	live, revoked, expired, noRoles, unknown := mintRaw(t), mintRaw(t), mintRaw(t), mintRaw(t), mintRaw(t)
	reg := fakeReg{byHash: map[string]*token.Row{
		"acme/" + token.Hash(live):    {MintedBy: "minter-1", Roles: "editor", ExpiresAt: futureTS()},
		"acme/" + token.Hash(revoked): {MintedBy: "minter-1", Roles: "editor", RevokedAt: pastTS()},
		"acme/" + token.Hash(expired): {MintedBy: "minter-1", Roles: "editor", ExpiresAt: pastTS()},
		"acme/" + token.Hash(noRoles): {MintedBy: "minter-1"},
	}}
	withTokens(f, reg, 600)

	good := f.sign(t, validClaims())
	oldClaims := validClaims()
	oldClaims["exp"] = time.Now().Add(-time.Hour).Unix()
	old := f.sign(t, oldClaims)
	otherClaims := validClaims()
	otherClaims["iss"] = "https://someone-else.test"
	other := f.sign(t, otherClaims)
	tampered := good[:len(good)-6] + "AAAAAA"

	const user = "01USERULID0000000000000000"
	cases := []auditCase{
		{name: "live token", slug: "acme", header: lb(live), want: line("acme", "token", "minter-1", "ok")},
		{name: "live token as bearer", slug: "acme", header: bearer(live), want: line("acme", "token", "minter-1", "ok")},
		{name: "revoked", slug: "acme", header: lb(revoked), want: line("acme", "token", "", "token_revoked")},
		{name: "expired", slug: "acme", header: lb(expired), want: line("acme", "token", "", "token_expired")},
		{name: "no roles", slug: "acme", header: lb(noRoles), want: line("acme", "token", "", "no_role_in_workspace")},
		{name: "never issued", slug: "acme", header: lb(unknown), want: line("acme", "token", "", "token_never_issued")},
		{name: "good JWT", slug: "acme", header: bearer(good), want: line("acme", "jwt", user, "ok")},
		{name: "expired JWT", slug: "acme", header: bearer(old), want: line("acme", "jwt", "", "invalid_token")},
		{name: "tampered JWT", slug: "acme", header: bearer(tampered), want: line("acme", "jwt", "", "invalid_token")},
		{name: "other issuer", slug: "acme", header: bearer(other), want: line("acme", "jwt", "", "invalid_token")},
		{name: "opaque accepted", slug: "acme", header: bearer("good-opaque-credential"), want: line("acme", "fallback", "hook-user", "ok")},
		{name: "opaque refused", slug: "acme", header: bearer("bad-opaque-credential"), want: line("acme", "fallback", "", "invalid_token")},
		{name: "endpoint broken", slug: "acme", header: bearer("broken-opaque-credential"), want: line("acme", "fallback", "", "verifier_unavailable")},
		{name: "endpoint echoes it", slug: "acme", header: bearer("echo-opaque-credential"), want: line("acme", "fallback", "", "verifier_unavailable")},
		{name: "legacy header", slug: "acme", header: map[string]string{"X-Power-Token": "legacy-credential-1"}, want: line("acme", "deprecated", "", "deprecated_credential")},
		{name: "query credential", slug: "acme", query: "?pwt=query-credential-1", want: line("acme", "deprecated", "", "deprecated_credential")},
		{name: "basic auth", slug: "acme", header: map[string]string{"Authorization": "Basic dXNlcjpwYXNz"}, want: line("acme", "none", "", "no_credential")},
		{name: "unknown workspace", slug: "nope", header: bearer(good), want: line("nope", "jwt", "", "unknown_workspace")},
		{name: "no slug", header: lb(live), want: line("", "none", "", "missing_slug")},
		{name: "a token where the slug goes", slug: live, header: lb(live), want: line("(not a slug)", "token", "", "unknown_workspace")},
		{name: "a JWT where the slug goes", slug: good, header: lb(live), want: line("(not a slug)", "token", "", "unknown_workspace")},
	}
	for _, c := range cases {
		send(f.h, c)
	}

	got := auditLines(t, logs)
	if len(got) != len(cases) {
		t.Fatalf("%d audit lines for %d requests:\n%s", len(got), len(cases), logs.String())
	}
	for i, c := range cases {
		if got[i] != c.want {
			t.Errorf("%s: audit = %+v, want %+v", c.name, got[i], c.want)
		}
	}

	credentials := []string{live, revoked, expired, noRoles, unknown, good, old, other, tampered,
		"good-opaque-credential", "bad-opaque-credential", "broken-opaque-credential",
		"echo-opaque-credential", "legacy-credential-1", "query-credential-1", "dXNlcjpwYXNz"}
	noSecrets(t, "the log", logs.String(), credentials)

	scraped := scrape(f.h.Metrics)
	noSecrets(t, "the scrape", scraped, credentials)
	for _, want := range []string{
		`resolver_verifies_total{rung="token",reason="ok"} 2`,
		`resolver_verifies_total{rung="jwt",reason="invalid_token"} 3`,
		`resolver_verifies_total{rung="fallback",reason="verifier_unavailable"} 2`,
		`resolver_verify_duration_seconds_count{rung="deprecated"} 2`,
	} {
		if !strings.Contains(scraped, want+"\n") {
			t.Errorf("scrape lacks %s:\n%s", want, scraped)
		}
	}
}

func scrape(m *metrics.Metrics) string {
	w := httptest.NewRecorder()
	m.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	return w.Body.String()
}

// Introspection, a failing token store and the rate limit: the other paths that
// log or refuse.
func TestFailuresAreAuditedWithoutTheCredential(t *testing.T) {
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"active":false}`))
	}))
	defer idp.Close()
	provider, err := oidc.New(oidc.Config{
		Name: "idp", Issuer: "https://idp.test", Audience: "api", RolesClaim: "roles",
		RoleMap: map[string]string{"e": "editor"}, Workspaces: []string{"*"},
		IntrospectionURL: idp.URL, ClientID: "resolver", ClientSecretFile: secretFile(t, clientSecret),
	})
	if err != nil {
		t.Fatal(err)
	}

	f := newFixture(t, pin)
	logs := captureLog(f.h)
	f.h.Fallback = provider.Introspector()
	withTokens(f, fakeReg{err: errors.New("dial tcp: connection refused")}, 600)
	f.h.AddrLimit = token.NewAddrLimiter(2)
	raw := mintRaw(t)

	for _, c := range []auditCase{
		{slug: "acme", header: lb(raw)},
		{slug: "acme", header: bearer("introspected-credential")},
		{slug: "acme", header: lb(raw)}, // over the limit
	} {
		send(f.h, c)
	}

	want := []auditLine{
		line("acme", "token", "", "token_store_unavailable"),
		line("acme", "fallback", "", "invalid_token"),
		line("acme", "none", "", "rate_limited"),
	}
	got := auditLines(t, logs)
	if len(got) != len(want) {
		t.Fatalf("audit lines: %+v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("audit[%d] = %+v, want %+v", i, got[i], want[i])
		}
	}
	noSecrets(t, "the log", logs.String(), []string{raw, "introspected-credential"})
}

// The admin API: refused and accepted calls are audited, and the minted token
// never reaches the log.
func TestAdminCallsAreAudited(t *testing.T) {
	f, a, _ := adminFixture(t)
	logs := captureLog(f.h)
	a.Log = f.h.Log
	owner, member := f.owner(t), f.sign(t, validClaims())

	w := adminCall(t, a, http.MethodPost, tokensPath, owner, `{"roles":["viewer"]}`, nil)
	var minted struct{ Token string }
	if err := json.Unmarshal(w.Body.Bytes(), &minted); err != nil || minted.Token == "" {
		t.Fatalf("mint: %d %s", w.Code, w.Body.String())
	}
	adminCall(t, a, http.MethodGet, tokensPath, member, "", nil)
	adminCall(t, a, http.MethodGet, tokensPath, minted.Token, "", nil)

	const user = "01USERULID0000000000000000"
	want := []auditLine{
		line("acme", "admin", user, "ok"),
		line("acme", "admin", user, "not_token_admin"),
		line("acme", "admin", "", "tokens_cannot_manage_tokens"),
	}
	got := auditLines(t, logs)
	if len(got) != len(want) {
		t.Fatalf("audit lines: %+v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("audit[%d] = %+v, want %+v", i, got[i], want[i])
		}
	}
	noSecrets(t, "the log", logs.String(), []string{owner, member, minted.Token})
}
