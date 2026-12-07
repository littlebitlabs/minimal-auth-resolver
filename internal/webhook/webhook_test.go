package webhook

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/littlebitlabs/minimal-auth-resolver/internal/credential"
	"github.com/littlebitlabs/minimal-auth-resolver/internal/workspace"
)

const secret = "test-shared-secret-0123456789"

var acme = &workspace.Record{Slug: "acme"}

func secretFile(t *testing.T, value string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(p, []byte(value+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// endpoint is a fake customer endpoint: answer decides each response.
type endpoint struct {
	srv   *httptest.Server
	calls atomic.Int32
	last  struct{ auth, workspace, credential string }
}

func newEndpoint(t *testing.T, answer http.HandlerFunc) *endpoint {
	t.Helper()
	e := &endpoint{}
	e.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		e.calls.Add(1)
		var in struct {
			Version    int    `json:"version"`
			Workspace  string `json:"workspace"`
			Credential string `json:"credential"`
		}
		_ = json.NewDecoder(r.Body).Decode(&in)
		e.last.auth, e.last.workspace, e.last.credential = r.Header.Get("Authorization"), in.Workspace, in.Credential
		answer(w, r)
	}))
	t.Cleanup(e.srv.Close)
	return e
}

func (e *endpoint) verifier(t *testing.T, mutate func(*Config)) *Verifier {
	t.Helper()
	cfg := Config{URL: e.srv.URL, SecretFile: secretFile(t, secret)}
	if mutate != nil {
		mutate(&cfg)
	}
	v, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func answer(status int, body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}
}

func TestVerifyFollowsTheContract(t *testing.T) {
	e := newEndpoint(t, answer(200, `{"user_id":"u-1","roles":["viewer","editor"]}`))
	id, err := e.verifier(t, nil).Verify(context.Background(), acme, "legacy-key-123")
	if err != nil || id.UserID != "u-1" || id.Roles != "editor,viewer" {
		t.Fatalf("identity = %+v, %v", id, err)
	}
	// the endpoint was told who asks, for which workspace, about what
	if e.last.auth != "Bearer "+secret || e.last.workspace != "acme" || e.last.credential != "legacy-key-123" {
		t.Fatalf("request = %+v", e.last)
	}
}

func TestVerifyRefusals(t *testing.T) {
	for name, c := range map[string]struct {
		answer http.HandlerFunc
		want   error // nil = refused, but not as unavailable
	}{
		"401":                  {answer(401, ``), nil},
		"403":                  {answer(403, ``), nil},
		"no roles":             {answer(200, `{"user_id":"u","roles":[]}`), credential.ErrNoRoles},
		"500":                  {answer(500, ``), credential.ErrUnavailable},
		"404":                  {answer(404, ``), credential.ErrUnavailable},
		"not JSON":             {answer(200, `welcome`), credential.ErrUnavailable},
		"no user id":           {answer(200, `{"roles":["editor"]}`), credential.ErrUnavailable},
		"user id with a comma": {answer(200, `{"user_id":"a,b","roles":["editor"]}`), credential.ErrUnavailable},
		"role with a comma":    {answer(200, `{"user_id":"u","roles":["editor,admin"]}`), credential.ErrUnavailable},
		"roles not a list":     {answer(200, `{"user_id":"u","roles":"editor"}`), credential.ErrUnavailable},
		"redirect": {func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "https://elsewhere.example/", http.StatusFound)
		}, credential.ErrUnavailable},
	} {
		e := newEndpoint(t, c.answer)
		id, err := e.verifier(t, nil).Verify(context.Background(), acme, "cred")
		switch {
		case err == nil:
			t.Errorf("%s: verified as %+v", name, id)
		case c.want != nil && !errors.Is(err, c.want):
			t.Errorf("%s: err = %v, want %v", name, err, c.want)
		case c.want == nil && errors.Is(err, credential.ErrUnavailable):
			t.Errorf("%s: a plain refusal was reported as unavailable", name)
		}
	}
}

func TestVerifyTimesOutClosed(t *testing.T) {
	e := newEndpoint(t, func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(300 * time.Millisecond)
		_, _ = w.Write([]byte(`{"user_id":"u","roles":["editor"]}`))
	})
	v := e.verifier(t, func(c *Config) { c.TimeoutMS = 50 })
	if _, err := v.Verify(context.Background(), acme, "cred"); !errors.Is(err, credential.ErrUnavailable) {
		t.Fatalf("err = %v, want ErrUnavailable", err)
	}
}

// With a cache, a positive answer is reused; refusals are always asked again.
func TestCacheKeepsOnlyPositiveAnswers(t *testing.T) {
	ok := newEndpoint(t, answer(200, `{"user_id":"u","roles":["editor"]}`))
	v := ok.verifier(t, func(c *Config) { c.CacheSeconds = 60 })
	for i := 0; i < 3; i++ {
		if _, err := v.Verify(context.Background(), acme, "cred"); err != nil {
			t.Fatal(err)
		}
	}
	if n := ok.calls.Load(); n != 1 {
		t.Fatalf("endpoint asked %d times with a cache, want 1", n)
	}
	// another workspace is another question
	if _, err := v.Verify(context.Background(), &workspace.Record{Slug: "other"}, "cred"); err != nil || ok.calls.Load() != 2 {
		t.Fatalf("other workspace: %v, calls = %d", err, ok.calls.Load())
	}

	no := newEndpoint(t, answer(401, ``))
	v = no.verifier(t, func(c *Config) { c.CacheSeconds = 60 })
	for i := 0; i < 3; i++ {
		_, _ = v.Verify(context.Background(), acme, "cred")
	}
	if n := no.calls.Load(); n != 3 {
		t.Fatalf("a refusal was cached: %d calls, want 3", n)
	}
}

func TestNewRefusesUnsafeConfig(t *testing.T) {
	good := Config{URL: "https://auth.example/verify", SecretFile: secretFile(t, secret)}
	if _, err := New(good); err != nil {
		t.Fatalf("the base config must be valid: %v", err)
	}
	for name, mutate := range map[string]func(*Config){
		"no url":           func(c *Config) { c.URL = "" },
		"url not http(s)":  func(c *Config) { c.URL = "ftp://x/y" },
		"no secret file":   func(c *Config) { c.SecretFile = "" },
		"missing secret":   func(c *Config) { c.SecretFile = filepath.Join(t.TempDir(), "nope") },
		"short secret":     func(c *Config) { c.SecretFile = secretFile(t, "short") },
		"negative timeout": func(c *Config) { c.TimeoutMS = -1 },
		"huge timeout":     func(c *Config) { c.TimeoutMS = 60_000 },
		"huge cache":       func(c *Config) { c.CacheSeconds = 3600 },
		"negative cache":   func(c *Config) { c.CacheSeconds = -1 },
	} {
		c := good
		mutate(&c)
		if _, err := New(c); err == nil {
			t.Errorf("%s: config accepted", name)
		}
	}
}
