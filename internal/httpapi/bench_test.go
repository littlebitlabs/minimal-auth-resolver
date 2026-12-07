// Benchmarks: the resolver sits on the critical path of every API
// call, so per-request cost is measured, not guessed.
package httpapi

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func benchFixture(b *testing.B) (*fixture, string) {
	b.Helper()
	f := newFixture(b, pin)
	tok := f.sign(b, validClaims())
	// prime the JWKS cache so the benchmark measures verification, not the fetch
	if w := f.call(b, "acme", tok, nil); w.Code != http.StatusOK {
		b.Fatalf("prime: %d %s", w.Code, w.Body.String())
	}
	return f, tok
}

// RS256 verify + claim parse, the cryptographic core of every request.
func BenchmarkVerifierVerify(b *testing.B) {
	f, tok := benchFixture(b)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := f.zv.VerifyToken(tok); err != nil {
			b.Fatal(err)
		}
	}
}

// The whole POST /auth/verify handler: routing, header parse, verify, store
// lookup, role mapping, response headers.
func BenchmarkHandlerVerify(b *testing.B) {
	f, tok := benchFixture(b)
	mux := f.h.Routes()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		req := httptest.NewRequest(http.MethodPost, "/auth/verify", nil)
		req.Header.Set("X-Trial-Slug", "acme")
		req.Header.Set("Authorization", "Bearer "+tok)
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			b.Fatalf("%d %s", w.Code, w.Body.String())
		}
	}
}

// The handler under concurrency: fresh-key verifications must scale across
// goroutines (RWMutex read path).
func BenchmarkHandlerVerifyParallel(b *testing.B) {
	f, tok := benchFixture(b)
	mux := f.h.Routes()
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			req := httptest.NewRequest(http.MethodPost, "/auth/verify", nil)
			req.Header.Set("X-Trial-Slug", "acme")
			req.Header.Set("Authorization", "Bearer "+tok)
			w := httptest.NewRecorder()
			mux.ServeHTTP(w, req)
			if w.Code != http.StatusOK {
				b.Fatalf("%d", w.Code)
			}
		}
	})
}

// Junk tokens at rate: the refusal path must stay cheap (and never hammer the
// issuer — the 30 s refetch throttle holds).
func BenchmarkHandlerJunkToken(b *testing.B) {
	f, _ := benchFixture(b)
	mux := f.h.Routes()
	junk := "eyJhbGciOiJSUzI1NiIsImtpZCI6Imp1bmsifQ.eyJpc3MiOiJ4In0.anVuaw"
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		req := httptest.NewRequest(http.MethodPost, "/auth/verify", nil)
		req.Header.Set("X-Trial-Slug", "acme")
		req.Header.Set("Authorization", "Bearer "+junk)
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, req)
		if w.Code != http.StatusUnauthorized {
			b.Fatalf("junk verified: %d", w.Code)
		}
	}
}

// Role extraction alone (string assembly per request).
func BenchmarkRolesCSV(b *testing.B) {
	f, tok := benchFixture(b)
	ident, err := f.zv.VerifyToken(tok)
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if ident.RolesCSV("Z-ORG-1") == "" {
			b.Fatal("no roles")
		}
	}
}

// Stress: a huge Authorization header must be bounded by the server, not
// read into memory. The real server config (main.go) keeps Go's default
// MaxHeaderBytes (1 MiB): a 2 MiB header is refused at the protocol level and
// a normal request still succeeds afterwards.
func TestHugeHeaderIsBounded(t *testing.T) {
	f := newFixture(t, pin)
	srv := httptest.NewUnstartedServer(f.h.Routes())
	srv.Config.ReadHeaderTimeout = 5 * 1e9
	srv.Start()
	defer srv.Close()

	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/auth/verify", nil)
	req.Header.Set("X-Trial-Slug", "acme")
	req.Header.Set("Authorization", "Bearer "+strings.Repeat("e", 2<<20))
	resp, err := srv.Client().Do(req)
	if err == nil {
		if resp.StatusCode != http.StatusRequestHeaderFieldsTooLarge {
			t.Fatalf("2 MiB header: got %d, want 431 (or a refused connection)", resp.StatusCode)
		}
		resp.Body.Close()
	}

	tok := f.sign(t, validClaims())
	req2, _ := http.NewRequest(http.MethodPost, srv.URL+"/auth/verify", nil)
	req2.Header.Set("X-Trial-Slug", "acme")
	req2.Header.Set("Authorization", "Bearer "+tok)
	resp2, err := srv.Client().Do(req2)
	if err != nil {
		t.Fatalf("normal request after the huge one: %v", err)
	}
	defer resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("normal request after the huge one: %d", resp2.StatusCode)
	}
}
