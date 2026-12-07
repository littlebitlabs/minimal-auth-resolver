package metrics

import (
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

func scrape(t *testing.T, m *Metrics) string {
	t.Helper()
	w := httptest.NewRecorder()
	m.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if ct := w.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/plain; version=0.0.4") {
		t.Fatalf("Content-Type %q", ct)
	}
	return w.Body.String()
}

// sample is one line of the text format: name, optional labels, number.
var sample = regexp.MustCompile(`^[a-z_]+(\{[a-z_]+="[^"]*"(,[a-z_]+="[^"]*")*\})? [0-9.e+-]+$`)

func TestScrapeText(t *testing.T) {
	m := New()
	m.Counter("resolver_test_errors_total", "A count kept elsewhere.", func() uint64 { return 7 })
	m.Verify("jwt", "ok", 3*time.Millisecond)
	m.Verify("jwt", "ok", 20*time.Millisecond)
	m.Verify("jwt", "invalid_token", 5*time.Second) // slower than every bucket
	got := scrape(t, m)

	for _, want := range []string{
		"# TYPE resolver_verifies_total counter",
		`resolver_verifies_total{rung="jwt",reason="invalid_token"} 1`,
		`resolver_verifies_total{rung="jwt",reason="ok"} 2`,
		"# TYPE resolver_verify_duration_seconds histogram",
		`resolver_verify_duration_seconds_bucket{rung="jwt",le="0.001"} 0`,
		`resolver_verify_duration_seconds_bucket{rung="jwt",le="0.005"} 1`,
		`resolver_verify_duration_seconds_bucket{rung="jwt",le="0.025"} 2`,
		`resolver_verify_duration_seconds_bucket{rung="jwt",le="2.5"} 2`,
		`resolver_verify_duration_seconds_bucket{rung="jwt",le="+Inf"} 3`,
		`resolver_verify_duration_seconds_sum{rung="jwt"} 5.023`,
		`resolver_verify_duration_seconds_count{rung="jwt"} 3`,
		"resolver_test_errors_total 7",
	} {
		if !strings.Contains(got, want+"\n") {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
	for _, l := range strings.Split(strings.TrimSpace(got), "\n") {
		if !strings.HasPrefix(l, "# ") && !sample.MatchString(l) {
			t.Errorf("not a sample line: %q", l)
		}
	}
}

func TestNilCountsNothing(t *testing.T) {
	var m *Metrics
	m.Verify("jwt", "ok", time.Millisecond) // must not panic
}

func TestConcurrentUse(t *testing.T) {
	m := New()
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				m.Verify("token", "ok", time.Millisecond)
				scrape(t, m)
			}
		}()
	}
	wg.Wait()
	if got := scrape(t, m); !strings.Contains(got, `resolver_verifies_total{rung="token",reason="ok"} 1000`) {
		t.Errorf("lost counts:\n%s", got)
	}
}
