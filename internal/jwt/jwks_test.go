package jwt

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sort"
	"sync"
	"testing"
	"time"
)

// jwksServer is a controllable issuer: it publishes one key at a time and can
// be made to fail, so rotation and outage behaviour can be asserted exactly.
type jwksServer struct {
	srv *httptest.Server

	mu      sync.Mutex
	key     *rsa.PrivateKey
	kid     string
	use     string
	alg     string
	status  int
	fetches int
	delay   time.Duration // simulated slow issuer
}

func newJWKSServer(t *testing.T, key *rsa.PrivateKey, kid string) *jwksServer {
	t.Helper()
	s := &jwksServer{key: key, kid: kid, alg: "RS256", status: http.StatusOK}
	s.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.fetches++
		if s.delay > 0 {
			time.Sleep(s.delay)
		}
		if s.status != http.StatusOK {
			w.WriteHeader(s.status)
			return
		}
		k := map[string]string{
			"kid": s.kid, "kty": "RSA", "alg": s.alg, "use": s.use,
			"n": base64.RawURLEncoding.EncodeToString(s.key.N.Bytes()),
			"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(s.key.E)).Bytes()),
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{k}})
	}))
	t.Cleanup(s.srv.Close)
	return s
}

func (s *jwksServer) publish(key *rsa.PrivateKey, kid string) {
	s.mu.Lock()
	s.key, s.kid = key, kid
	s.mu.Unlock()
}
func (s *jwksServer) fail(code int)        { s.mu.Lock(); s.status = code; s.mu.Unlock() }
func (s *jwksServer) count() int           { s.mu.Lock(); defer s.mu.Unlock(); return s.fetches }
func (s *jwksServer) slow(d time.Duration) { s.mu.Lock(); s.delay = d; s.mu.Unlock() }

func genKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func tokenFor(t *testing.T, key *rsa.PrivateKey, kid string) string {
	t.Helper()
	enc := func(v any) string { b, _ := json.Marshal(v); return base64.RawURLEncoding.EncodeToString(b) }
	in := enc(map[string]string{"alg": "RS256", "kid": kid}) + "." + enc(map[string]any{
		"iss": "iss", "sub": "u", "aud": []string{"P"}, "exp": time.Now().Add(24 * time.Hour).Unix(),
	})
	h := sha256.Sum256([]byte(in))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, h[:])
	if err != nil {
		t.Fatal(err)
	}
	return in + "." + base64.RawURLEncoding.EncodeToString(sig)
}

// rigVerifier verifies RS256 tokens against the rig's key set.
type rigVerifier struct{ ks *KeySet }

func (v rigVerifier) VerifyToken(raw string) ([]byte, error) { return v.ks.Verify(raw, RS256) }

type clockRig struct {
	v   rigVerifier
	srv *jwksServer
	now time.Time
}

func newRig(t *testing.T, key *rsa.PrivateKey, kid string) *clockRig {
	t.Helper()
	r := &clockRig{srv: newJWKSServer(t, key, kid), now: time.Unix(1_800_000_000, 0)}
	ks := NewKeySet(r.srv.srv.URL)
	ks.now = func() time.Time { return r.now }
	r.v = rigVerifier{ks}
	return r
}

func (r *clockRig) advance(d time.Duration) { r.now = r.now.Add(d) }

// A key removed at the issuer (rotation, or revocation after a compromise)
// must stop verifying once the TTL passes — not live until restart.
func TestKeySetDropsRemovedKeyAfterTTL(t *testing.T) {
	a, b := genKey(t), genKey(t)
	r := newRig(t, a, "a")
	tokA, tokB := tokenFor(t, a, "a"), tokenFor(t, b, "b")

	if _, err := r.v.VerifyToken(tokA); err != nil {
		t.Fatalf("fresh key must verify: %v", err)
	}
	r.srv.publish(b, "b") // A is gone at the issuer
	r.advance(time.Minute)
	if _, err := r.v.VerifyToken(tokA); err != nil {
		t.Fatalf("within the TTL the cached key still verifies (bounded staleness): %v", err)
	}
	if r.srv.count() != 1 {
		t.Fatalf("no refetch expected inside the TTL, got %d fetches", r.srv.count())
	}

	r.advance(11 * time.Minute) // past keyTTL
	if _, err := r.v.VerifyToken(tokA); err == nil {
		t.Fatal("removed key still verifies after the TTL — revocation would never take effect")
	}
	if _, err := r.v.VerifyToken(tokB); err != nil {
		t.Fatalf("rotated-in key must verify: %v", err)
	}
}

// While the issuer is unreachable a known key keeps working for a bounded
// grace window (an issuer blip must not lock everyone out), then stops.
func TestKeySetGraceIsBounded(t *testing.T) {
	a := genKey(t)
	r := newRig(t, a, "a")
	tokA := tokenFor(t, a, "a")
	if _, err := r.v.VerifyToken(tokA); err != nil {
		t.Fatal(err)
	}

	r.srv.fail(http.StatusInternalServerError)
	r.advance(11 * time.Minute) // stale, refetch fails
	if _, err := r.v.VerifyToken(tokA); err != nil {
		t.Fatalf("known key must ride out a short outage: %v", err)
	}
	// an unknown kid never benefits from the grace
	if _, err := r.v.VerifyToken(tokenFor(t, genKey(t), "zzz")); err == nil {
		t.Fatal("unknown kid verified during an outage")
	}

	r.advance(61 * time.Minute) // beyond keyTTL+keyGrace since the last good fetch
	if _, err := r.v.VerifyToken(tokA); err == nil {
		t.Fatal("stale key verified beyond the grace window")
	}
}

// Only signature keys for RS256 may verify tokens.
func TestKeySetIgnoresEncryptionAndForeignAlgKeys(t *testing.T) {
	a := genKey(t)
	for name, mutate := range map[string]func(*jwksServer){
		"use=enc":   func(s *jwksServer) { s.use = "enc" },
		"alg=RS384": func(s *jwksServer) { s.alg = "RS384" },
	} {
		r := newRig(t, a, "a")
		mutate(r.srv)
		if _, err := r.v.VerifyToken(tokenFor(t, a, "a")); err == nil {
			t.Errorf("%s: key was used to verify a token", name)
		}
	}
}

// An issuer that is DOWN at start-up must still be asked at most once per
// refetchGap, however many tokens arrive (junk kids included).
func TestKeySetThrottlesRefetchWhileIssuerIsDown(t *testing.T) {
	a := genKey(t)
	r := newRig(t, a, "a")
	r.srv.fail(http.StatusInternalServerError)
	tok := tokenFor(t, a, "a")
	for i := 0; i < 25; i++ {
		if _, err := r.v.VerifyToken(tok); err == nil {
			t.Fatal("verified with no keys available")
		}
		if _, err := r.v.VerifyToken(tokenFor(t, genKey(t), "junk")); err == nil {
			t.Fatal("junk kid verified")
		}
	}
	if n := r.srv.count(); n != 1 {
		t.Fatalf("issuer asked %d times within one refetch window, want 1", n)
	}
	r.advance(refetchGap + time.Second)
	_, _ = r.v.VerifyToken(tok)
	if n := r.srv.count(); n != 2 {
		t.Fatalf("after the window the issuer should be asked again: %d fetches", n)
	}
}

// A running refresh (slow issuer) must not block verifications whose key
// is cached and fresh — they read under the RWMutex read lock while the fetch
// runs outside it, and the fetch count stays single-flight.
func TestFreshKeyReadsDoNotQueueBehindARefresh(t *testing.T) {
	a := genKey(t)
	r := newRig(t, a, "a")
	tokA := tokenFor(t, a, "a")
	if _, err := r.v.VerifyToken(tokA); err != nil { // prime the cache (fetch 1)
		t.Fatal(err)
	}
	r.advance(refetchGap + time.Second) // past the throttle, inside keyTTL
	r.srv.slow(2 * time.Second)

	// one goroutine hits an unknown kid: it takes the fetch path and sits in
	// the delayed issuer call for ~2 s
	slowDone := make(chan struct{})
	go func() {
		defer close(slowDone)
		_, _ = r.v.VerifyToken(tokenFor(t, genKey(t), "unknown"))
	}()
	time.Sleep(200 * time.Millisecond) // let the refresh enter the issuer call

	// 500 concurrent verifies of the FRESH cached key while the refresh runs
	durs := make([]time.Duration, 500)
	var wg sync.WaitGroup
	for i := range durs {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			t0 := time.Now()
			if _, err := r.v.VerifyToken(tokA); err != nil {
				t.Errorf("fresh key failed during refresh: %v", err)
			}
			durs[i] = time.Since(t0)
		}(i)
	}
	wg.Wait()
	<-slowDone

	sort.Slice(durs, func(i, j int) bool { return durs[i] < durs[j] })
	if p99 := durs[494]; p99 >= 50*time.Millisecond {
		t.Fatalf("p99 of fresh-key verifies during a refresh = %v (want < 50ms)", p99)
	}
	if n := r.srv.count(); n > 2 {
		t.Fatalf("refresh was not single-flight: %d fetches", n)
	}
}

// A failed fetch is counted: with a cached key still verifying, nothing else
// would show it.
func TestFetchErrorsAreCounted(t *testing.T) {
	key := genKey(t)
	rig := newRig(t, key, "k1")
	tok := tokenFor(t, key, "k1")
	if _, err := rig.v.VerifyToken(tok); err != nil {
		t.Fatal(err)
	}
	before := FetchErrors()
	rig.srv.fail(http.StatusInternalServerError)
	rig.advance(keyTTL + time.Second)
	if _, err := rig.v.VerifyToken(tok); err != nil {
		t.Fatalf("within grace the cached key must still verify: %v", err)
	}
	if got := FetchErrors() - before; got != 1 {
		t.Fatalf("fetch errors counted: %d, want 1", got)
	}
}

// An issuer outage with nothing cached is the issuer's problem, named as
// such — also while the refetch throttle holds. Once a fetch succeeds, an
// unknown kid is a bad token again, never an outage.
func TestOutageWithNothingCachedIsUnavailable(t *testing.T) {
	key := genKey(t)
	rig := newRig(t, key, "k1")
	rig.srv.fail(http.StatusServiceUnavailable)
	tok := tokenFor(t, key, "k1")
	if _, err := rig.v.VerifyToken(tok); !errors.Is(err, ErrKeysUnavailable) {
		t.Fatalf("issuer down, nothing cached: %v, want ErrKeysUnavailable", err)
	}
	if _, err := rig.v.VerifyToken(tok); !errors.Is(err, ErrKeysUnavailable) {
		t.Fatalf("throttled while down: %v, want ErrKeysUnavailable", err)
	}
	rig.srv.fail(http.StatusOK)
	rig.advance(refetchGap)
	if _, err := rig.v.VerifyToken(tok); err != nil {
		t.Fatalf("issuer back up: %v", err)
	}
	stranger := tokenFor(t, genKey(t), "k9")
	rig.advance(refetchGap)
	if _, err := rig.v.VerifyToken(stranger); err == nil || errors.Is(err, ErrKeysUnavailable) {
		t.Fatalf("kid the issuer never published, issuer up: %v, want a plain refusal", err)
	}
}
