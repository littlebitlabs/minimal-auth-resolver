package httpapi

// The credential ladder: shape routing without shadowing, the
// token rung's classified refusals, and the deprecated spellings. The JWT
// rung's own behavior is covered by verify_test.go and must not change.

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/littlebitlabs/minimal-auth-resolver/internal/token"
	"github.com/littlebitlabs/minimal-auth-resolver/internal/workspace"
)

type fakeReg struct {
	byHash map[string]*token.Row // key: hash of the raw token
	err    error
}

func (f fakeReg) Lookup(_ context.Context, slug, hash string) (*token.Row, error) {
	if f.err != nil {
		return nil, f.err
	}
	r, ok := f.byHash[slug+"/"+hash]
	if !ok {
		return nil, token.ErrNeverIssued
	}
	return r, nil
}

// withTokens arms the fixture's token rung with one live token for acme.
func withTokens(f *fixture, reg fakeReg, perMin int) {
	f.h.Tokens = &token.Verifier{Reg: reg, Limit: token.NewSlugLimiter(perMin)}
}

func liveReg(raw string, row *token.Row) fakeReg {
	return fakeReg{byHash: map[string]*token.Row{"acme/" + token.Hash(raw): row}}
}

func futureTS() *time.Time { t := time.Now().Add(time.Hour); return &t }
func pastTS() *time.Time   { t := time.Now().Add(-time.Hour); return &t }

func wantReason(t *testing.T, w *httptest.ResponseRecorder, reason string) {
	t.Helper()
	if !strings.Contains(w.Body.String(), `"error":"`+reason+`"`) {
		t.Fatalf("body = %s, want reason %q", w.Body.String(), reason)
	}
}

func TestLadderTokenViaLBHeader(t *testing.T) {
	f := newFixture(t, pin)
	raw := "mk_live-token-1"
	withTokens(f, liveReg(raw, &token.Row{MintedBy: "minter-1", Roles: "editor", ExpiresAt: futureTS()}), 600)
	w := f.call(t, "acme", "", map[string]string{"LB-Access-Token": raw})
	wantCode(t, w, http.StatusOK)
	for k, want := range map[string]string{
		"X-Org-ID": "01ORG", "X-User-ID": "minter-1", "X-User-Roles": "editor", "X-User-Role": "editor",
	} {
		if got := w.Header().Get(k); got != want {
			t.Errorf("%s = %q, want %q", k, got, want)
		}
	}
}

func TestLadderTokenViaBearerMkSpelling(t *testing.T) {
	f := newFixture(t, pin)
	raw := "mk_live-token-2"
	withTokens(f, liveReg(raw, &token.Row{MintedBy: "minter-1", Roles: "viewer"}), 600)
	w := f.call(t, "acme", raw, nil) // Authorization: Bearer mk_...
	wantCode(t, w, http.StatusOK)
	if got := w.Header().Get("X-User-Roles"); got != "viewer" {
		t.Fatalf("X-User-Roles = %q", got)
	}
}

// Shapes never shadow: with the token rung armed, a JWT still rides the
// Zitadel rung, and an mk_ bearer never reaches the JWT verifier.
func TestLadderJWTStillVerifiesWithTokensArmed(t *testing.T) {
	f := newFixture(t, pin)
	withTokens(f, fakeReg{err: errors.New("the JWT path must never touch the registry")}, 600)
	w := f.call(t, "acme", f.sign(t, validClaims()), nil)
	wantCode(t, w, http.StatusOK)
	if got := w.Header().Get("X-User-Roles"); got != "member" {
		t.Fatalf("X-User-Roles = %q", got)
	}
}

// When both are sent, the LB header wins (it is the explicit spelling); the
// request is never half-verified by each rung.
func TestLadderLBHeaderWinsOverJWT(t *testing.T) {
	f := newFixture(t, pin)
	raw := "mk_live-token-3"
	withTokens(f, liveReg(raw, &token.Row{MintedBy: "minter-1", Roles: "editor"}), 600)
	w := f.call(t, "acme", f.sign(t, validClaims()), map[string]string{"LB-Access-Token": raw})
	wantCode(t, w, http.StatusOK)
	if got := w.Header().Get("X-User-ID"); got != "minter-1" {
		t.Fatalf("X-User-ID = %q: the token rung must have decided", got)
	}
}

func TestLadderRefusalsAreClassified(t *testing.T) {
	cases := []struct {
		name   string
		row    *token.Row
		code   int
		reason string
	}{
		{"revoked", &token.Row{Roles: "editor", RevokedAt: pastTS()}, 401, "token_revoked"},
		{"expired", &token.Row{Roles: "editor", ExpiresAt: pastTS()}, 401, "token_expired"},
		{"no roles", &token.Row{Roles: ""}, 403, "no_role_in_workspace"},
	}
	for _, c := range cases {
		f := newFixture(t, pin)
		raw := "mk_case-token"
		withTokens(f, liveReg(raw, c.row), 600)
		w := f.call(t, "acme", "", map[string]string{"LB-Access-Token": raw})
		wantCode(t, w, c.code)
		wantReason(t, w, c.reason)
	}
}

func TestLadderNeverIssuedIsNamedButNoOracle(t *testing.T) {
	f := newFixture(t, pin)
	withTokens(f, fakeReg{byHash: map[string]*token.Row{}}, 600)
	w := f.call(t, "acme", "", map[string]string{"LB-Access-Token": "mk_guess"})
	wantCode(t, w, http.StatusUnauthorized)
	wantReason(t, w, "token_never_issued")
	// No oracle: the body must not echo the guess or any hash material.
	if strings.Contains(w.Body.String(), "mk_guess") {
		t.Fatal("refusal echoes the guessed credential")
	}
}

func TestLadderStoreDownIs503AndNamesTheJWTPathAlive(t *testing.T) {
	f := newFixture(t, pin)
	withTokens(f, fakeReg{err: errors.New("dial tcp: connection refused")}, 600)
	w := f.call(t, "acme", "", map[string]string{"LB-Access-Token": "mk_x"})
	wantCode(t, w, http.StatusServiceUnavailable)
	wantReason(t, w, "token_store_unavailable")
}

func TestLadderRateLimitIs429AfterResolve(t *testing.T) {
	f := newFixture(t, pin)
	raw := "mk_limited"
	withTokens(f, liveReg(raw, &token.Row{MintedBy: "m", Roles: "editor"}), 2)
	for i := 0; i < 2; i++ {
		wantCode(t, f.call(t, "acme", "", map[string]string{"LB-Access-Token": raw}), http.StatusOK)
	}
	w := f.call(t, "acme", "", map[string]string{"LB-Access-Token": raw})
	wantCode(t, w, http.StatusTooManyRequests)
	wantReason(t, w, "rate_limited")
}

// A deployment without a token store refuses the rung by name and keeps the
// 501 class (the old scope-cut status), not a silent 401.
func TestLadderNoStoreConfiguredIs501(t *testing.T) {
	f := newFixture(t, pin) // Tokens nil
	w := f.call(t, "acme", "", map[string]string{"LB-Access-Token": "mk_x"})
	wantCode(t, w, http.StatusNotImplemented)
	wantReason(t, w, "token_store_not_configured")
}

// The legacy spellings are 401 deprecated_credential — never implemented,
// whatever else rides along.
func TestLadderDeprecatedSpellings(t *testing.T) {
	f := newFixture(t, pin)
	withTokens(f, fakeReg{byHash: map[string]*token.Row{}}, 600)

	w := f.call(t, "acme", "", map[string]string{"X-Power-Token": "pt-x"})
	wantCode(t, w, http.StatusUnauthorized)
	wantReason(t, w, "deprecated_credential")

	// X-Power-Token beside a VALID JWT still refuses: carrying the dead
	// spelling is the defect to surface, not to quietly ignore.
	w = f.call(t, "acme", f.sign(t, validClaims()), map[string]string{"X-Power-Token": "pt-x"})
	wantCode(t, w, http.StatusUnauthorized)
	wantReason(t, w, "deprecated_credential")

	// query-string credentials (the gateway strips them; direct callers too)
	req := httptest.NewRequest(http.MethodPost, "/auth/verify?pwt=tok", nil)
	req.Header.Set("X-Trial-Slug", "acme")
	rec := httptest.NewRecorder()
	f.h.Routes().ServeHTTP(rec, req)
	wantCode(t, rec, http.StatusUnauthorized)
	wantReason(t, rec, "deprecated_credential")

	req = httptest.NewRequest(http.MethodPost, "/auth/verify?lb-access-token=tok", nil)
	req.Header.Set("X-Trial-Slug", "acme")
	rec = httptest.NewRecorder()
	f.h.Routes().ServeHTTP(rec, req)
	wantCode(t, rec, http.StatusUnauthorized)
	wantReason(t, rec, "deprecated_credential")
}

// An unknown slug refuses before any token lookup (tokens are per-workspace;
// the registry must not be consulted for a host we do not serve).
func TestLadderUnknownSlugRefusesBeforeRegistry(t *testing.T) {
	f := newFixture(t, pin)
	withTokens(f, fakeReg{err: errors.New("must not be reached")}, 600)
	w := f.call(t, "ghost", "", map[string]string{"LB-Access-Token": "mk_x"})
	wantCode(t, w, http.StatusUnauthorized)
	wantReason(t, w, "unknown_workspace")
}

// A suspended workspace refuses by name on BOTH rungs — and
// the refusal comes from the store's definite answer, never softened.
type suspendedStore struct{}

func (suspendedStore) Lookup(string) (*workspace.Record, error) {
	return nil, workspace.ErrSuspended
}

func TestLadderSuspendedWorkspaceIs403OnBothRungs(t *testing.T) {
	f := newFixture(t, pin)
	withTokens(f, liveReg("mk_x", &token.Row{MintedBy: "m", Roles: "editor"}), 600)
	f.h.Store = suspendedStore{}
	w := f.call(t, "acme", "", map[string]string{"LB-Access-Token": "mk_x"})
	wantCode(t, w, http.StatusForbidden)
	wantReason(t, w, "workspace_suspended")
	w = f.call(t, "acme", f.sign(t, validClaims()), nil)
	wantCode(t, w, http.StatusForbidden)
	wantReason(t, w, "workspace_suspended")
}

// Gap 7 at its real location: the edge's limit-count never sees a refused
// request (forward-auth rejects in the rewrite phase first — proven by the
// live flood, 700 junk in 135 ms, no 429), so the resolver bounds EVERY
// verify per client address, junk included, and a second address is its own
// bucket.
func TestVerifyAddrLimitBoundsJunkPerAddress(t *testing.T) {
	f := newFixture(t, pin)
	f.h.AddrLimit = token.NewSlugLimiter(3)
	f.h.TrustedProxy = trustOnly(testPeer) // the caller is the gateway
	for i := 0; i < 3; i++ {
		w := f.call(t, "acme", "", map[string]string{"LB-Access-Token": "mk_junk", "X-Forwarded-For": "203.0.113.9"})
		wantCode(t, w, http.StatusNotImplemented) // no token store in the fixture: still a refusal, still charged
	}
	w := f.call(t, "acme", "", map[string]string{"LB-Access-Token": "mk_junk", "X-Forwarded-For": "203.0.113.9"})
	wantCode(t, w, http.StatusTooManyRequests)
	wantReason(t, w, "rate_limited")
	// another address is untouched
	w = f.call(t, "acme", "", map[string]string{"LB-Access-Token": "mk_junk", "X-Forwarded-For": "203.0.113.10"})
	wantCode(t, w, http.StatusNotImplemented)
}

// The bypass this guards: a caller that is NOT a trusted proxy rotates the
// client-address headers on every request. It must still be one bucket (its
// own peer address) and meet the 429 once that budget is spent — with the
// fixture's nil predicate and with an explicit trust list that excludes it.
func TestVerifyAddrLimitIgnoresRotatingHeadersFromUntrustedPeer(t *testing.T) {
	for name, trusted := range map[string]func(netip.Addr) bool{
		"nil predicate":        nil,
		"peer not in the list": trustOnly("10.0.0.1"),
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, pin)
			f.h.AddrLimit = token.NewSlugLimiter(3)
			f.h.TrustedProxy = trusted
			spoof := func(i int) map[string]string {
				addr := "203.0.113." + strconv.Itoa(i+1)
				return map[string]string{"LB-Access-Token": "mk_junk", "X-Pitstop-Client-Addr": addr, "X-Forwarded-For": addr}
			}
			for i := 0; i < 3; i++ {
				wantCode(t, f.call(t, "acme", "", spoof(i)), http.StatusNotImplemented)
			}
			w := f.call(t, "acme", "", spoof(3))
			wantCode(t, w, http.StatusTooManyRequests)
			wantReason(t, w, "rate_limited")
		})
	}
}

// testPeer is the TCP peer httptest.NewRequest gives every request.
const testPeer = "192.0.2.1"

// trustOnly is a trust list of one address.
func trustOnly(addr string) func(netip.Addr) bool {
	want := netip.MustParseAddr(addr)
	return func(a netip.Addr) bool { return a == want }
}

// viaGateway is clientAddr as seen behind a trusted gateway.
func viaGateway(r *http.Request) string { return clientAddr(r, trustOnly(testPeer), "") }

func TestClientAddrParsesLastForwardedEntry(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/auth/verify", nil)
	req.RemoteAddr = "10.0.0.5:4444"
	if got := clientAddr(req, trustOnly("10.0.0.5"), ""); got != "10.0.0.5" {
		t.Fatalf("no XFF: %q", got)
	}
	req.RemoteAddr = testPeer + ":1234"
	req.Header.Set("X-Forwarded-For", "203.0.113.7")
	if got := viaGateway(req); got != "203.0.113.7" {
		t.Fatalf("single XFF: %q", got)
	}
	// a forged client value survives only as an EARLIER entry once the
	// trusted hop appends the real address: the LAST one wins here
	req.Header.Set("X-Forwarded-For", "6.6.6.6, 203.0.113.7")
	if got := viaGateway(req); got != "203.0.113.7" {
		t.Fatalf("list XFF: %q", got)
	}
	// ... and the same when the hop appends its entry as a second header line
	req.Header.Set("X-Forwarded-For", "6.6.6.6")
	req.Header.Add("X-Forwarded-For", "203.0.113.8")
	if got := viaGateway(req); got != "203.0.113.8" {
		t.Fatalf("two XFF lines: %q", got)
	}
}

// IPv6 keys by /64, the usual per-subscriber unit: one subscriber's
// addresses share a bucket, a neighbouring /64 does not (pooling neighbours
// was the /56 experiment's collateral), and IPv4
// stays per address.
func TestClientAddrKeysIPv6ByPrefix(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/auth/verify", nil)
	req.Header.Set("X-Forwarded-For", "2001:db8:aa:bb::1")
	a := viaGateway(req)
	req.Header.Set("X-Forwarded-For", "2001:db8:aa:bb:ffff::2")
	if viaGateway(req) != a {
		t.Fatal("two addresses in one /64 must share a bucket")
	}
	req.Header.Set("X-Forwarded-For", "2001:db8:aa:cc::1")
	if viaGateway(req) == a {
		t.Fatal("a neighbouring /64 must not share the bucket")
	}
	req.Header.Set("X-Forwarded-For", "203.0.113.7")
	if viaGateway(req) != "203.0.113.7" {
		t.Fatal("IPv4 stays the address itself")
	}
}

// The peer address is keyed by the same rule as a header value: IPv6 by /64,
// IPv4 (also when it arrives IPv4-mapped on a dual-stack listener) by address.
func TestClientAddrKeysPeerLikeHeader(t *testing.T) {
	for remote, want := range map[string]string{
		"[2001:db8:aa:bb::1]:4444":  "2001:db8:aa:bb::/64",
		"[fe80::1%eth0]:4444":       "fe80::/64",
		"[::ffff:203.0.113.7]:4444": "203.0.113.7",
		"203.0.113.7:4444":          "203.0.113.7",
		"not-an-address":            "not-an-address", // never over TCP; still one stable key
	} {
		req := httptest.NewRequest(http.MethodPost, "/auth/verify", nil)
		req.RemoteAddr = remote
		req.Header.Set("X-Pitstop-Client-Addr", "198.51.100.1") // must be ignored: nobody is trusted
		if got := clientAddr(req, nil, ""); got != want {
			t.Errorf("peer %q: key %q, want %q", remote, got, want)
		}
	}
}

// The header a gateway stamps wins over X-Forwarded-For: a gateway that
// sanitizes X-Forwarded-* leaves ONE value for every client (its own peer),
// so only X-Pitstop-Client-Addr carries the real client (measured live when
// a second client's first request drew a 429).
func TestClientAddrPrefersStampedHeader(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/auth/verify", nil)
	req.Header.Set("X-Forwarded-For", "172.20.0.9") // what the sanitize leaves: the gateway's peer
	req.Header.Set("X-Pitstop-Client-Addr", "203.0.113.50")
	if got := viaGateway(req); got != "203.0.113.50" {
		t.Fatalf("clientAddr = %q, want the stamped client", got)
	}
}

// A gateway that appends its stamp instead of overwriting leaves the client's
// copy FIRST. The last entry must win, as a second line or in one list.
func TestClientAddrTakesLastStampedEntry(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/auth/verify", nil)
	req.Header.Set("X-Pitstop-Client-Addr", "6.6.6.6") // the client's own copy
	req.Header.Add("X-Pitstop-Client-Addr", "203.0.113.50")
	if got := viaGateway(req); got != "203.0.113.50" {
		t.Fatalf("two lines: %q, want the appended stamp", got)
	}
	req.Header.Set("X-Pitstop-Client-Addr", "6.6.6.6, 203.0.113.51")
	if got := viaGateway(req); got != "203.0.113.51" {
		t.Fatalf("one list: %q, want the appended stamp", got)
	}
}

// Who is believed. An untrusted peer is keyed on itself whatever it sends; a
// trusted one is believed only when the value is an IP address.
func TestClientAddrBelievesHeadersOnlyFromTrustedPeer(t *testing.T) {
	cases := []struct {
		name    string
		trusted func(netip.Addr) bool
		header  string
		value   string
		want    string
	}{
		{"untrusted peer, spoofed stamped header", trustOnly("10.0.0.1"), "X-Pitstop-Client-Addr", "203.0.113.50", testPeer},
		{"untrusted peer, spoofed X-Forwarded-For", trustOnly("10.0.0.1"), "X-Forwarded-For", "203.0.113.50", testPeer},
		{"nil predicate trusts nobody", nil, "X-Pitstop-Client-Addr", "203.0.113.50", testPeer},
		{"trusted peer, stamped header", trustOnly(testPeer), "X-Pitstop-Client-Addr", "203.0.113.50", "203.0.113.50"},
		{"trusted peer, X-Forwarded-For", trustOnly(testPeer), "X-Forwarded-For", "203.0.113.50", "203.0.113.50"},
		{"trusted peer, garbage stamped header", trustOnly(testPeer), "X-Pitstop-Client-Addr", "not-an-ip", testPeer},
		{"trusted peer, garbage X-Forwarded-For", trustOnly(testPeer), "X-Forwarded-For", "203.0.113.50, junk", testPeer},
		{"trusted peer, no header", trustOnly(testPeer), "X-Unrelated", "x", testPeer},
	}
	for _, c := range cases {
		req := httptest.NewRequest(http.MethodPost, "/auth/verify", nil)
		req.Header.Set(c.header, c.value)
		if got := clientAddr(req, c.trusted, ""); got != c.want {
			t.Errorf("%s: key %q, want %q", c.name, got, c.want)
		}
	}
}

// A deployment can name its own header for the client address; the default
// name is then just another client-supplied header and is ignored.
func TestClientAddrHeaderNameIsConfigurable(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/auth/verify", nil)
	req.Header.Set("X-Real-Client", "203.0.113.50")
	req.Header.Set(DefaultClientAddrHeader, "6.6.6.6")
	if got := clientAddr(req, trustOnly(testPeer), "X-Real-Client"); got != "203.0.113.50" {
		t.Fatalf("configured header: key = %q, want 203.0.113.50", got)
	}
	if got := clientAddr(req, trustOnly(testPeer), ""); got != "6.6.6.6" {
		t.Fatalf("default header: key = %q, want 6.6.6.6", got)
	}
}
