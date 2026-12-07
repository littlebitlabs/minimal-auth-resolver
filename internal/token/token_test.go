package token

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/littlebitlabs/minimal-auth-resolver/internal/workspace"
)

// acme is the workspace every verify in these tests runs against.
var acme = &workspace.Record{Slug: "acme"}

func TestMintShape(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 50; i++ {
		raw, err := Mint()
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(raw, Prefix) {
			t.Fatalf("no prefix: %q", raw)
		}
		body := strings.TrimPrefix(raw, Prefix)
		if len(body) != rawLen {
			t.Fatalf("len = %d, want %d", len(body), rawLen)
		}
		for _, c := range body {
			if !strings.ContainsRune(charset, c) {
				t.Fatalf("char %q outside charset", c)
			}
		}
		if seen[raw] {
			t.Fatal("duplicate token minted")
		}
		seen[raw] = true
		if !IsShape(raw) {
			t.Fatal("minted token fails IsShape")
		}
	}
}

func TestIsShapeRoutesOnlyMk(t *testing.T) {
	for s, want := range map[string]bool{
		"mk_abc":      true,
		"mk_":         false, // prefix alone is not a token
		"eyJhbGciOi":  false, // JWT shape
		"minimal_xxx": false, // Core-minted token
		"":            false,
	} {
		if IsShape(s) != want {
			t.Errorf("IsShape(%q) = %v, want %v", s, !want, want)
		}
	}
}

func TestHashIsStableHexSHA256(t *testing.T) {
	h := Hash("mk_x")
	if len(h) != 64 || h != Hash("mk_x") || h == Hash("mk_y") {
		t.Fatalf("hash misbehaves: %q", h)
	}
}

func TestValidRolesCSV(t *testing.T) {
	for csv, wantOK := range map[string]bool{
		"editor":                true,
		"editor,viewer":         true,
		"a.b:c-d_e":             true,
		"":                      false,
		"ed itor":               false,
		"editor,":               false, // empty trailing item
		"rôle":                  false,
		strings.Repeat("r", 65): false,
	} {
		err := ValidRolesCSV(csv)
		if (err == nil) != wantOK {
			t.Errorf("ValidRolesCSV(%q): err = %v, want ok=%v", csv, err, wantOK)
		}
	}
}

// fakeReg serves one row or one error.
type fakeReg struct {
	row *Row
	err error
}

func (f fakeReg) Lookup(_ context.Context, _, _ string) (*Row, error) { return f.row, f.err }

func ts(d time.Duration) *time.Time { t := time.Now().Add(d); return &t }

func TestVerifyClassifiesEveryOutcome(t *testing.T) {
	cases := []struct {
		name string
		reg  fakeReg
		want error
	}{
		{"never issued", fakeReg{err: ErrNeverIssued}, ErrNeverIssued},
		{"store down", fakeReg{err: errors.New("dial tcp: refused")}, ErrStoreUnavailable},
		{"revoked", fakeReg{row: &Row{Roles: "editor", RevokedAt: ts(-time.Hour)}}, ErrRevoked},
		{"expired", fakeReg{row: &Row{Roles: "editor", ExpiresAt: ts(-time.Minute)}}, ErrExpired},
		{"no roles", fakeReg{row: &Row{Roles: ""}}, ErrNoRoles},
		{"ok", fakeReg{row: &Row{Roles: "editor", MintedBy: "u1", ExpiresAt: ts(time.Hour)}}, nil},
	}
	for _, c := range cases {
		v := &Verifier{Reg: c.reg}
		g, err := v.Verify(context.Background(), acme, "mk_x")
		if c.want == nil {
			if err != nil || g.UserID != "u1" || g.Roles != "editor" {
				t.Errorf("%s: got %v / %+v", c.name, err, g)
			}
			continue
		}
		if !errors.Is(err, c.want) {
			t.Errorf("%s: err = %v, want %v", c.name, err, c.want)
		}
	}
}

// Revoked beats expired beats empty-roles: one verdict per token, the
// severe one first, so an operator sees the true state.
func TestVerifyRevokedWinsOverExpired(t *testing.T) {
	v := &Verifier{Reg: fakeReg{row: &Row{Roles: "", RevokedAt: ts(-time.Hour), ExpiresAt: ts(-time.Hour)}}}
	if _, err := v.Verify(context.Background(), acme, "mk_x"); !errors.Is(err, ErrRevoked) {
		t.Fatalf("err = %v, want ErrRevoked", err)
	}
}

// Junk (never-issued) tokens must not charge the workspace's
// bucket; resolved credentials do.
func TestLimiterChargedOnlyAfterResolve(t *testing.T) {
	lim := NewSlugLimiter(2)
	junk := &Verifier{Reg: fakeReg{err: ErrNeverIssued}, Limit: lim}
	for i := 0; i < 10; i++ {
		if _, err := junk.Verify(context.Background(), acme, "mk_junk"); !errors.Is(err, ErrNeverIssued) {
			t.Fatalf("junk #%d: %v", i, err)
		}
	}
	real := &Verifier{Reg: fakeReg{row: &Row{Roles: "editor", MintedBy: "u"}}, Limit: lim}
	for i := 0; i < 2; i++ {
		if _, err := real.Verify(context.Background(), acme, "mk_real"); err != nil {
			t.Fatalf("real #%d refused although junk must not charge the bucket: %v", i, err)
		}
	}
	if _, err := real.Verify(context.Background(), acme, "mk_real"); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("third resolved call: err = %v, want ErrRateLimited", err)
	}
}

func TestLimiterWindowResetsAndIsPerSlug(t *testing.T) {
	l := NewSlugLimiter(1)
	now := time.Now()
	if !l.Allow("a", now) || l.Allow("a", now) {
		t.Fatal("per-minute cap broken")
	}
	if !l.Allow("b", now) {
		t.Fatal("slug b must have its own bucket")
	}
	if !l.Allow("a", now.Add(61*time.Second)) {
		t.Fatal("window must reset")
	}
}

func TestLimiterNilAndZeroAreUnlimited(t *testing.T) {
	if NewSlugLimiter(0) != nil {
		t.Fatal("0 must disable the limiter")
	}
	var l *SlugLimiter
	if !l.Allow("x", time.Now()) {
		t.Fatal("nil limiter must allow")
	}
}

// Memory stays bounded: past the hard cap, NEW slugs are allowed untracked
// rather than growing the map (the gateway still bounds per address).
func TestLimiterBoundedMemory(t *testing.T) {
	l := NewSlugLimiter(1)
	now := time.Now()
	for i := 0; i < hardCap+100; i++ {
		l.Allow("slug-"+strconv.Itoa(i), now)
	}
	if len(l.win) > hardCap {
		t.Fatalf("limiter map grew to %d (> hardCap %d)", len(l.win), hardCap)
	}
}

// The attacker-keyed variant sends NEW keys to keyed overflow SHARDS when
// the map is full: still bounded per shard (no bypass),
// never refused outright (no lockout), and never one pooled window
// an attacker can drain for everyone. Tracked keys keep their own
// buckets throughout.
func TestAddrLimiterOverflowShardsBoundedAtCap(t *testing.T) {
	l := NewAddrLimiter(2)
	now := time.Now()
	for i := 0; i < hardCap; i++ {
		l.Allow("addr-"+strconv.Itoa(i), now)
	}
	// a new key is served from its shard, up to perMin, then refused — the
	// same key always lands in the same shard, so its third call refuses
	if !l.Allow("fresh-a", now) || !l.Allow("fresh-a", now) {
		t.Fatal("a full map must not lock out a new key")
	}
	if l.Allow("fresh-a", now) {
		t.Fatal("an overflow shard must bound the traffic it carries")
	}
	// draining one shard does not drain them all: among many new keys, some
	// must still be served (256 shards; 40 keys cannot all share the full one)
	served := 0
	for i := 0; i < 40; i++ {
		if l.Allow("other-"+strconv.Itoa(i), now) {
			served++
		}
	}
	if served == 0 {
		t.Fatal("one drained shard must not refuse every new key")
	}
	// a key tracked before the map filled keeps its own bucket
	if !l.Allow("addr-7", now) {
		t.Fatal("a tracked key must not be affected by the overflow")
	}
	if !l.Allow("fresh-z", now.Add(2*time.Minute)) {
		t.Fatal("after the window passes, swept entries make room again")
	}
}
