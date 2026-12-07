package token

import (
	"context"
	"errors"
	"fmt"
	"hash/maphash"
	"sync"
	"time"

	"github.com/littlebitlabs/minimal-auth-resolver/internal/credential"
	"github.com/littlebitlabs/minimal-auth-resolver/internal/workspace"
)

// Verifier authorizes a raw `mk_` token for a workspace, fail-closed. It
// implements credential.Verifier: the identity is the minter (no
// owner-default) and the roles are the ones recorded at mint.
type Verifier struct {
	Reg     Registry
	Limit   *SlugLimiter  // nil = unlimited (the edge still bounds per-address)
	Timeout time.Duration // per lookup; 0 = 3s (every store call has a deadline)
}

var _ credential.Verifier = (*Verifier)(nil)

func (v *Verifier) timeout() time.Duration {
	if v.Timeout > 0 {
		return v.Timeout
	}
	return 3 * time.Second
}

// Verify looks the hash up and classifies the outcome. The rate limiter is
// charged only AFTER the credential resolves to a real row (reason:
// junk tokens must not drain the victim workspace's bucket; unresolved junk
// is bounded by the gateway's per-address limit instead).
func (v *Verifier) Verify(ctx context.Context, ws *workspace.Record, raw string) (*credential.Identity, error) {
	ctx, cancel := context.WithTimeout(ctx, v.timeout())
	defer cancel()
	slug := ws.Slug

	row, err := v.Reg.Lookup(ctx, slug, Hash(raw))
	if err != nil {
		if errors.Is(err, ErrNeverIssued) {
			return nil, ErrNeverIssued
		}
		return nil, fmt.Errorf("%w: %v", ErrStoreUnavailable, err)
	}
	if !v.Limit.Allow(slug, time.Now()) {
		return nil, ErrRateLimited
	}
	if row.RevokedAt != nil {
		return nil, ErrRevoked
	}
	if row.ExpiresAt != nil && time.Now().After(*row.ExpiresAt) {
		return nil, ErrExpired
	}
	if row.Roles == "" {
		return nil, ErrNoRoles
	}
	return &credential.Identity{UserID: row.MintedBy, Roles: row.Roles}, nil
}

// SlugLimiter is a fixed-window counter per key. Memory is bounded: expired
// windows are swept when the map grows past sweepAt, and at hardCap the
// behavior depends on who controls the KEY SPACE:
//   - keyed by SLUG (fail-open): slugs are operator-created, their number is
//     legitimate state, and refusing real workspaces because the map is full
//     would be the worse failure;
//   - keyed by ADDRESS (overflowAtCap): the caller controls the keys, so the
//     cap must neither wave new keys through (a bypass) nor
//     refuse them outright (a lockout) nor pool them into
//     one window an attacker can drain. A full map sends a
//     NEW key to one of 256 overflow windows chosen by a KEYED hash (the
//     seed is per-process, so an attacker cannot aim addresses at a chosen
//     victim's shard): tracked clients keep their own buckets, untracked
//     traffic stays bounded per shard, and draining EVERY shard costs 256
//     budgets on top of the 8192 distinct keys the full map already cost.
type SlugLimiter struct {
	perMin        int
	overflowAtCap bool
	seed          maphash.Seed // a real keyed hash (hash-flooding resistant), never a homegrown mix
	mu            sync.Mutex
	win           map[string]*window
	ovf           [256]*window // sharded overflow, used only while the map is full
}

type window struct {
	start time.Time
	n     int
}

const (
	sweepAt = 4096
	hardCap = 8192
)

// NewSlugLimiter allows perMin resolved-credential requests per slug per
// minute. perMin <= 0 disables the limiter. Fail-open at the cap (see above).
func NewSlugLimiter(perMin int) *SlugLimiter {
	if perMin <= 0 {
		return nil
	}
	return &SlugLimiter{perMin: perMin, win: make(map[string]*window)}
}

// NewAddrLimiter is the attacker-keyed variant: identical windows, but when
// the map is full, new keys go to keyed overflow shards instead of passing
// untracked (bypass), being refused outright (lockout) or pooling into one
// drainable window.
func NewAddrLimiter(perMin int) *SlugLimiter {
	if perMin <= 0 {
		return nil
	}
	return &SlugLimiter{
		perMin:        perMin,
		overflowAtCap: true,
		seed:          maphash.MakeSeed(), // per-process random; MakeSeed has no failure path
		win:           make(map[string]*window),
	}
}

// shard: the runtime's keyed hash (a seeded FNV mix is
// not a PRF — shard aim must cost the seed, and maphash is built to keep it
// unrecoverable). High bits picked, as the maphash docs advise.
func (l *SlugLimiter) shard(key string) int {
	return int(maphash.String(l.seed, key) >> 56)
}

// Allow reports whether this request fits the slug's current window. A nil
// limiter allows everything.
func (l *SlugLimiter) Allow(slug string, now time.Time) bool {
	if l == nil {
		return true
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	w := l.win[slug]
	if w == nil || now.Sub(w.start) >= time.Minute {
		if w == nil && len(l.win) >= sweepAt {
			for s, old := range l.win {
				if now.Sub(old.start) >= time.Minute {
					delete(l.win, s)
				}
			}
			if len(l.win) >= hardCap {
				// Bounded memory either way; who controls the keys decides
				// what the cap does (see the type comment).
				if !l.overflowAtCap {
					return true // slug keys: never refuse a real workspace
				}
				s := l.shard(slug)
				if l.ovf[s] == nil || now.Sub(l.ovf[s].start) >= time.Minute {
					l.ovf[s] = &window{start: now, n: 1}
					return true
				}
				l.ovf[s].n++
				return l.ovf[s].n <= l.perMin
			}
		}
		l.win[slug] = &window{start: now, n: 1}
		return true
	}
	w.n++
	return w.n <= l.perMin
}
