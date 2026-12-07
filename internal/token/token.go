// Package token is the static-credential rung of the resolver's ladder:
// `mk_` workspace tokens, minted by an operator, stored as sha256 hashes,
// verified by one indexed lookup. ONE hashed table, header-only transport,
// no owner-default.
package token

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Prefix makes a leaked token greppable (secret scanning) and shape-routable
// in the credential ladder: `mk_` can never shadow a JWT (`ey...`) or a
// Core-minted token (`minimal_...`).
const Prefix = "mk_"

// rawLen base62 characters after the prefix: 43 chars ≈ 256 bits of entropy.
const rawLen = 43

const charset = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"

// Refusal classes. The HTTP layer maps each to a NAMED reason (an
// expired, a revoked and a never-issued token must not all read
// identically) — but never confirms partial matches (no oracle).
var (
	ErrNeverIssued      = errors.New("token: never issued for this workspace")
	ErrRevoked          = errors.New("token: revoked")
	ErrExpired          = errors.New("token: expired")
	ErrNoRoles          = errors.New("token: carries no roles")
	ErrRateLimited      = errors.New("token: workspace over its rate limit")
	ErrStoreUnavailable = errors.New("token: store unavailable")
)

// Row is a stored token: everything but the raw value, which is printed once
// at mint and never stored (hashes only at rest).
type Row struct {
	ID        int64
	Slug      string
	Hash      string // hex(sha256(raw))
	MintedBy  string // stamped into X-User-ID on every verified request
	Roles     string // CSV, engine form; empty refuses
	ExpiresAt *time.Time
	RevokedAt *time.Time
	CreatedAt time.Time
}

// Registry is the lookup seam: Postgres in production, a fake in tests.
// Lookup returns ErrNeverIssued when no row matches (slug, hash); any other
// error means the store itself failed.
type Registry interface {
	Lookup(ctx context.Context, slug, hash string) (*Row, error)
}

// Mint returns a fresh raw token. Uniform base62 by rejection sampling
// (bytes ≥ 248 are discarded: 248 = 4×62, so the modulo is unbiased).
func Mint() (string, error) {
	out := make([]byte, 0, rawLen)
	buf := make([]byte, 64)
	for len(out) < rawLen {
		if _, err := rand.Read(buf); err != nil {
			return "", fmt.Errorf("token: entropy: %w", err)
		}
		for _, b := range buf {
			if b < 248 {
				out = append(out, charset[int(b)%62])
				if len(out) == rawLen {
					break
				}
			}
		}
	}
	return Prefix + string(out), nil
}

// Hash is the at-rest form. sha256 is preimage-resistant and the input is a
// 256-bit random value, so no per-row salt is needed.
func Hash(raw string) string {
	s := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(s[:])
}

// IsShape says whether a bearer value routes to this rung. Shape-only: it
// never confirms the token exists.
func IsShape(s string) bool {
	return strings.HasPrefix(s, Prefix) && len(s) > len(Prefix)
}

// roleKeyRe mirrors the zitadel package's rule: X-User-Roles is a comma list
// the engine splits, so a role carrying a comma or whitespace would smuggle
// extra roles.
var roleKeyRe = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,64}$`)

// ValidRolesCSV validates a mint-time roles list: non-empty, every item a
// lawful role key. The same rule guards the verify path in the engine form.
func ValidRolesCSV(csv string) error {
	if csv == "" {
		return errors.New("roles must not be empty (an empty list would mint a token that always refuses)")
	}
	for _, r := range strings.Split(csv, ",") {
		if !roleKeyRe.MatchString(r) {
			return fmt.Errorf("role %q is not a lawful role key (letters, digits, _.:- up to 64 chars, no spaces)", r)
		}
	}
	return nil
}

// ParseExpiry reads a token lifetime: "<n>d", "<n>h", or the explicit word
// "never" (discouraged; returns nil). The result is now plus the lifetime.
func ParseExpiry(s string, now time.Time) (*time.Time, error) {
	if s == "never" {
		return nil, nil
	}
	units := map[string]time.Duration{"d": 24 * time.Hour, "h": time.Hour}
	bad := fmt.Errorf("expiry %q: want <n>d, <n>h or never", s)
	if len(s) < 2 {
		return nil, bad
	}
	unit, ok := units[s[len(s)-1:]]
	if !ok {
		return nil, bad
	}
	if s[0] < '0' || s[0] > '9' { // digits only: no sign, no space
		return nil, bad
	}
	n, err := strconv.Atoi(s[:len(s)-1])
	if err != nil {
		return nil, bad
	}
	if n <= 0 {
		return nil, fmt.Errorf("expiry %q: must be positive", s)
	}
	t := now.Add(time.Duration(n) * unit)
	return &t, nil
}

// State is a stored token's state at now: "live", "expired" or "revoked".
func (r Row) State(now time.Time) string {
	switch {
	case r.RevokedAt != nil:
		return "revoked"
	case r.ExpiresAt != nil && now.After(*r.ExpiresAt):
		return "expired"
	}
	return "live"
}
