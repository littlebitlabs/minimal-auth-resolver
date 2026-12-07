// Package credential is the seam every credential type plugs into. A
// Verifier turns one raw credential into an Identity for one workspace; the
// HTTP layer picks the Verifier by credential shape and writes the headers.
//
// Implementations today: token (minted `mk_` workspace tokens) and zitadel
// (Zitadel-issued JWTs). A new identity provider is a new Verifier.
package credential

import (
	"context"
	"errors"
	"regexp"

	"github.com/littlebitlabs/minimal-auth-resolver/internal/jwt"
	"github.com/littlebitlabs/minimal-auth-resolver/internal/workspace"
)

// Identity is what a verified credential amounts to in one workspace.
type Identity struct {
	UserID string // stamped into X-User-ID
	Roles  string // CSV, engine form; never empty on success
}

// Verifier authorizes a raw credential for a workspace, fail-closed: any
// error refuses, and success always carries at least one role.
type Verifier interface {
	Verify(ctx context.Context, ws *workspace.Record, raw string) (*Identity, error)
}

// ErrNoRoles: the credential is genuine but grants nothing in this workspace
// (authenticated, not authorized). Verifiers return it so the HTTP layer can
// say so instead of a bare "invalid".
var ErrNoRoles = errors.New("credential: no roles in this workspace")

// ErrNotBound: the workspace is not bound to the identity provider that issued
// the credential. A verifier that filters by tenant (org) must refuse rather
// than read "no binding" as "any tenant".
var ErrNotBound = errors.New("credential: workspace is not bound to this identity provider")

// ErrUnknownIssuer: the token names an issuer no verifier is configured for.
var ErrUnknownIssuer = errors.New("credential: no verifier for the token's issuer")

// ByIssuer routes a JWT to the verifier configured for its issuer, so several
// identity providers can be trusted at once. The issuer is read unverified
// only to choose; the chosen verifier checks it against its own signature
// keys, so a token can never verify under another issuer's verifier.
type ByIssuer map[string]Verifier

func (m ByIssuer) Verify(ctx context.Context, ws *workspace.Record, raw string) (*Identity, error) {
	v, ok := m[jwt.Issuer(raw)]
	if !ok {
		return nil, ErrUnknownIssuer
	}
	return v.Verify(ctx, ws, raw)
}

// roleRe is what a role may look like. X-User-Roles is a comma list the
// engine splits, so a role carrying a comma or whitespace would be read as
// several roles.
var roleRe = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,64}$`)

// ValidRole reports whether role is safe to put in X-User-Roles.
func ValidRole(role string) bool { return roleRe.MatchString(role) }

// userRe is what a user id may look like: it goes into a header and into the
// engine's records, so no whitespace, commas or control characters.
var userRe = regexp.MustCompile(`^[A-Za-z0-9_.:@|+=/-]{1,255}$`)

// ValidUser reports whether id is safe to put in X-User-ID.
func ValidUser(id string) bool { return userRe.MatchString(id) }

// ErrUnavailable: the verifier could not get an answer from the service it
// depends on (an identity provider's endpoint, a webhook). It refuses — fail
// closed — but the HTTP layer says the fault is not the caller's.
var ErrUnavailable = errors.New("credential: the verifier's backend is unavailable")
