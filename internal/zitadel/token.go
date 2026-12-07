package zitadel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/littlebitlabs/minimal-auth-resolver/internal/credential"
	"github.com/littlebitlabs/minimal-auth-resolver/internal/jwt"
	"github.com/littlebitlabs/minimal-auth-resolver/internal/workspace"
)

// ErrUnpinned: a Verifier without a ProjectID would accept a token minted for
// ANY project on the issuer and read roles it has no business reading.
var ErrUnpinned = errors.New("token: verifier has no ProjectID pin (refusing to verify)")

// roleKeyRe is what a role key may look like. X-User-Roles is a comma list
// the engine splits, so a key carrying a comma or whitespace would be read as
// several roles.
var roleKeyRe = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,64}$`)

// Verifier checks a Zitadel RS256 access token and extracts the identity
// the resolver needs. Claim handling:
//   - user id = the minimal_user_id claim (26-char ULID minted by the Zitadel
//     action at token time) when present, else sub;
//   - roles come ONLY from the per-project claim of the pinned project, so a
//     customer project's identically-named roles are never read as ours
//     — the aggregate `urn:zitadel:iam:org:project:roles`
//     claim spans projects and is never consulted;
//   - role values are maps keyed by org id — a role counts only when it was
//     granted in the workspace's own org.
type Verifier struct {
	Issuer    string      // public issuer URL; must equal the token's iss
	ProjectID string      // REQUIRED: pins the audience and the roles claim
	Keys      *jwt.KeySet // JWKS for signature verification
	Skew      time.Duration
}

var _ credential.Verifier = (*Verifier)(nil)

// Identity is what a verified token amounts to.
type Identity struct {
	UserID string
	// RolesByOrg: role -> set of org ids it was granted in.
	RolesByOrg map[string]map[string]bool
}

type claims struct {
	jwt.Claims
	MinimalUserID string                     `json:"minimal_user_id"`
	Raw           map[string]json.RawMessage `json:"-"`
}

// Verify implements credential.Verifier: the token must verify, and a role
// counts only when it was granted in the workspace's own Zitadel org.
func (v *Verifier) Verify(_ context.Context, ws *workspace.Record, raw string) (*credential.Identity, error) {
	if ws.ZitadelOrgID == "" {
		return nil, credential.ErrNotBound // no org to filter roles by: fail closed
	}
	id, err := v.VerifyToken(raw)
	if err != nil {
		return nil, err
	}
	roles := id.RolesCSV(ws.ZitadelOrgID)
	if roles == "" {
		return nil, credential.ErrNoRoles
	}
	return &credential.Identity{UserID: id.UserID, Roles: roles}, nil
}

// VerifyToken checks signature, iss, exp/nbf and the audience, then extracts
// the identity. Errors are safe to log but are NOT echoed to callers verbatim
// — the HTTP layer maps them to refusal reasons.
func (v *Verifier) VerifyToken(raw string) (*Identity, error) {
	if v.ProjectID == "" {
		return nil, ErrUnpinned
	}
	payload, err := v.Keys.Verify(raw, jwt.RS256)
	if err != nil {
		return nil, err
	}
	var cl claims
	if err := json.Unmarshal(payload, &cl); err != nil {
		return nil, fmt.Errorf("token: claims: %w", err)
	}
	if err := json.Unmarshal(payload, &cl.Raw); err != nil {
		return nil, fmt.Errorf("token: raw claims: %w", err)
	}
	if err := cl.Check(v.Issuer, v.Skew, time.Now()); err != nil {
		return nil, err
	}
	if !cl.Aud.Has(v.ProjectID) {
		return nil, fmt.Errorf("token: audience lacks project %s", v.ProjectID)
	}

	uid := cl.MinimalUserID
	if uid == "" {
		uid = cl.Sub
	}
	if uid == "" {
		return nil, fmt.Errorf("token: no subject")
	}
	return &Identity{UserID: uid, RolesByOrg: v.roles(cl.Raw)}, nil
}

// roles reads the pinned project's claim and nothing else.
// Shape: {"<role>": {"<orgID>": "<orgDomain>", ...}, ...}
func (v *Verifier) roles(raw map[string]json.RawMessage) map[string]map[string]bool {
	rm, ok := raw["urn:zitadel:iam:org:project:"+v.ProjectID+":roles"]
	if !ok {
		return nil
	}
	var m map[string]map[string]string
	if err := json.Unmarshal(rm, &m); err != nil {
		return nil
	}
	out := make(map[string]map[string]bool, len(m))
	for role, orgs := range m {
		if !roleKeyRe.MatchString(role) {
			continue // never forwarded: it could smuggle extra roles into the comma list
		}
		set := make(map[string]bool, len(orgs))
		for orgID := range orgs {
			set[orgID] = true
		}
		out[role] = set
	}
	return out
}

// RolesCSV returns the roles granted in the given Zitadel org as the engine's
// flat, sorted, comma-separated form. It fails CLOSED: no org id means no
// roles, and a role counts only when it was granted in that exact org (an
// empty org map matches nothing).
func (id *Identity) RolesCSV(zitadelOrgID string) string {
	if zitadelOrgID == "" {
		return ""
	}
	var roles []string
	for role, orgs := range id.RolesByOrg {
		if orgs[zitadelOrgID] {
			roles = append(roles, role)
		}
	}
	sort.Strings(roles)
	return strings.Join(roles, ",")
}
