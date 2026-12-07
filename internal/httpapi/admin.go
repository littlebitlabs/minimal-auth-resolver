package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/littlebitlabs/minimal-auth-resolver/internal/credential"
	"github.com/littlebitlabs/minimal-auth-resolver/internal/token"
	"github.com/littlebitlabs/minimal-auth-resolver/internal/workspace"
)

// Admin is the workspace-token API: mint, list and revoke over HTTP, for a
// screen such as "API keys". It runs on its own listener, off unless
// configured. Only a signed-in user (a verified JWT) who holds Role in the
// workspace may use it, and a workspace token can never manage tokens.
type Admin struct {
	Store  workspace.Store
	JWT    credential.Verifier // who the caller is: signed-in users only
	Tokens TokenStore
	// Role is the role a user needs in the workspace to manage its tokens.
	Role string
	// Mintable are the only roles a token minted here may carry. A role is
	// never implied: an admin cannot mint a token stronger than this list.
	Mintable map[string]bool

	Limit            *token.SlugLimiter // per client address; nil = unlimited
	TrustedProxy     func(peer netip.Addr) bool
	ClientAddrHeader string
	Log              *slog.Logger
}

// TokenStore is what the API needs from the token registry (Postgres).
type TokenStore interface {
	MintToken(ctx context.Context, slug, hash, mintedBy, roles string, expires *time.Time) (int64, error)
	ListTokens(ctx context.Context, slug string) ([]token.Row, error)
	RevokeToken(ctx context.Context, slug string, id int64) (bool, error)
}

const (
	defaultLifetime = "90d"
	maxLifetime     = 365 * 24 * time.Hour // the API never mints a token that lives forever
	maxBody         = 4 << 10
)

func (a *Admin) Routes() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /admin/workspaces/{slug}/tokens", a.guard(a.mint))
	mux.HandleFunc("GET /admin/workspaces/{slug}/tokens", a.guard(a.list))
	mux.HandleFunc("DELETE /admin/workspaces/{slug}/tokens/{id}", a.guard(a.revoke))
	return mux
}

// action is an admin operation, run only once guard has let the caller in.
type action func(w http.ResponseWriter, r *http.Request, ws *workspace.Record, who *credential.Identity)

// guard lets a request through only when it comes from a signed-in user who
// holds the admin role in the workspace named in the path. Order: rate limit
// first (bounds a flood before any work), then the credential's shape, the
// workspace, the signature and the role.
func (a *Admin) guard(next action) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		rec := &recorder{ResponseWriter: w, rung: "admin", reason: "ok"} // a refusal overwrites "ok"
		a.admit(rec, r, next)
		audit(a.Log, r.PathValue("slug"), rec)
	}
}

// admit runs the guard's checks, then next.
func (a *Admin) admit(w http.ResponseWriter, r *http.Request, next action) {
	if !a.Limit.Allow(clientAddr(r, a.TrustedProxy, a.ClientAddrHeader), time.Now()) {
		refuse(w, http.StatusTooManyRequests, "rate_limited", "this address is over its per-minute admin limit")
		return
	}
	bearer, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if r.Header.Get("LB-Access-Token") != "" || token.IsShape(bearer) {
		refuse(w, http.StatusForbidden, "tokens_cannot_manage_tokens",
			"a workspace token can never mint, list or revoke tokens: sign in as a user")
		return
	}
	if !strings.HasPrefix(bearer, "ey") {
		refuse(w, http.StatusUnauthorized, "no_credential",
			"send a signed-in user's access token as Authorization: Bearer")
		return
	}
	ws, ok := findWorkspace(w, a.Store, a.Log, r.PathValue("slug"))
	if !ok {
		return
	}
	who, err := a.JWT.Verify(r.Context(), ws, bearer)
	if err != nil {
		refuseVerdict(w, a.Log, ws.Slug, err)
		return
	}
	noteUser(w, who.UserID)
	if !slices.Contains(strings.Split(who.Roles, ","), a.Role) {
		refuse(w, http.StatusForbidden, "not_token_admin",
			"managing tokens needs the "+a.Role+" role in this workspace")
		return
	}
	next(w, r, ws, who)
}

// mintRequest is the POST body. Unknown fields are refused.
type mintRequest struct {
	Roles   []string `json:"roles"`
	Expires string   `json:"expires"` // "<n>d" or "<n>h"; default 90d, at most 365d
}

func (a *Admin) mint(w http.ResponseWriter, r *http.Request, ws *workspace.Record, who *credential.Identity) {
	var req mintRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		refuse(w, http.StatusBadRequest, "bad_request", `send JSON: {"roles": ["viewer"], "expires": "90d"}`)
		return
	}
	roles, code, reason, detail := a.checkRoles(req.Roles)
	if code != 0 {
		refuse(w, code, reason, detail)
		return
	}
	now := time.Now()
	expires, err := lifetime(req.Expires, now)
	if err != nil {
		refuse(w, http.StatusBadRequest, "bad_expiry", err.Error())
		return
	}
	raw, err := token.Mint()
	if err != nil {
		a.Log.Error("admin: entropy", "err", err)
		refuse(w, http.StatusInternalServerError, "mint_failed", "could not create a token")
		return
	}
	id, err := a.Tokens.MintToken(r.Context(), ws.Slug, token.Hash(raw), who.UserID, roles, expires)
	if err != nil {
		a.Log.Error("admin: token store failure", "slug", ws.Slug, "err", err)
		refuse(w, http.StatusServiceUnavailable, "token_store_unavailable", "the token store is unreachable; try again")
		return
	}
	// Audit line: who minted what. Never the token itself.
	a.Log.Info("admin: token minted", "slug", ws.Slug, "id", id, "by", who.UserID, "roles", roles, "expires_at", expires)
	writeJSON(w, http.StatusCreated, map[string]any{
		"id": id, "token": raw, // shown this once; only its hash is stored
		"roles": strings.Split(roles, ","), "minted_by": who.UserID, "expires_at": expires,
	})
}

// checkRoles validates the requested roles and returns them in engine form
// (sorted, de-duplicated, comma-separated), or a refusal.
func (a *Admin) checkRoles(asked []string) (roles string, code int, reason, detail string) {
	if len(asked) == 0 {
		return "", http.StatusBadRequest, "bad_roles", "roles must not be empty"
	}
	set := map[string]bool{}
	for _, role := range asked {
		if !credential.ValidRole(role) {
			return "", http.StatusBadRequest, "bad_roles", "role " + strconv.Quote(role) + " is not a usable role"
		}
		if !a.Mintable[role] {
			return "", http.StatusForbidden, "role_not_mintable", "this API may not mint tokens with the role " + strconv.Quote(role)
		}
		set[role] = true
	}
	out := make([]string, 0, len(set))
	for role := range set {
		out = append(out, role)
	}
	sort.Strings(out)
	return strings.Join(out, ","), 0, "", ""
}

// lifetime: default 90d, never "never", at most 365d.
func lifetime(s string, now time.Time) (*time.Time, error) {
	if s == "" {
		s = defaultLifetime
	}
	if s == "never" {
		return nil, errors.New("tokens minted here always expire: use at most 365d")
	}
	t, err := token.ParseExpiry(s, now)
	if err != nil {
		return nil, err
	}
	if t.Sub(now) > maxLifetime {
		return nil, errors.New("expires: at most 365d")
	}
	return t, nil
}

// tokenInfo is what the list shows: metadata only, never a hash or a token.
type tokenInfo struct {
	ID        int64      `json:"id"`
	Roles     []string   `json:"roles"`
	MintedBy  string     `json:"minted_by"`
	CreatedAt time.Time  `json:"created_at"`
	ExpiresAt *time.Time `json:"expires_at"`
	RevokedAt *time.Time `json:"revoked_at"`
	State     string     `json:"state"`
}

func (a *Admin) list(w http.ResponseWriter, r *http.Request, ws *workspace.Record, _ *credential.Identity) {
	rows, err := a.Tokens.ListTokens(r.Context(), ws.Slug)
	if err != nil {
		a.Log.Error("admin: token store failure", "slug", ws.Slug, "err", err)
		refuse(w, http.StatusServiceUnavailable, "token_store_unavailable", "the token store is unreachable; try again")
		return
	}
	now := time.Now()
	out := make([]tokenInfo, 0, len(rows))
	for _, row := range rows {
		out = append(out, tokenInfo{
			ID: row.ID, Roles: strings.Split(row.Roles, ","), MintedBy: row.MintedBy,
			CreatedAt: row.CreatedAt, ExpiresAt: row.ExpiresAt, RevokedAt: row.RevokedAt, State: row.State(now),
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"tokens": out})
}

func (a *Admin) revoke(w http.ResponseWriter, r *http.Request, ws *workspace.Record, who *credential.Identity) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		refuse(w, http.StatusBadRequest, "bad_id", "the token id is a positive number, as the list shows it")
		return
	}
	done, err := a.Tokens.RevokeToken(r.Context(), ws.Slug, id)
	if err != nil {
		a.Log.Error("admin: token store failure", "slug", ws.Slug, "err", err)
		refuse(w, http.StatusServiceUnavailable, "token_store_unavailable", "the token store is unreachable; try again")
		return
	}
	if !done {
		refuse(w, http.StatusNotFound, "no_such_token", "no live token with this id in this workspace")
		return
	}
	a.Log.Info("admin: token revoked", "slug", ws.Slug, "id", id, "by", who.UserID)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}

// writeJSON answers with v. Never cached: a mint answer carries a secret.
func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
