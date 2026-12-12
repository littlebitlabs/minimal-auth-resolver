// Package httpapi is the forward-auth surface: the credential ladder,
// refusal-with-reason, and the identity headers written on success.
//
// The ladder is selected by credential SHAPE, so the
// rungs can never shadow each other:
//  1. LB-Access-Token header, or Authorization: Bearer mk_…  -> the token rung
//  2. Authorization: Bearer ey…  (JWT shape)                 -> the Zitadel rung
//  3. X-Power-Token / ?pwt= / ?lb-access-token=              -> 401 deprecated_credential, never implemented
//  4. any other Authorization: Bearer token                   -> the fallback, when one is configured
//  5. anything else                                          -> 401 no_credential
package httpapi

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/littlebitlabs/minimal-auth-resolver/internal/credential"
	"github.com/littlebitlabs/minimal-auth-resolver/internal/jwt"
	"github.com/littlebitlabs/minimal-auth-resolver/internal/metrics"
	"github.com/littlebitlabs/minimal-auth-resolver/internal/token"
	"github.com/littlebitlabs/minimal-auth-resolver/internal/workspace"
)

type Handler struct {
	Store workspace.Store
	// JWT is the rung for JWT-shaped bearers: one verifier, or several routed
	// by issuer (credential.ByIssuer).
	JWT credential.Verifier
	// Fallback, when set, judges every bearer token nothing else claims: one
	// of no known shape, or a JWT from an issuer that is not configured. It
	// is the webhook or an introspection provider — one place, never two.
	Fallback credential.Verifier
	// Tokens is the static-token rung; nil means no token store is configured
	// (file-only deployment) and the rung refuses with a named reason.
	Tokens credential.Verifier
	// AddrLimit bounds ALL verifies per client address, pass or fail. It
	// exists because the edge CANNOT bound failed verifies: forward-auth
	// rejects in nginx's rewrite phase, before the route's limit-count
	// (access phase) ever counts — the live flood proved 700 junk tokens in
	// 135 ms with no 429. The address (see clientAddr) is used for BOUNDING
	// only, never identity.
	AddrLimit *token.SlugLimiter
	// TrustedProxy reports whether a TCP peer may name the client address in
	// a header. nil trusts no peer: every request is keyed on its own peer.
	TrustedProxy func(peer netip.Addr) bool
	// ClientAddrHeader is the header the gateway stamps with the client's
	// address. Empty means DefaultClientAddrHeader.
	ClientAddrHeader string
	Metrics          *metrics.Metrics // nil = not counted
	Log              *slog.Logger
}

// clientAddr picks the key for AddrLimit. The client-address headers are
// believed only from a trusted proxy: anyone else could send a new value per
// request (never limited) or another client's address (lock that client
// out), so an untrusted peer is keyed on its own TCP address. A header value
// that is not an IP address is ignored the same way, so the key is never
// arbitrary text.
//
// The limit of this check: the resolver cannot tell whether a trusted proxy
// overwrote the header or passed a client's copy through. Overwriting it on
// every request stays the gateway's duty.
func clientAddr(r *http.Request, trusted func(netip.Addr) bool, header string) string {
	peer, ok := peerAddr(r)
	if !ok {
		return r.RemoteAddr // not IP:port (never the case over TCP): trust nothing
	}
	if trusted != nil && trusted(peer) {
		if a, ok := headerAddr(r, header); ok {
			return addrKey(a)
		}
	}
	return addrKey(peer)
}

// peerAddr is the TCP peer. Unmapped and zone-free, so an IPv4 peer on a
// dual-stack listener matches an IPv4 entry in the trust list.
func peerAddr(r *http.Request) (netip.Addr, bool) {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return netip.Addr{}, false
	}
	return ap.Addr().Unmap().WithZone(""), true
}

// DefaultClientAddrHeader is the header a gateway stamps with the client's
// address unless another name is configured.
const DefaultClientAddrHeader = "X-Pitstop-Client-Addr"

// headerAddr is the client address the proxy reported: the stamped header
// first, X-Forwarded-For as the fallback.
func headerAddr(r *http.Request, header string) (netip.Addr, bool) {
	if header == "" {
		header = DefaultClientAddrHeader
	}
	v := lastEntry(r, header)
	if v == "" {
		v = lastEntry(r, "X-Forwarded-For")
	}
	a, err := netip.ParseAddr(v)
	return a, err == nil
}

// lastEntry is the last comma-separated entry of a header, across all of its
// lines. Only the last one counts: it is what the nearest proxy wrote, also
// when that proxy appended instead of overwriting; earlier entries are
// whatever the client sent.
func lastEntry(r *http.Request, name string) string {
	all := strings.Join(r.Header.Values(name), ",")
	return strings.TrimSpace(all[strings.LastIndex(all, ",")+1:])
}

// addrKey is the limiter key for an address: IPv4 by the address itself,
// IPv6 by its /64 — the usual per-subscriber unit, so one subscriber cannot
// mint a fresh key per request and neighbours never share a bucket (a
// coarser /56 pooled up to 256 subscribers). Map exhaustion by minted
// prefixes is the sharded overflow's job (token.NewAddrLimiter), not the
// prefix width's.
func addrKey(a netip.Addr) string {
	a = a.Unmap()
	if a.Is6() {
		if p, err := a.Prefix(64); err == nil {
			return p.String()
		}
	}
	return a.String()
}

func (h *Handler) Routes() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /auth/verify", h.verify)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	return mux
}

// refuse names the cause: forward-auth bodies reach the caller, and a bare
// status was the caller's entire error message (lesson learned — an expired,
// a revoked and a never-issued token must not all read identically).
func refuse(w http.ResponseWriter, code int, reason, detail string) {
	noteReason(w, reason)
	w.Header().Set("Cache-Control", "no-store") // never let an intermediary cache a verdict
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": reason, "detail": detail})
}

// verify answers one request, then leaves its audit line and counts it.
func (h *Handler) verify(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	rec := &recorder{ResponseWriter: w, rung: "none"}
	h.decide(rec, r)
	h.Metrics.Verify(rec.rung, rec.reason, time.Since(start))
	audit(h.Log, r.Header.Get("X-Trial-Slug"), rec)
}

// decide picks the rung for the credential and writes the verdict.
func (h *Handler) decide(w *recorder, r *http.Request) {
	// Charged FIRST, before any parsing or store work: this is what bounds a
	// junk flood — see AddrLimit above for why the edge cannot.
	if !h.AddrLimit.Allow(clientAddr(r, h.TrustedProxy, h.ClientAddrHeader), time.Now()) {
		refuse(w, http.StatusTooManyRequests, "rate_limited",
			"this address is over its per-minute verify limit")
		return
	}

	slug := r.Header.Get("X-Trial-Slug")
	if slug == "" {
		// The gateway's Lua always sets this; its absence means a broken route.
		refuse(w, http.StatusBadRequest, "missing_slug", "gateway did not set X-Trial-Slug")
		return
	}

	lb := r.Header.Get("LB-Access-Token")
	auth := r.Header.Get("Authorization")
	bearer := strings.TrimPrefix(auth, "Bearer ")

	switch {
	case lb != "" || token.IsShape(bearer):
		w.rung = "token"
		raw := lb
		if raw == "" {
			raw = bearer
		}
		h.verifyToken(w, r, slug, raw)

	case r.Header.Get("X-Power-Token") != "" ||
		r.URL.Query().Has("pwt") || r.URL.Query().Has("lb-access-token"):
		// The legacy spellings are never implemented: credentials are
		// header-only, and X-Power-Token is deprecated.
		// This only fires when a gateway forwards them. The gateway must refuse
		// them itself (the reference config does): the engine also receives
		// what the client sent, and must never act on a credential this
		// resolver did not judge.
		w.rung = "deprecated"
		refuse(w, http.StatusUnauthorized, "deprecated_credential",
			"X-Power-Token and query-string credentials are not accepted: mint a workspace token (resolver token mint) and send it as the LB-Access-Token header")

	case strings.HasPrefix(auth, "Bearer ey"): // JWT shape; never shadows mk_
		w.rung = "jwt"
		h.verifyJWT(w, r, slug, bearer)

	case h.Fallback != nil && strings.HasPrefix(auth, "Bearer ") && bearer != "":
		w.rung = "fallback"
		h.verifyOther(w, r, slug, bearer)

	default:
		refuse(w, http.StatusUnauthorized, "no_credential",
			"send an access token from your identity provider as Authorization: Bearer, or a minted workspace token in the LB-Access-Token header")
	}
}

// verifyToken is the static-token rung: workspace first (tokens are per
// slug), then one indexed hash lookup, then the classified verdict.
func (h *Handler) verifyToken(w http.ResponseWriter, r *http.Request, slug, raw string) {
	ws, ok := h.lookupWorkspace(w, slug)
	if !ok {
		return
	}
	if h.Tokens == nil {
		refuse(w, http.StatusNotImplemented, "token_store_not_configured",
			"this deployment has no token store: set DATABASE_URL (or DATABASE_URL_FILE) on the resolver")
		return
	}
	g, err := h.Tokens.Verify(r.Context(), ws, raw)
	if err != nil {
		switch {
		case errors.Is(err, token.ErrNeverIssued):
			// Named, but no oracle: nothing confirms how close a guess was.
			refuse(w, http.StatusUnauthorized, "token_never_issued",
				"no such token for this workspace")
		case errors.Is(err, token.ErrRevoked):
			refuse(w, http.StatusUnauthorized, "token_revoked", "this token was revoked; mint a new one")
		case errors.Is(err, token.ErrExpired):
			refuse(w, http.StatusUnauthorized, "token_expired", "this token has expired; mint a new one")
		case errors.Is(err, token.ErrNoRoles):
			refuse(w, http.StatusForbidden, "no_role_in_workspace", "this token carries no roles")
		case errors.Is(err, token.ErrRateLimited):
			refuse(w, http.StatusTooManyRequests, "rate_limited", "this workspace's token traffic is over its per-minute limit")
		default:
			h.Log.Error("auth/verify: token store failure", "slug", slug, "err", err)
			refuse(w, http.StatusServiceUnavailable, "token_store_unavailable",
				"the token store is unreachable; JWT sign-in is unaffected")
		}
		return
	}
	h.writeAuthHeaders(w, ws, g.UserID, g.Roles)
}

// verifyJWT is the JWT rung: workspace first (a verifier judges the token for
// that workspace), then the verifier for the token's issuer. A token no
// configured issuer claims goes to the fallback, when there is one, and is
// audited as the fallback's: it is the fallback that judged it.
func (h *Handler) verifyJWT(w *recorder, r *http.Request, slug, raw string) {
	ws, ok := h.lookupWorkspace(w, slug)
	if !ok {
		return
	}
	ident, err := h.JWT.Verify(r.Context(), ws, raw)
	if errors.Is(err, credential.ErrUnknownIssuer) && h.Fallback != nil {
		w.rung = "fallback"
		ident, err = h.Fallback.Verify(r.Context(), ws, raw)
	}
	h.answer(w, slug, ws, ident, err)
}

// verifyOther is the rung for a bearer token of no known shape (not `mk_`,
// not a JWT): only the fallback can judge it.
func (h *Handler) verifyOther(w http.ResponseWriter, r *http.Request, slug, raw string) {
	ws, ok := h.lookupWorkspace(w, slug)
	if !ok {
		return
	}
	ident, err := h.Fallback.Verify(r.Context(), ws, raw)
	h.answer(w, slug, ws, ident, err)
}

// answer writes a bearer-token verifier's verdict: the identity headers, or
// the refusal with its real reason.
func (h *Handler) answer(w http.ResponseWriter, slug string, ws *workspace.Record, ident *credential.Identity, err error) {
	if err != nil {
		refuseVerdict(w, h.Log, slug, err)
		return
	}
	h.writeAuthHeaders(w, ws, ident.UserID, ident.Roles)
}

// refuseVerdict writes a verifier's refusal with its real reason.
func refuseVerdict(w http.ResponseWriter, log *slog.Logger, slug string, err error) {
	switch {
	case errors.Is(err, credential.ErrNoRoles):
		// Authenticated but not authorized — the engine would 400/403
		// opaquely, so refuse with the real reason.
		refuse(w, http.StatusForbidden, "no_role_in_workspace",
			"the signed-in user holds no role in this workspace")
	case errors.Is(err, credential.ErrUnknownIssuer):
		log.Warn("auth/verify: token from an issuer this deployment does not trust", "slug", slug)
		refuse(w, http.StatusUnauthorized, "unknown_issuer",
			"this deployment does not trust the token's issuer")
	case errors.Is(err, credential.ErrNotBound):
		// Fail closed: without a binding the verifier cannot tell whose
		// roles these are. An operator fix, so it is logged as an error.
		log.Error("auth/verify: workspace is not bound to the token's identity provider", "slug", slug)
		refuse(w, http.StatusForbidden, "workspace_not_bound",
			"this workspace is not bound to the identity provider that issued the token")
	case errors.Is(err, credential.ErrUnavailable), errors.Is(err, jwt.ErrKeysUnavailable):
		// Fail closed, and say whose fault it is: not the caller's.
		log.Error("auth/verify: verifier backend unavailable", "slug", slug, "err", err)
		refuse(w, http.StatusServiceUnavailable, "verifier_unavailable",
			"the service that verifies this credential did not answer; try again")
	default:
		log.Warn("auth/verify: token refused", "slug", slug, "err", err)
		refuse(w, http.StatusUnauthorized, "invalid_token", "token did not verify")
	}
}

// lookupWorkspace resolves the slug with the shared refusals; false means a
// refusal was already written.
func (h *Handler) lookupWorkspace(w http.ResponseWriter, slug string) (*workspace.Record, bool) {
	return findWorkspace(w, h.Store, h.Log, slug)
}

// findWorkspace is lookupWorkspace for any caller with a store and a log.
func findWorkspace(w http.ResponseWriter, store workspace.Store, log *slog.Logger, slug string) (*workspace.Record, bool) {
	ws, err := store.Lookup(slug)
	if err == nil {
		return ws, true
	}
	if errors.Is(err, workspace.ErrNotFound) {
		log.Warn("auth/verify: unknown slug", "slug", logSlug(slug))
		refuse(w, http.StatusUnauthorized, "unknown_workspace", "no workspace for this host")
		return nil, false
	}
	if errors.Is(err, workspace.ErrSuspended) {
		log.Warn("auth/verify: suspended workspace", "slug", logSlug(slug))
		refuse(w, http.StatusForbidden, "workspace_suspended", "this workspace is suspended")
		return nil, false
	}
	if errors.Is(err, token.ErrStoreUnavailable) {
		// An outage, not a verdict: in a DB-only deployment there is no file
		// fallback, so say whose fault it is — 503, never a 401 that blames
		// the caller's credential.
		log.Error("auth/verify: workspace store unavailable", "slug", logSlug(slug), "err", err)
		refuse(w, http.StatusServiceUnavailable, "verifier_unavailable",
			"the workspace store did not answer; try again")
		return nil, false
	}
	log.Error("auth/verify: store failure", "slug", logSlug(slug), "err", err)
	refuse(w, http.StatusInternalServerError, "store_error", "workspace lookup failed")
	return nil, false
}

// writeAuthHeaders emits the identity contract the engine reads. The PLURAL
// X-User-Roles is the one that matters — the engine ignores the singular,
// which is kept only for compatibility with tooling that greps for it
// (a missing plural once caused an outage).
func (h *Handler) writeAuthHeaders(w http.ResponseWriter, ws *workspace.Record, userID, roles string) {
	hd := w.Header()
	hd.Set("X-Org-ID", ws.OrgID)
	hd.Set("X-Project-ID", ws.ProjectID)
	hd.Set("X-Space-ID", ws.SpaceID)
	hd.Set("X-Feature-ID", ws.FeatureID)
	hd.Set("X-User-ID", userID)
	hd.Set("X-User-Role", roles)
	hd.Set("X-User-Roles", roles)
	hd.Set("Cache-Control", "no-store")
	noteReason(w, "ok")
	noteUser(w, userID)
	w.WriteHeader(http.StatusOK)
}
