// minimal-auth-resolver — forward-auth target: credential in, workspace
// identity headers out. See README.md for scope.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/littlebitlabs/minimal-auth-resolver/internal/credential"
	"github.com/littlebitlabs/minimal-auth-resolver/internal/httpapi"
	"github.com/littlebitlabs/minimal-auth-resolver/internal/jwt"
	"github.com/littlebitlabs/minimal-auth-resolver/internal/metrics"
	"github.com/littlebitlabs/minimal-auth-resolver/internal/pgstore"
	"github.com/littlebitlabs/minimal-auth-resolver/internal/token"
	"github.com/littlebitlabs/minimal-auth-resolver/internal/workspace"
)

func env(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

// envOrFile returns $KEY, or the trimmed contents of the file named by
// $KEY_FILE — so a value written at provisioning time (the Zitadel project id)
// can be consumed without ever passing through compose interpolation.
func envOrFile(key string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	if p := os.Getenv(key + "_FILE"); p != "" {
		if b, err := os.ReadFile(p); err == nil {
			return strings.TrimSpace(string(b))
		}
	}
	return ""
}

// openFileStore decides the file side of the workspace store. DB-first:
// with DATABASE_URL set, the file is optional — WORKSPACES_FILE unset or
// "none" means Postgres alone, empty seed, no fallback. A file that is
// NAMED but missing, unreadable or empty stays fatal, with or without a
// database: the opt-out must be explicit, never a silently absent store.
// Without DATABASE_URL the file (or its default path) is all there is.
func openFileStore(dbURL, wsFile string) (*workspace.FileStore, error) {
	wsFile = strings.TrimSpace(wsFile)
	none := strings.EqualFold(wsFile, "none")
	if dbURL != "" && (wsFile == "" || none) {
		return nil, nil // DB-only: the file has retired to seed duty
	}
	if none {
		return nil, errors.New("WORKSPACES_FILE=none needs DATABASE_URL (or DATABASE_URL_FILE): a resolver with no workspace store cannot answer")
	}
	if wsFile == "" {
		wsFile = "/etc/resolver/workspaces.json"
	}
	return workspace.NewFileStore(wsFile)
}

// healthProbe is the container healthcheck: the image has no shell or
// curl, so the binary probes its own /healthz. Exit 0 = serving.
func healthProbe() {
	addr := env("RESOLVER_LISTEN", ":8788")
	if strings.HasPrefix(addr, ":") {
		addr = "127.0.0.1" + addr
	}
	c := &http.Client{Timeout: 3 * time.Second}
	resp, err := c.Get("http://" + addr + "/healthz")
	if err != nil {
		os.Exit(1)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		os.Exit(1)
	}
	os.Exit(0)
}

// trustedProxies turns RESOLVER_TRUSTED_PROXIES into the predicate that says
// which TCP peers may name the client address in a header (the key of the
// per-address limit). Anyone else is keyed on their own peer address.
//   - empty: loopback and private peers — the gateway and the resolver
//     sharing an internal network
//   - "none": no peer
//   - otherwise: a comma-separated list of IPs or CIDRs; a bad entry is an
//     error, never a silently shorter list
func trustedProxies(v string) (func(netip.Addr) bool, error) {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "":
		return func(a netip.Addr) bool { return a.IsLoopback() || a.IsPrivate() }, nil
	case "none":
		return func(netip.Addr) bool { return false }, nil
	}
	var nets []netip.Prefix
	for _, e := range strings.Split(v, ",") {
		p, err := parseNet(strings.TrimSpace(e))
		if err != nil {
			return nil, fmt.Errorf("%q is not an IP address or CIDR", e)
		}
		nets = append(nets, p)
	}
	return func(a netip.Addr) bool {
		for _, p := range nets {
			if p.Contains(a) {
				return true
			}
		}
		return false
	}, nil
}

// parseNet reads one list entry: a CIDR, or a single IP as a one-address net.
func parseNet(s string) (netip.Prefix, error) {
	if p, err := netip.ParsePrefix(s); err == nil {
		return p.Masked(), nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	a = a.Unmap() // peers are compared unmapped
	return netip.PrefixFrom(a, a.BitLen()), nil
}

// headerNameRe is what a configured header name may look like.
var headerNameRe = regexp.MustCompile(`^[A-Za-z0-9-]{1,64}$`)

// version is stamped at build time (-ldflags -X main.version); a plain
// `go build` or `go run` prints "dev".
var version = "dev"

// versionLine is what `resolver --version` prints: name, stamp, platform.
func versionLine() string {
	return fmt.Sprintf("resolver %s (%s/%s)", version, runtime.GOOS, runtime.GOARCH)
}

func main() {
	// --version answers before anything privileged: no env read, no listener
	if len(os.Args) > 1 && (os.Args[1] == "--version" || os.Args[1] == "-version") {
		fmt.Println(versionLine())
		os.Exit(0)
	}
	if len(os.Args) > 1 && os.Args[1] == "-healthz" {
		healthProbe()
	}
	// `resolver token mint|list|revoke` — the operator surface for workspace
	// tokens. A CLI against Postgres: no new HTTP
	// surface. It runs and exits before the server path below.
	if len(os.Args) > 1 && os.Args[1] == "token" {
		os.Exit(runToken(os.Args[2:]))
	}
	// `resolver workspace add|bind|suspend|resume|list` — the operator
	// surface for workspaces, DB-first. Same deal: a CLI against Postgres,
	// no new HTTP surface.
	if len(os.Args) > 1 && os.Args[1] == "workspace" {
		os.Exit(runWorkspace(os.Args[2:]))
	}
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))

	dbURL := envOrFile("DATABASE_URL")
	fileStore, err := openFileStore(dbURL, os.Getenv("WORKSPACES_FILE"))
	if err != nil {
		log.Error("workspace store", "err", err)
		os.Exit(1)
	}

	// What /metrics reports; served only when RESOLVER_METRICS_LISTEN is set.
	counts := metrics.New()
	counts.Counter("resolver_jwks_fetch_errors_total", "Failed fetches of an issuer's signing keys.", jwt.FetchErrors)

	// The workspace and token stores. With DATABASE_URL (or _FILE) set,
	// Postgres is primary: it carries the workspaces table (seeded from the
	// file when one is named — a new workspace is `resolver workspace add`,
	// no restart) and the access_tokens registry; a named file doubles as
	// the outage fallback. DB-only (no file) has no fallback: an outage
	// refuses 503. Without DATABASE_URL, the resolver is exactly what it
	// was: file store, JWT only, token rung refuses with a named reason.
	var store workspace.Store
	var seed map[string]workspace.Record
	if fileStore != nil {
		store = fileStore
		seed = fileStore.Snapshot()
	}
	var tokens credential.Verifier // an interface: stays nil without a store
	var pg *pgstore.Store
	if dbURL != "" {
		pg, err = pgstore.Open(dbURL, seed, log)
		if err != nil {
			log.Error("token store: bad DATABASE_URL", "err", err)
			os.Exit(1)
		}
		// Best effort at start; the store heals lazily (an upgraded install
		// whose database is not created yet still serves the JWT path).
		warmCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		if err := pg.Warm(warmCtx); err != nil {
			log.Warn("token store not ready; it will be retried on use — minted tokens refuse with token_store_unavailable until then", "err", err)
		}
		cancel()
		store = pg
		if fileStore != nil {
			chain := &workspace.Chain{Primary: pg, Fallback: fileStore, Log: log}
			store = chain
			counts.Counter("resolver_workspace_store_errors_total", "Workspace lookups Postgres could not answer.", chain.Failures)
		}
		rate := 600
		if v := os.Getenv("RESOLVER_TOKEN_RATE"); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil || n < 0 {
				log.Error("RESOLVER_TOKEN_RATE must be a non-negative integer (requests per slug per minute; 0 = unlimited)", "got", v)
				os.Exit(1)
			}
			rate = n
		}
		tokens = &token.Verifier{Reg: pgstore.Registry{Store: pg}, Limit: token.NewSlugLimiter(rate)}
	}

	// Who this deployment trusts for bearer tokens: Zitadel (from the
	// environment), and the OIDC providers and webhook in the config file.
	jwts, fallback, err := providers()
	if err != nil {
		log.Error("identity providers", "err", err)
		os.Exit(1)
	}
	if len(jwts) == 0 && tokens == nil && fallback == nil {
		log.Error("nothing to verify credentials with: set ZITADEL_ISSUER, RESOLVER_CONFIG (OIDC providers or a webhook) or DATABASE_URL (workspace tokens)")
		os.Exit(1)
	}

	// Per-address bound on ALL verifies, pass or fail: the edge's
	// limit-count never sees a refused request (forward-auth rejects first),
	// so this is the one bound a junk flood meets. 0 disables.
	addrRate := 600
	if v := os.Getenv("RESOLVER_ADDR_RATE"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			log.Error("RESOLVER_ADDR_RATE must be a non-negative integer (verifies per client address per minute; 0 = unlimited)", "got", v)
			os.Exit(1)
		}
		addrRate = n
	}
	// Who may name the client address that bound is keyed on.
	trusted, err := trustedProxies(os.Getenv("RESOLVER_TRUSTED_PROXIES"))
	if err != nil {
		log.Error("RESOLVER_TRUSTED_PROXIES must be empty (loopback and private peers), \"none\", or a comma-separated list of IPs or CIDRs", "err", err)
		os.Exit(1)
	}

	// The header the gateway stamps with the client's address.
	addrHeader := env("RESOLVER_CLIENT_ADDR_HEADER", httpapi.DefaultClientAddrHeader)
	if !headerNameRe.MatchString(addrHeader) {
		log.Error("RESOLVER_CLIENT_ADDR_HEADER must be a header name (letters, digits and dashes)", "got", addrHeader)
		os.Exit(1)
	}

	h := &httpapi.Handler{
		Store:            store,
		JWT:              jwts,
		Fallback:         fallback,
		Tokens:           tokens,
		AddrLimit:        token.NewAddrLimiter(addrRate),
		TrustedProxy:     trusted,
		ClientAddrHeader: addrHeader,
		Metrics:          counts,
		Log:              log,
	}

	// The workspace-token API, on its own listener (off unless configured).
	admin, err := adminServer(store, jwts, pg, trusted, addrHeader, log)
	if err != nil {
		log.Error("admin API", "err", err)
		os.Exit(1)
	}
	if admin != nil {
		serveAside(log, "admin server", admin)
		log.Info("admin API listening", "addr", admin.Addr, "admin_role", os.Getenv("RESOLVER_ADMIN_ROLE"),
			"token_roles", os.Getenv("RESOLVER_ADMIN_TOKEN_ROLES"))
	}

	// The metrics, on their own listener (off unless configured).
	if scrape := metricsServer(counts); scrape != nil {
		serveAside(log, "metrics server", scrape)
		log.Info("metrics listening", "addr", scrape.Addr)
	}

	srv := &http.Server{
		Addr:              env("RESOLVER_LISTEN", ":8788"),
		Handler:           h.Routes(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
	}
	wsStore := "file"
	switch {
	case pg != nil && fileStore != nil:
		wsStore = "postgres, file fallback"
	case pg != nil:
		wsStore = "postgres"
	}
	log.Info("minimal-auth-resolver listening", "addr", srv.Addr, "issuers", issuers(jwts), "fallback", fallback != nil, "workspace_tokens", tokens != nil,
		"workspace_store", wsStore,
		"trusted_proxies", env("RESOLVER_TRUSTED_PROXIES", "loopback and private peers"))
	if err := srv.ListenAndServe(); err != nil {
		log.Error("server", "err", err)
		os.Exit(1)
	}
}
