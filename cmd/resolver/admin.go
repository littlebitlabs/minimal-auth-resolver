// The workspace-token API (mint, list, revoke over HTTP). Off unless
// RESOLVER_ADMIN_LISTEN is set; once on, every setting it depends on is
// required, so it can never start half-configured.
package main

import (
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/littlebitlabs/minimal-auth-resolver/internal/credential"
	"github.com/littlebitlabs/minimal-auth-resolver/internal/httpapi"
	"github.com/littlebitlabs/minimal-auth-resolver/internal/pgstore"
	"github.com/littlebitlabs/minimal-auth-resolver/internal/token"
	"github.com/littlebitlabs/minimal-auth-resolver/internal/workspace"
)

// adminServer builds the API's server, or nil when it is off.
func adminServer(store workspace.Store, users credential.ByIssuer, pg *pgstore.Store,
	trusted func(netip.Addr) bool, addrHeader string, log *slog.Logger) (*http.Server, error) {
	addr := os.Getenv("RESOLVER_ADMIN_LISTEN")
	if addr == "" {
		return nil, nil
	}
	if pg == nil {
		return nil, errors.New("RESOLVER_ADMIN_LISTEN needs DATABASE_URL: workspace tokens live in Postgres")
	}
	if len(users) == 0 {
		return nil, errors.New("RESOLVER_ADMIN_LISTEN needs an identity provider (ZITADEL_ISSUER or RESOLVER_CONFIG): only a signed-in user may manage tokens")
	}
	role := os.Getenv("RESOLVER_ADMIN_ROLE")
	if !credential.ValidRole(role) {
		return nil, errors.New("RESOLVER_ADMIN_ROLE is required: the role a user needs in a workspace to manage its tokens")
	}
	mintable, err := roleSet(os.Getenv("RESOLVER_ADMIN_TOKEN_ROLES"))
	if err != nil {
		return nil, err
	}
	rate, err := perMinute("RESOLVER_ADMIN_RATE", 60)
	if err != nil {
		return nil, err
	}
	a := &httpapi.Admin{
		Store: store, JWT: users, Tokens: pg, Role: role, Mintable: mintable,
		Limit: token.NewAddrLimiter(rate), TrustedProxy: trusted, ClientAddrHeader: addrHeader, Log: log,
	}
	return &http.Server{
		Addr:              addr,
		Handler:           a.Routes(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
	}, nil
}

// roleSet reads RESOLVER_ADMIN_TOKEN_ROLES: the roles a minted token may carry.
func roleSet(csv string) (map[string]bool, error) {
	if csv == "" {
		return nil, errors.New("RESOLVER_ADMIN_TOKEN_ROLES is required: the roles a token minted over HTTP may carry, for example viewer,editor")
	}
	set := map[string]bool{}
	for _, role := range strings.Split(csv, ",") {
		if !credential.ValidRole(role) {
			return nil, fmt.Errorf("RESOLVER_ADMIN_TOKEN_ROLES: %q is not a usable role", role)
		}
		set[role] = true
	}
	return set, nil
}

// perMinute reads a non-negative per-minute rate from the environment.
func perMinute(name string, def int) (int, error) {
	v := os.Getenv(name)
	if v == "" {
		return def, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("%s must be a non-negative integer (requests per client address per minute; 0 = unlimited), got %q", name, v)
	}
	return n, nil
}
