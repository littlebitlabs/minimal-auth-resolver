package main

import (
	"strings"
	"testing"

	"github.com/littlebitlabs/minimal-auth-resolver/internal/credential"
	"github.com/littlebitlabs/minimal-auth-resolver/internal/pgstore"
)

// adminEnv sets the admin settings; an empty value unsets one.
func adminEnv(t *testing.T, listen, role, tokenRoles, rate string) {
	t.Setenv("RESOLVER_ADMIN_LISTEN", listen)
	t.Setenv("RESOLVER_ADMIN_ROLE", role)
	t.Setenv("RESOLVER_ADMIN_TOKEN_ROLES", tokenRoles)
	t.Setenv("RESOLVER_ADMIN_RATE", rate)
}

func TestAdminServerConfig(t *testing.T) {
	pg, err := pgstore.Open("postgres://u:p@127.0.0.1:1/x?sslmode=disable", nil, nil) // never dialled here
	if err != nil {
		t.Fatal(err)
	}
	users := credential.ByIssuer{"https://idp.example": nil}

	adminEnv(t, "", "", "", "")
	if srv, err := adminServer(nil, users, pg, nil, "", nil); srv != nil || err != nil {
		t.Fatalf("off by default: %v, %v", srv, err)
	}

	adminEnv(t, "127.0.0.1:8789", "owner", "viewer,editor", "")
	if srv, err := adminServer(nil, users, pg, nil, "", nil); err != nil || srv == nil || srv.Addr != "127.0.0.1:8789" {
		t.Fatalf("complete config: %v, %v", srv, err)
	}

	for name, c := range map[string]struct {
		role, tokenRoles, rate string
		noDB, noUsers          bool
		want                   string
	}{
		"no database":          {"owner", "viewer", "", true, false, "DATABASE_URL"},
		"no identity provider": {"owner", "viewer", "", false, true, "identity provider"},
		"no admin role":        {"", "viewer", "", false, false, "RESOLVER_ADMIN_ROLE"},
		"bad admin role":       {"own er", "viewer", "", false, false, "RESOLVER_ADMIN_ROLE"},
		"no token roles":       {"owner", "", "", false, false, "RESOLVER_ADMIN_TOKEN_ROLES"},
		"bad token role":       {"owner", "viewer,ed itor", "", false, false, "RESOLVER_ADMIN_TOKEN_ROLES"},
		"bad rate":             {"owner", "viewer", "lots", false, false, "RESOLVER_ADMIN_RATE"},
	} {
		adminEnv(t, "127.0.0.1:8789", c.role, c.tokenRoles, c.rate)
		db, us := pg, users
		if c.noDB {
			db = nil
		}
		if c.noUsers {
			us = credential.ByIssuer{}
		}
		srv, err := adminServer(nil, us, db, nil, "", nil)
		if srv != nil || err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: server = %v, err = %v (want an error naming %s)", name, srv != nil, err, c.want)
		}
	}
}
