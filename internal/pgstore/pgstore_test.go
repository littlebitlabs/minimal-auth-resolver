package pgstore

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/littlebitlabs/minimal-auth-resolver/internal/token"
	"github.com/littlebitlabs/minimal-auth-resolver/internal/workspace"
)

// The schema rides inside the binary: a bad embed pattern must fail here,
// not at the first start in production. Needs no database.
func TestSchemaFilesAreEmbedded(t *testing.T) {
	names, err := fs.Glob(schemaFS, "sql/*.sql")
	if err != nil || len(names) < 2 {
		t.Fatalf("embedded schema files = %v, %v (want the numbered sql/ files)", names, err)
	}
}

// These tests need a real Postgres and are skipped without one:
//
//	RESOLVER_TEST_DATABASE_URL=postgres://postgres:pw@localhost:5432/postgres?sslmode=disable go test ./internal/pgstore/
//
// They DROP the resolver's tables first: point them at a throwaway database.
func open(t *testing.T, seed map[string]workspace.Record) (*Store, context.Context) {
	t.Helper()
	url := os.Getenv("RESOLVER_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("RESOLVER_TEST_DATABASE_URL not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	t.Cleanup(cancel)
	s, err := Open(url, seed, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.db.Close() })
	return s, ctx
}

// fresh drops the tables, then opens a store that recreates and seeds them.
func fresh(t *testing.T, seed map[string]workspace.Record) (*Store, context.Context) {
	t.Helper()
	s, ctx := open(t, seed)
	if _, err := s.db.ExecContext(ctx, `DROP TABLE IF EXISTS access_tokens, workspaces`); err != nil {
		t.Fatal(err)
	}
	if err := s.Warm(ctx); err != nil {
		t.Fatal(err)
	}
	return s, ctx
}

var seed = map[string]workspace.Record{
	"acme": {OrgID: "O", ProjectID: "P", SpaceID: "S", FeatureID: "F", ZitadelOrgID: "Z",
		Tenants: map[string]string{"entra": "tenant-1"}},
	"tokens-only": {OrgID: "O2", ProjectID: "P2", SpaceID: "S2", FeatureID: "F2"},
}

func TestSeedAndLookup(t *testing.T) {
	s, _ := fresh(t, seed)
	r, err := s.Lookup("acme")
	if err != nil {
		t.Fatal(err)
	}
	if r.Slug != "acme" || r.OrgID != "O" || r.FeatureID != "F" || r.ZitadelOrgID != "Z" || r.Tenants["entra"] != "tenant-1" {
		t.Fatalf("record = %+v", r)
	}
	// a workspace with no provider binding at all is still a workspace
	if r, err := s.Lookup("tokens-only"); err != nil || r.ZitadelOrgID != "" || len(r.Tenants) != 0 {
		t.Fatalf("tokens-only: %+v, %v", r, err)
	}
	if _, err := s.Lookup("nope"); !errors.Is(err, workspace.ErrNotFound) {
		t.Fatalf("unknown slug: err = %v, want ErrNotFound", err)
	}
}

// A suspension done in SQL survives a restart: the seed upsert must not
// touch status.
func TestReseedDoesNotLiftASuspension(t *testing.T) {
	s, ctx := fresh(t, seed)
	if _, err := s.db.ExecContext(ctx, `UPDATE workspaces SET status = 'suspended' WHERE slug = 'acme'`); err != nil {
		t.Fatal(err)
	}
	restarted, ctx2 := open(t, seed)
	if err := restarted.Warm(ctx2); err != nil {
		t.Fatal(err)
	}
	if _, err := restarted.Lookup("acme"); !errors.Is(err, workspace.ErrSuspended) {
		t.Fatalf("err = %v, want ErrSuspended", err)
	}
}

// A database created before the tenants column existed is upgraded in place.
func TestUpgradesAnOlderSchema(t *testing.T) {
	s, ctx := open(t, nil)
	_, err := s.db.ExecContext(ctx, `
		DROP TABLE IF EXISTS access_tokens, workspaces;
		CREATE TABLE workspaces (
		  slug text PRIMARY KEY, org_id text NOT NULL, project_id text NOT NULL,
		  space_id text NOT NULL, feature_id text NOT NULL, zitadel_org_id text NOT NULL,
		  status text NOT NULL DEFAULT 'active', created_at timestamptz NOT NULL DEFAULT now());
		INSERT INTO workspaces (slug, org_id, project_id, space_id, feature_id, zitadel_org_id)
		VALUES ('old', 'O', 'P', 'S', 'F', 'Z')`)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Warm(ctx); err != nil {
		t.Fatal(err)
	}
	r, err := s.Lookup("old")
	if err != nil || r.ZitadelOrgID != "Z" || len(r.Tenants) != 0 {
		t.Fatalf("old row after upgrade: %+v, %v", r, err)
	}
}

func TestTokenLifecycle(t *testing.T) {
	s, ctx := fresh(t, seed)
	raw, err := token.Mint()
	if err != nil {
		t.Fatal(err)
	}
	exp := time.Now().Add(time.Hour)
	id, err := s.MintToken(ctx, "acme", token.Hash(raw), "u1", "editor", &exp)
	if err != nil {
		t.Fatal(err)
	}

	row, err := s.LookupToken(ctx, "acme", token.Hash(raw))
	if err != nil || row.ID != id || row.MintedBy != "u1" || row.Roles != "editor" || row.RevokedAt != nil || row.ExpiresAt == nil {
		t.Fatalf("lookup: %+v, %v", row, err)
	}
	// the same hash under another workspace is not this token
	if _, err := s.LookupToken(ctx, "tokens-only", token.Hash(raw)); !errors.Is(err, token.ErrNeverIssued) {
		t.Fatalf("other workspace: err = %v, want ErrNeverIssued", err)
	}
	if rows, err := s.ListTokens(ctx, "acme"); err != nil || len(rows) != 1 || rows[0].ID != id {
		t.Fatalf("list: %+v, %v", rows, err)
	}

	if ok, err := s.RevokeToken(ctx, "acme", id); err != nil || !ok {
		t.Fatalf("revoke: %v, %v", ok, err)
	}
	if ok, _ := s.RevokeToken(ctx, "acme", id); ok {
		t.Fatal("revoking twice reported a live token")
	}
	if row, err := s.LookupToken(ctx, "acme", token.Hash(raw)); err != nil || row.RevokedAt == nil {
		t.Fatalf("after revoke: %+v, %v", row, err)
	}
}

// The workspace must exist: the foreign key is the slug validation.
func TestMintForUnknownWorkspaceFails(t *testing.T) {
	s, ctx := fresh(t, seed)
	if _, err := s.MintToken(ctx, "nope", "hash", "u", "editor", nil); err == nil {
		t.Fatal("minted a token for a workspace that does not exist")
	}
}

// Postgres unreachable and nothing cached (never became ready): Lookup
// says "store unavailable" — the one error the verify path maps to 503 —
// not a bare dial error. Needs no database: the port refuses. Covers the
// first attempt and the retry-cooldown path.
func TestOutageLookupSaysStoreUnavailable(t *testing.T) {
	s, err := Open("postgres://postgres:pw@127.0.0.1:1/postgres?sslmode=disable&connect_timeout=1", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.db.Close() })
	for _, attempt := range []string{"first attempt", "inside the cooldown"} {
		if _, err := s.Lookup("acme"); !errors.Is(err, token.ErrStoreUnavailable) {
			t.Fatalf("%s: err = %v, want ErrStoreUnavailable", attempt, err)
		}
	}
}

// An outage AFTER the store was ready classifies the same way.
func TestOutageAfterReadySaysStoreUnavailable(t *testing.T) {
	s, _ := fresh(t, seed)
	s.db.Close() // the outage: every later query fails
	if _, err := s.Lookup("acme"); !errors.Is(err, token.ErrStoreUnavailable) {
		t.Fatalf("err = %v, want ErrStoreUnavailable", err)
	}
}

// The CLI round-trip (#27), at the store methods the CLI calls: add →
// bind → mint a token for that slug → suspend refuses lookups → resume
// restores — and an Upsert (a seed, an import, a re-add) never lifts a
// suspension.
func TestWorkspaceLifecycle(t *testing.T) {
	s, ctx := fresh(t, nil)
	rec := workspace.Record{OrgID: "O9", ProjectID: "P9", SpaceID: "S9", FeatureID: "F9"}
	if err := s.Upsert(ctx, "cli", rec); err != nil { // add
		t.Fatal(err)
	}
	r, err := s.Lookup("cli")
	if err != nil || r.Slug != "cli" || r.OrgID != "O9" {
		t.Fatalf("after add: %+v, %v", r, err)
	}

	rec.Tenants = map[string]string{"entra": "T-1"} // bind
	if err := s.Upsert(ctx, "cli", rec); err != nil {
		t.Fatal(err)
	}
	if r, _ = s.Lookup("cli"); r.Tenants["entra"] != "T-1" {
		t.Fatalf("after bind: %+v", r)
	}

	raw, err := token.Mint() // mint a token for that slug
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.MintToken(ctx, "cli", token.Hash(raw), "op", "editor", nil); err != nil {
		t.Fatal(err)
	}

	if found, err := s.SetStatus(ctx, "cli", "suspended"); err != nil || !found { // suspend
		t.Fatalf("suspend: %v, %v", found, err)
	}
	if _, err := s.Lookup("cli"); !errors.Is(err, workspace.ErrSuspended) {
		t.Fatalf("suspended lookup: err = %v, want ErrSuspended", err)
	}
	if err := s.Upsert(ctx, "cli", rec); err != nil { // an upsert does not resurrect
		t.Fatal(err)
	}
	if _, err := s.Lookup("cli"); !errors.Is(err, workspace.ErrSuspended) {
		t.Fatalf("suspended after upsert: err = %v, want ErrSuspended", err)
	}

	if found, err := s.SetStatus(ctx, "cli", "active"); err != nil || !found { // resume
		t.Fatalf("resume: %v, %v", found, err)
	}
	if r, err := s.Lookup("cli"); err != nil || r.Tenants["entra"] != "T-1" {
		t.Fatalf("after resume: %+v, %v", r, err)
	}
	if rows, err := s.ListTokens(ctx, "cli"); err != nil || len(rows) != 1 {
		t.Fatalf("the minted token survived it all: %+v, %v", rows, err)
	}
}

// Flipping the status of a slug that does not exist is a NO, not an error.
func TestSetStatusUnknownSlug(t *testing.T) {
	s, ctx := fresh(t, nil)
	if found, err := s.SetStatus(ctx, "nope", "suspended"); err != nil || found {
		t.Fatalf("got %v, %v; want not-found without error", found, err)
	}
}

// List is the operator view: every workspace, suspended ones included,
// ordered by slug, bindings readable.
func TestListWorkspaces(t *testing.T) {
	s, ctx := fresh(t, seed)
	if _, err := s.SetStatus(ctx, "acme", "suspended"); err != nil {
		t.Fatal(err)
	}
	rows, err := s.List(ctx)
	if err != nil || len(rows) != 2 {
		t.Fatalf("rows = %+v, %v", rows, err)
	}
	if rows[0].Slug != "acme" || rows[0].Status != "suspended" || rows[0].Tenants["entra"] != "tenant-1" {
		t.Fatalf("acme row = %+v", rows[0])
	}
	if rows[1].Slug != "tokens-only" || rows[1].Status != "active" || len(rows[1].Tenants) != 0 {
		t.Fatalf("tokens-only row = %+v", rows[1])
	}
}

// The import path (#28), at the store methods the CLI calls: a real file
// read the way `resolver workspace import` reads it, every slug upserted.
// Everything lands, a re-import is idempotent, and a suspension done in
// SQL survives both.
func TestImportSemantics(t *testing.T) {
	s, ctx := fresh(t, nil)
	path := filepath.Join(t.TempDir(), "workspaces.json")
	ws := `{"slugs":{
		"acme":{"org_id":"O","project_id":"P","space_id":"S","feature_id":"F","tenants":{"entra":"T-1"}},
		"beta":{"org_id":"O2","project_id":"P2","space_id":"S2","feature_id":"F2"}}}`
	if err := os.WriteFile(path, []byte(ws), 0o600); err != nil {
		t.Fatal(err)
	}
	importFile := func() {
		t.Helper()
		f, err := workspace.NewFileStore(path)
		if err != nil {
			t.Fatal(err)
		}
		for slug, r := range f.Snapshot() {
			if err := s.Upsert(ctx, slug, r); err != nil {
				t.Fatal(err)
			}
		}
	}
	importFile()
	rows, err := s.List(ctx)
	if err != nil || len(rows) != 2 || rows[0].Slug != "acme" || rows[1].Slug != "beta" {
		t.Fatalf("after import: %+v, %v", rows, err)
	}

	if _, err := s.SetStatus(ctx, "acme", "suspended"); err != nil {
		t.Fatal(err)
	}
	importFile() // idempotent — and no resurrection
	rows, err = s.List(ctx)
	if err != nil || len(rows) != 2 {
		t.Fatalf("after re-import: %+v, %v", rows, err)
	}
	if rows[0].Status != "suspended" || rows[0].Tenants["entra"] != "T-1" {
		t.Fatalf("acme after re-import: %+v", rows[0])
	}
	if rows[1].Status != "active" {
		t.Fatalf("beta after re-import: %+v", rows[1])
	}
}
