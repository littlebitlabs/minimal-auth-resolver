// Tests for the DB-first workspace-store decision: when the file is
// required, optional, or refused (#26).
package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// With a database, no file named (or the explicit "none") means DB-only:
// no file store, no error, nothing read from the default path.
func TestOpenFileStoreDBOnly(t *testing.T) {
	for _, v := range []string{"", "none", "None", " none "} {
		s, err := openFileStore("postgres://db/x", v)
		if s != nil || err != nil {
			t.Fatalf("WORKSPACES_FILE=%q: got %v, %v; want no file store, no error", v, s, err)
		}
	}
}

// A file that is NAMED but bad stays fatal, with or without a database:
// the opt-out must be explicit, never a silently absent store.
func TestOpenFileStoreNamedFileStaysFatal(t *testing.T) {
	empty := filepath.Join(t.TempDir(), "empty.json")
	if err := os.WriteFile(empty, []byte(`{"slugs":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, path := range map[string]string{
		"missing":  filepath.Join(t.TempDir(), "nope.json"),
		"no slugs": empty,
	} {
		for _, db := range []string{"postgres://db/x", ""} {
			if _, err := openFileStore(db, path); err == nil {
				t.Errorf("%s (DATABASE_URL=%q): want an error", name, db)
			}
		}
	}
}

// "none" without a database would leave no workspace store at all: refuse
// to start, fail closed.
func TestOpenFileStoreNoneWithoutDatabaseIsFatal(t *testing.T) {
	_, err := openFileStore("", "none")
	if err == nil || !strings.Contains(err.Error(), "DATABASE_URL") {
		t.Fatalf("err = %v, want a refusal naming DATABASE_URL", err)
	}
}

// Neither env set keeps the current behaviour: the default path is read
// and its absence is the startup error.
func TestOpenFileStoreNeitherEnvKeepsTheDefaultPath(t *testing.T) {
	if _, statErr := os.Stat("/etc/resolver/workspaces.json"); statErr == nil {
		t.Skip("this machine really has the default workspace file")
	}
	_, err := openFileStore("", "")
	if err == nil || !strings.Contains(err.Error(), "/etc/resolver/workspaces.json") {
		t.Fatalf("err = %v, want the default path's read error", err)
	}
}

// A good named file loads, database or not.
func TestOpenFileStoreReadsANamedFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ws.json")
	ws := `{"slugs":{"acme":{"org_id":"O","project_id":"P","space_id":"S","feature_id":"F"}}}`
	if err := os.WriteFile(path, []byte(ws), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, db := range []string{"postgres://db/x", ""} {
		s, err := openFileStore(db, path)
		if err != nil || s == nil {
			t.Fatalf("DATABASE_URL=%q: %v, %v", db, s, err)
		}
		if _, err := s.Lookup("acme"); err != nil {
			t.Fatal(err)
		}
	}
}
