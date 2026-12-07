// Tests for the workspace CLI's argument validation. Flag checks happen
// before any database dial (pgstore.Open is lazy), so none of these need
// Postgres; the store round-trip lives in internal/pgstore.
package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestWorkspaceCommandValidation(t *testing.T) {
	t.Setenv("DATABASE_URL", "postgres://nobody@127.0.0.1:1/x?sslmode=disable")
	for name, args := range map[string][]string{
		"no subcommand":        nil,
		"unknown subcommand":   {"frobnicate"},
		"add without flags":    {"add"},
		"add missing ids":      {"add", "--slug", "a"},
		"bind without tenant":  {"bind", "--slug", "a", "--provider", "entra"},
		"suspend without slug": {"suspend"},
		"resume without slug":  {"resume"},
		"list takes no flags":  {"list", "--nope"},
	} {
		if got := runWorkspace(args); got != 2 {
			t.Errorf("%s: exit = %d, want 2 (usage)", name, got)
		}
	}
}

// No DATABASE_URL = no workspace store: the command says so and fails.
func TestWorkspaceCommandNeedsDatabaseURL(t *testing.T) {
	t.Setenv("DATABASE_URL", "")
	t.Setenv("DATABASE_URL_FILE", "")
	if got := runWorkspace([]string{"list"}); got != 1 {
		t.Fatalf("exit = %d, want 1", got)
	}
}

// import validates its argument and reads the file BEFORE touching the
// store: a bad file writes nothing, and none of this needs Postgres.
func TestWorkspaceImportValidation(t *testing.T) {
	t.Setenv("DATABASE_URL", "postgres://nobody@127.0.0.1:1/x?sslmode=disable")
	for name, c := range map[string]struct {
		args []string
		want int
	}{
		"no file":      {[]string{"import"}, 2},
		"two files":    {[]string{"import", "a.json", "b.json"}, 2},
		"missing file": {[]string{"import", filepath.Join(t.TempDir(), "nope.json")}, 1},
	} {
		if got := runWorkspace(c.args); got != c.want {
			t.Errorf("%s: exit = %d, want %d", name, got, c.want)
		}
	}
	empty := filepath.Join(t.TempDir(), "empty.json")
	if err := os.WriteFile(empty, []byte(`{"slugs":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := runWorkspace([]string{"import", empty}); got != 1 {
		t.Fatalf("empty file: exit = %d, want 1", got)
	}
}
