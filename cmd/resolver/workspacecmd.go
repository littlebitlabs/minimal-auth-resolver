// The `resolver workspace` subcommands: add, bind, suspend, resume, list —
// the operator surface for workspaces now that Postgres is primary. A CLI
// against the resolver's own Postgres, in the exact shape of tokencmd.go:
// v1 deliberately adds no HTTP surface.
//
// In a compose install:
//
//	docker compose run --rm --no-deps resolver workspace add --slug acme \
//	  --org-id 01ORG --project-id 01PROJ --space-id 01SPACE --feature-id 01FEAT
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/littlebitlabs/minimal-auth-resolver/internal/pgstore"
	"github.com/littlebitlabs/minimal-auth-resolver/internal/workspace"
)

const workspaceUsage = `usage: resolver workspace <add|bind|suspend|resume|list|import> [flags]

  add     --slug <s> --org-id <id> --project-id <id> --space-id <id> --feature-id <id> [--zitadel-org-id <id>]
  bind    --slug <s> --provider <name> --tenant <id>
  suspend --slug <s>
  resume  --slug <s>
  list
  import  <workspaces.json>

DATABASE_URL (or DATABASE_URL_FILE) must point at the resolver's Postgres.
add is an upsert of the identity coordinates: status is never touched (a
suspension survives a re-add), but bindings are set to exactly what the
flags say — bind again after re-adding an already-bound workspace.
bind writes tenants[<provider>]: the tenant (org) id a token from that
provider must carry; <provider> is the "name" in RESOLVER_CONFIG.`

func runWorkspace(args []string) int {
	if len(args) < 1 {
		fmt.Fprintln(os.Stderr, workspaceUsage)
		return 2
	}
	dbURL := envOrFile("DATABASE_URL")
	if dbURL == "" {
		fmt.Fprintln(os.Stderr, "resolver workspace: DATABASE_URL (or DATABASE_URL_FILE) is not set — workspaces live in the resolver's Postgres")
		return 1
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn}))
	pg, err := pgstore.Open(dbURL, nil, log)
	if err != nil {
		fmt.Fprintln(os.Stderr, "resolver workspace:", err)
		return 1
	}
	// One bounded deadline for the whole command.
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	switch args[0] {
	case "add":
		return wsAdd(ctx, pg, args[1:])
	case "bind":
		return wsBind(ctx, pg, args[1:])
	case "suspend":
		return wsSetStatus(ctx, pg, args[1:], "suspended")
	case "resume":
		return wsSetStatus(ctx, pg, args[1:], "active")
	case "list":
		return wsList(ctx, pg, args[1:])
	case "import":
		return wsImport(ctx, pg, args[1:])
	default:
		fmt.Fprintln(os.Stderr, workspaceUsage)
		return 2
	}
}

func wsAdd(ctx context.Context, pg *pgstore.Store, args []string) int {
	fs := flag.NewFlagSet("workspace add", flag.ContinueOnError)
	slug := fs.String("slug", "", "workspace slug (required)")
	org := fs.String("org-id", "", "engine org id (required)")
	project := fs.String("project-id", "", "engine project id (required)")
	space := fs.String("space-id", "", "engine space id (required)")
	feature := fs.String("feature-id", "", "engine feature id (required)")
	zitadelOrg := fs.String("zitadel-org-id", "", "Zitadel org whose role grants count; empty = the Zitadel rung refuses this workspace")
	if fs.Parse(args) != nil {
		return 2
	}
	if *slug == "" || *org == "" || *project == "" || *space == "" || *feature == "" {
		fmt.Fprintln(os.Stderr, "resolver workspace add: --slug, --org-id, --project-id, --space-id and --feature-id are required")
		return 2
	}
	err := pg.Upsert(ctx, *slug, workspace.Record{
		OrgID: *org, ProjectID: *project, SpaceID: *space, FeatureID: *feature, ZitadelOrgID: *zitadelOrg,
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "resolver workspace add:", err)
		return 1
	}
	fmt.Fprintf(os.Stderr, "workspace %s saved — it serves immediately, no restart; bind providers with `resolver workspace bind`, mint tokens with `resolver token mint`\n", *slug)
	return 0
}

func wsBind(ctx context.Context, pg *pgstore.Store, args []string) int {
	fs := flag.NewFlagSet("workspace bind", flag.ContinueOnError)
	slug := fs.String("slug", "", "workspace slug (required)")
	provider := fs.String("provider", "", `provider name — the "name" in RESOLVER_CONFIG (required)`)
	tenant := fs.String("tenant", "", "tenant (org) id a token from that provider must carry (required)")
	if fs.Parse(args) != nil {
		return 2
	}
	if *slug == "" || *provider == "" || *tenant == "" {
		fmt.Fprintln(os.Stderr, "resolver workspace bind: --slug, --provider and --tenant are required")
		return 2
	}
	r, err := pg.Lookup(*slug)
	switch {
	case errors.Is(err, workspace.ErrNotFound):
		fmt.Fprintf(os.Stderr, "resolver workspace bind: unknown workspace %q — create it first with `resolver workspace add`\n", *slug)
		return 1
	case errors.Is(err, workspace.ErrSuspended):
		fmt.Fprintf(os.Stderr, "resolver workspace bind: workspace %q is suspended — `resolver workspace resume` it first\n", *slug)
		return 1
	case err != nil:
		fmt.Fprintln(os.Stderr, "resolver workspace bind:", err)
		return 1
	}
	if r.Tenants == nil {
		r.Tenants = map[string]string{}
	}
	r.Tenants[*provider] = *tenant
	if err := pg.Upsert(ctx, *slug, *r); err != nil {
		fmt.Fprintln(os.Stderr, "resolver workspace bind:", err)
		return 1
	}
	fmt.Fprintf(os.Stderr, "bound %s to %s — only that provider's tokens carrying tenant %s enter this workspace\n", *slug, *provider, *tenant)
	return 0
}

func wsSetStatus(ctx context.Context, pg *pgstore.Store, args []string, status string) int {
	verb := "suspend"
	if status == "active" {
		verb = "resume"
	}
	fs := flag.NewFlagSet("workspace "+verb, flag.ContinueOnError)
	slug := fs.String("slug", "", "workspace slug (required)")
	if fs.Parse(args) != nil || *slug == "" {
		fmt.Fprintf(os.Stderr, "resolver workspace %s: --slug is required\n", verb)
		return 2
	}
	found, err := pg.SetStatus(ctx, *slug, status)
	if err != nil {
		fmt.Fprintf(os.Stderr, "resolver workspace %s: %v\n", verb, err)
		return 1
	}
	if !found {
		fmt.Fprintf(os.Stderr, "resolver workspace %s: unknown workspace %q\n", verb, *slug)
		return 1
	}
	if status == "active" {
		fmt.Fprintf(os.Stderr, "resumed %s — it verifies again\n", *slug)
	} else {
		fmt.Fprintf(os.Stderr, "suspended %s — every verify refuses workspace_suspended until resume; seeds and restarts do not lift it\n", *slug)
	}
	return 0
}

func wsList(ctx context.Context, pg *pgstore.Store, args []string) int {
	if len(args) != 0 {
		fmt.Fprintln(os.Stderr, "resolver workspace list takes no flags")
		return 2
	}
	rows, err := pg.List(ctx)
	if err != nil {
		fmt.Fprintln(os.Stderr, "resolver workspace list:", err)
		return 1
	}
	fmt.Printf("%-24s %-10s %s\n", "SLUG", "STATUS", "PROVIDERS")
	for _, r := range rows {
		fmt.Printf("%-24s %-10s %s\n", r.Slug, r.Status, boundProviders(r))
	}
	return 0
}

// wsImport is the one-shot migration path: the workspaces.json that used
// to stay mounted forever is read once, every slug upserted exactly like a
// seed-on-start, and the file can then go away. status is never touched —
// a suspension done in SQL is final, import or no import.
func wsImport(ctx context.Context, pg *pgstore.Store, args []string) int {
	if len(args) != 1 {
		fmt.Fprintln(os.Stderr, "usage: resolver workspace import <workspaces.json>")
		return 2
	}
	// Same reader as the server's seed: a missing, unreadable or empty file
	// is an error before anything is written.
	f, err := workspace.NewFileStore(args[0])
	if err != nil {
		fmt.Fprintln(os.Stderr, "resolver workspace import:", err)
		return 1
	}
	slugs := f.Snapshot()
	names := make([]string, 0, len(slugs))
	for slug := range slugs {
		names = append(names, slug)
	}
	sort.Strings(names) // stable order, so a failure names a deterministic place
	for _, slug := range names {
		if err := pg.Upsert(ctx, slug, slugs[slug]); err != nil {
			fmt.Fprintln(os.Stderr, "resolver workspace import:", err)
			return 1
		}
	}
	fmt.Fprintf(os.Stderr, "imported %d workspace(s) from %s — the file no longer needs to be mounted (DB-only start: leave WORKSPACES_FILE unset or set it to none)\n", len(names), args[0])
	return 0
}

// boundProviders names who can sign a caller into this workspace: zitadel
// when the org is pinned, then every bound tenant provider, sorted.
func boundProviders(r pgstore.WorkspaceRow) string {
	var names []string
	if r.ZitadelOrgID != "" {
		names = append(names, "zitadel")
	}
	for name := range r.Tenants {
		names = append(names, name)
	}
	if len(names) == 0 {
		return "-"
	}
	sort.Strings(names)
	return strings.Join(names, ",")
}
