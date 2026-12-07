// The `resolver token` subcommands: mint, list,
// revoke — a CLI against the resolver's own Postgres. v1 deliberately adds no
// HTTP surface; admin endpoints are future work.
//
// In a compose install:
//
//	docker compose run --rm --no-deps resolver token mint --slug <slug> --roles editor
//
// The raw token is printed ONCE, to stdout and nothing else; only its sha256
// is stored. Credentials never ride argv: mint GENERATES the value instead of
// accepting one.
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"time"

	"github.com/littlebitlabs/minimal-auth-resolver/internal/pgstore"
	"github.com/littlebitlabs/minimal-auth-resolver/internal/token"
)

const tokenUsage = `usage: resolver token <mint|list|revoke> [flags]

  mint   --slug <s> --roles <csv> [--expires 90d|<n>d|<n>h|never] [--minted-by <id>]
  list   --slug <s>
  revoke --slug <s> --id <n>

DATABASE_URL (or DATABASE_URL_FILE) must point at the resolver's Postgres.
Default expiry is 90d; --expires never must be said explicitly.
--minted-by is stamped into X-User-ID on every request the
token makes — use a real user id where the engine should attribute writes.`

func runToken(args []string) int {
	if len(args) < 1 {
		fmt.Fprintln(os.Stderr, tokenUsage)
		return 2
	}
	dbURL := envOrFile("DATABASE_URL")
	if dbURL == "" {
		fmt.Fprintln(os.Stderr, "resolver token: DATABASE_URL (or DATABASE_URL_FILE) is not set — this deployment has no token store")
		return 1
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn}))
	pg, err := pgstore.Open(dbURL, nil, log)
	if err != nil {
		fmt.Fprintln(os.Stderr, "resolver token:", err)
		return 1
	}
	// One bounded deadline for the whole command.
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	switch args[0] {
	case "mint":
		return tokenMint(ctx, pg, args[1:])
	case "list":
		return tokenList(ctx, pg, args[1:])
	case "revoke":
		return tokenRevoke(ctx, pg, args[1:])
	default:
		fmt.Fprintln(os.Stderr, tokenUsage)
		return 2
	}
}

func tokenMint(ctx context.Context, pg *pgstore.Store, args []string) int {
	fs := flag.NewFlagSet("token mint", flag.ContinueOnError)
	slug := fs.String("slug", "", "workspace slug (required)")
	roles := fs.String("roles", "", "CSV of engine roles the token carries (required; empty would always refuse)")
	expires := fs.String("expires", "90d", "lifetime: <n>d, <n>h, or the explicit word never")
	mintedBy := fs.String("minted-by", "token-cli", "identity stamped into X-User-ID for every request this token makes")
	if fs.Parse(args) != nil {
		return 2
	}
	if *slug == "" || *roles == "" {
		fmt.Fprintln(os.Stderr, "resolver token mint: --slug and --roles are required")
		return 2
	}
	if err := token.ValidRolesCSV(*roles); err != nil {
		fmt.Fprintln(os.Stderr, "resolver token mint:", err)
		return 2
	}
	exp, err := token.ParseExpiry(*expires, time.Now())
	if err != nil {
		fmt.Fprintln(os.Stderr, "resolver token mint:", err)
		return 2
	}
	raw, err := token.Mint()
	if err != nil {
		fmt.Fprintln(os.Stderr, "resolver token mint:", err)
		return 1
	}
	id, err := pg.MintToken(ctx, *slug, token.Hash(raw), *mintedBy, *roles, exp)
	if err != nil {
		if strings.Contains(err.Error(), "foreign key") {
			fmt.Fprintf(os.Stderr, "resolver token mint: unknown workspace %q — create it first with `resolver workspace add`\n", *slug)
			return 1
		}
		fmt.Fprintln(os.Stderr, "resolver token mint:", err)
		return 1
	}
	// The raw value, ONCE, alone on stdout (scripts capture it); everything
	// human goes to stderr so a pipe gets only the secret.
	fmt.Fprintf(os.Stderr, "minted token id %d for %s (roles %s, expires %s) — the value below is shown ONCE and stored only as a hash:\n",
		id, *slug, *roles, expiryWord(exp))
	fmt.Println(raw)
	return 0
}

func expiryWord(t *time.Time) string {
	if t == nil {
		return "never"
	}
	return t.UTC().Format(time.RFC3339)
}

func tokenList(ctx context.Context, pg *pgstore.Store, args []string) int {
	fs := flag.NewFlagSet("token list", flag.ContinueOnError)
	slug := fs.String("slug", "", "workspace slug (required)")
	if fs.Parse(args) != nil || *slug == "" {
		fmt.Fprintln(os.Stderr, "resolver token list: --slug is required")
		return 2
	}
	rows, err := pg.ListTokens(ctx, *slug)
	if err != nil {
		fmt.Fprintln(os.Stderr, "resolver token list:", err)
		return 1
	}
	// Metadata only: no hashes, no raw values (list is for auditing, not use).
	fmt.Printf("%-6s %-24s %-28s %-20s %-20s %s\n", "ID", "ROLES", "MINTED-BY", "CREATED", "EXPIRES", "STATE")
	for _, r := range rows {
		state := r.State(time.Now())
		if r.RevokedAt != nil {
			state += " " + r.RevokedAt.UTC().Format("2006-01-02")
		}
		fmt.Printf("%-6d %-24s %-28s %-20s %-20s %s\n",
			r.ID, r.Roles, r.MintedBy, r.CreatedAt.UTC().Format("2006-01-02 15:04"), expiryWord(r.ExpiresAt), state)
	}
	return 0
}

func tokenRevoke(ctx context.Context, pg *pgstore.Store, args []string) int {
	fs := flag.NewFlagSet("token revoke", flag.ContinueOnError)
	slug := fs.String("slug", "", "workspace slug (required)")
	id := fs.Int64("id", 0, "token id from `resolver token list` (required)")
	if fs.Parse(args) != nil || *slug == "" || *id == 0 {
		fmt.Fprintln(os.Stderr, "resolver token revoke: --slug and --id are required")
		return 2
	}
	done, err := pg.RevokeToken(ctx, *slug, *id)
	if err != nil {
		fmt.Fprintln(os.Stderr, "resolver token revoke:", err)
		return 1
	}
	if !done {
		fmt.Fprintf(os.Stderr, "resolver token revoke: no live token %d for %s (already revoked, or never issued)\n", *id, *slug)
		return 1
	}
	fmt.Fprintf(os.Stderr, "revoked token %d for %s — it refuses from now on\n", *id, *slug)
	return 0
}
