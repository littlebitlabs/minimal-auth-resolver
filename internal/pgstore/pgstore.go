// Package pgstore is the resolver's Postgres back end: the workspaces table
// (a new workspace is an INSERT, not a restart) and the access_tokens
// registry. The resolver owns its own database and creates its own tables.
//
// Resilience: the store starts lazily and HEALS lazily. If Postgres is not
// there yet (an upgraded install whose database has not been created), the
// resolver still serves the JWT path from the file seed; token verifies
// refuse with a named reason until the store answers.
package pgstore

import (
	"context"
	"database/sql"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"sync"
	"time"

	_ "github.com/lib/pq" // Postgres driver (database/sql)

	"github.com/littlebitlabs/minimal-auth-resolver/internal/token"
	"github.com/littlebitlabs/minimal-auth-resolver/internal/workspace"
)

// The schema DDL lives in sql/*.sql, embedded at build: the binary still
// needs no files on disk, but an upgrade is a new numbered file to review,
// never a Go edit. Every file runs at every start, in name order, so each
// must stay idempotent (see sql/0001 for the rules).
//
//go:embed sql/*.sql
var schemaFS embed.FS

// migrate applies every sql/*.sql in name order (fs.Glob sorts). The files
// are idempotent, so there is no version table: re-running them IS the
// upgrade.
func (s *Store) migrate(ctx context.Context) error {
	names, err := fs.Glob(schemaFS, "sql/*.sql")
	if err != nil || len(names) == 0 {
		return fmt.Errorf("pgstore: embedded schema files: %v (%d found)", err, len(names))
	}
	for _, name := range names {
		ddl, err := schemaFS.ReadFile(name)
		if err != nil {
			return fmt.Errorf("pgstore: %s: %w", name, err)
		}
		if _, err := s.db.ExecContext(ctx, string(ddl)); err != nil {
			return fmt.Errorf("pgstore: %s: %w", name, err)
		}
	}
	return nil
}

// Store wraps a bounded connection pool. All methods carry deadlines;
// the pool is capped so a slow database cannot pile up goroutines
// or connections.
type Store struct {
	db   *sql.DB
	log  *slog.Logger
	seed map[string]workspace.Record // file slugs, upserted once the store is ready

	mu      sync.Mutex
	ready   bool
	lastTry time.Time
}

// retryCooldown bounds how often an unhealthy store is re-probed on use.
const retryCooldown = 15 * time.Second

// Open validates the URL and builds the pool; it does NOT dial (lazy, so a
// missing database never blocks the JWT path at startup).
func Open(url string, seed map[string]workspace.Record, log *slog.Logger) (*Store, error) {
	db, err := sql.Open("postgres", url)
	if err != nil {
		return nil, fmt.Errorf("pgstore: %w", err)
	}
	db.SetMaxOpenConns(8)
	db.SetMaxIdleConns(4)
	db.SetConnMaxLifetime(30 * time.Minute)
	if log == nil {
		log = slog.Default()
	}
	return &Store{db: db, log: log, seed: seed}, nil
}

// Warm tries to make the store ready once, within ctx. Failure is reported
// but not fatal — ensure() retries on use.
func (s *Store) Warm(ctx context.Context) error { return s.ensure(ctx) }

// ensure creates the schema and upserts the file seed, once, with a cooldown
// between failed attempts so every request does not re-dial a dead database.
func (s *Store) ensure(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ready {
		return nil
	}
	if time.Since(s.lastTry) < retryCooldown && !s.lastTry.IsZero() {
		return token.ErrStoreUnavailable
	}
	s.lastTry = time.Now()
	// Not ready is an OUTAGE, not a verdict: every failure here wraps
	// ErrStoreUnavailable so callers can classify it (the verify path
	// answers 503, a chain falls back to its file seed).
	if err := s.migrate(ctx); err != nil {
		return fmt.Errorf("%w: %v", token.ErrStoreUnavailable, err)
	}
	for slug, r := range s.seed {
		if err := s.upsert(ctx, slug, r); err != nil {
			return fmt.Errorf("%w: seed: %v", token.ErrStoreUnavailable, err)
		}
	}
	s.ready = true
	s.log.Info("pgstore: token store ready", "seeded_workspaces", len(s.seed))
	return nil
}

// Lookup implements workspace.Store (no ctx in the seam, so the deadline
// lives here). Fail-closed mirrors the file store: unknown or non-active
// slug = ErrNotFound, not active = ErrSuspended.
func (s *Store) Lookup(slug string) (*workspace.Record, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := s.ensure(ctx); err != nil {
		return nil, err
	}
	r := workspace.Record{Slug: slug}
	var status string
	var tenants []byte
	err := s.db.QueryRowContext(ctx, `
		SELECT org_id, project_id, space_id, feature_id, zitadel_org_id, tenants, status
		  FROM workspaces WHERE slug = $1`, slug).
		Scan(&r.OrgID, &r.ProjectID, &r.SpaceID, &r.FeatureID, &r.ZitadelOrgID, &tenants, &status)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, workspace.ErrNotFound
	}
	if err != nil {
		// The database did not answer (an outage after ready): the same
		// classified error as "not ready", never a bare driver error.
		return nil, fmt.Errorf("%w: lookup %s: %v", token.ErrStoreUnavailable, slug, err)
	}
	if status != "active" {
		// A row that exists but is not active is a DEFINITE no, distinct from
		// "unknown": the chain must not fall back to the file seed for it.
		return nil, workspace.ErrSuspended
	}
	if err := json.Unmarshal(tenants, &r.Tenants); err != nil {
		return nil, fmt.Errorf("pgstore: lookup %s: tenants: %w", slug, err)
	}
	return &r, nil
}

// nonNil keeps a nil map from being stored as JSON null.
func nonNil(m map[string]string) map[string]string {
	if m == nil {
		return map[string]string{}
	}
	return m
}

// Upsert creates or updates a workspace's identity coordinates. status is
// NOT touched: a suspension done by an operator survives seeds, imports,
// re-adds and restarts; a new row starts active (the column default).
func (s *Store) Upsert(ctx context.Context, slug string, r workspace.Record) error {
	if err := s.ensure(ctx); err != nil {
		return err
	}
	return s.upsert(ctx, slug, r)
}

// upsert is Upsert without the readiness check: the seed path calls it from
// inside ensure, which already holds the lock.
func (s *Store) upsert(ctx context.Context, slug string, r workspace.Record) error {
	tenants, err := json.Marshal(nonNil(r.Tenants))
	if err != nil {
		return fmt.Errorf("pgstore: upsert %s: %w", slug, err)
	}
	_, err = s.db.ExecContext(ctx, `
		INSERT INTO workspaces (slug, org_id, project_id, space_id, feature_id, zitadel_org_id, tenants)
		VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb)
		ON CONFLICT (slug) DO UPDATE SET
		  org_id = EXCLUDED.org_id, project_id = EXCLUDED.project_id,
		  space_id = EXCLUDED.space_id, feature_id = EXCLUDED.feature_id,
		  zitadel_org_id = EXCLUDED.zitadel_org_id, tenants = EXCLUDED.tenants`, // status is NOT touched: a suspension done in SQL survives restarts
		slug, r.OrgID, r.ProjectID, r.SpaceID, r.FeatureID, r.ZitadelOrgID, string(tenants))
	if err != nil {
		return fmt.Errorf("pgstore: upsert %s: %w", slug, err)
	}
	return nil
}

// SetStatus flips a workspace between 'active' and 'suspended'; false = no
// such slug. Nothing else writes status, so what an operator sets here
// survives seeds, imports and restarts.
func (s *Store) SetStatus(ctx context.Context, slug, status string) (bool, error) {
	if err := s.ensure(ctx); err != nil {
		return false, err
	}
	res, err := s.db.ExecContext(ctx, `UPDATE workspaces SET status = $2 WHERE slug = $1`, slug, status)
	if err != nil {
		return false, fmt.Errorf("pgstore: set status %s: %w", slug, err)
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

// WorkspaceRow is one List row: the record plus the operator-facing state.
type WorkspaceRow struct {
	workspace.Record
	Status    string
	CreatedAt time.Time
}

// List returns every workspace, suspended ones included: List is the
// operator's view; Lookup is the verify path and stays fail-closed.
func (s *Store) List(ctx context.Context) ([]WorkspaceRow, error) {
	if err := s.ensure(ctx); err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT slug, org_id, project_id, space_id, feature_id, zitadel_org_id, tenants, status, created_at
		  FROM workspaces ORDER BY slug`)
	if err != nil {
		return nil, fmt.Errorf("pgstore: list workspaces: %w", err)
	}
	defer rows.Close()
	var out []WorkspaceRow
	for rows.Next() {
		var w WorkspaceRow
		var tenants []byte
		if err := rows.Scan(&w.Slug, &w.OrgID, &w.ProjectID, &w.SpaceID, &w.FeatureID,
			&w.ZitadelOrgID, &tenants, &w.Status, &w.CreatedAt); err != nil {
			return nil, fmt.Errorf("pgstore: list workspaces scan: %w", err)
		}
		if err := json.Unmarshal(tenants, &w.Tenants); err != nil {
			return nil, fmt.Errorf("pgstore: list workspaces %s: tenants: %w", w.Slug, err)
		}
		out = append(out, w)
	}
	return out, rows.Err()
}

// LookupToken (token.Registry): the single indexed read on (slug, token_hash).
func (s *Store) LookupToken(ctx context.Context, slug, hash string) (*token.Row, error) {
	if err := s.ensure(ctx); err != nil {
		return nil, err
	}
	row := token.Row{Slug: slug, Hash: hash}
	err := s.db.QueryRowContext(ctx, `
		SELECT id, minted_by, roles, expires_at, revoked_at, created_at
		  FROM access_tokens WHERE slug = $1 AND token_hash = $2`, slug, hash).
		Scan(&row.ID, &row.MintedBy, &row.Roles, &row.ExpiresAt, &row.RevokedAt, &row.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, token.ErrNeverIssued
	}
	if err != nil {
		return nil, fmt.Errorf("pgstore: token lookup: %w", err)
	}
	return &row, nil
}

// Registry adapts the method name to the token.Registry seam.
type Registry struct{ *Store }

func (r Registry) Lookup(ctx context.Context, slug, hash string) (*token.Row, error) {
	return r.LookupToken(ctx, slug, hash)
}

// MintToken stores the HASH (never the raw value). The workspaces FK is the
// slug validation; callers translate its violation into a plain message.
func (s *Store) MintToken(ctx context.Context, slug, hash, mintedBy, roles string, expires *time.Time) (int64, error) {
	if err := s.ensure(ctx); err != nil {
		return 0, err
	}
	var id int64
	err := s.db.QueryRowContext(ctx, `
		INSERT INTO access_tokens (slug, token_hash, minted_by, roles, expires_at)
		VALUES ($1, $2, $3, $4, $5) RETURNING id`,
		slug, hash, mintedBy, roles, expires).Scan(&id)
	if err != nil {
		return 0, fmt.Errorf("pgstore: mint: %w", err)
	}
	return id, nil
}

// ListTokens returns metadata only — hashes stay in the store, raw values
// were never there.
func (s *Store) ListTokens(ctx context.Context, slug string) ([]token.Row, error) {
	if err := s.ensure(ctx); err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, minted_by, roles, expires_at, revoked_at, created_at
		  FROM access_tokens WHERE slug = $1 ORDER BY id`, slug)
	if err != nil {
		return nil, fmt.Errorf("pgstore: list: %w", err)
	}
	defer rows.Close()
	var out []token.Row
	for rows.Next() {
		r := token.Row{Slug: slug}
		if err := rows.Scan(&r.ID, &r.MintedBy, &r.Roles, &r.ExpiresAt, &r.RevokedAt, &r.CreatedAt); err != nil {
			return nil, fmt.Errorf("pgstore: list scan: %w", err)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// RevokeToken marks one token revoked; false = no live token had that id.
func (s *Store) RevokeToken(ctx context.Context, slug string, id int64) (bool, error) {
	if err := s.ensure(ctx); err != nil {
		return false, err
	}
	res, err := s.db.ExecContext(ctx, `
		UPDATE access_tokens SET revoked_at = now()
		 WHERE slug = $1 AND id = $2 AND revoked_at IS NULL`, slug, id)
	if err != nil {
		return false, fmt.Errorf("pgstore: revoke: %w", err)
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}
