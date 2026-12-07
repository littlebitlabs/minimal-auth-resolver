// Package workspace resolves a slug to the Minimal identity coordinates the
// engine needs.
package workspace

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sync"
)

// Record is what /auth/verify stamps into the identity headers.
type Record struct {
	OrgID     string `json:"org_id"`
	ProjectID string `json:"project_id"`
	SpaceID   string `json:"space_id"`
	FeatureID string `json:"feature_id"`
	// ZitadelOrgID binds the workspace to a Zitadel org: a token's roles count
	// only when granted in that org, so a role granted in someone else's org
	// is never read as ours. Empty = the Zitadel verifier refuses this
	// workspace; other credential types are unaffected.
	ZitadelOrgID string `json:"zitadel_org_id,omitempty"`
	// Tenants binds the workspace to other identity providers: verifier name
	// -> the tenant (org) id a token from that provider must carry. A verifier
	// that needs a binding refuses a workspace that has none.
	Tenants map[string]string `json:"tenants,omitempty"`
	Slug    string            `json:"-"`
}

var ErrNotFound = errors.New("workspace: unknown slug")

// ErrSuspended: the store KNOWS the slug and says no (status != active). A
// definite answer — never softened by a fallback store (the
// file seed must not resurrect a workspace an operator suspended in SQL).
var ErrSuspended = errors.New("workspace: suspended")

// Store is the lookup seam: a file store here, a Postgres store in pgstore.
type Store interface {
	Lookup(slug string) (*Record, error)
}

// FileStore reads {"slugs":{"<slug>":{...}}} once and serves it from memory.
type FileStore struct {
	mu    sync.RWMutex
	slugs map[string]Record
}

func NewFileStore(path string) (*FileStore, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("workspace file: %w", err)
	}
	var doc struct {
		Slugs map[string]Record `json:"slugs"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("workspace file %s: %w", path, err)
	}
	if len(doc.Slugs) == 0 {
		return nil, fmt.Errorf("workspace file %s: no slugs", path)
	}
	return &FileStore{slugs: doc.Slugs}, nil
}

func (s *FileStore) Lookup(slug string) (*Record, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	r, ok := s.slugs[slug]
	if !ok {
		return nil, ErrNotFound
	}
	r.Slug = slug
	return &r, nil
}
