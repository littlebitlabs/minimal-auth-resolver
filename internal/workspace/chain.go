package workspace

import (
	"errors"
	"log/slog"
	"sync"
	"sync/atomic"
)

// Chain serves a lookup from Primary (Postgres) and falls back to Fallback
// (the file seed) ONLY when Primary could not answer at all (store down, not
// ready). A DEFINITE answer from Postgres — unknown or suspended
// — is final: the file seed widens availability through an outage, never
// authority, so it can neither resurrect a workspace an operator suspended
// or deleted in SQL nor serve a slug neither store knows.
//
// That must also hold when Postgres goes down AFTER it refused a slug, so
// Chain remembers each refusal in memory and repeats it for as long as
// Primary cannot answer. A later OK from Primary clears it.
//
// Known gaps, both limited to an outage:
//   - The memory lives in this process. A restart while Primary is down
//     forgets the refusals, and the seed serves those slugs again until
//     Primary is back.
//   - Only refusals this process saw are remembered. A workspace suspended in
//     SQL and never looked up before the outage is served from the seed.
//
// Use a pointer: Chain holds a mutex and must not be copied.
type Chain struct {
	Primary  Store
	Fallback Store
	Log      *slog.Logger

	mu      sync.Mutex
	refused map[string]error // slug -> Primary's last definite refusal

	failures atomic.Uint64
}

// Failures is how many lookups Primary could not answer.
func (c *Chain) Failures() uint64 { return c.failures.Load() }

func (c *Chain) Lookup(slug string) (*Record, error) {
	r, err := c.Primary.Lookup(slug)
	if err == nil {
		c.forget(slug)
		return r, nil
	}
	if isRefusal(err) {
		c.remember(slug, err)
		return nil, err // the store answered; the answer stands
	}
	// Store trouble (no answer). Token verifies refuse separately with their
	// own reason.
	c.failures.Add(1)
	if refusal := c.recall(slug); refusal != nil {
		c.warn("workspace: primary store failed; keeping its last refusal", slug, err)
		return nil, refusal
	}
	c.warn("workspace: primary store failed; serving the file seed", slug, err)
	return c.Fallback.Lookup(slug)
}

// isRefusal reports whether err is a definite answer from a store, as opposed
// to the store failing to answer.
func isRefusal(err error) bool {
	return errors.Is(err, ErrNotFound) || errors.Is(err, ErrSuspended)
}

// remember keeps Primary's refusal for slug, but only when the seed would
// serve that slug. Nothing else can be resurrected, and the slug comes from
// the request: remembering every unknown one would let a caller grow the map
// without limit. This way it never holds more entries than the seed.
func (c *Chain) remember(slug string, refusal error) {
	if _, err := c.Fallback.Lookup(slug); err != nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.refused == nil {
		c.refused = make(map[string]error)
	}
	c.refused[slug] = refusal
}

// forget drops the refusal for slug: Primary serves it again.
func (c *Chain) forget(slug string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.refused, slug)
}

// recall returns Primary's remembered refusal for slug, or nil.
func (c *Chain) recall(slug string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.refused[slug]
}

func (c *Chain) warn(msg, slug string, err error) {
	if c.Log != nil {
		c.Log.Warn(msg, "slug", slug, "err", err)
	}
}

// Snapshot returns a copy of the file store's records, used to seed the
// Postgres table at startup.
func (s *FileStore) Snapshot() map[string]Record {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make(map[string]Record, len(s.slugs))
	for k, v := range s.slugs {
		out[k] = v
	}
	return out
}
