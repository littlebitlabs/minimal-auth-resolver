package credential

import (
	"crypto/sha256"
	"sync"
	"time"
)

// Cache remembers verified identities for a short time, so a verifier that
// asks a remote service need not ask on every request. Only positive answers
// are kept, never past their own expiry.
//
// The price, stated plainly: a credential revoked at its source keeps working
// here until its entry ends. That is why caching is off unless configured.
type Cache struct {
	ttl time.Duration
	mu  sync.Mutex
	m   map[[sha256.Size]byte]cached
}

type cached struct {
	id    Identity
	until time.Time
}

// maxCached bounds memory: the key space is whatever callers send.
const maxCached = 10_000

// NewCache returns a cache that keeps entries for ttl. ttl <= 0 returns nil,
// and a nil *Cache never holds anything.
func NewCache(ttl time.Duration) *Cache {
	if ttl <= 0 {
		return nil
	}
	return &Cache{ttl: ttl, m: make(map[[sha256.Size]byte]cached)}
}

// key hashes the workspace and credential: raw credentials are not kept.
func key(slug, raw string) [sha256.Size]byte {
	return sha256.Sum256([]byte(slug + "\x00" + raw))
}

// Get returns the identity remembered for (slug, raw), if still fresh.
func (c *Cache) Get(slug, raw string, now time.Time) (*Identity, bool) {
	if c == nil {
		return nil, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.m[key(slug, raw)]
	if !ok || !now.Before(e.until) {
		return nil, false
	}
	id := e.id
	return &id, true
}

// Put remembers id for ttl, or until notAfter if that comes first (the zero
// time means "no such limit").
func (c *Cache) Put(slug, raw string, id *Identity, now, notAfter time.Time) {
	if c == nil {
		return
	}
	until := now.Add(c.ttl)
	if !notAfter.IsZero() && notAfter.Before(until) {
		until = notAfter
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.m) >= maxCached {
		c.evict(now)
	}
	c.m[key(slug, raw)] = cached{id: *id, until: until}
}

// evict drops expired entries; if the cache is still full it starts over.
// Losing fresh entries only costs a few extra calls to the remote service.
func (c *Cache) evict(now time.Time) {
	for k, e := range c.m {
		if !now.Before(e.until) {
			delete(c.m, k)
		}
	}
	if len(c.m) >= maxCached {
		clear(c.m)
	}
}
