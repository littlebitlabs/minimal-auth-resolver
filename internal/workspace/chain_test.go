package workspace

import (
	"errors"
	"fmt"
	"sync"
	"testing"
)

type stubStore struct {
	rec *Record
	err error
}

func (s stubStore) Lookup(string) (*Record, error) { return s.rec, s.err }

func TestChainPrimaryWins(t *testing.T) {
	c := &Chain{
		Primary:  stubStore{rec: &Record{OrgID: "pg"}},
		Fallback: stubStore{rec: &Record{OrgID: "file"}},
	}
	r, err := c.Lookup("acme")
	if err != nil || r.OrgID != "pg" {
		t.Fatalf("got %v %v", r, err)
	}
}

// The fallback serves ONLY an outage. Postgres's definite answers — unknown,
// suspended — are final: the file seed must never resurrect a
// workspace an operator suspended or deleted in SQL.
func TestChainDefiniteAnswersNeverFallBack(t *testing.T) {
	for name, c := range map[string]struct {
		primary stubStore
		want    error
	}{
		"deleted in SQL":   {stubStore{err: ErrNotFound}, ErrNotFound},
		"suspended in SQL": {stubStore{err: ErrSuspended}, ErrSuspended},
	} {
		ch := &Chain{Primary: c.primary, Fallback: stubStore{rec: &Record{OrgID: "file", ZitadelOrgID: "z"}}}
		if _, err := ch.Lookup("acme"); !errors.Is(err, c.want) {
			t.Fatalf("%s: err = %v, want %v (the file seed must not answer)", name, err, c.want)
		}
	}
}

func TestChainFallsBackOnlyOnStoreFailure(t *testing.T) {
	c := &Chain{Primary: stubStore{err: errors.New("dial tcp: refused")}, Fallback: stubStore{rec: &Record{OrgID: "file", ZitadelOrgID: "z"}}}
	r, err := c.Lookup("acme")
	if err != nil || r.OrgID != "file" {
		t.Fatalf("outage: got %v %v, want the file seed", r, err)
	}
}

// flipStore is a Primary whose answer a test changes between lookups.
type flipStore struct {
	mu  sync.Mutex
	rec *Record
	err error
}

func (s *flipStore) set(rec *Record, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.rec, s.err = rec, err
}

func (s *flipStore) Lookup(string) (*Record, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.rec, s.err
}

var errDown = errors.New("dial tcp: refused")

func seedWith(slugs ...string) *FileStore {
	s := &FileStore{slugs: map[string]Record{}}
	for _, slug := range slugs {
		s.slugs[slug] = Record{OrgID: "file", ZitadelOrgID: "z"}
	}
	return s
}

// A refusal Postgres gave before it went down outlives the outage: the file
// seed still lists the slug, and must not bring it back.
func TestChainRefusalSurvivesOutage(t *testing.T) {
	for name, refusal := range map[string]error{
		"suspended in SQL": ErrSuspended,
		"deleted in SQL":   ErrNotFound,
	} {
		primary := &flipStore{err: refusal}
		c := &Chain{Primary: primary, Fallback: seedWith("acme")}
		if _, err := c.Lookup("acme"); !errors.Is(err, refusal) {
			t.Fatalf("%s: before the outage: err = %v, want %v", name, err, refusal)
		}
		primary.set(nil, errDown)
		if r, err := c.Lookup("acme"); !errors.Is(err, refusal) {
			t.Fatalf("%s: during the outage: got %v %v, want %v (the file seed must not answer)", name, r, err, refusal)
		}
	}
}

// Postgres taking the workspace back clears the refusal, so the next outage
// is served from the seed again.
func TestChainPrimaryOKClearsRefusal(t *testing.T) {
	primary := &flipStore{err: ErrSuspended}
	c := &Chain{Primary: primary, Fallback: seedWith("acme")}
	c.Lookup("acme")

	primary.set(&Record{OrgID: "pg"}, nil)
	if r, err := c.Lookup("acme"); err != nil || r.OrgID != "pg" {
		t.Fatalf("reactivated: got %v %v, want the primary record", r, err)
	}
	primary.set(nil, errDown)
	if r, err := c.Lookup("acme"); err != nil || r.OrgID != "file" {
		t.Fatalf("outage after reactivation: got %v %v, want the file seed", r, err)
	}
}

// A refusal is per slug: it does not take the seed away from other slugs.
func TestChainRefusalIsPerSlug(t *testing.T) {
	primary := &flipStore{err: ErrSuspended}
	c := &Chain{Primary: primary, Fallback: seedWith("acme", "globex")}
	c.Lookup("acme")

	primary.set(nil, errDown)
	if r, err := c.Lookup("globex"); err != nil || r.OrgID != "file" {
		t.Fatalf("globex: got %v %v, want the file seed", r, err)
	}
}

// The slug comes from the request. Only slugs the seed would serve are worth
// remembering, which keeps the memory no larger than the seed.
func TestChainRemembersOnlySeedSlugs(t *testing.T) {
	c := &Chain{Primary: stubStore{err: ErrNotFound}, Fallback: seedWith("acme")}
	for i := 0; i < 1000; i++ {
		c.Lookup(fmt.Sprintf("guess-%d", i))
	}
	if n := len(c.refused); n != 0 {
		t.Fatalf("remembered %d unknown slugs, want 0", n)
	}
	c.Lookup("acme")
	if n := len(c.refused); n != 1 {
		t.Fatalf("remembered %d slugs, want 1 (acme)", n)
	}
}

// Run with -race: lookups arrive from many goroutines while Postgres changes
// its answer.
func TestChainConcurrentLookups(t *testing.T) {
	primary := &flipStore{err: ErrSuspended}
	c := &Chain{Primary: primary, Fallback: seedWith("acme")}
	answers := []struct {
		rec *Record
		err error
	}{{nil, ErrSuspended}, {&Record{OrgID: "pg"}, nil}, {nil, errDown}}

	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 500; i++ {
				a := answers[(g+i)%len(answers)]
				primary.set(a.rec, a.err)
				c.Lookup("acme")
			}
		}(g)
	}
	wg.Wait()

	// Settle: one definite refusal, then an outage. The refusal must hold.
	primary.set(nil, ErrSuspended)
	c.Lookup("acme")
	primary.set(nil, errDown)
	if _, err := c.Lookup("acme"); !errors.Is(err, ErrSuspended) {
		t.Fatalf("err = %v, want %v", err, ErrSuspended)
	}
}

func TestSnapshotCopies(t *testing.T) {
	s := &FileStore{slugs: map[string]Record{"a": {OrgID: "o", ZitadelOrgID: "z"}}}
	snap := s.Snapshot()
	snap["a"] = Record{OrgID: "mutated", ZitadelOrgID: "z"}
	if r, _ := s.Lookup("a"); r == nil || r.OrgID != "o" {
		t.Fatal("snapshot must be a copy")
	}
}

// Only a store that could not answer counts as a failure; a refusal is an answer.
func TestChainCountsStoreFailures(t *testing.T) {
	seed := stubStore{rec: &Record{OrgID: "file"}}
	down := &Chain{Primary: stubStore{err: errors.New("dial tcp: refused")}, Fallback: seed}
	refusing := &Chain{Primary: stubStore{err: ErrSuspended}, Fallback: seed}
	_, _ = down.Lookup("acme")
	_, _ = down.Lookup("acme")
	_, _ = refusing.Lookup("acme")
	if down.Failures() != 2 || refusing.Failures() != 0 {
		t.Fatalf("failures: down=%d refusing=%d, want 2 and 0", down.Failures(), refusing.Failures())
	}
}
