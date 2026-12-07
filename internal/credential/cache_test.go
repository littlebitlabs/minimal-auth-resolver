package credential

import (
	"strconv"
	"testing"
	"time"
)

func TestCache(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	c := NewCache(time.Minute)
	id := &Identity{UserID: "u", Roles: "editor"}

	if _, ok := c.Get("acme", "tok", now); ok {
		t.Fatal("an empty cache answered")
	}
	c.Put("acme", "tok", id, now, time.Time{})
	if got, ok := c.Get("acme", "tok", now.Add(59*time.Second)); !ok || *got != *id {
		t.Fatalf("fresh entry: %+v, %v", got, ok)
	}
	// the same credential in another workspace is another question
	if _, ok := c.Get("other", "tok", now); ok {
		t.Fatal("an entry answered for another workspace")
	}
	if _, ok := c.Get("acme", "tok", now.Add(time.Minute)); ok {
		t.Fatal("an entry outlived its ttl")
	}
}

// An entry never outlives the credential's own expiry.
func TestCacheStopsAtTheCredentialsExpiry(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	c := NewCache(time.Hour)
	c.Put("acme", "tok", &Identity{UserID: "u", Roles: "r"}, now, now.Add(10*time.Second))
	if _, ok := c.Get("acme", "tok", now.Add(9*time.Second)); !ok {
		t.Fatal("entry gone before the credential expired")
	}
	if _, ok := c.Get("acme", "tok", now.Add(10*time.Second)); ok {
		t.Fatal("entry outlived the credential")
	}
}

func TestNilCacheHoldsNothing(t *testing.T) {
	c := NewCache(0)
	c.Put("acme", "tok", &Identity{UserID: "u", Roles: "r"}, time.Now(), time.Time{})
	if _, ok := c.Get("acme", "tok", time.Now()); ok {
		t.Fatal("a disabled cache answered")
	}
}

func TestCacheIsBounded(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	c := NewCache(time.Minute)
	for i := 0; i < maxCached+500; i++ {
		c.Put("acme", strconv.Itoa(i), &Identity{UserID: "u", Roles: "r"}, now, time.Time{})
	}
	if len(c.m) > maxCached {
		t.Fatalf("cache holds %d entries, cap is %d", len(c.m), maxCached)
	}
}
