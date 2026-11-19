// Package cache is the Broker's in-memory secret cache: lazy fill, a fixed
// TTL counted from fetch (never extended by use), refreshed only by the next
// request after expiry, wiped on lock. Nothing is persisted.
package cache

import (
	"sync"
	"time"

	"github.com/perithompson/lockbox/internal/policy"
)

type entry struct {
	val     []byte
	expires time.Time
	until   bool // until-lock: no timer
}

type Cache struct {
	mu  sync.Mutex
	m   map[string]entry
	gen uint64 // bumped by Wipe and Delete; see Gen and PutIf
	Now func() time.Time
}

func New() *Cache { return &Cache{m: map[string]entry{}, Now: time.Now} }

// Get returns a live entry. An expired entry is dropped and reported as a miss.
func (c *Cache) Get(name string) (string, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.m[name]
	if !ok {
		return "", false
	}
	if !e.until && !c.Now().Before(e.expires) {
		zero(e.val)
		delete(c.m, name)
		return "", false
	}
	return string(e.val), true
}

// Put stores a freshly fetched value; the TTL starts now.
func (c *Cache) Put(name string, val []byte, ttl policy.TTL) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if old, ok := c.m[name]; ok {
		zero(old.val)
	}
	c.m[name] = entry{val: append([]byte(nil), val...), expires: c.Now().Add(ttl.D), until: ttl.Until}
}

// Gen returns the current generation. A caller that fetches a value outside
// the lock takes Gen before the fetch and stores the result with PutIf, so a
// Wipe or Delete that happened during the fetch is not undone by it.
func (c *Cache) Gen() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.gen
}

// PutIf stores val like Put, but only if no Wipe or Delete has happened since
// gen was taken. It reports whether the value was stored.
func (c *Cache) PutIf(name string, val []byte, ttl policy.TTL, gen uint64) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.gen != gen {
		return false
	}
	if old, ok := c.m[name]; ok {
		zero(old.val)
	}
	c.m[name] = entry{val: append([]byte(nil), val...), expires: c.Now().Add(ttl.D), until: ttl.Until}
	return true
}

// Delete drops one entry (used when a reload changes that secret's definition).
func (c *Cache) Delete(name string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.gen++
	if e, ok := c.m[name]; ok {
		zero(e.val)
		delete(c.m, name)
	}
}

// Wipe drops everything (lock, restart, screen lock). Zeroing is best effort:
// Go may have copied the bytes (and string conversions always copy).
func (c *Cache) Wipe() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.gen++
	for k, e := range c.m {
		zero(e.val)
		delete(c.m, k)
	}
}

func (c *Cache) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.m)
}

func zero(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
