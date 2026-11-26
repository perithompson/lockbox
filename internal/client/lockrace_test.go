package client

import (
	"bytes"
	"context"
	"sync"
	"testing"
	"time"

	"github.com/perithompson/lockbox/internal/broker"
	"github.com/perithompson/lockbox/providers"
)

// gateProv records each fetched ref. Its first fetch signals started and then
// blocks until release is closed, so a test can lock or reload mid-fetch.
type gateProv struct {
	mu      sync.Mutex
	refs    []string
	vals    map[string]string
	started chan struct{}
	release chan struct{}
	once    sync.Once
}

func newGateProv(vals map[string]string) *gateProv {
	return &gateProv{vals: vals, started: make(chan struct{}), release: make(chan struct{})}
}

func (g *gateProv) Get(_ context.Context, _ providers.Account, ref string) ([]byte, error) {
	g.mu.Lock()
	g.refs = append(g.refs, ref)
	g.mu.Unlock()
	first := false
	g.once.Do(func() { first = true })
	if first {
		close(g.started)
		<-g.release
	}
	return []byte(g.vals[ref]), nil
}

func (g *gateProv) fetched() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]string(nil), g.refs...)
}

// startBlockedLaunch begins a launch whose fetch is held in the provider and
// returns a channel that receives the launch's exit code.
func startBlockedLaunch(t *testing.T, e env, g *gateProv, script string) chan int {
	t.Helper()
	done := make(chan int, 1)
	go func() {
		c, _, _ := run(e, "", "", "sh", "-c", script)
		done <- c
	}()
	select {
	case <-g.started:
	case <-time.After(10 * time.Second):
		t.Fatal("the fetch never started")
	}
	return done
}

func TestLockDuringFetchIsNotUndone(t *testing.T) {
	g := newGateProv(map[string]string{"gh": tokA, "db": tokB})
	e := setupWith(t, "github.com/org/repo", g, `[{"server":"anysh","env":{"TOKEN":"gh"}}]`)
	done := startBlockedLaunch(t, e, g, "echo tok=$TOKEN")

	var so, se bytes.Buffer
	if code := Lock(e.sock, &so, &se); code != 0 {
		t.Fatalf("lock: %d %q", code, se.String())
	}
	close(g.release)
	if c := <-done; c != 0 {
		t.Fatalf("the in-flight launch should still complete, code %d", c)
	}

	// Nothing may be held after the lock: the next launch must fetch again.
	if c, _, _ := run(e, "", "", "sh", "-c", "echo tok=$TOKEN"); c != 0 {
		t.Fatalf("second launch code %d", c)
	}
	if got := g.fetched(); len(got) != 2 {
		t.Errorf("a lock during a fetch was undone: fetches after lock = %v, want a refetch", got)
	}
}

func TestReloadDuringFetchDropsStaleValue(t *testing.T) {
	g := newGateProv(map[string]string{"gh": tokA, "db": tokB, "rotated": tokB})
	r := newReloadEnv(t, true, func(s *broker.Server) {
		s.Providers = providers.Registry{"keychain": g}
	})
	r.answer = true
	done := startBlockedLaunch(t, r.env, g, "echo tok=$TOKEN")

	r.write(t, grantEchoer, "rotated", "") // gh now points at another item
	if c, _, se := r.reload(); c != 0 {
		t.Fatalf("reload: %d %q", c, se)
	}
	close(g.release)
	<-done

	// The value fetched from the old reference must not be served after the
	// reload; the next launch must fetch the new reference.
	r.launch("echo tok=$TOKEN")
	got := g.fetched()
	if len(got) != 2 || got[1] != "rotated" {
		t.Errorf("stale value served after reload: fetched refs %v, want [gh rotated]", got)
	}
}
