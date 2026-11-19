package procinfo

import (
	"os"
	"path/filepath"
	"testing"
)

func TestWalk(t *testing.T) {
	ps := []byte("    1     0 /sbin/launchd\n  100     1 -fish\n  200   100 /opt/homebrew/bin/claude\n  300   200 /Users/x/bin/lockbox\n  999     1 other\n")
	got := walk(ps, 300, 10)
	want := []string{"lockbox", "claude", "fish", "launchd"}
	if len(got) != 4 {
		t.Fatalf("%v", got)
	}
	for i, w := range want {
		if got[i].Name != w {
			t.Errorf("chain[%d]=%q want %q", i, got[i].Name, w)
		}
	}
	if got := walk(ps, 300, 2); len(got) != 2 {
		t.Errorf("max must cap the chain: %v", got)
	}
	if got := walk(ps, 12345, 5); len(got) != 0 {
		t.Errorf("unknown pid: %v", got)
	}
	loop := []byte("5 6 a\n6 5 b\n")
	if got := walk(loop, 5, 10); len(got) != 2 {
		t.Errorf("cycle must terminate: %v", got)
	}
}

func TestChainOfSelf(t *testing.T) {
	c := Chain(os.Getpid(), 4)
	if len(c) == 0 || c[0].PID != os.Getpid() {
		t.Errorf("own chain should start with this process: %v", c)
	}
}

// A ps earlier on PATH must not supply the audit parent chain.
func TestPSOnPathIsIgnored(t *testing.T) {
	fake := t.TempDir()
	if err := os.WriteFile(filepath.Join(fake, "ps"), []byte("#!/bin/sh\necho '1 0 fake'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", fake+string(os.PathListSeparator)+os.Getenv("PATH"))
	c := Chain(os.Getpid(), 4)
	if len(c) == 0 || c[0].PID != os.Getpid() {
		t.Errorf("the ps on PATH was used: %v", c)
	}
}
