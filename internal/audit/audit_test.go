package audit

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func tmpLog(t *testing.T) string {
	t.Helper()
	d, err := os.MkdirTemp("/tmp", "lbau")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(d) })
	return filepath.Join(d, "logs", "audit.log")
}

func TestOpenModesAndAppend(t *testing.T) {
	path := tmpLog(t)
	l, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	di, _ := os.Stat(filepath.Dir(path))
	fi, _ := os.Stat(path)
	if di.Mode().Perm() != 0o700 || fi.Mode().Perm() != 0o600 {
		t.Errorf("modes dir=%o file=%o", di.Mode().Perm(), fi.Mode().Perm())
	}
	l.Log(Event{Event: "launch", Outcome: "allowed", Project: "github.com/a/b", Server: "s", Secrets: []string{"x"}})
	l.Log(Event{Event: "launch", Outcome: "denied", Reason: "no grant"})
	evs, skipped, err := Read(path)
	if err != nil || skipped != 0 || len(evs) != 2 || evs[0].V != Version || evs[1].Outcome != "denied" {
		t.Fatalf("%+v %d %v", evs, skipped, err)
	}
	// reopening appends rather than truncating
	l2, _ := Open(path)
	l2.Log(Event{Event: "lock"})
	l2.Close()
	if evs, _, _ := Read(path); len(evs) != 3 {
		t.Errorf("reopen must append: %d", len(evs))
	}
}

func TestRefusesUnsafeDirAndSymlink(t *testing.T) {
	path := tmpLog(t)
	os.MkdirAll(filepath.Dir(path), 0o755)
	os.Chmod(filepath.Dir(path), 0o755)
	if _, err := Open(path); err == nil {
		t.Error("a 0755 directory must be refused")
	}
	os.Chmod(filepath.Dir(path), 0o700)
	real := filepath.Join(filepath.Dir(path), "real")
	os.WriteFile(real, nil, 0o600)
	os.Symlink(real, path)
	if _, err := Open(path); err == nil {
		t.Error("a symlinked log must be refused")
	}
	os.Remove(path)
	os.WriteFile(path, nil, 0o644)
	if _, err := Open(path); err == nil {
		t.Error("a log with mode 0644 must be refused")
	}
}

func TestRotationKeepsFive(t *testing.T) {
	path := tmpLog(t)
	l, _ := Open(path)
	defer l.Close()
	l.MaxBytes = 400
	for i := 0; i < 60; i++ {
		if err := l.Log(Event{Event: "fetch", Outcome: "hit", Secret: fmt.Sprintf("s%02d", i)}); err != nil {
			t.Fatal(err)
		}
	}
	ents, _ := os.ReadDir(filepath.Dir(path))
	names := []string{}
	for _, e := range ents {
		names = append(names, e.Name())
	}
	if len(names) != 6 { // audit.log + .1 to .5
		t.Errorf("want the log plus 5 rotated files, got %v", names)
	}
	for _, n := range names {
		fi, _ := os.Stat(filepath.Join(filepath.Dir(path), n))
		if fi.Mode().Perm() != 0o600 {
			t.Errorf("%s mode %o", n, fi.Mode().Perm())
		}
	}
	evs, _, err := Read(path)
	if err != nil || len(evs) == 0 || len(evs) >= 60 {
		t.Fatalf("old events beyond the kept files must be gone: %d %v", len(evs), err)
	}
	// chronological, ending with the newest
	if evs[len(evs)-1].Secret != "s59" {
		t.Errorf("newest last: %q", evs[len(evs)-1].Secret)
	}
	for i := 1; i < len(evs); i++ {
		if evs[i].Time < evs[i-1].Time {
			t.Fatal("events out of order")
		}
	}
}

func TestFilterAndText(t *testing.T) {
	now := time.Now().UTC()
	old := Event{Time: now.Add(-48 * time.Hour).Format(time.RFC3339Nano), Event: "launch", Outcome: "allowed", Project: "p1", Server: "s1", Secrets: []string{"a", "b"}}
	denied := Event{Time: now.Format(time.RFC3339Nano), Event: "launch", Outcome: "denied", Project: "p2", Server: "s2", Reason: "no grant"}
	fetch := Event{Time: now.Format(time.RFC3339Nano), Event: "fetch", Outcome: "miss", Project: "p1", Secret: "a"}
	cases := []struct {
		name string
		f    Filter
		ev   Event
		want bool
	}{
		{"empty matches", Filter{}, old, true},
		{"project", Filter{Project: "p1"}, denied, false},
		{"server", Filter{Server: "s2"}, denied, true},
		{"secret in launch list", Filter{Secret: "b"}, old, true},
		{"secret on fetch", Filter{Secret: "a"}, fetch, true},
		{"secret other", Filter{Secret: "zzz"}, fetch, false},
		{"since excludes old", Filter{Since: now.Add(-1 * time.Hour)}, old, false},
		{"since includes new", Filter{Since: now.Add(-1 * time.Hour)}, denied, true},
		{"denied only", Filter{DeniedOnly: true}, old, false},
		{"denied only hit", Filter{DeniedOnly: true}, denied, true},
	}
	for _, c := range cases {
		if got := c.f.Match(c.ev); got != c.want {
			t.Errorf("%s: got %v", c.name, got)
		}
	}
	txt := Text(Event{Time: "t", Event: "launch", Outcome: "denied", Reason: "bad\x1b[31m\nreason", Project: "p\x00q"})
	if strings.ContainsAny(txt, "\x1b\x00\n") {
		t.Errorf("not escaped: %q", txt)
	}
}

func TestReadSkipsMalformedAndMissing(t *testing.T) {
	path := tmpLog(t)
	if _, _, err := Read(path); err == nil {
		t.Error("a missing log must be an error")
	}
	os.MkdirAll(filepath.Dir(path), 0o700)
	os.WriteFile(path, []byte("not json\n{\"v\":1,\"time\":\"2026-01-01T00:00:00Z\",\"event\":\"lock\"}\n{}\n"), 0o600)
	evs, skipped, err := Read(path)
	if err != nil || len(evs) != 1 || skipped != 2 {
		t.Errorf("%v %d %v", evs, skipped, err)
	}
}

func TestNilAndClosedLogger(t *testing.T) {
	var l *Logger
	if err := l.Log(Event{Event: "x"}); err != nil {
		t.Error("a nil logger is a no-op")
	}
	path := tmpLog(t)
	real, _ := Open(path)
	real.Close()
	if err := real.Log(Event{Event: "x"}); err == nil {
		t.Error("a closed logger must report failure so callers can fail closed")
	}
}

func TestReasonIsCapped(t *testing.T) {
	path := tmpLog(t)
	l, _ := Open(path)
	defer l.Close()
	l.Log(Event{Event: "launch", Reason: strings.Repeat("x", 5000)})
	evs, _, _ := Read(path)
	if len(evs) != 1 || len(evs[0].Reason) > 310 {
		t.Errorf("reason not capped: %d", len(evs[0].Reason))
	}
}
