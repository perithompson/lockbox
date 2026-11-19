package sysbin

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSystemToolsAreTrusted(t *testing.T) {
	for name, c := range map[string][]string{"git": Git, "ps": PS} {
		p, err := Find(c)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !filepath.IsAbs(p) {
			t.Errorf("%s: %q is not absolute", name, p)
		}
	}
}

func TestUserOwnedFileIsRefused(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "git")
	if err := os.WriteFile(f, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := Trusted(f); err == nil {
		t.Error("a user-owned file must not be trusted")
	}
	if _, err := Find([]string{filepath.Join(dir, "missing"), f, "/bin/sh"}); err == nil {
		t.Error("an existing untrusted candidate must be an error, not skipped")
	}
}

func TestSymlinkResolvesToRealTarget(t *testing.T) {
	sh, err := filepath.EvalSymlinks("/bin/sh")
	if err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), "sh")
	if err := os.Symlink("/bin/sh", link); err != nil {
		t.Fatal(err)
	}
	// The link lives in a user directory, but what runs is the root-owned
	// target, and that resolved path is what is returned and executed.
	got, err := Trusted(link)
	if err != nil {
		t.Fatal(err)
	}
	if got != sh {
		t.Errorf("got %q want %q", got, sh)
	}
}

func TestMissingAndRelative(t *testing.T) {
	if _, err := Find([]string{"/nonexistent/git"}); err != ErrNotFound {
		t.Errorf("missing: %v", err)
	}
	if _, err := Trusted("git"); err == nil {
		t.Error("a bare name must be refused")
	}
}
