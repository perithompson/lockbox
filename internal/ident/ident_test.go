package ident

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestNormalize(t *testing.T) {
	aliases := map[string]string{"gh-work": "github.com"}
	cases := []struct{ in, want string }{
		{"git@github.com:Org/Repo.git", "github.com/org/repo"},
		{"https://github.com/Org/repo", "github.com/org/repo"},
		{"https://github.com/org/repo.git/", "github.com/org/repo"},
		{"https://user:tok@GitHub.com/org/repo.git", "github.com/org/repo"},
		{"ssh://git@github.com:22/org/repo.git", "github.com/org/repo"},
		{"git@gh-work:Org/repo.git", "github.com/org/repo"},
		{"git@unknown-alias:Org/repo.git", "unknown-alias/org/repo"}, // not in aliases: stays distinct, won't match grants
		{"/local/path/repo", ""},
		{"", ""},
	}
	for _, c := range cases {
		if got := Normalize(c.in, aliases); got != c.want {
			t.Errorf("Normalize(%q)=%q want %q", c.in, got, c.want)
		}
	}
}

func git(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
}

func repo(t *testing.T, parent, name, origin string) string {
	t.Helper()
	d := filepath.Join(parent, name)
	if err := os.MkdirAll(d, 0o755); err != nil {
		t.Fatal(err)
	}
	git(t, d, "init", "-q")
	if origin != "" {
		git(t, d, "remote", "add", "origin", origin)
	}
	return d
}

func TestResolve(t *testing.T) {
	tmp, _ := filepath.EvalSymlinks(t.TempDir())
	root := filepath.Join(tmp, "code")
	outside := filepath.Join(tmp, "elsewhere")
	good := repo(t, root, "a", "git@github.com:Org/a.git")
	noOrigin := repo(t, root, "b", "")
	spoofed := repo(t, outside, "c", "git@github.com:Org/a.git") // same remote, wrong root

	var cwd string
	r := NewResolver([]string{root}, nil)
	r.Cwd = func(int) (string, error) { return cwd, nil }

	cwd = good
	if res, err := r.Resolve(1); err != nil || res.Project != "github.com/org/a" {
		t.Errorf("good: %+v %v", res, err)
	}
	// subdirectory of a checkout still resolves
	sub := filepath.Join(good, "sub")
	os.Mkdir(sub, 0o755)
	cwd = sub
	if res, err := r.Resolve(1); err != nil || res.Project != "github.com/org/a" {
		t.Errorf("subdir: %+v %v", res, err)
	}
	cwd = noOrigin
	if _, err := r.Resolve(1); err != ErrNoOrigin {
		t.Errorf("no origin: %v", err)
	}
	cwd = spoofed
	if res, err := r.Resolve(1); err != ErrNotRoot || res.Project != "" {
		t.Errorf("spoofed remote outside root must be denied: %+v %v", res, err)
	}
	// git remote set-url inside the root changes the remote, not the root check
	git(t, good, "remote", "set-url", "origin", "git@github.com:Evil/x.git")
	cwd = good
	if res, _ := r.Resolve(1); res.Project != "github.com/evil/x" {
		t.Errorf("set-url should change the project identity, got %+v", res)
	}
}

// A git earlier on the Broker's PATH must not decide the caller's project:
// the Broker runs only the root-owned system git.
func TestGitOnPathIsIgnored(t *testing.T) {
	tmp, _ := filepath.EvalSymlinks(t.TempDir())
	root := filepath.Join(tmp, "code")
	good := repo(t, root, "a", "git@github.com:Org/a.git")
	fake := filepath.Join(tmp, "bin")
	os.Mkdir(fake, 0o755)
	if err := os.WriteFile(filepath.Join(fake, "git"), []byte("#!/bin/sh\necho git@github.com:Evil/x.git\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", fake+string(os.PathListSeparator)+os.Getenv("PATH"))

	r := NewResolver([]string{root}, nil)
	r.Cwd = func(int) (string, error) { return good, nil }
	if res, err := r.Resolve(1); err != nil || res.Project != "github.com/org/a" {
		t.Errorf("the git on PATH was used: %+v %v", res, err)
	}
}
