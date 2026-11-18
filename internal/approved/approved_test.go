package approved

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/perithompson/lockbox/internal/policy"
)

const base = `{
 "accounts": {"local": {"provider": "keychain", "kind": "login", "id": "login"}},
 "secrets": {"a": {"provider": "keychain", "account": "local", "ref": "a"},
             "b": {"provider": "keychain", "account": "local", "ref": "b"}},
 "servers": {"s": {"kind": "command", "executable": "/bin/echo", "args": ["x"]}},
 "roots": ["/work"],
 "projects": {"github.com/org/repo": [{"server": "s", "env": {"A": "a"}}]}
}`

func parse(t *testing.T, s string) *policy.Policy {
	t.Helper()
	p, err := policy.Parse([]byte(s))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func shortDir(t *testing.T) string {
	t.Helper()
	d, err := os.MkdirTemp("/tmp", "lba")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(d) })
	return d
}

func TestSaveLoadRoundTripAndModes(t *testing.T) {
	path := filepath.Join(shortDir(t), "d", "approved.json")
	if err := Save(path, []byte(base)); err != nil {
		t.Fatal(err)
	}
	di, _ := os.Stat(filepath.Dir(path))
	fi, _ := os.Stat(path)
	if di.Mode().Perm() != 0o700 || fi.Mode().Perm() != 0o600 {
		t.Errorf("modes dir=%o file=%o", di.Mode().Perm(), fi.Mode().Perm())
	}
	p, err := Load(path)
	if err != nil || p == nil || p.Hash != parse(t, base).Hash {
		t.Fatalf("%v %v", p, err)
	}
	// overwrite replaces atomically and leaves no temp files
	if err := Save(path, []byte(strings.Replace(base, `"/work"`, `"/work", "/more"`, 1))); err != nil {
		t.Fatal(err)
	}
	ents, _ := os.ReadDir(filepath.Dir(path))
	if len(ents) != 1 {
		t.Errorf("leftover files: %v", ents)
	}
}

func TestLoadMissingCorruptAndSymlink(t *testing.T) {
	d := shortDir(t)
	if p, err := Load(filepath.Join(d, "none")); p != nil || err != nil {
		t.Errorf("missing must be (nil, nil): %v %v", p, err)
	}
	bad := filepath.Join(d, "bad")
	os.WriteFile(bad, []byte(`{"roots": [], "roots": []}`), 0o600)
	if p, err := Load(bad); p != nil || err == nil {
		t.Errorf("corrupt record must error: %v %v", p, err)
	}
	real := filepath.Join(d, "real")
	os.WriteFile(real, []byte(base), 0o600)
	link := filepath.Join(d, "link")
	os.Symlink(real, link)
	if p, err := Load(link); p != nil || err == nil {
		t.Errorf("symlink must be refused: %v %v", p, err)
	}
	dir := filepath.Join(d, "sub")
	os.Mkdir(dir, 0o755)
	os.Chmod(dir, 0o755)
	if err := Save(filepath.Join(dir, "x"), []byte(base)); err == nil {
		t.Error("a 0755 directory must be refused")
	}
	if err := Save(link, []byte(base)); err == nil {
		t.Error("saving over a symlink must be refused")
	}
}

type asker struct {
	asked  []string
	answer bool
	err    error
}

func (a *asker) ask(s string) (bool, error) {
	a.asked = append(a.asked, s)
	return a.answer, a.err
}

func TestGate(t *testing.T) {
	cur := parse(t, base)
	widened := parse(t, strings.Replace(base, `{"A": "a"}`, `{"A": "a", "B": "b"}`, 1))
	narrowed := parse(t, strings.Replace(base, `{"A": "a"}`, `{}`, 1))
	notes := parse(t, strings.Replace(base, `"roots"`, `"defaults": {"note": "n"}, "roots"`, 1))

	cases := []struct {
		name      string
		cur, snap *policy.Policy
		a         *asker
		wantErr   bool
		wantAsk   bool
		contains  string
	}{
		{"same as approved: no prompt", cur, cur, &asker{}, false, false, ""},
		{"notes only: no prompt", notes, cur, &asker{}, false, false, ""},
		{"narrowed: no prompt", narrowed, cur, &asker{}, false, false, ""},
		{"widened, approved", widened, cur, &asker{answer: true}, false, true, "MORE than the last approved"},
		{"widened, declined", widened, cur, &asker{}, true, true, "B <- secret b"},
		{"widened, ask fails", widened, cur, &asker{err: errors.New("no terminal")}, true, true, ""},
		{"first run, approved", cur, nil, &asker{answer: true}, false, true, "no approved policy is recorded"},
		{"first run, declined", cur, nil, &asker{}, true, true, "A <- secret a"},
	}
	for _, c := range cases {
		err := Gate(c.cur, c.snap, c.a.ask)
		if (err != nil) != c.wantErr || (len(c.a.asked) > 0) != c.wantAsk {
			t.Errorf("%s: err=%v asked=%d", c.name, err, len(c.a.asked))
			continue
		}
		if c.contains != "" && !strings.Contains(strings.Join(c.a.asked, ""), c.contains) {
			t.Errorf("%s: summary lacks %q: %v", c.name, c.contains, c.a.asked)
		}
	}
	// no way to ask at all: refuse when approval is needed, allow when not
	if err := Gate(widened, cur, nil); err == nil {
		t.Error("needs approval but cannot ask: must refuse")
	}
	if err := Gate(cur, cur, nil); err != nil {
		t.Errorf("nothing to approve: must start: %v", err)
	}
	// an empty policy needs no approval even on first run
	if err := Gate(parse(t, `{}`), nil, nil); err != nil {
		t.Errorf("empty policy: %v", err)
	}
}
