package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/perithompson/lockbox/internal/policy"
	"github.com/perithompson/lockbox/internal/provider"
)

type memStore struct {
	m       map[string]string
	failSet map[string]bool
}

func (s *memStore) key(a provider.Account, ref string) string { return a.Kind + "|" + a.ID + "|" + ref }
func (s *memStore) Get(_ context.Context, a provider.Account, ref string) ([]byte, error) {
	if v, ok := s.m[s.key(a, ref)]; ok {
		return []byte(v), nil
	}
	return nil, provider.ErrNotFound
}
func (s *memStore) Set(_ context.Context, a provider.Account, ref string, v []byte) error {
	if s.failSet[ref] {
		return errors.New("store refused")
	}
	if s.m == nil {
		s.m = map[string]string{}
	}
	s.m[s.key(a, ref)] = string(v)
	return nil
}
func (s *memStore) Delete(_ context.Context, a provider.Account, ref string) error {
	if _, ok := s.m[s.key(a, ref)]; !ok {
		return provider.ErrNotFound
	}
	delete(s.m, s.key(a, ref))
	return nil
}

const envPolicy = `{
 "accounts": {"kc": {"provider": "keychain", "kind": "login", "id": "login"},
              "op": {"provider": "1password", "kind": "desktop", "id": "ACCT123"}},
 "secrets": {"API_KEY": {"provider": "keychain", "account": "kc", "ref": "api-key-item"},
             "DB_PASS": {"provider": "keychain", "account": "kc", "ref": "db-pass-item"},
             "FROM_OP": {"provider": "1password", "account": "op", "ref": "op://v/i/f"}}
}`

func newDeps(t *testing.T, secrets []string, lines []string) (*envDeps, *memStore, *bytes.Buffer) {
	t.Helper()
	p, err := policy.Parse([]byte(envPolicy))
	if err != nil {
		t.Fatal(err)
	}
	st := &memStore{}
	var out bytes.Buffer
	si, li := 0, 0
	d := &envDeps{pol: p, store: st, out: &out,
		secret: func(string) ([]byte, error) {
			if si >= len(secrets) {
				return nil, errors.New("no terminal")
			}
			si++
			return []byte(secrets[si-1]), nil
		},
		line: func(string) (string, error) {
			if li >= len(lines) {
				return "", errors.New("no terminal")
			}
			li++
			return lines[li-1], nil
		}}
	return d, st, &out
}

func TestSet(t *testing.T) {
	d, st, out := newDeps(t, []string{"hunter2-value", "hunter2-value"}, nil)
	if err := d.runSet("API_KEY"); err != nil {
		t.Fatal(err)
	}
	if st.m["login|login|api-key-item"] != "hunter2-value" || strings.TrimSpace(out.String()) != "stored API_KEY" {
		t.Errorf("%v %q", st.m, out.String())
	}
	if strings.Contains(out.String(), "hunter2") {
		t.Error("the value must never be printed")
	}
	// mismatched confirmation stores nothing
	d, st, _ = newDeps(t, []string{"one", "two"}, nil)
	if err := d.runSet("API_KEY"); err == nil || len(st.m) != 0 {
		t.Errorf("mismatch must store nothing: %v %v", err, st.m)
	}
	// not a keychain secret / not in policy
	for _, name := range []string{"FROM_OP", "NOPE"} {
		d, st, _ = newDeps(t, []string{"v", "v"}, nil)
		if err := d.runSet(name); err == nil || len(st.m) != 0 {
			t.Errorf("%s: %v", name, err)
		}
	}
	// no terminal: refuse
	d, _, _ = newDeps(t, nil, nil)
	if err := d.runSet("API_KEY"); err == nil {
		t.Error("without a terminal there is no way to enter a value")
	}
}

func TestDelete(t *testing.T) {
	d, st, out := newDeps(t, nil, []string{"y"})
	st.m = map[string]string{"login|login|api-key-item": "v"}
	if err := d.runDelete("API_KEY"); err != nil || len(st.m) != 0 || !strings.Contains(out.String(), "deleted API_KEY") {
		t.Errorf("%v %v %q", err, st.m, out.String())
	}
	d, st, out = newDeps(t, nil, []string{"n"})
	st.m = map[string]string{"login|login|api-key-item": "v"}
	d.runDelete("API_KEY")
	if len(st.m) != 1 || !strings.Contains(out.String(), "not deleted") {
		t.Errorf("a no must keep the item: %v %q", st.m, out.String())
	}
	d, _, out = newDeps(t, nil, []string{"y"})
	d.runDelete("API_KEY")
	if !strings.Contains(out.String(), "was not in the keychain") {
		t.Errorf("%q", out.String())
	}
	d, _, _ = newDeps(t, nil, nil) // no terminal
	if err := d.runDelete("API_KEY"); err == nil {
		t.Error("delete needs a terminal confirmation")
	}
}

func writeEnv(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), ".env")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestImportStoresVerifiesAndOffersDeletion(t *testing.T) {
	file := writeEnv(t, "API_KEY=value-one-123\n# c\nDB_PASS=\"value two\"\n")
	d, st, out := newDeps(t, nil, []string{"delete"})
	if err := d.runImport(file); err != nil {
		t.Fatal(err)
	}
	if st.m["login|login|api-key-item"] != "value-one-123" || st.m["login|login|db-pass-item"] != "value two" {
		t.Errorf("%v", st.m)
	}
	o := out.String()
	if !strings.Contains(o, "stored and verified: API_KEY, DB_PASS") || !strings.Contains(o, "deleted "+file) {
		t.Errorf("%q", o)
	}
	if strings.Contains(o, "value-one") || strings.Contains(o, "value two") {
		t.Errorf("values must never be printed: %q", o)
	}
	if _, err := os.Stat(file); err == nil {
		t.Error("the file should be gone after typing delete")
	}
}

func TestImportNeverDeletesWithoutExactConfirmation(t *testing.T) {
	for _, ans := range []string{"", "y", "yes", "DELETE", "delete it"} {
		file := writeEnv(t, "API_KEY=value-one-123\n")
		d, _, out := newDeps(t, nil, []string{ans})
		if err := d.runImport(file); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(file); err != nil {
			t.Errorf("answer %q must not delete the file", ans)
		}
		if !strings.Contains(out.String(), "kept "+file) {
			t.Errorf("answer %q: %q", ans, out.String())
		}
	}
	// no terminal at all: kept, never deleted automatically
	file := writeEnv(t, "API_KEY=value-one-123\n")
	d, _, out := newDeps(t, nil, nil)
	if err := d.runImport(file); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(file); err != nil || !strings.Contains(out.String(), "not deleting") {
		t.Errorf("no terminal must never delete: %q", out.String())
	}
}

func TestImportSkipsUnknownAndWithholdsDeletion(t *testing.T) {
	file := writeEnv(t, "API_KEY=value-one-123\nUNRELATED=x\nEMPTY=\nFROM_OP=nope\n")
	d, st, out := newDeps(t, nil, []string{"delete"}) // a "delete" answer must not even be asked for
	if err := d.runImport(file); err != nil {
		t.Fatal(err)
	}
	if len(st.m) != 1 {
		t.Errorf("only API_KEY should be stored: %v", st.m)
	}
	o := out.String()
	if !strings.Contains(o, "skipped") || !strings.Contains(o, "UNRELATED") || !strings.Contains(o, "FROM_OP") || !strings.Contains(o, "EMPTY") {
		t.Errorf("skipped names: %q", o)
	}
	if _, err := os.Stat(file); err != nil {
		t.Error("a file with leftover values must not be deleted")
	}
	if strings.Contains(o, "Delete ") {
		t.Errorf("deletion must not be offered when entries were skipped: %q", o)
	}
}

func TestImportFailureLeavesFile(t *testing.T) {
	file := writeEnv(t, "API_KEY=value-one-123\nDB_PASS=value-two-456\n")
	d, st, _ := newDeps(t, nil, []string{"delete"})
	st.failSet = map[string]bool{"db-pass-item": true}
	if err := d.runImport(file); err == nil || !strings.Contains(err.Error(), "left alone") {
		t.Errorf("%v", err)
	}
	if _, err := os.Stat(file); err != nil {
		t.Error("the file must stay when a store fails")
	}
}

func TestImportRefusesSymlinkAndBadFiles(t *testing.T) {
	dir := t.TempDir()
	real := filepath.Join(dir, "real.env")
	os.WriteFile(real, []byte("API_KEY=v1234567\n"), 0o600)
	link := filepath.Join(dir, "link.env")
	os.Symlink(real, link)
	d, st, _ := newDeps(t, nil, nil)
	if err := d.runImport(link); err == nil || len(st.m) != 0 {
		t.Errorf("symlink must be refused: %v", err)
	}
	if err := d.runImport(dir); err == nil {
		t.Error("a directory must be refused")
	}
	bad := writeEnv(t, "this is not env syntax secretvalue99\n")
	if err := d.runImport(bad); err == nil || strings.Contains(err.Error(), "secretvalue99") {
		t.Errorf("parse errors must name the line, not the content: %v", err)
	}
}
