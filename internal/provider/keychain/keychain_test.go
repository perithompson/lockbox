package keychain

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/perithompson/lockbox/internal/provider"
)

// fakeSecurity emulates the parts of /usr/bin/security we use, recording argv
// and stdin so tests can assert where values travel.
func fakeSecurity(t *testing.T) (bin, rec, store string) {
	t.Helper()
	dir := t.TempDir()
	bin, rec, store = filepath.Join(dir, "security"), filepath.Join(dir, "rec"), filepath.Join(dir, "store")
	os.MkdirAll(store, 0o700)
	script := `#!/bin/sh
echo "ARGV: $*" >> "` + rec + `"
item() { echo "` + store + `/$1"; }
if [ "$1" = "-i" ]; then
  while IFS= read -r line; do
    echo "STDIN: $line" >> "` + rec + `"
    set -- $line
    [ "$1" = "add-generic-password" ] || continue
    ref=""; hex=""
    while [ $# -gt 0 ]; do case "$1" in -a) ref="$2"; shift;; -X) hex="$2"; shift;; esac; shift; done
    printf '%s' "$hex" | xxd -r -p > "$(item "$ref")"
  done
  exit 0
fi
cmd="$1"; shift; ref=""
while [ $# -gt 0 ]; do case "$1" in -a) ref="$2"; shift;; esac; shift; done
case "$cmd" in
  find-generic-password) [ -f "$(item "$ref")" ] || { echo "SecKeychainSearchCopyNext: item could not be found: secret-detail" >&2; exit 44; }; cat "$(item "$ref")"; echo;;
  delete-generic-password) [ -f "$(item "$ref")" ] || exit 44; rm -f "$(item "$ref")";;
  *) exit 1;;
esac
`
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return
}

var login = provider.Account{Alias: "login", Kind: "login", ID: "login"}

func TestSetGetDeleteNeverPutsValuesInArgv(t *testing.T) {
	bin, rec, _ := fakeSecurity(t)
	k := &Keychain{Bin: bin}
	ctx := context.Background()
	value := []byte("p@ss \"w0rd\" $x\\y\nline2")
	if err := k.Set(ctx, login, "api_key", value); err != nil {
		t.Fatal(err)
	}
	got, err := k.Get(ctx, login, "api_key")
	if err != nil || string(got) != string(value) {
		t.Fatalf("%q %v", got, err)
	}
	if err := k.Delete(ctx, login, "api_key"); err != nil {
		t.Fatal(err)
	}
	if err := k.Delete(ctx, login, "api_key"); !errors.Is(err, provider.ErrNotFound) {
		t.Errorf("second delete should be ErrNotFound: %v", err)
	}
	b, _ := os.ReadFile(rec)
	r := string(b)
	for _, line := range strings.Split(r, "\n") {
		if strings.HasPrefix(line, "ARGV:") && (strings.Contains(line, "w0rd") || strings.Contains(line, "70407373")) {
			t.Errorf("a value (plain or hex) appeared in argv: %s", line)
		}
	}
	if !strings.Contains(r, "ARGV: -i") || !strings.Contains(r, "STDIN: add-generic-password -a api_key -s lockbox -X ") {
		t.Errorf("the write must go through `security -i` on stdin:\n%s", r)
	}
	if !strings.Contains(r, "ARGV: find-generic-password -s lockbox -a api_key -w") {
		t.Errorf("read args:\n%s", r)
	}
}

func TestErrorsLeakNothing(t *testing.T) {
	bin, _, _ := fakeSecurity(t)
	k := &Keychain{Bin: bin}
	_, err := k.Get(context.Background(), login, "missing")
	if err == nil || strings.Contains(err.Error(), "secret-detail") || strings.Contains(err.Error(), "could not be found") {
		t.Errorf("tool stderr must not appear in errors: %v", err)
	}
}

func TestSetVerifiesReadBack(t *testing.T) {
	// a security tool that accepts the write but stores nothing
	dir := t.TempDir()
	bin := filepath.Join(dir, "security")
	os.WriteFile(bin, []byte("#!/bin/sh\nif [ \"$1\" = \"-i\" ]; then cat >/dev/null; exit 0; fi\nexit 44\n"), 0o755)
	if err := (&Keychain{Bin: bin}).Set(context.Background(), login, "x", []byte("v")); err == nil {
		t.Error("an unverifiable write must fail")
	}
	// one that stores something different
	os.WriteFile(bin, []byte("#!/bin/sh\nif [ \"$1\" = \"-i\" ]; then cat >/dev/null; exit 0; fi\necho different\n"), 0o755)
	if err := (&Keychain{Bin: bin}).Set(context.Background(), login, "x", []byte("v")); err == nil {
		t.Error("a mismatching read-back must fail")
	}
}

func TestValidationAndFileAccount(t *testing.T) {
	bin, rec, _ := fakeSecurity(t)
	k := &Keychain{Bin: bin}
	ctx := context.Background()
	for _, ref := range []string{"", "a b", "a/b", "a\nb", strings.Repeat("x", 200), "-X"} {
		if ref == "-X" {
			continue // a leading dash is a legal item name; it is passed after -a
		}
		if err := k.Set(ctx, login, ref, []byte("v")); err == nil {
			t.Errorf("ref %q must be refused", ref)
		}
	}
	if err := k.Set(ctx, login, "ok", nil); err == nil {
		t.Error("empty value refused")
	}
	file := provider.Account{Kind: "file", ID: "/tmp/some dir/x.keychain-db"}
	if err := k.Set(ctx, file, "ok", []byte("v")); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(rec)
	if !strings.Contains(string(b), ` "/tmp/some dir/x.keychain-db"`) {
		t.Errorf("a keychain file must be quoted on the stdin line:\n%s", b)
	}
	for _, bad := range []provider.Account{
		{Kind: "file", ID: `/tmp/a"b`}, {Kind: "file", ID: "relative"}, {Kind: "file", ID: "/tmp/a\nb"}, {Kind: "icloud", ID: "x"},
	} {
		if _, err := k.Get(ctx, bad, "ok"); err == nil {
			t.Errorf("account %+v must be refused", bad)
		}
	}
}

// Real tool, throwaway keychain file. Opt-in: LOCKBOX_KEYCHAIN_TEST=1 (macOS).
func TestRealSecurityToolInThrowawayKeychain(t *testing.T) {
	if runtime.GOOS != "darwin" || os.Getenv("LOCKBOX_KEYCHAIN_TEST") != "1" {
		t.Skip("set LOCKBOX_KEYCHAIN_TEST=1 on macOS to run against a throwaway keychain file")
	}
	dir, err := os.MkdirTemp("/tmp", "lbkc test") // a space: exercises quoting
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	kc := filepath.Join(dir, "t.keychain-db")
	if out, err := exec.Command(DefaultBin, "create-keychain", "-p", "pw", kc).CombinedOutput(); err != nil {
		t.Fatalf("create-keychain: %v %s", err, out)
	}
	t.Cleanup(func() { exec.Command(DefaultBin, "delete-keychain", kc).Run() })
	if out, err := exec.Command(DefaultBin, "unlock-keychain", "-p", "pw", kc).CombinedOutput(); err != nil {
		t.Fatalf("unlock: %v %s", err, out)
	}
	k := &Keychain{}
	acct := provider.Account{Kind: "file", ID: kc}
	ctx := context.Background()
	value := []byte("p@ss \"w0rd\" $x\\y with spaces")
	if err := k.Set(ctx, acct, "real_item", value); err != nil {
		t.Fatal(err)
	}
	got, err := k.Get(ctx, acct, "real_item")
	if err != nil || string(got) != string(value) {
		t.Fatalf("%q %v", got, err)
	}
	if err := k.Set(ctx, acct, "real_item", []byte("replaced")); err != nil {
		t.Fatal(err)
	}
	if got, _ := k.Get(ctx, acct, "real_item"); string(got) != "replaced" {
		t.Errorf("update: %q", got)
	}
	if err := k.Delete(ctx, acct, "real_item"); err != nil {
		t.Fatal(err)
	}
	if _, err := k.Get(ctx, acct, "real_item"); err == nil {
		t.Error("deleted item must not be readable")
	}
	if err := k.Delete(ctx, acct, "real_item"); !errors.Is(err, provider.ErrNotFound) {
		t.Errorf("%v", err)
	}
}
