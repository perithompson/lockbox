package onepassword

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/perithompson/lockbox/internal/provider"
)

// fakeOp records its argv and environment, then behaves per FAKE_MODE.
func fakeOp(t *testing.T) (bin, rec, mode string) {
	t.Helper()
	dir := t.TempDir()
	rec = filepath.Join(dir, "rec")
	mode = filepath.Join(dir, "mode")
	bin = filepath.Join(dir, "op")
	script := `#!/bin/sh
{ echo "ARGS: $*"; env | sort; } > "` + rec + `"
case "$(cat "` + mode + `" 2>/dev/null)" in
  fail) echo "secret vault name leaked op://v/i/f" >&2; exit 1;;
  empty) exit 0;;
  item) printf '%s' '{"fields":[{"label":"username","type":"STRING","value":"alice"},{"label":"credential","type":"CONCEALED","value":"TOPSECRET"},{"label":"key","type":"CONCEALED","value":"TOPSECRET2","section":{"label":"ssh"}}]}'; exit 0;;
  hang) sleep 30;;
esac
printf '%s' 's3cret-value'
`
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return bin, rec, mode
}

var acct = provider.Account{Alias: "work", Kind: "desktop", ID: "ACCTEXAMPLE0123456789ABCD"}

func TestGetArgsAndScrubbedEnv(t *testing.T) {
	bin, rec, _ := fakeOp(t)
	t.Setenv("OP_ACCOUNT", "ambient-wrong-account")
	t.Setenv("OP_SERVICE_ACCOUNT_TOKEN", "ambient-token")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "ambient-aws")
	v, err := (&OnePassword{Bin: bin}).Get(context.Background(), acct, "op://vault/item/field")
	if err != nil || string(v) != "s3cret-value" {
		t.Fatalf("%q %v", v, err)
	}
	b, _ := os.ReadFile(rec)
	s := string(b)
	if !strings.Contains(s, "ARGS: read --no-newline --account ACCTEXAMPLE0123456789ABCD op://vault/item/field\n") {
		t.Errorf("args must pass --account explicitly: %s", s)
	}
	for _, leak := range []string{"OP_ACCOUNT", "OP_SERVICE_ACCOUNT_TOKEN", "ambient"} {
		if strings.Contains(s, leak) {
			t.Errorf("ambient %s reached op:\n%s", leak, s)
		}
	}
}

func TestErrorsDoNotLeakStderr(t *testing.T) {
	bin, _, mode := fakeOp(t)
	os.WriteFile(mode, []byte("fail"), 0o600)
	_, err := (&OnePassword{Bin: bin}).Get(context.Background(), acct, "op://v/i/f")
	if err == nil || strings.Contains(err.Error(), "leaked") || strings.Contains(err.Error(), "op://") {
		t.Errorf("error must not include op's stderr or the ref: %v", err)
	}
}

func TestRefusals(t *testing.T) {
	bin, rec, _ := fakeOp(t)
	p := &OnePassword{Bin: bin}
	for name, c := range map[string]struct {
		a   provider.Account
		ref string
	}{
		"service-account kind": {provider.Account{Kind: "service-account", ID: "ABC"}, "op://v/i/f"},
		"bad account id":       {provider.Account{Kind: "desktop", ID: "--account x"}, "op://v/i/f"},
		"not an op ref":        {acct, "--help"},
	} {
		if _, err := p.Get(context.Background(), c.a, c.ref); err == nil {
			t.Errorf("%s: expected refusal", name)
		}
	}
	if _, err := os.Stat(rec); err == nil {
		t.Error("op must not even run for refused requests")
	}
}

func TestEmptyAndTimeout(t *testing.T) {
	bin, _, mode := fakeOp(t)
	p := &OnePassword{Bin: bin}
	os.WriteFile(mode, []byte("empty"), 0o600)
	if _, err := p.Get(context.Background(), acct, "op://v/i/f"); err == nil {
		t.Error("empty value must be an error")
	}
	os.WriteFile(mode, []byte("hang"), 0o600)
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := p.Get(ctx, acct, "op://v/i/f"); err == nil || time.Since(start) > 5*time.Second {
		t.Errorf("timeout: %v after %v", err, time.Since(start))
	}
}

func TestAuthorizeFailureIsAnError(t *testing.T) {
	bin, _, mode := fakeOp(t)
	os.WriteFile(mode, []byte("fail"), 0o600)
	err := (&OnePassword{Bin: bin}).Authorize(context.Background(), acct)
	if err == nil || strings.Contains(err.Error(), "leaked") {
		t.Errorf("want a clean error, got %v", err)
	}
}

func TestAuthorize(t *testing.T) {
	bin, rec, _ := fakeOp(t)
	if err := (&OnePassword{Bin: bin}).Authorize(context.Background(), acct); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(rec)
	if !strings.Contains(string(b), "ARGS: vault list --account ACCTEXAMPLE0123456789ABCD --format json") {
		t.Errorf("%s", b)
	}
}
