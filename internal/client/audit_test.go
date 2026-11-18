package client

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/perithompson/lockbox/internal/audit"
	"github.com/perithompson/lockbox/internal/broker"
)

func auditEnv(t *testing.T, approverOK bool) (*reloadEnv, string, *audit.Logger) {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "lbaud")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	path := filepath.Join(dir, "audit.log")
	l, err := audit.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	r := newReloadEnv(t, approverOK, func(s *broker.Server) {
		s.Audit = l
		s.ChainFn = func(pid int) []audit.Proc {
			return []audit.Proc{{PID: pid, Name: "lockbox"}, {PID: 1, Name: "launchd"}}
		}
	})
	return r, path, l
}

func events(t *testing.T, path string) []audit.Event {
	t.Helper()
	evs, skipped, err := audit.Read(path)
	if err != nil || skipped != 0 {
		t.Fatalf("read: %v skipped=%d", err, skipped)
	}
	return evs
}

func find(evs []audit.Event, event, outcome string) *audit.Event {
	for i := range evs {
		if evs[i].Event == event && (outcome == "" || evs[i].Outcome == outcome) {
			return &evs[i]
		}
	}
	return nil
}

func TestAuditLaunchFetchLockReload(t *testing.T) {
	r, path, _ := auditEnv(t, true)
	script := "echo tok=$TOKEN"

	if r.launch(script) != 0 {
		t.Fatal("launch failed")
	}
	r.launch(script)                                   // second launch: cache hit
	run(r.env, "", "", "sh", "-c", "echo not-granted") // denied: not the bound script
	Lock(r.sock, discard{}, discard{})
	r.write(t, grantBoth, "gh", "")
	r.answer = true
	r.reload()

	evs := events(t, path)
	if e := find(evs, "fetch", "miss"); e == nil || e.Secret != "gh" || e.Provider != "keychain" || e.Account != "local" {
		t.Errorf("fetch miss: %+v", e)
	}
	if e := find(evs, "fetch", "hit"); e == nil {
		t.Error("the second launch should log a cache hit")
	}
	al := find(evs, "launch", "allowed")
	if al == nil || al.Project != "github.com/org/repo" || al.Server != "echoer" || len(al.Secrets) != 1 || al.Secrets[0] != "gh" {
		t.Fatalf("launch allowed: %+v", al)
	}
	if al.PID == 0 || len(al.Chain) != 2 || al.Chain[1].Name != "launchd" || !strings.HasSuffix(al.Exe, "sh") {
		t.Errorf("pid/chain/exe: %+v", al)
	}
	if d := find(evs, "launch", "denied"); d == nil || d.Reason == "" || d.Project != "github.com/org/repo" {
		t.Errorf("denials must be logged with a reason: %+v", d)
	}
	if find(evs, "lock", "") == nil {
		t.Error("lock event missing")
	}
	if rl := find(evs, "reload", "applied"); rl == nil || rl.OldHash == "" || rl.PolicyHash == "" || rl.OldHash == rl.PolicyHash || rl.Widened == 0 {
		t.Errorf("reload: %+v", rl)
	}
}

type discard struct{}

func (discard) Write(p []byte) (int, error) { return len(p), nil }

func TestAuditNeverContainsValuesRefsOrArguments(t *testing.T) {
	r, path, _ := auditEnv(t, true)
	// repoint the secret at a distinctive reference, approve the reload, launch
	r.answer = true
	r.write(t, grantEchoer, "ref-sentinel-reference", "")
	r.prov.vals["ref-sentinel-reference"] = tokA
	if c, _, _ := r.reload(); c != 0 {
		t.Fatal("reload failed")
	}
	if r.launch("echo tok=$TOKEN") != 0 {
		t.Fatal("launch failed")
	}
	// a denied launch carrying a distinctive argument
	run(r.env, "", "", "sh", "-c", "echo SENTINEL_ARGUMENT_DENIED")
	b, _ := os.ReadFile(path)
	text := string(b)
	for _, bad := range []string{tokA, tokB, "op://", "SENTINEL_ARGUMENT", "ref-sentinel-reference", "echo tok="} {
		if strings.Contains(text, bad) {
			t.Errorf("audit log contains %q:\n%s", bad, text)
		}
	}
}

func TestAuditProviderFailureHasNoErrorText(t *testing.T) {
	r, path, _ := auditEnv(t, true)
	r.prov.err = errors.New("op://vault/item/field not found in vault Secret-Vault-Name")
	if c := r.launch("echo tok=$TOKEN"); c != ExitUnavailable {
		t.Fatalf("code=%d", c)
	}
	evs := events(t, path)
	pf := find(evs, "provider_failure", "failed")
	if pf == nil || pf.Secret != "gh" || pf.Provider != "keychain" {
		t.Fatalf("provider failure: %+v", pf)
	}
	if l := find(evs, "launch", "failed"); l == nil {
		t.Error("the failed launch must be logged")
	}
	b, _ := os.ReadFile(path)
	if strings.Contains(string(b), "op://") || strings.Contains(string(b), "Secret-Vault-Name") {
		t.Errorf("provider error text leaked into the audit log:\n%s", b)
	}
}

func TestLaunchFailsClosedWhenAuditCannotWrite(t *testing.T) {
	r, _, l := auditEnv(t, true)
	l.Close() // from now on every Log fails
	code, out, errOut := run(r.env, "", "", "sh", "-c", "echo tok=$TOKEN")
	if code != ExitUnavailable {
		t.Fatalf("code=%d: a launch that cannot be recorded must be refused", code)
	}
	if out != "" || strings.Contains(errOut, tokA) {
		t.Errorf("the command must not run, and nothing may leak: out=%q err=%q", out, errOut)
	}
	if !strings.Contains(errOut, "audit log") {
		t.Errorf("the reason should say why: %q", errOut)
	}
}
