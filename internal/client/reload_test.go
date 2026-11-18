package client

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/perithompson/lockbox/internal/broker"
	"github.com/perithompson/lockbox/internal/ident"
	"github.com/perithompson/lockbox/internal/policy"
	"github.com/perithompson/lockbox/internal/provider"
)

type reloadEnv struct {
	env
	path       string
	root, sh   string
	prov       *countProv
	srv        *broker.Server
	asked      []string // approval summaries shown
	answer     bool
	approverOK bool // false: Server.Approver is nil
}

func (r *reloadEnv) write(t *testing.T, grants, ref, note string) {
	t.Helper()
	pj := fmt.Sprintf(`{
	 "accounts": {"local": {"provider":"keychain","kind":"login","id":"login"}},
	 "secrets": {"gh": {"provider":"keychain","account":"local","ref":%q},
	             "db": {"provider":"keychain","account":"local","ref":"db"}},
	 "servers": {
	   "echoer": {"kind":"command","executable":%q,"args":["-c","echo tok=$TOKEN"],"note":%q},
	   "other":  {"kind":"command","executable":%q,"args":["-c","echo other=$TOKEN"]}
	 },
	 "roots": [%q],
	 "projects": {"github.com/org/repo": %s}
	}`, ref, r.sh, note, r.sh, r.root, grants)
	if err := os.WriteFile(r.path, []byte(pj), 0o600); err != nil {
		t.Fatal(err)
	}
}

const (
	grantEchoer = `[{"server":"echoer","env":{"TOKEN":"gh"}}]`
	grantBoth   = `[{"server":"echoer","env":{"TOKEN":"gh"}},{"server":"other","env":{"TOKEN":"db"}}]`
)

func newReloadEnv(t *testing.T, approverOK bool, mods ...func(*broker.Server)) *reloadEnv {
	t.Helper()
	tmp, err := os.MkdirTemp("/tmp", "lbr")
	if err != nil {
		t.Fatal(err)
	}
	tmp, _ = filepath.EvalSymlinks(tmp)
	t.Cleanup(func() { os.RemoveAll(tmp) })
	r := &reloadEnv{approverOK: approverOK, prov: &countProv{vals: map[string]string{"gh": tokA, "db": tokB, "rotated": tokA}}}
	r.root = filepath.Join(tmp, "code")
	repo := filepath.Join(r.root, "repo")
	os.MkdirAll(repo, 0o755)
	for _, a := range [][]string{{"init", "-q"}, {"remote", "add", "origin", "git@github.com:Org/Repo.git"}} {
		if out, err := exec.Command("git", append([]string{"-C", repo}, a...)...).CombinedOutput(); err != nil {
			t.Fatalf("%v %s", err, out)
		}
	}
	shp, _ := exec.LookPath("sh")
	r.sh, _ = filepath.EvalSymlinks(shp)
	r.path = filepath.Join(tmp, "policy.json")
	r.write(t, grantEchoer, "gh", "")
	p, err := policy.Load(r.path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(repo); err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(tmp, "s", "b.sock")
	ln, err := broker.Listen(sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	srv := &broker.Server{Resolver: ident.NewResolver(p.Roots, p.RemoteAliases), Policy: p, PolicyPath: r.path,
		Providers: provider.Registry{"keychain": providerFunc(func(ctx context.Context, a provider.Account, ref string) ([]byte, error) {
			return r.prov.Get(ctx, a, ref)
		})}}
	if approverOK {
		srv.Approver = func(summary string) (bool, error) {
			r.asked = append(r.asked, summary)
			return r.answer, nil
		}
	}
	for _, m := range mods {
		m(srv)
	}
	go srv.Serve(ln)
	r.srv = srv
	r.env = env{sock: sock, sh: r.sh, tmp: tmp}
	return r
}

type providerFunc func(context.Context, provider.Account, string) ([]byte, error)

func (f providerFunc) Get(ctx context.Context, a provider.Account, ref string) ([]byte, error) {
	return f(ctx, a, ref)
}

func (r *reloadEnv) reload() (int, string, string) {
	var so, se bytes.Buffer
	c := Reload(r.sock, &so, &se)
	return c, so.String(), se.String()
}

func (r *reloadEnv) launch(script string) int {
	c, _, _ := run(r.env, "", "", "sh", "-c", script)
	return c
}

func TestReloadNarrowingAppliesWithoutApproval(t *testing.T) {
	r := newReloadEnv(t, true)
	if r.launch("echo tok=$TOKEN") != 0 {
		t.Fatal("echoer should launch before the reload")
	}
	r.write(t, `[]`, "gh", "")
	code, out, errOut := r.reload()
	if code != 0 || len(r.asked) != 0 {
		t.Fatalf("narrowing must not prompt: code=%d asked=%d out=%q err=%q", code, len(r.asked), out, errOut)
	}
	if !strings.Contains(out, "- project github.com/org/repo may launch server echoer") {
		t.Errorf("summary: %q", out)
	}
	if r.launch("echo tok=$TOKEN") != ExitDenied {
		t.Error("the removed grant must be denied immediately")
	}
}

func TestReloadWideningNeedsApproval(t *testing.T) {
	r := newReloadEnv(t, true)
	script := "echo other=$TOKEN"
	r.write(t, grantBoth, "gh", "")

	r.answer = false
	code, _, errOut := r.reload()
	if code != ExitDenied || len(r.asked) != 1 || !strings.Contains(errOut, "policy unchanged") {
		t.Fatalf("declined: code=%d asked=%d err=%q", code, len(r.asked), errOut)
	}
	if r.launch(script) != ExitDenied {
		t.Error("declined reload must leave the old policy in force")
	}
	sum := r.asked[0]
	if !strings.Contains(sum, "WIDER") || !strings.Contains(sum, "server other") || !strings.Contains(sum, "secret db") {
		t.Errorf("summary should name what widens: %q", sum)
	}
	if strings.Contains(sum, tokA) || strings.Contains(sum, tokB) || strings.Contains(sum, "op://") {
		t.Errorf("summary leaked a value/reference: %q", sum)
	}

	r.answer = true
	code, out, _ := r.reload()
	if code != 0 || len(r.asked) != 2 {
		t.Fatalf("approved: code=%d asked=%d", code, len(r.asked))
	}
	if !strings.Contains(out, "reloaded") || r.launch(script) != 0 {
		t.Errorf("approved reload must take effect: %q", out)
	}
}

func TestReloadWithoutApprovalTerminalIsDenied(t *testing.T) {
	r := newReloadEnv(t, false)
	r.write(t, grantBoth, "gh", "")
	code, _, errOut := r.reload()
	if code != ExitDenied || !strings.Contains(errOut, "could not ask for approval") {
		t.Errorf("code=%d err=%q", code, errOut)
	}
	if r.launch("echo other=$TOKEN") != ExitDenied {
		t.Error("policy must be unchanged")
	}
}

func TestReloadInvalidPolicyKeepsOld(t *testing.T) {
	r := newReloadEnv(t, true)
	os.WriteFile(r.path, []byte(`{"roots": [], "roots": []}`), 0o600)
	code, _, errOut := r.reload()
	if code != ExitInvalid || !strings.Contains(errOut, `"code":"invalid_policy"`) || len(r.asked) != 0 {
		t.Errorf("code=%d err=%q", code, errOut)
	}
	if r.launch("echo tok=$TOKEN") != 0 {
		t.Error("the previous policy must stay active after a bad reload")
	}
}

func TestReloadNoAccessChangeDoesNotPrompt(t *testing.T) {
	r := newReloadEnv(t, true)
	r.write(t, grantEchoer, "gh", "only a note changed")
	code, out, _ := r.reload()
	if code != 0 || len(r.asked) != 0 || !strings.Contains(out, "no access changes") {
		t.Errorf("code=%d asked=%d out=%q", code, len(r.asked), out)
	}
}

func TestReloadKeepsUnchangedCacheAndDropsChanged(t *testing.T) {
	r := newReloadEnv(t, true)
	r.answer = true
	r.launch("echo tok=$TOKEN")
	if r.prov.calls != 1 {
		t.Fatalf("calls=%d", r.prov.calls)
	}
	r.write(t, grantBoth, "gh", "") // widening, gh unchanged
	if c, _, _ := r.reload(); c != 0 {
		t.Fatal("reload failed")
	}
	r.launch("echo tok=$TOKEN")
	if r.prov.calls != 1 {
		t.Errorf("unchanged secret must stay cached across reload, calls=%d", r.prov.calls)
	}
	r.write(t, grantBoth, "rotated", "") // gh now points elsewhere
	if c, _, _ := r.reload(); c != 0 {
		t.Fatal("reload failed")
	}
	r.launch("echo tok=$TOKEN")
	if r.prov.calls != 2 {
		t.Errorf("a repointed secret must be refetched, calls=%d", r.prov.calls)
	}
}

func TestReloadNotConfigured(t *testing.T) {
	e, _ := folderEnv(t, map[string]string{})
	var so, se bytes.Buffer
	if c := Reload(e.sock, &so, &se); c != ExitUnavailable {
		t.Errorf("code=%d %q", c, se.String())
	}
}

func TestReloadRecordsApprovedPolicy(t *testing.T) {
	r := newReloadEnv(t, true)
	var recorded []string
	r.srv.OnApplied = func(p *policy.Policy) { recorded = append(recorded, p.Hash) }

	// declined widening: nothing recorded
	r.write(t, grantBoth, "gh", "")
	r.answer = false
	r.reload()
	// invalid file: nothing recorded
	os.WriteFile(r.path, []byte(`{"roots": [], "roots": []}`), 0o600)
	r.reload()
	if len(recorded) != 0 {
		t.Fatalf("declined/invalid reloads must not be recorded: %v", recorded)
	}
	// approved widening: recorded
	r.write(t, grantBoth, "gh", "")
	r.answer = true
	r.reload()
	// narrowing (no prompt): recorded
	r.write(t, grantEchoer, "gh", "")
	r.reload()
	if len(recorded) != 2 {
		t.Errorf("approved and narrowing reloads must be recorded, got %v", recorded)
	}
}
