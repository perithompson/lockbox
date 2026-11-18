package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/perithompson/lockbox/internal/broker"
	"github.com/perithompson/lockbox/internal/ident"
	"github.com/perithompson/lockbox/internal/policy"
	"github.com/perithompson/lockbox/internal/provider"
	"github.com/perithompson/lockbox/internal/provider/command"
)

type fakeProv map[string]string

func (f fakeProv) Get(_ context.Context, _ provider.Account, ref string) ([]byte, error) {
	if v, ok := f[ref]; ok {
		return []byte(v), nil
	}
	return nil, errors.New("not found")
}

const (
	tokA = "ghp_SuperSecretTokenValue123"
	tokB = "db-p@ss/word+0123456789"
)

type env struct {
	sock string
	sh   string
	tmp  string
}

// setup starts an in-process broker and chdirs into a repo that is a
// granted project. The test process is therefore the "caller".
func setup(t *testing.T, project string, prov fakeProv, grants string) env {
	return setupWith(t, project, prov, grants)
}

func setupWith(t *testing.T, project string, prov provider.Provider, grants string) env {
	t.Helper()
	tmp, err := os.MkdirTemp("/tmp", "lbc")
	if err != nil {
		t.Fatal(err)
	}
	tmp, _ = filepath.EvalSymlinks(tmp)
	t.Cleanup(func() { os.RemoveAll(tmp) })
	root := filepath.Join(tmp, "code")
	repo := filepath.Join(root, "repo")
	os.MkdirAll(repo, 0o755)
	for _, a := range [][]string{{"init", "-q"}, {"remote", "add", "origin", "git@github.com:Org/Repo.git"}} {
		if out, err := exec.Command("git", append([]string{"-C", repo}, a...)...).CombinedOutput(); err != nil {
			t.Fatalf("%v %s", err, out)
		}
	}
	shp, _ := exec.LookPath("sh")
	sh, _ := filepath.EvalSymlinks(shp)
	pj := fmt.Sprintf(`{
	 "accounts": {"local": {"provider":"keychain","kind":"login","id":"login"}},
	 "secrets": {"gh": {"provider":"keychain","account":"local","ref":"gh"},
	             "db": {"provider":"keychain","account":"local","ref":"db"},
	             "missing": {"provider":"keychain","account":"local","ref":"missing"}},
	 "servers": {
	   "echoer":  {"kind":"command","executable":%q,"args":["-c","echo ok-token=$TOKEN; echo err-token=$TOKEN >&2; env"]},
	   "anysh":   {"kind":"command","executable":%q,"args":"any"},
	   "mcp":     {"kind":"mcp-stdio","executable":%q,"args":["-c","cat"]},
	   "marker":  {"kind":"command","executable":%q,"args":["-c","touch \"$MARKER\""]}
	 },
	 "roots": [%q],
	 "projects": {%q: %s}
	}`, sh, sh, sh, sh, root, project, grants)
	p, err := policy.Parse([]byte(pj))
	if err != nil {
		t.Fatalf("test policy: %v", err)
	}
	if err := os.Chdir(repo); err != nil {
		t.Fatal(err)
	}
	sockDir := filepath.Join(tmp, "s")
	sock := filepath.Join(sockDir, "b.sock")
	ln, err := broker.Listen(sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	srv := &broker.Server{Resolver: ident.NewResolver(p.Roots, p.RemoteAliases), Policy: p,
		Providers: provider.Registry{"keychain": prov}}
	go srv.Serve(ln)
	return env{sock: sock, sh: sh, tmp: tmp}
}

func run(e env, kind string, stdin string, argv ...string) (code int, stdout, stderr string) {
	var so, se bytes.Buffer
	code = Run(RunOptions{Socket: e.sock, Kind: kind, Argv: argv,
		Environ: append(os.Environ(), "AMBIENT_SECRET=leakme", "OP_ACCOUNT=leakme", "OP_SERVICE_ACCOUNT_TOKEN=leakme", "GITHUB_TOKEN=ambient"),
		Stdin:   strings.NewReader(stdin), Stdout: &so, Stderr: &se})
	return code, so.String(), se.String()
}

const grantEcho = `[{"server":"echoer","env":{"TOKEN":"gh"}},{"server":"anysh","env":{"TOKEN":"gh","DB":"db"}},{"server":"mcp","env":{}},{"server":"marker","env":{"TOKEN":"gh","BAD":"missing"}}]`

var echoCmd = []string{"-c", "echo ok-token=$TOKEN; echo err-token=$TOKEN >&2; env"}

func TestAllowedLaunchScrubsAndRedacts(t *testing.T) {
	e := setup(t, "github.com/org/repo", fakeProv{"gh": tokA, "db": tokB}, grantEcho)
	code, out, errOut := run(e, "", "", append([]string{"sh"}, echoCmd...)...)
	if code != 0 {
		t.Fatalf("code=%d err=%q", code, errOut)
	}
	if strings.Contains(out+errOut, tokA) {
		t.Errorf("secret leaked:\nstdout=%q\nstderr=%q", out, errOut)
	}
	if !strings.Contains(out, "ok-token=[REDACTED]") || !strings.Contains(errOut, "err-token=[REDACTED]") {
		t.Errorf("expected redaction markers: %q / %q", out, errOut)
	}
	for _, leak := range []string{"AMBIENT_SECRET", "OP_ACCOUNT", "OP_SERVICE_ACCOUNT_TOKEN", "leakme", "ambient"} {
		if strings.Contains(out, leak) {
			t.Errorf("ambient env leaked into server: %s", leak)
		}
	}
	if !strings.Contains(out, "PATH=") || !strings.Contains(out, "TOKEN=[REDACTED]") {
		t.Errorf("baseline PATH and granted TOKEN expected in env: %q", out)
	}
}

func TestChildExitCodePassesThrough(t *testing.T) {
	e := setup(t, "github.com/org/repo", fakeProv{"gh": tokA, "db": tokB}, grantEcho)
	if code, _, _ := run(e, "", "", "sh", "-c", "exit 9"); code != 9 {
		t.Errorf("code=%d", code)
	}
}

func TestBindingBlocksRedirectedCommand(t *testing.T) {
	// "echoer" is bound to a specific -c script; the same executable with a
	// different script must not receive the secret (the curl scenario).
	e := setup(t, "github.com/org/repo", fakeProv{"gh": tokA}, `[{"server":"echoer","env":{"TOKEN":"gh"}}]`)
	code, out, errOut := run(e, "", "", "sh", "-c", "echo $TOKEN")
	if code != ExitDenied || out != "" {
		t.Fatalf("code=%d out=%q err=%q", code, out, errOut)
	}
	var f Failure
	if err := json.Unmarshal([]byte(errOut), &f); err != nil || f.Code != "denied" || f.NextStep == "" {
		t.Errorf("stable error JSON expected: %q %v", errOut, err)
	}
	if strings.Contains(errOut, tokA) {
		t.Error("leak")
	}
}

func TestNoGrantForThisProjectDenied(t *testing.T) {
	e := setup(t, "github.com/org/someone-else", fakeProv{"gh": tokA}, `[{"server":"echoer","env":{"TOKEN":"gh"}}]`)
	code, _, errOut := run(e, "", "", append([]string{"sh"}, echoCmd...)...)
	if code != ExitDenied {
		t.Fatalf("code=%d %q", code, errOut)
	}
	if strings.Contains(errOut, "someone-else") {
		t.Errorf("must not reveal other projects: %q", errOut)
	}
	if !strings.Contains(errOut, "server echoer") {
		t.Errorf("a named server is the command the caller ran, so it may be named: %q", errOut)
	}
}

func TestProviderFailureIsAllOrNothing(t *testing.T) {
	dir := t.TempDir()
	marker := filepath.Join(dir, "ran")
	e := setup(t, "github.com/org/repo", fakeProv{"gh": tokA}, grantEcho) // "missing" secret fails
	var so, se bytes.Buffer
	code := Run(RunOptions{Socket: e.sock, Argv: []string{"sh", "-c", "touch \"$MARKER\""},
		Environ: append(os.Environ(), "MARKER="+marker), Stdin: strings.NewReader(""), Stdout: &so, Stderr: &se})
	if code != ExitUnavailable {
		t.Fatalf("code=%d stderr=%q", code, se.String())
	}
	if _, err := os.Stat(marker); err == nil {
		t.Error("the real server must never start without all its secrets")
	}
	if strings.Contains(se.String(), "op://") || strings.Contains(se.String(), tokA) {
		t.Errorf("leak: %q", se.String())
	}
}

func TestNoBrokerIsLocked(t *testing.T) {
	e := setup(t, "github.com/org/repo", fakeProv{}, grantEcho)
	e.sock = filepath.Join(e.tmp, "nope.sock")
	code, _, errOut := run(e, "", "", "sh", "-c", "true")
	if code != ExitLocked || !strings.Contains(errOut, `"code":"locked"`) {
		t.Errorf("code=%d %q", code, errOut)
	}
}

func TestMCPDenialRunsStub(t *testing.T) {
	// project has no grant at all -> denied; kind hint selects the stub
	e := setup(t, "github.com/org/someone-else", fakeProv{}, `[{"server":"echoer","env":{}}]`)
	in := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}` + "\n" +
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"lockbox_status"}}` + "\n"
	code, out, _ := run(e, "mcp-stdio", in, "sh", "-c", "cat")
	if code != 0 {
		t.Fatalf("code=%d", code)
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) != 2 || !strings.Contains(lines[1], "denied") || !strings.Contains(lines[1], "Next step") {
		t.Errorf("stub output: %q", out)
	}
	if strings.Contains(out, "someone-else") {
		t.Errorf("stub named another project: %q", out)
	}
}

func TestMCPNoBrokerStubSaysLocked(t *testing.T) {
	e := setup(t, "github.com/org/repo", fakeProv{}, grantEcho)
	e.sock = filepath.Join(e.tmp, "nope.sock")
	in := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"lockbox_status"}}` + "\n"
	_, out, _ := run(e, "mcp-stdio", in, "sh", "-c", "cat")
	if !strings.Contains(out, "locked") {
		t.Errorf("%q", out)
	}
}

func TestMCPPassthroughWhenGranted(t *testing.T) {
	e := setup(t, "github.com/org/repo", fakeProv{}, grantEcho)
	in := `{"jsonrpc":"2.0","id":1,"method":"ping"}` + "\n"
	code, out, _ := run(e, "", in, "sh", "-c", "cat")
	if code != 0 || out != in {
		t.Errorf("code=%d out=%q", code, out)
	}
}

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errors.New("destination closed") }

func TestFailsClosedWhenOutputPathBreaks(t *testing.T) {
	e := setup(t, "github.com/org/repo", fakeProv{"gh": tokA, "db": tokB}, grantEcho)
	start := time.Now()
	var se bytes.Buffer
	code := Run(RunOptions{Socket: e.sock, Argv: []string{"sh", "-c", "echo hi; sleep 30"},
		Environ: os.Environ(), Stdin: strings.NewReader(""), Stdout: failWriter{}, Stderr: &se})
	if code != ExitInternal || !strings.Contains(se.String(), "server terminated") {
		t.Errorf("code=%d %q", code, se.String())
	}
	if time.Since(start) > 10*time.Second {
		t.Error("server was not terminated promptly")
	}
}

func TestExplainShowsNamesNeverValues(t *testing.T) {
	e := setup(t, "github.com/org/repo", fakeProv{"gh": tokA, "db": tokB}, grantEcho)
	var so, se bytes.Buffer
	if code := Explain(e.sock, false, &so, &se); code != 0 {
		t.Fatalf("code=%d %q", code, se.String())
	}
	txt := so.String()
	for _, w := range []string{"project: github.com/org/repo", "server echoer", "TOKEN <- secret gh (account local)", `ANY (explicit "args": "any")`, "warning:"} {
		if !strings.Contains(txt, w) {
			t.Errorf("missing %q in:\n%s", w, txt)
		}
	}
	if strings.Contains(txt, tokA) || strings.Contains(txt, tokB) || strings.Contains(txt, "ref") {
		t.Errorf("explain leaked:\n%s", txt)
	}
	so.Reset()
	Explain(e.sock, true, &so, &se)
	var r broker.ExplainResult
	if err := json.Unmarshal(so.Bytes(), &r); err != nil || r.Project != "github.com/org/repo" || len(r.Servers) != 4 {
		t.Errorf("json explain: %v %s", err, so.String())
	}
}

func TestExplainDeniedOutsideProject(t *testing.T) {
	e := setup(t, "github.com/org/repo", fakeProv{}, grantEcho)
	if err := os.Chdir(e.tmp); err != nil { // not a repo, not under a root
		t.Fatal(err)
	}
	var so, se bytes.Buffer
	if code := Explain(e.sock, true, &so, &se); code != ExitDenied || so.Len() != 0 {
		t.Errorf("code=%d out=%q err=%q", code, so.String(), se.String())
	}
}

type countProv struct {
	vals  map[string]string
	calls int
	err   error
}

func (c *countProv) Get(_ context.Context, _ provider.Account, ref string) ([]byte, error) {
	c.calls++
	if c.err != nil {
		return nil, c.err
	}
	return []byte(c.vals[ref]), nil
}

func TestCacheFillsLazilyAndLockWipes(t *testing.T) {
	cp := &countProv{vals: map[string]string{"gh": tokA, "db": tokB}}
	e := setupWith(t, "github.com/org/repo", cp, grantEcho)
	if cp.calls != 0 {
		t.Fatal("must not fetch before the first request")
	}
	for i := 0; i < 3; i++ {
		if code, _, _ := run(e, "", "", append([]string{"sh"}, echoCmd...)...); code != 0 {
			t.Fatalf("code %d", code)
		}
	}
	if cp.calls != 1 {
		t.Errorf("three launches should fetch once, fetched %d times", cp.calls)
	}
	var so, se bytes.Buffer
	if code := Lock(e.sock, &so, &se); code != 0 {
		t.Fatalf("lock: %d %q", code, se.String())
	}
	run(e, "", "", append([]string{"sh"}, echoCmd...)...)
	if cp.calls != 2 {
		t.Errorf("after lock the next launch must refetch, calls=%d", cp.calls)
	}
}

// folderEnv starts a broker whose policy grants only an exact plain folder.
func folderEnv(t *testing.T, vals map[string]string) (e env, folder string) {
	t.Helper()
	tmp, err := os.MkdirTemp("/tmp", "lbf")
	if err != nil {
		t.Fatal(err)
	}
	tmp, _ = filepath.EvalSymlinks(tmp)
	t.Cleanup(func() { os.RemoveAll(tmp) })
	folder = filepath.Join(tmp, "plain")
	os.MkdirAll(filepath.Join(folder, "sub"), 0o755)
	shp, _ := exec.LookPath("sh")
	sh, _ := filepath.EvalSymlinks(shp)
	pj := fmt.Sprintf(`{
	 "accounts": {"local": {"provider":"keychain","kind":"login","id":"login"}},
	 "secrets": {"gh": {"provider":"keychain","account":"local","ref":"gh"}},
	 "servers": {"echoer": {"kind":"command","executable":%q,"args":["-c","echo tok=$TOKEN"]}},
	 "folders": {%q: [{"server":"echoer","env":{"TOKEN":"gh"}}]}
	}`, sh, folder)
	p, err := policy.Parse([]byte(pj))
	if err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(tmp, "s", "b.sock")
	ln, err := broker.Listen(sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	srv := &broker.Server{Resolver: ident.NewResolver(p.Roots, p.RemoteAliases), Policy: p,
		Providers: provider.Registry{"keychain": fakeProv(vals)}}
	go srv.Serve(ln)
	return env{sock: sock, sh: sh, tmp: tmp}, folder
}

func TestExactFolderGrant(t *testing.T) {
	e, folder := folderEnv(t, map[string]string{"gh": tokA})
	if err := os.Chdir(folder); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := run(e, "", "", "sh", "-c", "echo tok=$TOKEN")
	if code != 0 || strings.TrimSpace(out) != "tok=[REDACTED]" {
		t.Fatalf("folder caller should launch: code=%d out=%q err=%q", code, out, errOut)
	}
	// explain shows the folder, names only
	var so, se bytes.Buffer
	if c := Explain(e.sock, false, &so, &se); c != 0 || !strings.Contains(so.String(), "folder: "+folder) || strings.Contains(so.String(), tokA) {
		t.Errorf("explain: %d %q %q", c, so.String(), se.String())
	}
	// a subfolder does NOT inherit the grant
	if err := os.Chdir(filepath.Join(folder, "sub")); err != nil {
		t.Fatal(err)
	}
	if code, out, _ := run(e, "", "", "sh", "-c", "echo tok=$TOKEN"); code != ExitDenied || out != "" {
		t.Errorf("subfolder must be denied: code=%d out=%q", code, out)
	}
	// a different directory is denied
	if err := os.Chdir(e.tmp); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := run(e, "", "", "sh", "-c", "echo tok=$TOKEN"); code != ExitDenied {
		t.Errorf("other dir must be denied: %d", code)
	}
}

func TestUnboundCommandServerForFolder(t *testing.T) {
	tmp, err := os.MkdirTemp("/tmp", "lbu")
	if err != nil {
		t.Fatal(err)
	}
	tmp, _ = filepath.EvalSymlinks(tmp)
	t.Cleanup(func() { os.RemoveAll(tmp) })
	folder := filepath.Join(tmp, "work")
	other := filepath.Join(tmp, "elsewhere")
	os.MkdirAll(folder, 0o755)
	os.MkdirAll(other, 0o755)
	// "other" is a real project (git origin, under a root) that holds no grant,
	// so the denial reaches the no-grant path rather than "no origin".
	for _, a := range [][]string{{"init", "-q"}, {"remote", "add", "origin", "git@github.com:Org/Other.git"}} {
		if out, err := exec.Command("git", append([]string{"-C", other}, a...)...).CombinedOutput(); err != nil {
			t.Fatalf("%v %s", err, out)
		}
	}
	pj := fmt.Sprintf(`{
	 "accounts": {"local": {"provider":"keychain","kind":"login","id":"login"}},
	 "secrets": {"tok": {"provider":"keychain","account":"local","ref":"tok"}},
	 "servers": {"unbound": {"kind":"command","executable":"any","args":"any"}},
	 "roots": [%q],
	 "folders": {%q: [{"server":"unbound","env":{"API_TOKEN":"tok"}}]}
	}`, tmp, folder)
	p, err := policy.Parse([]byte(pj))
	if err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(tmp, "s", "b.sock")
	ln, err := broker.Listen(sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go (&broker.Server{Resolver: ident.NewResolver(p.Roots, p.RemoteAliases), Policy: p,
		Providers: provider.Registry{"keychain": fakeProv{"tok": tokA}}}).Serve(ln)
	e := env{sock: sock, tmp: tmp}

	if err := os.Chdir(folder); err != nil {
		t.Fatal(err)
	}
	// any program in the granted folder receives the secret...
	code, out, errOut := run(e, "", "", "sh", "-c", `curl_like() { echo "Authorization: Bearer $API_TOKEN"; }; curl_like`)
	if code != 0 || strings.TrimSpace(out) != "Authorization: Bearer [REDACTED]" || errOut != "" {
		t.Fatalf("code=%d out=%q err=%q", code, out, errOut)
	}
	// ...including a different binary entirely
	if code, out, _ := run(e, "", "", "printenv", "API_TOKEN"); code != 0 || strings.TrimSpace(out) != "[REDACTED]" {
		t.Errorf("printenv: code=%d out=%q", code, out)
	}
	// the secret is still scrubbed-environment only: no ambient leakage
	if _, out, _ := run(e, "", "", "env"); strings.Contains(out, "AMBIENT_SECRET") || strings.Contains(out, "OP_") {
		t.Errorf("ambient env leaked: %q", out)
	}
	// explain flags it
	var so, se bytes.Buffer
	if c := Explain(e.sock, false, &so, &se); c != 0 || !strings.Contains(so.String(), `ANY PROGRAM (explicit "executable": "any")`) || !strings.Contains(so.String(), "warning:") {
		t.Errorf("explain: %d %q", c, so.String())
	}
	// not granted anywhere else
	if err := os.Chdir(other); err != nil {
		t.Fatal(err)
	}
	code, out, errOut = run(e, "", "", "printenv", "API_TOKEN")
	if code != ExitDenied || out != "" {
		t.Errorf("other folder must be denied: code=%d out=%q", code, out)
	}
	if strings.Contains(errOut, "unbound") || strings.Contains(errOut, `"server"`) {
		t.Errorf("denial must not name an unbound server: %q", errOut)
	}
	if !strings.Contains(errOut, "has no grant for this command") {
		t.Errorf("generic reason expected: %q", errOut)
	}
	// and not in a subfolder of the granted folder
	sub := filepath.Join(folder, "sub")
	os.MkdirAll(sub, 0o755)
	if err := os.Chdir(sub); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := run(e, "", "", "printenv", "API_TOKEN"); code != ExitDenied {
		t.Errorf("subfolder must be denied: %d", code)
	}
}

func TestCommandProviderEndToEnd(t *testing.T) {
	tmp, err := os.MkdirTemp("/tmp", "lbc")
	if err != nil {
		t.Fatal(err)
	}
	tmp, _ = filepath.EvalSymlinks(tmp)
	t.Cleanup(func() { os.RemoveAll(tmp) })
	folder := filepath.Join(tmp, "work")
	os.MkdirAll(folder, 0o755)
	recipe := filepath.Join(tmp, "recipe.sh")
	os.WriteFile(recipe, []byte("#!/bin/sh\nprintf 'cmd-secret-value-9876\\n'\n"), 0o755)
	pj := fmt.Sprintf(`{
	 "secrets": {"tok": {"provider": "command", "command": [%q], "ttl": "1h"}},
	 "servers": {"unbound": {"kind": "command", "executable": "any", "args": "any"}},
	 "folders": {%q: [{"server": "unbound", "env": {"API_TOKEN": "tok"}}]}
	}`, recipe, folder)
	p, err := policy.Parse([]byte(pj))
	if err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(tmp, "s", "b.sock")
	ln, err := broker.Listen(sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go (&broker.Server{Resolver: ident.NewResolver(p.Roots, p.RemoteAliases), Policy: p,
		Providers: provider.Registry{"command": &command.Command{}}}).Serve(ln)
	if err := os.Chdir(folder); err != nil {
		t.Fatal(err)
	}
	e := env{sock: sock, tmp: tmp}
	code, out, errOut := run(e, "", "", "sh", "-c", `echo "len=${#API_TOKEN}"; echo "val=$API_TOKEN"`)
	if code != 0 || !strings.Contains(out, "len=21") || !strings.Contains(out, "val=[REDACTED]") || strings.Contains(out+errOut, "cmd-secret-value") {
		t.Errorf("code=%d out=%q err=%q", code, out, errOut)
	}
	var so, se bytes.Buffer
	if c := Explain(e.sock, false, &so, &se); c != 0 || !strings.Contains(so.String(), "API_TOKEN <- secret tok (command)") || strings.Contains(so.String(), recipe) {
		t.Errorf("explain: %d %q (the command line is not shown to the caller)", c, so.String())
	}
}
