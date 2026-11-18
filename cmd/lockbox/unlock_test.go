package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The command provider works on every platform; the keychain provider is
// macOS-only, so a gate test that used it would fail on Linux for the wrong reason.
const startPolicy = `{
 "secrets": {"a": {"provider": "command", "command": ["/bin/echo", "a"]},
             "b": {"provider": "command", "command": ["/bin/echo", "b"]}},
 "servers": {"s": {"kind": "command", "executable": "/bin/echo", "args": "any"}},
 "roots": ["/work"],
 "projects": {"github.com/org/repo": [{"server": "s", "env": {"A": "a"}}]}
}`

type unlockEnv struct {
	bin, dir, policy, approved, sock string
}

func build(t *testing.T) unlockEnv {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "lbu")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	bin := filepath.Join(dir, "lockbox")
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	e := unlockEnv{bin: bin, dir: dir, policy: filepath.Join(dir, "policy.json"),
		approved: filepath.Join(dir, "state", "approved.json"), sock: filepath.Join(dir, "s", "b.sock")}
	os.MkdirAll(filepath.Dir(e.approved), 0o700)
	return e
}

// start runs `unlock` with no terminal on stdin. It returns the exit code if the
// process exits, or -1 once it is serving (the socket exists; it is then killed).
func (e unlockEnv) start(t *testing.T) (int, string) {
	t.Helper()
	cmd := exec.Command(e.bin, "unlock", "--policy", e.policy, "--approved", e.approved, "--audit", filepath.Join(e.dir, "audit", "audit.log"), "--socket", e.sock)
	cmd.Stdin = nil // /dev/null: not a terminal
	var se bytes.Buffer
	cmd.Stderr = &se
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	// Wait for the real event, not a fixed time: either the process exits
	// (refused) or the socket appears (serving).
	deadline := time.After(20 * time.Second)
	tick := time.NewTicker(25 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-done:
			return cmd.ProcessState.ExitCode(), se.String()
		case <-tick.C:
			if _, err := os.Stat(e.sock); err == nil {
				cmd.Process.Kill()
				<-done
				os.Remove(e.sock)
				return -1, se.String()
			}
		case <-deadline:
			cmd.Process.Kill()
			<-done
			t.Fatalf("unlock neither exited nor started serving: %q", se.String())
		}
	}
}

func TestUnlockGate(t *testing.T) {
	e := build(t)
	write := func(s string) { os.WriteFile(e.policy, []byte(s), 0o600) }

	// first run, no terminal: the whole policy needs approval, so it must refuse
	write(startPolicy)
	if code, errOut := e.start(t); code != 1 || !strings.Contains(errOut, "not starting") {
		t.Fatalf("first run without a terminal must refuse: code=%d %q", code, errOut)
	}
	if _, err := os.Stat(e.approved); err == nil {
		t.Fatal("nothing may be recorded when approval was not given")
	}

	// once recorded (as if the user had approved), the same policy starts unattended
	os.WriteFile(e.approved, []byte(startPolicy), 0o600)
	if code, errOut := e.start(t); code != -1 {
		t.Fatalf("an approved policy must start: code=%d %q", code, errOut)
	}

	// the start was recorded in the audit log, with the policy hash and no values
	auditPath := filepath.Join(e.dir, "audit", "audit.log")
	if b, err := os.ReadFile(auditPath); err != nil || !strings.Contains(string(b), `"event":"broker_start"`) {
		t.Fatalf("broker_start missing from the audit log: %v %q", err, b)
	}

	// an agent edits the file to widen access: a restart must refuse
	widened := strings.Replace(startPolicy, `{"A": "a"}`, `{"A": "a", "B": "b"}`, 1)
	write(widened)
	if code, errOut := e.start(t); code != 1 || !strings.Contains(errOut, "not starting") {
		t.Fatalf("widened policy must refuse: code=%d %q", code, errOut)
	}
	if got, _ := os.ReadFile(e.approved); string(got) != startPolicy {
		t.Error("the approved record must not change when a widening is refused")
	}

	// narrowing starts unattended and becomes the new approved record
	narrowed := strings.Replace(startPolicy, `{"A": "a"}`, `{}`, 1)
	write(narrowed)
	if code, errOut := e.start(t); code != -1 {
		t.Fatalf("narrowing must start: code=%d %q", code, errOut)
	}
	if got, _ := os.ReadFile(e.approved); string(got) != narrowed {
		t.Error("a narrower policy should be recorded as approved")
	}
	// ...so widening back to the original now needs approval again
	write(startPolicy)
	if code, _ := e.start(t); code != 1 {
		t.Errorf("widening back must need approval again: code=%d", code)
	}

	// a corrupt record is treated as no record
	os.WriteFile(e.approved, []byte(`{"roots": [], "roots": []}`), 0o600)
	if code, errOut := e.start(t); code != 1 || !strings.Contains(errOut, "unapproved") {
		t.Errorf("corrupt record: code=%d %q", code, errOut)
	}
}

func TestLogCommand(t *testing.T) {
	e := build(t)
	logPath := filepath.Join(e.dir, "audit", "audit.log")
	os.MkdirAll(filepath.Dir(logPath), 0o700)
	lines := `{"v":1,"time":"2026-11-18T10:00:00Z","event":"launch","outcome":"allowed","project":"github.com/a/b","server":"s1","secrets":["tok"]}
{"v":1,"time":"2026-11-18T11:00:00Z","event":"launch","outcome":"denied","project":"github.com/c/d","server":"s2","reason":"no grant"}
{"v":1,"time":"2026-11-18T12:00:00Z","event":"fetch","outcome":"miss","project":"github.com/a/b","secret":"tok"}
garbage line
`
	os.WriteFile(logPath, []byte(lines), 0o600)
	run := func(args ...string) (string, string) {
		cmd := exec.Command(e.bin, append([]string{"log", "--audit", logPath}, args...)...)
		var so, se bytes.Buffer
		cmd.Stdout, cmd.Stderr = &so, &se
		if err := cmd.Run(); err != nil {
			t.Fatalf("log %v: %v %s", args, err, se.String())
		}
		return so.String(), se.String()
	}
	all, errOut := run()
	if strings.Count(all, "\n") != 3 || !strings.Contains(errOut, "1 malformed") {
		t.Errorf("all=%q err=%q", all, errOut)
	}
	if out, _ := run("--denied"); strings.Count(out, "\n") != 1 || !strings.Contains(out, "no grant") {
		t.Errorf("--denied: %q", out)
	}
	if out, _ := run("--project", "github.com/a/b"); strings.Count(out, "\n") != 2 {
		t.Errorf("--project: %q", out)
	}
	if out, _ := run("--secret", "tok"); strings.Count(out, "\n") != 2 {
		t.Errorf("--secret matches the launch's secret list and the fetch: %q", out)
	}
	if out, _ := run("--server", "s2", "--json"); !strings.HasPrefix(out, "{") || !strings.Contains(out, `"server":"s2"`) {
		t.Errorf("--json: %q", out)
	}
	if out, _ := run("--since", "2026-11-18T11:30:00Z"); strings.Count(out, "\n") != 1 || !strings.Contains(out, "fetch") {
		t.Errorf("--since: %q", out)
	}
}
