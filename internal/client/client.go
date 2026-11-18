// Package client is the `lockbox run` / `lockbox explain` logic, free of
// process-level concerns so it can be tested in-process.
package client

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/perithompson/lockbox/internal/broker"
	"github.com/perithompson/lockbox/internal/launchenv"
	"github.com/perithompson/lockbox/internal/proxy"
	"github.com/perithompson/lockbox/internal/redact"
	"github.com/perithompson/lockbox/internal/stub"
)

// Exit codes for lockbox's own failures. A child's exit code passes through.
const (
	ExitDenied      = 70
	ExitLocked      = 71
	ExitUnavailable = 72
	ExitInvalid     = 73 // reload: the policy file is invalid; old policy kept
	ExitNotFound    = 127
	ExitInternal    = 1
)

// Failure is the stable error contract, printed as one JSON line.
type Failure struct {
	Code     string `json:"code"`
	Reason   string `json:"reason"`
	NextStep string `json:"next_step"`
}

func exitFor(code string) int {
	switch code {
	case "denied":
		return ExitDenied
	case "locked":
		return ExitLocked
	case "invalid_policy":
		return ExitInvalid
	default:
		return ExitUnavailable
	}
}

// RunOptions configures Run.
type RunOptions struct {
	Socket  string
	Kind    string // display hint only: "mcp-stdio" picks the stub when the broker could not say
	Argv    []string
	Environ []string
	Stdin   io.Reader
	Stdout  io.Writer
	Stderr  io.Writer
}

// Run launches argv under lockbox and returns the process exit code.
func Run(o RunOptions) int {
	exe, err := resolveExe(o.Argv[0], o.Environ)
	if err != nil {
		fmt.Fprintf(o.Stderr, "lockbox: %v\n", err)
		return ExitNotFound
	}
	resp, _ := broker.Call(o.Socket, broker.Request{Op: "launch", Exe: exe, Args: o.Argv[1:],
		Hint: map[string]string{"argv0": o.Argv[0]}})
	if !resp.OK {
		return fail(o, resp)
	}
	env := launchenv.Build(o.Environ, resp.Env, resp.Inherit)
	vals := make([]string, 0, len(resp.Env))
	for _, v := range resp.Env {
		vals = append(vals, v)
	}
	rd := redact.New(vals)
	so, se := rd.Writer(o.Stdout), rd.Writer(o.Stderr)
	// exec the resolved path that was checked, not the name that was typed
	argv := append([]string{exe}, o.Argv[1:]...)
	code, err := proxy.Run(argv, o.Stdin, so, se, env)
	if err != nil {
		fmt.Fprintf(o.Stderr, "lockbox: %v\n", err)
		return ExitInternal
	}
	so.Close() // flush held tails (they never completed into a secret)
	se.Close()
	return code
}

// fail reports a denial / lock / provider failure to the right audience.
func fail(o RunOptions, resp broker.Response) int {
	f := Failure{Code: resp.Code, Reason: resp.Reason, NextStep: resp.NextStep}
	if f.Code == "" {
		f.Code, f.Reason, f.NextStep = "unavailable", "unexpected broker reply", "retry once"
	}
	kind := resp.Kind
	if kind == "" {
		kind = o.Kind
	}
	if kind == "mcp-stdio" {
		stub.Serve(o.Stdin, o.Stdout, stub.Status{Code: f.Code, Reason: f.Reason, NextStep: f.NextStep})
		return 0
	}
	b, _ := json.Marshal(f)
	fmt.Fprintf(o.Stderr, "%s\n", b)
	return exitFor(f.Code)
}

// resolveExe finds argv0 using the caller's PATH and resolves symlinks, so
// it can be matched against the policy's resolved executable.
func resolveExe(argv0 string, environ []string) (string, error) {
	cand := argv0
	if !strings.Contains(argv0, "/") {
		path := ""
		for _, kv := range environ {
			if v, ok := strings.CutPrefix(kv, "PATH="); ok {
				path = v
			}
		}
		cand = ""
		for _, dir := range filepath.SplitList(path) {
			p := filepath.Join(dir, argv0)
			if fi, err := os.Stat(p); err == nil && !fi.IsDir() && fi.Mode()&0o111 != 0 {
				cand = p
				break
			}
		}
		if cand == "" {
			return "", fmt.Errorf("command not found: %s", argv0)
		}
	}
	abs, err := filepath.Abs(cand)
	if err != nil {
		return "", err
	}
	real, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return "", fmt.Errorf("command not found: %s", argv0)
	}
	return real, nil
}

// Explain asks the broker about the caller's own project and renders it.
func Explain(socket string, asJSON bool, stdout, stderr io.Writer) int {
	resp, _ := broker.Call(socket, broker.Request{Op: "explain"})
	if !resp.OK {
		b, _ := json.Marshal(Failure{resp.Code, resp.Reason, resp.NextStep})
		fmt.Fprintf(stderr, "%s\n", b)
		return exitFor(resp.Code)
	}
	if asJSON {
		b, _ := json.MarshalIndent(resp.Explain, "", "  ")
		fmt.Fprintf(stdout, "%s\n", b)
		return 0
	}
	fmt.Fprint(stdout, RenderExplain(resp.Explain))
	return 0
}

// RenderExplain is the text form. It prints names only, never values.
func RenderExplain(e *broker.ExplainResult) string {
	var b strings.Builder
	if e.Project != "" {
		fmt.Fprintf(&b, "project: %s\n", e.Project)
	}
	if e.Folder != "" {
		fmt.Fprintf(&b, "folder: %s (exact-folder grants)\n", e.Folder)
	}
	if len(e.Servers) == 0 {
		b.WriteString("no servers granted\n")
	}
	for _, s := range e.Servers {
		args := "[" + strings.Join(s.Args, " ") + "]"
		if s.AnyArgs {
			args = `ANY (explicit "args": "any")`
		}
		exe := s.Executable
		if s.AnyExecutable {
			exe = `ANY PROGRAM (explicit "executable": "any")`
		}
		fmt.Fprintf(&b, "\nserver %s (%s)\n  executable: %s\n  args: %s\n", s.Name, s.Kind, exe, args)
		if len(s.Inherit) > 0 {
			fmt.Fprintf(&b, "  inherits: %s\n", strings.Join(s.Inherit, ", "))
		}
		for _, e := range s.Env {
			if e.Account == "" {
				fmt.Fprintf(&b, "  %s <- secret %s (command)\n", e.Var, e.Secret)
			} else {
				fmt.Fprintf(&b, "  %s <- secret %s (account %s)\n", e.Var, e.Secret, e.Account)
			}
		}
	}
	for _, w := range e.Warnings {
		fmt.Fprintf(&b, "\nwarning: %s\n", w)
	}
	return b.String()
}

// Lock asks the broker to wipe its cache (it stays running; secrets are
// fetched again on the next launch, which may prompt the provider).
func Lock(socket string, stdout, stderr io.Writer) int {
	resp, _ := broker.Call(socket, broker.Request{Op: "lock"})
	if !resp.OK {
		b, _ := json.Marshal(Failure{resp.Code, resp.Reason, resp.NextStep})
		fmt.Fprintf(stderr, "%s\n", b)
		return exitFor(resp.Code)
	}
	fmt.Fprintln(stdout, "lockbox: cache wiped")
	return 0
}

// Reload asks the broker to re-read its policy. A reload that widens access
// waits for approval at the unlock terminal.
func Reload(socket string, stdout, stderr io.Writer) int {
	resp, _ := broker.Call(socket, broker.Request{Op: "reload"})
	if !resp.OK {
		b, _ := json.Marshal(Failure{resp.Code, resp.Reason, resp.NextStep})
		fmt.Fprintf(stderr, "%s\n", b)
		return exitFor(resp.Code)
	}
	r := resp.Reload
	if r == nil {
		fmt.Fprintln(stdout, "lockbox: reloaded")
		return 0
	}
	fmt.Fprintf(stdout, "lockbox: policy reloaded %s -> %s\n", r.OldHash, r.NewHash)
	for _, l := range r.Widened {
		fmt.Fprintf(stdout, "  %s\n", l)
	}
	for _, l := range r.Narrowed {
		fmt.Fprintf(stdout, "  %s\n", l)
	}
	if len(r.Widened) == 0 && len(r.Narrowed) == 0 {
		fmt.Fprintln(stdout, "  no access changes")
	}
	return 0
}
