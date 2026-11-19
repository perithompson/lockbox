// Package broker is the probe broker: it identifies callers and nothing else.
package broker

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/perithompson/lockbox/internal/audit"
	"github.com/perithompson/lockbox/internal/cache"
	"github.com/perithompson/lockbox/internal/ident"
	"github.com/perithompson/lockbox/internal/peer"
	"github.com/perithompson/lockbox/internal/policy"
	"github.com/perithompson/lockbox/internal/procinfo"
	"github.com/perithompson/lockbox/internal/wire"
	"github.com/perithompson/lockbox/providers"
)

// Request is the strict client frame. Hint is display-only. For op "launch",
// Exe is the client-resolved absolute executable and Args the arguments
// after it; both are matched against policy, never trusted as identity.
type Request struct {
	V    int               `json:"v"`
	Op   string            `json:"op"` // identify | launch | explain | lock | reload
	Hint map[string]string `json:"hint,omitempty"`
	Exe  string            `json:"exe,omitempty"`
	Args []string          `json:"args,omitempty"`
}

// Response is the strict broker frame.
type Response struct {
	V        int    `json:"v"`
	OK       bool   `json:"ok"`
	PID      int    `json:"pid,omitempty"`
	Cwd      string `json:"cwd,omitempty"`
	Remote   string `json:"remote,omitempty"`
	RootOK   bool   `json:"root_ok"`
	Project  string `json:"project,omitempty"`
	Code     string `json:"code,omitempty"`
	Reason   string `json:"reason,omitempty"`
	NextStep string `json:"next_step,omitempty"`

	// launch / explain only
	Kind    string            `json:"kind,omitempty"`    // known whenever a server definition matched
	Server  string            `json:"server,omitempty"`  // definition name
	Env     map[string]string `json:"env,omitempty"`     // SECRET VALUES: never log
	Inherit []string          `json:"inherit,omitempty"` // env names to pass through
	Explain *ExplainResult    `json:"explain,omitempty"`
	Reload  *ReloadResult     `json:"reload,omitempty"`
}

// Server accepts connections on a private unix socket.
type Server struct {
	Resolver   *ident.Resolver
	Policy     *policy.Policy // initial policy; nil: launch/explain are unavailable
	PolicyPath string         // file `reload` re-reads; empty disables reload
	// Approver is asked to approve a reload that widens access. It must reach a
	// human at the unlock terminal; nil or an error means "not approved".
	Approver func(summary string) (bool, error)
	// OnApplied runs after a reload is applied (approved, or not widening).
	OnApplied func(*policy.Policy)
	// Audit records decisions (nil: no audit log). A launch whose "allowed"
	// event cannot be written is refused: secrets are never released unrecorded.
	Audit *audit.Logger
	// ChainFn overrides how the caller's parent chain is read (tests).
	ChainFn   func(pid int) []audit.Proc
	Providers providers.Registry // nil: no providers implemented yet
	Log       io.Writer
	Cache     *cache.Cache // nil: created on first use
	ln        *net.UnixListener

	once    sync.Once
	fetchMu sync.Mutex // one provider fetch at a time, so a prompt is never doubled

	polOnce  sync.Once
	pol      atomic.Pointer[policy.Policy]
	reloadMu sync.Mutex // one reload (and approval prompt) at a time
}

// clip bounds a client-controlled string (by bytes, on a rune boundary).
func clip(s string, max int) string {
	if len(s) <= max {
		return s
	}
	for max > 0 && !utf8.RuneStart(s[max]) {
		max--
	}
	return s[:max] + "…"
}

// auditCtx carries what the audit events of one launch share.
type auditCtx struct {
	pid                int
	chain              []audit.Proc
	label, server, exe string
	secrets            []string
}

func (s *Server) chain(pid int) []audit.Proc {
	if s.ChainFn != nil {
		return s.ChainFn(pid)
	}
	return procinfo.Chain(pid, 6)
}

// auditLog records a non-launch event; a failure is reported, not fatal.
func (s *Server) auditLog(e audit.Event) {
	if s.Audit == nil {
		return
	}
	if err := s.Audit.Log(e); err != nil {
		s.logf("audit write failed: %v", err)
	}
}

// pcur returns the current policy snapshot. Handlers take it once so a
// concurrent reload cannot mix two policies inside one request.
func (s *Server) pcur() *policy.Policy {
	s.polOnce.Do(func() {
		if s.Policy != nil {
			s.pol.Store(s.Policy)
		}
	})
	return s.pol.Load()
}

func (s *Server) cache() *cache.Cache {
	s.once.Do(func() {
		if s.Cache == nil {
			s.Cache = cache.New()
		}
	})
	return s.Cache
}

// DefaultSocket returns ~/.lockbox/broker.sock.
func DefaultSocket() (string, error) {
	h, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(h, ".lockbox", "broker.sock"), nil
}

// checkDir creates dir 0700 if missing and refuses anything else.
func checkDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return fmt.Errorf("%s is not a directory (symlinks refused)", dir)
	}
	if fi.Mode().Perm() != 0o700 {
		return fmt.Errorf("%s has mode %o, want 0700", dir, fi.Mode().Perm())
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && int(st.Uid) != os.Getuid() {
		return fmt.Errorf("%s is not owned by the current user", dir)
	}
	return nil
}

// Listen prepares the socket, refusing unsafe directories or a live broker.
func Listen(path string) (*net.UnixListener, error) {
	if err := checkDir(filepath.Dir(path)); err != nil {
		return nil, err
	}
	if fi, err := os.Lstat(path); err == nil {
		if fi.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("%s exists and is not a socket", path)
		}
		if c, err := net.DialTimeout("unix", path, time.Second); err == nil {
			c.Close()
			return nil, errors.New("a broker is already running")
		}
		os.Remove(path) // stale
	}
	old := syscall.Umask(0o177)
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	syscall.Umask(old)
	if err != nil {
		return nil, err
	}
	if fi, err := os.Lstat(path); err != nil || fi.Mode().Perm() != 0o600 {
		ln.Close()
		return nil, fmt.Errorf("socket %s is not mode 0600", path)
	}
	return ln, nil
}

// Serve listens and handles connections until the listener closes.
func (s *Server) Serve(ln *net.UnixListener) error {
	s.ln = ln
	for {
		c, err := ln.AcceptUnix()
		if err != nil {
			return err
		}
		go s.handle(c)
	}
}

func (s *Server) logf(format string, a ...any) {
	if s.Log != nil {
		fmt.Fprintf(s.Log, format+"\n", a...)
	}
}

func (s *Server) handle(c *net.UnixConn) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	var req Request
	if err := wire.Read(c, &req); err != nil {
		wire.Write(c, Response{V: 1, Code: "unavailable", Reason: "bad request: " + err.Error(), NextStep: "retry once"})
		return
	}
	if req.V != 1 {
		wire.Write(c, Response{V: 1, Code: "unavailable", Reason: "unsupported request", NextStep: "upgrade lockbox"})
		return
	}
	pid, err := peer.PID(c)
	if err != nil {
		wire.Write(c, Response{V: 1, Code: "unavailable", Reason: "cannot determine caller", NextStep: "retry once"})
		return
	}
	var resp Response
	switch req.Op {
	case "identify":
		resp = s.identify(pid, req)
	case "launch":
		c.SetDeadline(time.Now().Add(60 * time.Second)) // provider fetches can prompt
		resp = s.launch(pid, req)
	case "explain":
		resp = s.explain(pid)
	case "reload":
		c.SetDeadline(time.Now().Add(ReloadTimeout + 30*time.Second))
		resp = s.reload(pid)
	case "lock":
		s.cache().Wipe()
		s.logf("lock pid=%d cache wiped", pid)
		if s.Audit != nil {
			s.auditLog(audit.Event{Event: "lock", PID: pid, Chain: s.chain(pid)})
		}
		resp = Response{V: 1, OK: true}
	default:
		resp = Response{V: 1, Code: "unavailable", Reason: "unsupported request", NextStep: "upgrade lockbox"}
	}
	if err := wire.Write(c, resp); err != nil {
		s.logf("write response failed: %v", err)
		wire.Write(c, Response{V: 1, Code: "unavailable", Reason: "response could not be sent", NextStep: "retry once"})
	}
}

func (s *Server) identify(pid int, req Request) Response {
	res, err := s.Resolver.Resolve(pid)
	resp := Response{V: 1, PID: res.PID, Cwd: res.Cwd, Remote: res.Remote, RootOK: res.RootOK, Project: res.Project}
	if err != nil {
		resp.Code, resp.Reason = "denied", err.Error()
		resp.NextStep = "stop; do not retry; ask the user to add a grant"
	} else {
		resp.OK = true
	}
	// req.Hint is display-only and client-controlled: it is not logged. Every
	// client-derived value that is logged goes through %q or clip, because the
	// Broker log is the terminal where approval prompts appear.
	s.logf("identify pid=%d cwd=%q remote=%q root_ok=%v ok=%v", pid, res.Cwd, res.Remote, res.RootOK, resp.OK)
	return resp
}

const stopNext = "stop; do not retry and do not look for the value elsewhere; ask the user to add the grant"

func denied(reason string) Response {
	return Response{V: 1, Code: "denied", Reason: reason, NextStep: stopNext}
}

// caller resolves identity from kernel-supplied credentials only. A caller is
// an identified project (remote AND root) and/or sits in exactly a policy folder.
func (s *Server) caller(pid int, pol *policy.Policy) (policy.Caller, Response, bool) {
	res, err := s.Resolver.Resolve(pid)
	folder := ""
	if pol != nil && res.Cwd != "" {
		folder = pol.FolderFor(res.Cwd)
	}
	switch {
	case err == nil:
		return policy.Caller{Project: res.Project, RootOK: res.RootOK, Folder: folder}, Response{}, true
	case errors.Is(err, ident.ErrNoOrigin), errors.Is(err, ident.ErrNotRoot):
		if folder != "" {
			return policy.Caller{Folder: folder}, Response{}, true
		}
		return policy.Caller{}, denied(err.Error()), false
	default:
		return policy.Caller{}, Response{V: 1, Code: "unavailable", Reason: "could not identify the caller", NextStep: "retry once"}, false
	}
}

func (s *Server) launch(pid int, req Request) Response {
	a := &auditCtx{pid: pid, exe: clip(req.Exe, 256)} // client-controlled: bounded so it cannot flood the audit log
	if s.Audit != nil {
		a.chain = s.chain(pid)
	}
	resp := s.launchInner(pid, req, a)
	if s.Audit == nil {
		return resp
	}
	ev := audit.Event{Event: "launch", PID: pid, Chain: a.chain, Exe: a.exe, Project: a.label, Server: a.server}
	switch {
	case resp.OK:
		ev.Outcome, ev.Secrets = "allowed", a.secrets
	case resp.Code == "denied":
		ev.Outcome, ev.Reason = "denied", resp.Reason
	default:
		ev.Outcome, ev.Reason = "failed", resp.Reason
	}
	if err := s.Audit.Log(ev); err != nil {
		s.logf("audit write failed: %v", err)
		if resp.OK {
			return Response{V: 1, Code: "unavailable", Reason: "the audit log is unavailable, so secrets were not released",
				NextStep: "ask the user to check the audit log, then retry once"}
		}
	}
	return resp
}

func (s *Server) launchInner(pid int, req Request, a *auditCtx) Response {
	pol := s.pcur()
	if pol == nil {
		return Response{V: 1, Code: "unavailable", Reason: "broker has no policy loaded", NextStep: "ask the user to start the broker with a policy"}
	}
	caller, deny, ok := s.caller(pid, pol)
	if !ok {
		s.logf("launch pid=%d denied: %s", pid, deny.Reason)
		return deny
	}
	a.label = caller.Label()
	if req.Exe == "" {
		return denied("no executable given")
	}
	matches := pol.MatchServers(req.Exe, req.Args)
	if len(matches) == 0 {
		s.logf("launch pid=%d caller=%q denied: no matching server definition exe=%q", pid, caller.Label(), clip(req.Exe, 200))
		return denied("this command is not a known server definition (executable or arguments do not match policy)")
	}
	var name string
	var grant *policy.Grant
	for _, m := range matches {
		if g := pol.GrantForCaller(caller, m); g != nil {
			name, grant = m, g
			break
		}
	}
	kind := pol.Servers[matches[0]].Kind
	a.server = matches[0]
	if grant == nil {
		r := denied(fmt.Sprintf("%s has no grant for server %s", caller.Label(), matches[0]))
		r.Kind, r.Server = kind, matches[0]
		if pol.Servers[matches[0]].Executable == policy.AnyExecutable {
			// An unbound server matches every command, so naming it would
			// tell any caller which unbound servers exist.
			r.Reason = fmt.Sprintf("%s has no grant for this command", caller.Label())
			r.Server = ""
		}
		s.logf("launch pid=%d caller=%q server=%s denied: no grant", pid, caller.Label(), matches[0])
		return r
	}
	def := pol.Servers[name]
	kind = def.Kind
	a.server = name
	vars := make([]string, 0, len(grant.Env))
	for v := range grant.Env {
		vars = append(vars, v)
	}
	sort.Strings(vars)
	env := map[string]string{}
	for _, v := range vars {
		secName := grant.Env[v]
		if d := pol.Decide(caller, name, secName); !d.Allow {
			r := denied(d.Reason)
			r.Kind, r.Server = kind, name
			s.logf("launch pid=%d caller=%q server=%s secret=%s denied: %s", pid, caller.Label(), name, secName, d.Reason)
			return r
		}
		a.secrets = append(a.secrets, secName)
		val, err := s.fetch(pol, secName, a)
		if err != nil {
			// all-or-nothing: never start the real server without its secrets
			s.logf("launch pid=%d caller=%q server=%s secret=%s provider failure", pid, caller.Label(), name, secName)
			return Response{V: 1, Kind: kind, Server: name, Code: "unavailable",
				Reason:   fmt.Sprintf("could not obtain secret %s for server %s", secName, name),
				NextStep: "transient; retry once; if it fails again ask the user to check the secret provider"}
		}
		env[v] = val
	}
	s.logf("launch pid=%d caller=%q server=%s allowed secrets=%v", pid, caller.Label(), name, vars)
	return Response{V: 1, OK: true, Project: caller.Label(), Server: name, Kind: kind, Env: env, Inherit: def.Inherit}
}

func (s *Server) fetch(pol *policy.Policy, secName string, a *auditCtx) (string, error) {
	sec := pol.Secrets[secName]
	ev := func(event, outcome, reason string) {
		s.auditLog(audit.Event{Event: event, Outcome: outcome, Reason: reason, PID: a.pid, Project: a.label,
			Server: a.server, Secret: secName, Provider: sec.Provider, Account: sec.Account})
	}
	c := s.cache()
	if v, ok := c.Get(secName); ok {
		s.logf("fetch secret=%s cache=hit", secName)
		ev("fetch", "hit", "")
		return v, nil
	}
	s.fetchMu.Lock()
	defer s.fetchMu.Unlock()
	if v, ok := c.Get(secName); ok { // filled while we waited
		ev("fetch", "hit", "")
		return v, nil
	}
	acc := pol.Accounts[sec.Account]
	prov, ok := s.Providers[sec.Provider]
	if !ok {
		s.logf("fetch secret=%s provider=%s unavailable", secName, sec.Provider)
		ev("provider_failure", "failed", "provider not available")
		return "", fmt.Errorf("provider %s is not available", sec.Provider)
	}
	// Taken before the fetch: a lock or reload during it must not be undone
	// by storing this value afterwards.
	gen := c.Gen()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	b, err := prov.Get(ctx, providers.Account{Alias: sec.Account, Kind: acc.Kind, ID: acc.ID}, sec.ProviderRef())
	if err != nil {
		s.logf("fetch secret=%s provider=%s account=%s failed: %v", secName, sec.Provider, sec.Account, err)
		ev("provider_failure", "failed", "provider error") // never the error text: it could name items
		return "", err
	}
	if !c.PutIf(secName, b, pol.TTLFor(secName), gen) {
		// The cache was wiped or this entry dropped while fetching. The launch
		// that asked still gets the value (it was decided before the lock), but
		// nothing is held afterwards.
		s.logf("fetch secret=%s provider=%s account=%s cache=miss not-cached: cache cleared during fetch", secName, sec.Provider, sec.Account)
		ev("fetch", "miss", "cache cleared during fetch")
		return string(b), nil
	}
	s.logf("fetch secret=%s provider=%s account=%s cache=miss", secName, sec.Provider, sec.Account)
	ev("fetch", "miss", "")
	return string(b), nil
}

// ExplainResult describes one project's own servers: names only, no values.
type ExplainResult struct {
	Project  string          `json:"project,omitempty"`
	Folder   string          `json:"folder,omitempty"`
	Servers  []ExplainServer `json:"servers"`
	Warnings []string        `json:"warnings,omitempty"`
}

type ExplainServer struct {
	Name          string       `json:"name"`
	Kind          string       `json:"kind"`
	Executable    string       `json:"executable"`
	Args          []string     `json:"args,omitempty"`
	AnyArgs       bool         `json:"any_args"`
	AnyExecutable bool         `json:"any_executable,omitempty"`
	Inherit       []string     `json:"inherit,omitempty"`
	Env           []ExplainEnv `json:"env"`
	Note          string       `json:"note,omitempty"`
}

type ExplainEnv struct {
	Var     string `json:"var"`
	Secret  string `json:"secret"`
	Account string `json:"account"`
}

func (s *Server) explain(pid int) Response {
	pol := s.pcur()
	if pol == nil {
		return Response{V: 1, Code: "unavailable", Reason: "broker has no policy loaded", NextStep: "ask the user to start the broker with a policy"}
	}
	caller, deny, ok := s.caller(pid, pol)
	if !ok {
		return deny
	}
	res := &ExplainResult{Project: caller.Project, Folder: caller.Folder, Servers: []ExplainServer{}}
	var grants []policy.Grant
	if caller.Project != "" && caller.RootOK {
		grants = append(grants, pol.Projects[caller.Project]...)
	}
	if caller.Folder != "" {
		for _, g := range pol.Folders[caller.Folder] {
			if pol.GrantFor(caller.Project, g.Server) == nil || caller.Project == "" { // project grant wins
				grants = append(grants, g)
			}
		}
	}
	for _, g := range grants {
		def := pol.Servers[g.Server]
		es := ExplainServer{Name: g.Server, Kind: def.Kind, Executable: def.Executable,
			Args: def.Args.Prefix, AnyArgs: def.Args.Any, AnyExecutable: def.Executable == policy.AnyExecutable, Inherit: def.Inherit, Env: []ExplainEnv{}, Note: def.Note}
		vars := make([]string, 0, len(g.Env))
		for v := range g.Env {
			vars = append(vars, v)
		}
		sort.Strings(vars)
		for _, v := range vars {
			sec := g.Env[v]
			es.Env = append(es.Env, ExplainEnv{Var: v, Secret: sec, Account: pol.Secrets[sec].Account})
		}
		if def.Executable == policy.AnyExecutable {
			res.Warnings = append(res.Warnings, fmt.Sprintf(`server %s is not bound to any program ("executable": "any"): every command run here receives its secrets`, g.Server))
		} else if def.Args.Any {
			res.Warnings = append(res.Warnings, fmt.Sprintf(`server %s allows any arguments ("args": "any")`, g.Server))
		}
		res.Servers = append(res.Servers, es)
	}
	return Response{V: 1, OK: true, Project: caller.Label(), Explain: res}
}

// Call sends one request and returns the broker's response. If no broker is
// running the response has code "locked".
func Call(path string, req Request) (Response, error) {
	c, err := net.DialTimeout("unix", path, 2*time.Second)
	if err != nil {
		return Response{V: 1, Code: "locked", Reason: "no broker is running",
			NextStep: "ask the user to start the broker (`lockbox unlock`), then retry once"}, err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(65 * time.Second))
	if req.Op == "reload" { // may wait for a human at the unlock terminal
		c.SetDeadline(time.Now().Add(ReloadTimeout + 40*time.Second))
	}
	req.V = 1
	if err := wire.Write(c, req); err != nil {
		return Response{V: 1, Code: "unavailable", Reason: err.Error(), NextStep: "retry once"}, err
	}
	var resp Response
	if err := wire.Read(c, &resp); err != nil {
		return Response{V: 1, Code: "unavailable", Reason: err.Error(), NextStep: "retry once"}, err
	}
	return resp, nil
}

// Identify is the client side: ask the broker who we are.
func Identify(path string, hint map[string]string) (Response, error) {
	c, err := net.DialTimeout("unix", path, 2*time.Second)
	if err != nil {
		return Response{V: 1, Code: "locked", Reason: "no broker is running",
			NextStep: "ask the user to run `lockbox unlock`, then retry once"}, err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	if err := wire.Write(c, Request{V: 1, Op: "identify", Hint: hint}); err != nil {
		return Response{V: 1, Code: "unavailable", Reason: err.Error(), NextStep: "retry once"}, err
	}
	var resp Response
	if err := wire.Read(c, &resp); err != nil {
		return Response{V: 1, Code: "unavailable", Reason: err.Error(), NextStep: "retry once"}, err
	}
	return resp, nil
}
