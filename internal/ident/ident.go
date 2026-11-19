// Package ident resolves a caller PID to a Project: cwd -> git remote,
// requiring BOTH a normalized remote and an allowed checkout root.
package ident

import (
	"errors"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"

	"github.com/perithompson/lockbox/internal/sysbin"
)

// Result describes what was resolved. Project is set only if every check passed.
type Result struct {
	PID     int
	Cwd     string
	Remote  string // normalized; empty if none
	RootOK  bool
	Project string
}

var (
	ErrNoOrigin = errors.New("no origin remote")
	ErrNotRoot  = errors.New("working directory is not inside an allowed checkout root")
)

// Resolver holds the (probe-only) hard-coded policy.
type Resolver struct {
	mu      sync.RWMutex
	Roots   []string          // allowed checkout roots
	Aliases map[string]string // normalized remote host alias -> real host
	Cwd     func(pid int) (string, error)
}

func NewResolver(roots []string, aliases map[string]string) *Resolver {
	return &Resolver{Roots: roots, Aliases: aliases, Cwd: processCwd}
}

// Update swaps the roots and host aliases (used by policy reload).
func (r *Resolver) Update(roots []string, aliases map[string]string) {
	r.mu.Lock()
	r.Roots, r.Aliases = roots, aliases
	r.mu.Unlock()
}

// Resolve identifies pid. On denial it returns the partial Result and an error.
func (r *Resolver) Resolve(pid int) (Result, error) {
	res := Result{PID: pid}
	cwd, err := r.Cwd(pid)
	if err != nil {
		return res, err
	}
	if real, e := filepath.EvalSymlinks(cwd); e == nil {
		cwd = real
	}
	res.Cwd = cwd
	res.RootOK = r.inRoot(cwd)
	raw, err := gitOrigin(cwd)
	if err != nil {
		return res, ErrNoOrigin
	}
	r.mu.RLock()
	aliases := r.Aliases
	r.mu.RUnlock()
	res.Remote = Normalize(raw, aliases)
	if res.Remote == "" {
		return res, ErrNoOrigin
	}
	if !res.RootOK {
		return res, ErrNotRoot
	}
	res.Project = res.Remote
	return res, nil
}

func (r *Resolver) inRoot(cwd string) bool {
	r.mu.RLock()
	roots := r.Roots
	r.mu.RUnlock()
	for _, root := range roots {
		if real, err := filepath.EvalSymlinks(root); err == nil {
			root = real
		}
		root = filepath.Clean(root)
		if cwd == root || strings.HasPrefix(cwd, root+string(filepath.Separator)) {
			return true
		}
	}
	return false
}

// gitOrigin runs the root-owned system git, never one found on PATH: a git
// earlier on the Broker's PATH would decide every caller's project. Without a
// trusted git no caller is a project (folder grants still work).
func gitOrigin(dir string) (string, error) {
	bin, err := sysbin.Find(sysbin.Git)
	if err != nil {
		return "", err
	}
	cmd := exec.Command(bin, "-C", dir, "remote", "get-url", "origin")
	cmd.Env = []string{"PATH=/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin", "GIT_CONFIG_NOSYSTEM=1", "HOME=/nonexistent"}
	out, err := cmd.Output()
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(out)), nil
}

// Normalize turns git@host:Org/repo.git and https://host/org/repo into
// host/org/repo (lowercased, no .git). aliases maps an SSH host alias to the
// real host and must be explicit. Returns "" if it cannot be parsed.
func Normalize(raw string, aliases map[string]string) string {
	s := strings.TrimSpace(raw)
	var host, path string
	switch {
	case strings.Contains(s, "://"):
		rest := s[strings.Index(s, "://")+3:]
		if at := strings.LastIndex(rest, "@"); at >= 0 && at < strings.Index(rest, "/") {
			rest = rest[at+1:]
		}
		i := strings.Index(rest, "/")
		if i < 0 {
			return ""
		}
		host, path = rest[:i], rest[i+1:]
		if c := strings.LastIndex(host, ":"); c >= 0 { // drop port
			host = host[:c]
		}
	case strings.Contains(s, ":") && !strings.HasPrefix(s, "/"):
		rest := s
		if at := strings.Index(rest, "@"); at >= 0 {
			rest = rest[at+1:]
		}
		c := strings.Index(rest, ":")
		host, path = rest[:c], rest[c+1:]
	default:
		return "" // local path remotes are not Projects
	}
	host = strings.ToLower(host)
	if real, ok := aliases[host]; ok {
		host = strings.ToLower(real)
	}
	path = strings.ToLower(strings.Trim(path, "/"))
	path = strings.TrimSuffix(path, ".git")
	if host == "" || path == "" || !strings.Contains(path, "/") {
		return ""
	}
	return host + "/" + path
}
