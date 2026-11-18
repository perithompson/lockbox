package policy

import (
	"path/filepath"
	"sort"
)

// Caller is what the broker established about a requester (never client claims).
type Caller struct {
	Project string // normalized remote, set only when remote AND root matched
	RootOK  bool
	Folder  string // policy folder key, set only when the cwd IS that exact folder
}

// Label names the caller for the caller's own messages.
func (c Caller) Label() string {
	if c.Project != "" {
		return c.Project
	}
	return "folder " + c.Folder
}

type Decision struct {
	Allow  bool
	Reason string
}

// Decide is the single seam for deciding whether caller may use secret for
// server. A different evaluator could replace this later.
func (p *Policy) Decide(c Caller, server, secret string) Decision {
	if (c.Project == "" || !c.RootOK) && c.Folder == "" {
		return Decision{false, "caller is not an identified project or granted folder"}
	}
	if _, ok := p.Servers[server]; !ok {
		return Decision{false, "unknown server definition"}
	}
	g := p.GrantForCaller(c, server)
	if g == nil {
		return Decision{false, "this caller has no grant for this server"}
	}
	for _, s := range g.Env {
		if s == secret {
			return Decision{true, "granted"}
		}
	}
	return Decision{false, "this grant does not include that secret"}
}

// GrantForCaller returns the caller's grant for a server: the project grant
// if the caller is an identified project with one, else the folder grant.
func (p *Policy) GrantForCaller(c Caller, server string) *Grant {
	if c.Project != "" && c.RootOK {
		if g := p.GrantFor(c.Project, server); g != nil {
			return g
		}
	}
	if c.Folder != "" {
		gs := p.Folders[c.Folder]
		for i := range gs {
			if gs[i].Server == server {
				return &gs[i]
			}
		}
	}
	return nil
}

// FolderFor returns the policy folder key whose real path equals cwd exactly
// (subfolders do not match), or "".
func (p *Policy) FolderFor(cwd string) string {
	cwd = filepath.Clean(cwd)
	for dir := range p.Folders {
		real := dir
		if r, err := filepath.EvalSymlinks(dir); err == nil {
			real = r
		}
		if cwd == real {
			return dir
		}
	}
	return ""
}

// GrantFor returns the project's grant for a server, or nil.
func (p *Policy) GrantFor(project, server string) *Grant {
	gs := p.Projects[project]
	for i := range gs {
		if gs[i].Server == server {
			return &gs[i]
		}
	}
	return nil
}

// MatchServers returns the catalogue entries whose executable and args rule
// accept this launch, most specific first (a named executable before
// "executable": "any", an explicit prefix before "any" args, a longer prefix
// before a shorter one, then name).
func (p *Policy) MatchServers(exe string, args []string) []string {
	var names []string
	for name, s := range p.Servers {
		if s.Executable != exe && s.Executable != AnyExecutable {
			continue
		}
		if !s.Args.Any && !hasPrefix(args, s.Args.Prefix) {
			continue
		}
		names = append(names, name)
	}
	sort.Slice(names, func(i, j int) bool {
		a, b := p.Servers[names[i]], p.Servers[names[j]]
		if (a.Executable == AnyExecutable) != (b.Executable == AnyExecutable) {
			return a.Executable != AnyExecutable // a named program beats "any program"
		}
		if a.Args.Any != b.Args.Any {
			return !a.Args.Any
		}
		if len(a.Args.Prefix) != len(b.Args.Prefix) {
			return len(a.Args.Prefix) > len(b.Args.Prefix)
		}
		return names[i] < names[j]
	})
	return names
}

func hasPrefix(args, prefix []string) bool {
	if len(args) < len(prefix) {
		return false
	}
	for i := range prefix {
		if args[i] != prefix[i] {
			return false
		}
	}
	return true
}
