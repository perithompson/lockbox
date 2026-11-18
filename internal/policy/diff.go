package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode"
)

// Changes classifies what a reload would change. Widened means something may
// now receive access it did not have (or a longer exposure); it needs human
// approval. Narrowed changes apply immediately. Notes are ignored.
type Changes struct {
	Widened  []string
	Narrowed []string
}

func (c Changes) Empty() bool { return len(c.Widened) == 0 && len(c.Narrowed) == 0 }

// SafeText makes a value safe to show on a terminal: non-printable runes
// (including escape sequences) become '?', and it is length-capped.
func SafeText(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return '?'
	}, s)
	if len(s) > 160 {
		s = s[:160] + "…"
	}
	return s
}

// show renders a policy value for the approval text. Unlike SafeText it never
// truncates: the human must see exactly what will run. Load-time validation
// guarantees every displayed value is printable and bounded, so nothing is
// replaced or cut here in practice.
func show(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return '?'
	}, s)
}

// key builds an unambiguous map key from parts by length-prefixing each one,
// so different tuples can never collapse into the same string.
func key(parts ...string) string {
	var b strings.Builder
	for _, p := range parts {
		fmt.Fprintf(&b, "%d:%s|", len(p), p)
	}
	return b.String()
}

// shortID is a short digest of text, shown beside long items so two similar
// looking commands can be told apart.
func shortID(parts []string) string {
	h := sha256.New()
	for _, p := range parts {
		fmt.Fprintf(h, "%d:%s", len(p), p)
	}
	return hex.EncodeToString(h.Sum(nil))[:8]
}

// capabilities flattens a policy into comparable items: key -> display text.
// Only servers, secrets and accounts that some grant uses are included, so
// adding an unused definition is not a widening.
func (p *Policy) capabilities(skip map[string]bool) map[string]string {
	m := map[string]string{}
	usedServers, usedSecrets := map[string]bool{}, map[string]bool{}
	addGrants := func(kind, scope string, grants []Grant) {
		for _, g := range grants {
			usedServers[g.Server] = true
			m[key("grant", kind, scope, g.Server)] = fmt.Sprintf("%s %s may launch server %s", kind, show(scope), show(g.Server))
			for v, sec := range g.Env {
				usedSecrets[sec] = true
				m[key("env", kind, scope, g.Server, v, sec)] = fmt.Sprintf("%s %s / %s: %s <- secret %s", kind, show(scope), show(g.Server), show(v), show(sec))
			}
		}
	}
	for k, g := range p.Projects {
		addGrants("project", k, g)
	}
	for k, g := range p.Folders {
		addGrants("folder", k, g)
	}
	for name := range usedServers {
		if skip[name] {
			continue
		}
		s := p.Servers[name]
		args := "any"
		argv := []string{"any"}
		if !s.Args.Any {
			args = "[" + strings.Join(s.Args.Prefix, " ") + "]"
			argv = s.Args.Prefix
		}
		inh := append([]string(nil), s.Inherit...)
		sort.Strings(inh)
		parts := append([]string{"server", name, s.Kind, s.Executable, fmt.Sprint(s.Args.Any), fmt.Sprint(len(argv))}, argv...)
		parts = append(parts, inh...)
		m[key(parts...)] = fmt.Sprintf("server %s = %s %s args %s inherit [%s]", show(name), show(s.Kind), show(s.Executable), show(args), show(strings.Join(inh, ",")))
	}
	usedAccounts := map[string]bool{}
	for name := range usedSecrets {
		s := p.Secrets[name]
		if s.Provider == "command" {
			// Show exactly what would be executed: the human approves a program run.
			inh := append([]string(nil), s.Inherit...)
			sort.Strings(inh)
			parts := append([]string{"secret", name, "command", fmt.Sprint(len(s.Command))}, s.Command...)
			parts = append(parts, inh...)
			parts = append(parts, s.Timeout)
			m[key(parts...)] = fmt.Sprintf("secret %s RUNS: %s (%d args, id %s, inherit [%s], timeout %s)", show(name),
				show(strings.Join(s.Command, " ")), len(s.Command), shortID(s.Command), show(strings.Join(inh, ",")), show(orDefault(s.Timeout)))
			continue
		}
		usedAccounts[s.Account] = true
		m[key("secret", name, s.Provider, s.Account, s.Ref)] = fmt.Sprintf("secret %s = %s account %s (reference changed or new)", show(name), show(s.Provider), show(s.Account))
	}
	for alias := range usedAccounts {
		a := p.Accounts[alias]
		m[key("account", alias, a.Provider, a.Kind, a.ID)] = fmt.Sprintf("account %s = %s %s id %s", show(alias), show(a.Provider), show(a.Kind), show(a.ID))
	}
	for _, r := range p.Roots {
		m[key("root", r)] = "checkout root " + show(r)
	}
	for k, v := range p.RemoteAliases {
		m[key("alias", k, v)] = fmt.Sprintf("remote alias %s -> %s", show(k), show(v))
	}
	return m
}

// serverNarrower reports whether n accepts strictly less than o: same kind,
// no new inherited names, and a more specific executable or argument rule.
func serverNarrower(o, n Server) bool {
	if o.Kind != n.Kind {
		return false
	}
	inh := map[string]bool{}
	for _, v := range o.Inherit {
		inh[v] = true
	}
	for _, v := range n.Inherit {
		if !inh[v] {
			return false
		}
	}
	switch {
	case o.Executable == AnyExecutable && n.Executable != AnyExecutable:
		return true // from any program to one program
	case o.Executable != n.Executable:
		return false
	case o.Args.Any && !n.Args.Any:
		return true // from any arguments to a prefix
	case !o.Args.Any && !n.Args.Any && len(n.Args.Prefix) > len(o.Args.Prefix):
		return hasPrefix(n.Args.Prefix, o.Args.Prefix)
	}
	return false
}

func orDefault(t string) string {
	if t == "" {
		return "default"
	}
	return t
}

func ttlSpan(t TTL) time.Duration {
	if t.Until {
		return 1<<62 - 1
	}
	return t.D
}

// Diff compares an old and a new policy.
func Diff(old, new *Policy) Changes {
	var c Changes
	// A server definition that only became more restrictive is a narrowing,
	// not a widening (e.g. binding an "any program" server to one executable).
	skip := map[string]bool{}
	for name, ns := range new.Servers {
		if os_, ok := old.Servers[name]; ok && serverNarrower(os_, ns) {
			skip[name] = true
			c.Narrowed = append(c.Narrowed, "- server "+show(name)+" is more restricted than before")
		}
	}
	o, n := old.capabilities(skip), new.capabilities(skip)
	for k, text := range n {
		if _, ok := o[k]; !ok {
			c.Widened = append(c.Widened, "+ "+text)
		}
	}
	for k, text := range o {
		if _, ok := n[k]; !ok {
			c.Narrowed = append(c.Narrowed, "- "+text)
		}
	}
	// Exposure window: secrets used in both whose effective TTL changed.
	used := func(p *Policy) map[string]bool {
		u := map[string]bool{}
		for _, gs := range p.Projects {
			for _, g := range gs {
				for _, s := range g.Env {
					u[s] = true
				}
			}
		}
		for _, gs := range p.Folders {
			for _, g := range gs {
				for _, s := range g.Env {
					u[s] = true
				}
			}
		}
		return u
	}
	un := used(new)
	for name := range used(old) {
		if !un[name] {
			continue
		}
		a, b := ttlSpan(old.TTLFor(name)), ttlSpan(new.TTLFor(name))
		switch {
		case b > a:
			c.Widened = append(c.Widened, fmt.Sprintf("+ secret %s stays cached longer (ttl %s -> %s)", show(name), ttlText(old.TTLFor(name)), ttlText(new.TTLFor(name))))
		case b < a:
			c.Narrowed = append(c.Narrowed, fmt.Sprintf("- secret %s cached for less time (ttl %s -> %s)", show(name), ttlText(old.TTLFor(name)), ttlText(new.TTLFor(name))))
		}
	}
	sort.Strings(c.Widened)
	sort.Strings(c.Narrowed)
	return c
}

func ttlText(t TTL) string {
	if t.Until {
		return "until-lock"
	}
	return t.D.String()
}

// ChangedSecrets lists secrets whose provider, account, account identity or
// reference differ (or that no longer exist): their cached values are stale.
func ChangedSecrets(old, new *Policy) []string {
	var out []string
	for name, o := range old.Secrets {
		n, ok := new.Secrets[name]
		if !ok || n.Provider != o.Provider || n.Account != o.Account || n.Ref != o.Ref ||
			strings.Join(n.Command, "\x00") != strings.Join(o.Command, "\x00") ||
			strings.Join(n.Inherit, ",") != strings.Join(o.Inherit, ",") || n.Timeout != o.Timeout ||
			!sameAccount(new.Accounts[n.Account], old.Accounts[o.Account]) {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

func sameAccount(a, b Account) bool {
	return a.Provider == b.Provider && a.Kind == b.Kind && a.ID == b.ID
}

// Summary renders the changes for a human to approve. heading names the
// situation (a reload, a start-up). All text is already escaped.
func (c Changes) Summary(heading string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "\nlockbox: %s\n", heading)
	for _, w := range c.Widened {
		fmt.Fprintf(&b, "  %s\n", w)
	}
	if len(c.Narrowed) > 0 {
		fmt.Fprintf(&b, "  (also narrowing:)\n")
		for _, n := range c.Narrowed {
			fmt.Fprintf(&b, "  %s\n", n)
		}
	}
	return b.String()
}
