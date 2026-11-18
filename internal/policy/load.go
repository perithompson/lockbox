package policy

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/perithompson/lockbox/providers/command"
	"github.com/perithompson/lockbox/providers/keychain"
)

var (
	accountIDRE = regexp.MustCompile(`^[A-Za-z0-9]+$`)
	envNameRE   = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	providers   = map[string]bool{"keychain": true, "env": true, "1password": true, "command": true}
	kinds1P     = map[string]bool{"desktop": true, "service-account": true}
)

// Load reads and validates a policy file. Any problem is an error; the
// broker refuses to start on it.
func Load(path string) (*Policy, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Parse(data)
}

// Parse strictly decodes and validates policy JSON.
func Parse(data []byte) (*Policy, error) {
	if err := checkDuplicates(data); err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var p Policy
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("policy: %w", err)
	}
	if dec.More() {
		return nil, errors.New("policy: trailing data after the JSON document")
	}
	if err := p.validate(); err != nil {
		return nil, err
	}
	sum := sha256.Sum256(data)
	p.Hash = hex.EncodeToString(sum[:])[:12]
	p.Raw = append([]byte(nil), data...)
	return &p, nil
}

// checkDuplicates rejects duplicate object keys at any depth (encoding/json
// silently keeps the last). Limitation: keys that differ only by case are
// distinct here, although encoding/json matches struct fields
// case-insensitively.
func checkDuplicates(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	if err := walk(dec, ""); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("policy: trailing data after the JSON document")
	}
	return nil
}

func walk(dec *json.Decoder, path string) error {
	tok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("policy: %w", err)
	}
	d, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch d {
	case '{':
		seen := map[string]bool{}
		for dec.More() {
			kt, err := dec.Token()
			if err != nil {
				return fmt.Errorf("policy: %w", err)
			}
			k := kt.(string)
			if seen[k] {
				return fmt.Errorf("policy: duplicate key %q in %s", k, orRoot(path))
			}
			seen[k] = true
			if err := walk(dec, path+"/"+k); err != nil {
				return err
			}
		}
		_, err = dec.Token() // '}'
	case '[':
		for dec.More() {
			if err := walk(dec, path+"[]"); err != nil {
				return err
			}
		}
		_, err = dec.Token() // ']'
	}
	return err
}

func orRoot(p string) string {
	if p == "" {
		return "the top level"
	}
	return p
}

func sortedKeys[V any](m map[string]V) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}

// Limits that keep every value shown in an approval prompt short enough to
// display in full.
const (
	maxNameLen = 128
	maxPathLen = 512
)

// plain reports whether s is printable text within max bytes: what the
// approval prompt shows is then exactly what the policy contains.
func plain(s string, max int) bool {
	if len(s) > max {
		return false
	}
	for _, r := range s {
		if !unicode.IsPrint(r) {
			return false
		}
	}
	return true
}

func (p *Policy) validate() error {
	var errs []string
	bad := func(f string, a ...any) { errs = append(errs, fmt.Sprintf(f, a...)) }
	// Names, paths and references appear in approval prompts and must be exact.
	checkText := func(where, s string, max int) {
		if !plain(s, max) {
			bad("%s: must be printable text of at most %d bytes (it is shown in approval prompts)", where, max)
		}
	}
	for n, a := range p.Accounts {
		checkText("accounts."+n, n, maxNameLen)
		checkText("accounts."+n+".kind", a.Kind, maxNameLen)
		checkText("accounts."+n+".id", a.ID, maxPathLen)
	}
	for n, sec := range p.Secrets {
		checkText("secrets."+n, n, maxNameLen)
		checkText("secrets."+n+".account", sec.Account, maxNameLen)
		checkText("secrets."+n+".ref", sec.Ref, maxPathLen)
	}
	for n, sv := range p.Servers {
		checkText("servers."+n, n, maxNameLen)
		checkText("servers."+n+".executable", sv.Executable, maxPathLen)
		total := 0
		for _, a := range sv.Args.Prefix {
			checkText("servers."+n+".args", a, maxPathLen)
			total += len(a) + 1
		}
		if total > maxPathLen {
			bad("servers.%s.args: the argument prefix is longer than %d bytes", n, maxPathLen)
		}
	}
	for _, r := range p.Roots {
		checkText("roots", r, maxPathLen)
	}
	for k, v := range p.RemoteAliases {
		checkText("remote_aliases", k, maxNameLen)
		checkText("remote_aliases."+k, v, maxNameLen)
	}
	for k, gs := range p.Projects {
		checkText("projects", k, maxPathLen)
		for _, g := range gs {
			checkText("projects."+k+".server", g.Server, maxNameLen)
		}
	}
	for k, gs := range p.Folders {
		checkText("folders", k, maxPathLen)
		for _, g := range gs {
			checkText("folders."+k+".server", g.Server, maxNameLen)
		}
	}

	for _, name := range sortedKeys(p.Accounts) {
		a := p.Accounts[name]
		if !providers[a.Provider] {
			bad("accounts.%s: unknown provider %q", name, a.Provider)
		}
		if a.Provider == "command" {
			bad("accounts.%s: the command provider has no accounts (its secrets carry their own command)", name)
		}
		if a.Kind == "" || a.ID == "" {
			bad("accounts.%s: kind and id are required", name)
		}
		if a.Provider == "1password" && !kinds1P[a.Kind] {
			bad("accounts.%s: 1password kind must be desktop or service-account", name)
		}
		if a.Provider == "keychain" {
			switch {
			case a.Kind == "login" && a.ID != "login":
				bad(`accounts.%s: a keychain "login" account must have id "login"`, name)
			case a.Kind == "file" && !keychain.ValidPath(a.ID):
				bad("accounts.%s: a keychain file account needs a clean absolute path as id (no quotes or backslashes)", name)
			case a.Kind != "login" && a.Kind != "file":
				bad(`accounts.%s: keychain kind must be "login" or "file"`, name)
			}
		}
		if a.Provider == "1password" && !accountIDRE.MatchString(a.ID) {
			bad("accounts.%s: 1password id must be the account ID (letters and digits only)", name)
		}
	}
	for _, name := range sortedKeys(p.Secrets) {
		s := p.Secrets[name]
		if !providers[s.Provider] {
			bad("secrets.%s: unknown provider %q", name, s.Provider)
			continue
		}
		if s.Provider == "command" {
			if s.Account != "" || s.Ref != "" {
				bad("secrets.%s: a command secret names no account and no ref; use command", name)
			}
			d := time.Duration(0)
			if s.Timeout != "" {
				var err error
				if d, err = time.ParseDuration(s.Timeout); err != nil || d <= 0 {
					bad("secrets.%s: invalid timeout %q", name, s.Timeout)
				}
			}
			if err := (command.Spec{Command: s.Command, Inherit: s.Inherit, Timeout: d}).Validate(); err != nil {
				bad("secrets.%s: %v", name, err)
			}
			continue
		}
		if len(s.Command) > 0 || len(s.Inherit) > 0 || s.Timeout != "" {
			bad("secrets.%s: command, inherit and timeout are only for the command provider", name)
		}
		acc, ok := p.Accounts[s.Account]
		switch {
		case !ok:
			bad("secrets.%s: unknown account %q (every secret must name an account)", name, s.Account)
		case acc.Provider != s.Provider:
			bad("secrets.%s: provider %q does not match account %q (%q)", name, s.Provider, s.Account, acc.Provider)
		}
		if s.Ref == "" {
			bad("secrets.%s: ref is required", name)
		}
		if s.Provider == "keychain" && !keychain.ValidRef(s.Ref) {
			bad("secrets.%s: a keychain ref must be an item name of letters, digits, '.', '_' or '-' (max 128)", name)
		}
		if s.Provider == "1password" && !strings.HasPrefix(s.Ref, "op://") {
			bad("secrets.%s: a 1password ref must start with op://", name)
		}
	}
	execs := map[string]string{}
	for _, name := range sortedKeys(p.Servers) {
		s := p.Servers[name]
		if s.Kind != "mcp-stdio" && s.Kind != "command" {
			bad("servers.%s: kind must be mcp-stdio or command", name)
		}
		if s.Executable == AnyExecutable {
			if s.Kind != "command" {
				bad(`servers.%s: "executable": "any" is only allowed for kind command`, name)
			}
			if s.Args.Set && !s.Args.Any {
				bad(`servers.%s: "executable": "any" requires "args": "any" (a prefix means nothing without a program)`, name)
			}
		} else if !filepath.IsAbs(s.Executable) || filepath.Clean(s.Executable) != s.Executable {
			bad(`servers.%s: executable must be a clean absolute (resolved) path, or "any" for a command server`, name)
		}
		if !s.Args.Set {
			bad(`servers.%s: args is required (use a non-empty list, or "any" explicitly)`, name)
		}
		if s.Args.Set && !s.Args.Any && len(s.Args.Prefix) == 0 {
			// an empty prefix would silently accept any arguments
			bad(`servers.%s: args [] would allow any arguments; write "args": "any" if that is intended`, name)
		}
		for _, v := range s.Inherit {
			if !envNameRE.MatchString(v) {
				bad("servers.%s: invalid inherit name %q", name, v)
			}
			if strings.HasPrefix(v, "OP_") {
				bad("servers.%s: inherit may not include OP_* (always scrubbed)", name)
			}
		}
		key := s.Executable + "\x00" + fmt.Sprint(s.Args.Any, s.Args.Prefix)
		if other, dup := execs[key]; dup {
			bad("servers.%s: same executable and args as %s", name, other)
		}
		execs[key] = name
	}
	for _, r := range p.Roots {
		if !filepath.IsAbs(r) {
			bad("roots: %q is not absolute", r)
		}
	}
	for k, v := range p.RemoteAliases {
		if k != strings.ToLower(k) || k == "" || v == "" {
			bad("remote_aliases: %q must be a non-empty lowercase host alias mapped to a host", k)
		}
	}
	for _, proj := range sortedKeys(p.Projects) {
		if !validProjectKey(proj) {
			bad("projects: key %q must be normalized host/org/repo (lowercase, no .git)", proj)
		}
		p.validateGrants("projects."+proj, p.Projects[proj], bad)
	}
	for _, dir := range sortedKeys(p.Folders) {
		if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir || dir == "/" {
			bad("folders: key %q must be a clean absolute directory path (not /)", dir)
		}
		p.validateGrants("folders."+dir, p.Folders[dir], bad)
	}
	if len(errs) > 0 {
		return fmt.Errorf("policy invalid:\n  - %s", strings.Join(errs, "\n  - "))
	}
	return nil
}

func (p *Policy) validateGrants(where string, grants []Grant, bad func(string, ...any)) {
	seen := map[string]bool{}
	for _, g := range grants {
		if _, ok := p.Servers[g.Server]; !ok {
			bad("%s: unknown server %q", where, g.Server)
		}
		if seen[g.Server] {
			bad("%s: server %q granted twice", where, g.Server)
		}
		seen[g.Server] = true
		for v, sec := range g.Env {
			if !envNameRE.MatchString(v) {
				bad("%s.%s: invalid env var name %q", where, g.Server, v)
			}
			if _, ok := p.Secrets[sec]; !ok {
				bad("%s.%s: env %s names unknown secret %q", where, g.Server, v, sec)
			}
		}
	}
}

func validProjectKey(k string) bool {
	if k != strings.ToLower(k) || strings.ContainsAny(k, " :\\") || strings.HasSuffix(k, ".git") ||
		strings.HasPrefix(k, "/") || strings.HasSuffix(k, "/") || strings.Contains(k, "//") {
		return false
	}
	return strings.Count(k, "/") >= 2
}
