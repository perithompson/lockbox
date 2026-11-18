// Package policy loads, validates and evaluates the lockbox policy file.
package policy

import (
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/perithompson/lockbox/internal/provider/command"
)

// AnyExecutable is the explicit opt-in value for Server.Executable meaning
// "not bound to a particular program" (command kind only; see ADR 0007).
const AnyExecutable = "any"

// DefaultTTL applies when neither the secret nor defaults set one.
const DefaultTTL = 8 * time.Hour

// TTL is a duration or "until-lock".
type TTL struct {
	Until bool // true for "until-lock": never expires on a timer
	D     time.Duration
}

func (t *TTL) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return errors.New(`ttl must be a string like "8h" or "until-lock"`)
	}
	if s == "until-lock" {
		*t = TTL{Until: true}
		return nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || d <= 0 {
		return fmt.Errorf("invalid ttl %q (want a positive duration like \"8h\" or \"until-lock\")", s)
	}
	*t = TTL{D: d}
	return nil
}

// Args is a server's argument rule: an explicit prefix list, or explicit "any".
type Args struct {
	Set    bool
	Any    bool
	Prefix []string
}

func (a *Args) UnmarshalJSON(b []byte) error {
	a.Set = true
	var s string
	if err := json.Unmarshal(b, &s); err == nil {
		if s != "any" {
			return fmt.Errorf(`args string must be "any", got %q`, s)
		}
		a.Any = true
		return nil
	}
	var l []string
	if err := json.Unmarshal(b, &l); err != nil || l == nil {
		return errors.New(`args must be a list of strings or "any"`)
	}
	a.Prefix = l
	return nil
}

type Defaults struct {
	TTL  *TTL   `json:"ttl,omitempty"`
	Note string `json:"note,omitempty"`
}

type Account struct {
	Provider string `json:"provider"`
	Kind     string `json:"kind"`
	ID       string `json:"id"`
	Note     string `json:"note,omitempty"`
}

type Secret struct {
	Provider string `json:"provider"`
	Account  string `json:"account,omitempty"`
	Ref      string `json:"ref,omitempty"`
	TTL      *TTL   `json:"ttl,omitempty"`
	Note     string `json:"note,omitempty"`

	// Provider "command" only: the program and arguments to run, the
	// non-secret environment names it may see, and how long it may take.
	Command []string `json:"command,omitempty"`
	Inherit []string `json:"inherit,omitempty"`
	Timeout string   `json:"timeout,omitempty"`
}

// ProviderRef is what the Broker hands the provider as the reference: the
// secret's ref, or for the command provider its encoded recipe.
func (s Secret) ProviderRef() string {
	if s.Provider != "command" {
		return s.Ref
	}
	d, _ := time.ParseDuration(s.Timeout) // validated at load
	return command.EncodeRef(command.Spec{Command: s.Command, Inherit: s.Inherit, Timeout: d})
}

type Server struct {
	Kind       string   `json:"kind"`
	Executable string   `json:"executable"`
	Args       Args     `json:"args"`
	Inherit    []string `json:"inherit,omitempty"`
	Note       string   `json:"note,omitempty"`
}

type Grant struct {
	Server string            `json:"server"`
	Env    map[string]string `json:"env"` // env var name -> secret name
	Note   string            `json:"note,omitempty"`
}

type Policy struct {
	Defaults      Defaults           `json:"defaults"`
	Accounts      map[string]Account `json:"accounts"`
	Secrets       map[string]Secret  `json:"secrets"`
	Servers       map[string]Server  `json:"servers"`
	Roots         []string           `json:"roots"`
	RemoteAliases map[string]string  `json:"remote_aliases"`
	Projects      map[string][]Grant `json:"projects"`
	// Folders grants by exact working directory, for plain (non-git) folders.
	// Weaker than projects: see ADR 0006.
	Folders map[string][]Grant `json:"folders"`

	// Hash is the first 12 hex chars of the SHA-256 of the file bytes (for logs).
	Hash string `json:"-"`
	// Raw is the exact file content this policy was parsed from.
	Raw []byte `json:"-"`
}

// TTLFor returns the effective TTL of a secret.
func (p *Policy) TTLFor(secret string) TTL {
	if s, ok := p.Secrets[secret]; ok && s.TTL != nil {
		return *s.TTL
	}
	if p.Defaults.TTL != nil {
		return *p.Defaults.TTL
	}
	return TTL{D: DefaultTTL}
}
