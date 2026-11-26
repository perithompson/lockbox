package ui

import (
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
)

// requiredFileRules keeps agents (Claude Code or anything else honoring its
// permissions) out of the policy file and lockbox's own state. Without them
// an agent running as the user can read or edit policy.json directly; the
// approved-policy gate (ADR: "Approved-policy record") still applies on the
// next unlock or reload, but the file itself is not protected.
var requiredFileRules = []string{
	"Read(~/.config/lockbox/**)", "Edit(~/.config/lockbox/**)",
	"Read(~/.lockbox/**)", "Edit(~/.lockbox/**)",
}

// convenienceRules stop an agent from triggering a reload prompt or talking
// to 1Password through Claude Code directly. The skill describes these as a
// convenience, not a guard (a bare command or a shell wrapper evades them).
var convenienceRules = []string{
	"Bash(lockbox reload)", "Bash(lockbox reload *)", "Bash(op *)",
}

type claudeSettings struct {
	Permissions struct {
		Deny []string `json:"deny"`
	} `json:"permissions"`
	Sandbox struct {
		Filesystem struct {
			DenyRead  []string `json:"denyRead"`
			DenyWrite []string `json:"denyWrite"`
		} `json:"filesystem"`
	} `json:"sandbox"`
}

type guardFile struct {
	Path   string `json:"path"`
	Exists bool   `json:"exists"`
	Error  string `json:"error,omitempty"`
}

// guardStatus is what the UI shows as a healthcheck: can an agent that
// honors Claude Code's permissions read or edit the policy and lockbox's
// state, based only on the deny rules the lockbox-policy skill suggests
// (skills/lockbox-policy/SKILL.md, "Guard the lockbox files").
type guardStatus struct {
	CheckedFiles       []guardFile `json:"checked_files"`
	Protected          bool        `json:"protected"`
	PresentRules       []string    `json:"present_rules"`
	MissingRules       []string    `json:"missing_rules"`
	MissingConvenience []string    `json:"missing_convenience_rules"`
	SandboxSeen        bool        `json:"sandbox_seen"`
	Snippet            string      `json:"snippet,omitempty"`
	Note               string      `json:"note"`
	Limitations        []string    `json:"limitations"`
}

func checkClaudeGuard() guardStatus {
	home, err := os.UserHomeDir()
	if err != nil {
		return guardStatus{Note: "could not resolve the home directory: " + err.Error()}
	}
	return checkClaudeGuardAt([]string{
		filepath.Join(home, ".claude", "settings.json"),
		filepath.Join(home, ".claude", "settings.local.json"),
	})
}

// checkClaudeGuardAt is checkClaudeGuard with the settings paths passed in,
// so tests don't depend on (or mutate) the real user's home directory.
func checkClaudeGuardAt(paths []string) guardStatus {
	deny := map[string]bool{}
	sandboxSeen := false
	var files []guardFile
	for _, p := range paths {
		gf := guardFile{Path: p}
		data, err := os.ReadFile(p)
		switch {
		case errors.Is(err, os.ErrNotExist):
			// not present: neither helps nor hurts
		case err != nil:
			gf.Error = err.Error()
		default:
			gf.Exists = true
			var cs claudeSettings
			if err := json.Unmarshal(data, &cs); err != nil {
				gf.Error = "not valid JSON: " + err.Error()
			} else {
				for _, d := range cs.Permissions.Deny {
					deny[d] = true
				}
				if len(cs.Sandbox.Filesystem.DenyRead) > 0 || len(cs.Sandbox.Filesystem.DenyWrite) > 0 {
					sandboxSeen = true
				}
			}
		}
		files = append(files, gf)
	}

	var present, missing, missingConv []string
	for _, r := range requiredFileRules {
		if deny[r] {
			present = append(present, r)
		} else {
			missing = append(missing, r)
		}
	}
	for _, r := range convenienceRules {
		if !deny[r] {
			missingConv = append(missingConv, r)
		}
	}

	st := guardStatus{
		CheckedFiles: files, Protected: len(missing) == 0,
		PresentRules: present, MissingRules: missing, MissingConvenience: missingConv,
		SandboxSeen: sandboxSeen,
		Limitations: []string{
			"Only the user-level settings were read (~/.claude/settings.json, ~/.claude/settings.local.json); a project's own .claude/settings.json or settings.local.json, or an enterprise managed policy, can also grant or deny this and are not checked here.",
			"This looks for the exact rule text the lockbox-policy skill suggests; a differently written equivalent rule (no ~/ prefix, a different glob) is not recognized.",
			"A deny rule is enforced by Claude Code, not the operating system; a script that opens the files itself gets past it regardless.",
		},
	}
	switch {
	case len(missing) > 0:
		st.Note = "Agents that honor Claude Code's permissions (including Claude Code itself) can currently read and edit your policy file and lockbox's state (the approved-policy record, the audit log). Add the missing deny rules below."
		st.Snippet = buildGuardSnippet(append(append([]string{}, missing...), missingConv...))
	case len(missingConv) > 0:
		st.Note = "The core file guard is in place. The optional convenience rules (stopping an agent from running `lockbox reload` or `op` directly) are not."
		st.Snippet = buildGuardSnippet(missingConv)
	default:
		st.Note = "Claude Code's own deny rules block agent reads and edits of the policy file and lockbox's state, in every settings file checked here."
	}
	return st
}

func buildGuardSnippet(rules []string) string {
	b, _ := json.MarshalIndent(map[string]any{
		"permissions": map[string]any{"deny": rules},
	}, "", "  ")
	return string(b)
}

func (s *Server) handleGuard(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	writeJSON(w, http.StatusOK, checkClaudeGuard())
}
