package ui

import (
	"os"
	"path/filepath"
	"testing"
)

func TestGuardUnprotectedWhenNoDenyRules(t *testing.T) {
	dir := t.TempDir()
	settings := filepath.Join(dir, "settings.json")
	if err := os.WriteFile(settings, []byte(`{"permissions": {"allow": []}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	st := checkClaudeGuardAt([]string{settings, filepath.Join(dir, "settings.local.json")})
	if st.Protected {
		t.Fatal("expected unprotected with no deny rules")
	}
	if len(st.MissingRules) != len(requiredFileRules) {
		t.Errorf("missing = %v, want all %d required rules", st.MissingRules, len(requiredFileRules))
	}
	if st.Snippet == "" {
		t.Error("expected a snippet to add the missing rules")
	}
}

func TestGuardProtectedWhenAllFileRulesPresent(t *testing.T) {
	dir := t.TempDir()
	settings := filepath.Join(dir, "settings.json")
	content := `{"permissions": {"deny": [
		"Read(~/.config/lockbox/**)", "Edit(~/.config/lockbox/**)",
		"Read(~/.lockbox/**)", "Edit(~/.lockbox/**)"
	]}}`
	if err := os.WriteFile(settings, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	st := checkClaudeGuardAt([]string{settings})
	if !st.Protected {
		t.Fatalf("expected protected, missing = %v", st.MissingRules)
	}
	if len(st.MissingConvenience) != len(convenienceRules) {
		t.Errorf("expected all convenience rules still missing, got %v", st.MissingConvenience)
	}
}

func TestGuardRulesAcrossMultipleFiles(t *testing.T) {
	dir := t.TempDir()
	a := filepath.Join(dir, "a.json")
	b := filepath.Join(dir, "b.json")
	os.WriteFile(a, []byte(`{"permissions": {"deny": ["Read(~/.config/lockbox/**)", "Edit(~/.config/lockbox/**)"]}}`), 0o600)
	os.WriteFile(b, []byte(`{"permissions": {"deny": ["Read(~/.lockbox/**)", "Edit(~/.lockbox/**)"]}}`), 0o600)
	st := checkClaudeGuardAt([]string{a, b})
	if !st.Protected {
		t.Fatalf("rules split across two files should still combine: missing = %v", st.MissingRules)
	}
}

func TestGuardMissingFileIsNotAnError(t *testing.T) {
	dir := t.TempDir()
	st := checkClaudeGuardAt([]string{filepath.Join(dir, "nope.json")})
	if st.CheckedFiles[0].Exists {
		t.Error("expected exists=false for a missing file")
	}
	if st.CheckedFiles[0].Error != "" {
		t.Errorf("a missing file should not be reported as an error, got %q", st.CheckedFiles[0].Error)
	}
	if st.Protected {
		t.Error("no settings at all means unprotected")
	}
}

func TestGuardHandlerRequiresToken(t *testing.T) {
	dir := t.TempDir()
	s := newTestServer(t, filepath.Join(dir, "policy.json"))
	if rr := get(t, s.Handler(), "/api/guard", ""); rr.Code != 403 {
		t.Fatalf("got %d, want 403", rr.Code)
	}
	if rr := get(t, s.Handler(), "/api/guard", s.Token); rr.Code != 200 {
		t.Fatalf("got %d, want 200", rr.Code)
	}
}
