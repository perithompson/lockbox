package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// lb runs the built binary with a private HOME and extra environment.
func lb(t *testing.T, e unlockEnv, home string, env []string, args ...string) (int, string, string) {
	t.Helper()
	cmd := exec.Command(e.bin, args...)
	cmd.Env = append([]string{"PATH=/usr/bin:/bin", "HOME=" + home}, env...)
	var so, se bytes.Buffer
	cmd.Stdout, cmd.Stderr = &so, &se
	err := cmd.Run()
	code := 0
	if ee, ok := err.(*exec.ExitError); ok {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	return code, so.String(), se.String()
}

func TestRunPassesTheCommandsOwnFlagsThrough(t *testing.T) {
	e := build(t)
	home := t.TempDir()
	sock := filepath.Join(e.dir, "none.sock")
	// With no broker the answer is "locked" (71). If "-c" had been parsed as a
	// lockbox flag the exit code would be a usage error (64) instead.
	for _, args := range [][]string{
		{"run", "--socket", sock, "sh", "-c", "true"},
		{"run", "--socket", sock, "--", "sh", "-c", "true"},
		{"run", "--socket", sock, "--kind", "command", "--", "sh", "-c", "true"},
	} {
		code, _, errOut := lb(t, e, home, nil, args...)
		if code != 71 || !strings.Contains(errOut, `"code":"locked"`) {
			t.Errorf("%v: code=%d %q", args, code, errOut)
		}
	}
}

func TestUsageErrorsExit64(t *testing.T) {
	e := build(t)
	home := t.TempDir()
	for _, args := range [][]string{
		{"run"},
		{"run", "--kind", "bogus", "true"},
		{"explain", "--nope"},
		{"explain", "extra"},
		{"policy", "from-link"},
		{"log", "--since", "yesterday-ish"},
		{"env", "set"},
	} {
		if code, _, errOut := lb(t, e, home, nil, args...); code != 64 || !strings.Contains(errOut, "lockbox:") {
			t.Errorf("%v: code=%d %q", args, code, errOut)
		}
	}
}

func TestHelpAndVersion(t *testing.T) {
	e := build(t)
	home := t.TempDir()
	code, out, _ := lb(t, e, home, nil, "--help")
	if code != 0 {
		t.Fatalf("code=%d", code)
	}
	for _, c := range []string{"unlock", "lock", "reload", "run", "explain", "log", "env", "policy", "completion"} {
		if !strings.Contains(out, c) {
			t.Errorf("--help should list %q:\n%s", c, out)
		}
	}
	if code, out, _ := lb(t, e, home, nil, "--version"); code != 0 || !strings.Contains(out, "lockbox version") {
		t.Errorf("--version: %d %q", code, out)
	}
	if code, out, _ := lb(t, e, home, nil, "completion", "zsh"); code != 0 || !strings.Contains(out, "compdef") {
		t.Errorf("completion zsh: %d", code)
	}
}

const tinyPolicy = `{"servers": {"s": {"kind": "command", "executable": "/bin/echo", "args": "any"}}}`

// Precedence: flag, then LOCKBOX_* environment variable, then config file, then default.
func TestSettingsPrecedence(t *testing.T) {
	e := build(t)
	home := t.TempDir()
	write := func(p string) string {
		os.MkdirAll(filepath.Dir(p), 0o755)
		os.WriteFile(p, []byte(tinyPolicy), 0o600)
		return p
	}
	def := write(filepath.Join(home, ".config", "lockbox", "policy.json"))
	viaEnv := write(filepath.Join(home, "env.json"))
	viaFile := write(filepath.Join(home, "fromconfig.json"))
	viaFlag := write(filepath.Join(home, "flag.json"))
	cfgPath := filepath.Join(home, ".config", "lockbox", "config.json")

	check := func(env []string, args ...string) string {
		code, out, errOut := lb(t, e, home, env, append([]string{"policy", "check"}, args...)...)
		if code != 0 {
			t.Fatalf("code=%d %q", code, errOut)
		}
		return strings.TrimSpace(strings.TrimPrefix(out, "policy ok:"))
	}
	if got := check(nil); got != def {
		t.Errorf("default: %q", got)
	}
	os.WriteFile(cfgPath, []byte(`{"policy": "`+viaFile+`"}`), 0o600)
	if got := check(nil); got != viaFile {
		t.Errorf("config file beats the default: %q", got)
	}
	if got := check([]string{"LOCKBOX_POLICY=" + viaEnv}); got != viaEnv {
		t.Errorf("environment beats the config file: %q", got)
	}
	if got := check([]string{"LOCKBOX_POLICY=" + viaEnv}, "--policy", viaFlag); got != viaFlag {
		t.Errorf("flag beats the environment: %q", got)
	}
	// an explicit --config FILE (yaml works too) replaces the default search
	yml := filepath.Join(home, "alt.yaml")
	os.WriteFile(yml, []byte("policy: "+viaEnv+"\n"), 0o600)
	os.Remove(cfgPath)
	if code, out, _ := lb(t, e, home, nil, "--config", yml, "policy", "check"); code != 0 || !strings.Contains(out, viaEnv) {
		t.Errorf("--config yaml: %d %q", code, out)
	}
}

func TestSettingsFileIsStrict(t *testing.T) {
	e := build(t)
	home := t.TempDir()
	cfgDir := filepath.Join(home, ".config", "lockbox")
	os.MkdirAll(cfgDir, 0o755)
	os.WriteFile(filepath.Join(cfgDir, "policy.json"), []byte(tinyPolicy), 0o600)
	for name, body := range map[string]string{
		"unknown setting": `{"polcy": "/x"}`,
		"a stray key":     `{"policy": "/x", "extra": 1}`,
		"not json":        `{nope`,
	} {
		os.WriteFile(filepath.Join(cfgDir, "config.json"), []byte(body), 0o600)
		if code, _, errOut := lb(t, e, home, nil, "policy", "check"); code == 0 || !strings.Contains(errOut, "settings file") {
			t.Errorf("%s: code=%d %q", name, code, errOut)
		}
	}
}
