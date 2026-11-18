package command

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/perithompson/lockbox/providers"
)

func script(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "recipe.sh")
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func get(t *testing.T, c *Command, s Spec) ([]byte, error) {
	t.Helper()
	return c.Get(context.Background(), providers.Account{}, EncodeRef(s))
}

func TestReadsStdoutAndTrimsOneNewline(t *testing.T) {
	c := &Command{Environ: []string{"PATH=/usr/bin:/bin", "HOME=/h"}}
	v, err := get(t, c, Spec{Command: []string{script(t, `printf 'tok-123\n'`)}})
	if err != nil || string(v) != "tok-123" {
		t.Fatalf("%q %v", v, err)
	}
	v, _ = get(t, c, Spec{Command: []string{script(t, `printf 'a\n\n'`)}})
	if string(v) != "a\n" {
		t.Errorf("only one trailing newline is trimmed: %q", v)
	}
	// arguments reach the program
	v, _ = get(t, c, Spec{Command: []string{script(t, `printf '%s-%s' "$1" "$2"`), "x", "y z"}})
	if string(v) != "x-y z" {
		t.Errorf("args: %q", v)
	}
}

func TestEnvironmentIsScrubbedAndInheritIsExplicit(t *testing.T) {
	environ := []string{"PATH=/usr/bin:/bin", "HOME=/h", "OP_ACCOUNT=leak", "OP_SERVICE_ACCOUNT_TOKEN=leak",
		"AWS_SECRET_ACCESS_KEY=leak", "PASSWORD_STORE_DIR=/store"}
	body := `env | sort | tr '\n' ' '`
	c := &Command{Environ: environ}
	v, err := get(t, c, Spec{Command: []string{script(t, body)}})
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"OP_", "AWS_SECRET", "PASSWORD_STORE_DIR", "leak"} {
		if strings.Contains(string(v), bad) {
			t.Errorf("ambient %s reached the command: %s", bad, v)
		}
	}
	if !strings.Contains(string(v), "HOME=/h") {
		t.Errorf("baseline should be kept: %s", v)
	}
	v, _ = get(t, c, Spec{Command: []string{script(t, body)}, Inherit: []string{"PASSWORD_STORE_DIR"}})
	if !strings.Contains(string(v), "PASSWORD_STORE_DIR=/store") {
		t.Errorf("an inherited name should arrive: %s", v)
	}
}

func TestWorkingDirStdinAndStderr(t *testing.T) {
	c := &Command{Environ: []string{"PATH=/usr/bin:/bin"}}
	v, _ := get(t, c, Spec{Command: []string{script(t, `pwd`)}})
	if string(v) != "/" {
		t.Errorf("cwd should be /: %q", v)
	}
	// stdin is /dev/null: cat returns at once instead of waiting
	start := time.Now()
	_, err := get(t, c, Spec{Command: []string{script(t, `cat; echo done`)}})
	if err != nil || time.Since(start) > 5*time.Second {
		t.Errorf("stdin must be closed: %v after %v", err, time.Since(start))
	}
}

func TestErrorsLeakNothing(t *testing.T) {
	c := &Command{Environ: []string{"PATH=/usr/bin:/bin"}}
	_, err := get(t, c, Spec{Command: []string{script(t, `echo "SECRETSTDOUT"; echo "SECRETSTDERR op://v/i/f" >&2; exit 3`)}})
	if err == nil || strings.Contains(err.Error(), "SECRET") || strings.Contains(err.Error(), "op://") || !strings.Contains(err.Error(), "exit status 3") {
		t.Errorf("error must name only the exit status: %v", err)
	}
	_, err = get(t, c, Spec{Command: []string{script(t, `exit 0`)}})
	if err == nil {
		t.Error("an empty result must be an error")
	}
	_, err = get(t, c, Spec{Command: []string{"/nonexistent/program"}})
	if err == nil || strings.Contains(err.Error(), "nonexistent") {
		t.Errorf("a missing program must not echo its path: %v", err)
	}
}

func TestTimeoutKillsTheWholeGroup(t *testing.T) {
	c := &Command{Environ: []string{"PATH=/usr/bin:/bin"}}
	marker := filepath.Join(t.TempDir(), "survived")
	body := `(sleep 3; touch "` + marker + `") & sleep 30`
	start := time.Now()
	_, err := get(t, c, Spec{Command: []string{script(t, body)}, Timeout: 500 * time.Millisecond})
	if err == nil || !strings.Contains(err.Error(), "timed out") || time.Since(start) > 8*time.Second {
		t.Fatalf("%v after %v", err, time.Since(start))
	}
	time.Sleep(3500 * time.Millisecond)
	if _, err := os.Stat(marker); err == nil {
		t.Error("a background child outlived the timeout (process group not killed)")
	}
}

func TestOutputCapAndLingeringHelper(t *testing.T) {
	c := &Command{Environ: []string{"PATH=/usr/bin:/bin"}}
	if _, err := get(t, c, Spec{Command: []string{script(t, `yes x | head -c 3000000`)}}); err == nil || !strings.Contains(err.Error(), "too large") {
		t.Errorf("output cap: %v", err)
	}
	// a helper (like a gpg agent) that keeps stdout open must not hang or fail a good run
	start := time.Now()
	v, err := get(t, c, Spec{Command: []string{script(t, `sleep 20 & printf 'good-value'`)}})
	if err != nil || string(v) != "good-value" || time.Since(start) > 8*time.Second {
		t.Errorf("%q %v after %v", v, err, time.Since(start))
	}
}

func TestSpecValidationAndStrictDecode(t *testing.T) {
	bad := []Spec{
		{},
		{Command: []string{"relative/prog"}},
		{Command: []string{"/a/../b"}},
		{Command: []string{"/bin/true", "bad\narg"}},
		{Command: []string{"/bin/true", "a\x00b"}},
		{Command: []string{"/bin/true"}, Inherit: []string{"OP_X"}},
		{Command: []string{"/bin/true"}, Inherit: []string{"1BAD"}},
		{Command: []string{"/bin/true"}, Timeout: time.Hour},
		{Command: append([]string{"/bin/true"}, make([]string, 40)...)},
		{Command: []string{"/bin/true", "a\x1b[2Kb"}},              // control character
		{Command: []string{"/bin/true", "a\u202eb"}},               // bidirectional override
		{Command: []string{"/bin/true", strings.Repeat("x", 600)}}, // longer than the displayable line
	}
	for i, s := range bad {
		if err := s.Validate(); err == nil {
			t.Errorf("spec %d should be invalid: %+v", i, s)
		}
	}
	c := &Command{}
	for _, ref := range []string{`not json`, `{"command":["/bin/true"],"extra":1}`, `{"command":["/bin/echo"]} {}`} {
		if _, err := c.Get(context.Background(), providers.Account{}, ref); err == nil {
			t.Errorf("ref %q must be refused", ref)
		}
	}
}
