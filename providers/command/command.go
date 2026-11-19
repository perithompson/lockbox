// Package command resolves a secret by running a program the policy names and
// reading its stdout (pass, age, sops, vault, cloud CLIs, any recipe). Lockbox
// owns no encrypted format and no crypto.
//
// The program runs as the user, so the policy entry that names it is a grant
// of code execution: reload shows the full command line for approval. It runs
// with a scrubbed environment, working directory /, no stdin, its stderr
// discarded, bounded time and output, and its whole process group is killed on
// timeout. Errors never include its output or arguments.
package command

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"
	"unicode"

	"github.com/perithompson/lockbox/internal/launchenv"
	"github.com/perithompson/lockbox/internal/procgroup"
	"github.com/perithompson/lockbox/providers"
)

const (
	// DefaultTimeout and MaxTimeout bound one run (the Broker's fetch allows 30s).
	DefaultTimeout = 15 * time.Second
	MaxTimeout     = 25 * time.Second
	// MaxOutput bounds stdout.
	MaxOutput = 1 << 20
	maxArgs   = 32
	maxArgLen = 1024
	// MaxCommandText bounds the whole command line (arguments joined by
	// spaces) so the approval prompt can always show it in full.
	MaxCommandText = 512
)

var envNameRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// Spec is one secret's recipe. The Broker passes it to Get encoded in the ref
// argument, so the common Provider interface stays unchanged.
type Spec struct {
	Command []string      `json:"command"`
	Inherit []string      `json:"inherit,omitempty"`
	Timeout time.Duration `json:"timeout,omitempty"`
}

// Validate checks a spec; policy loading uses the same rules.
func (s Spec) Validate() error {
	if len(s.Command) == 0 || len(s.Command) > maxArgs {
		return fmt.Errorf("command must have 1 to %d elements", maxArgs)
	}
	if exe := s.Command[0]; !filepath.IsAbs(exe) || filepath.Clean(exe) != exe {
		return errors.New("command[0] must be a clean absolute path to the program")
	}
	for _, a := range s.Command {
		if len(a) > maxArgLen || strings.ContainsAny(a, "\x00\n\r") {
			return errors.New("command elements must be single-line text under 1024 bytes")
		}
		for _, r := range a {
			if !unicode.IsPrint(r) {
				return errors.New("command elements may contain only printable characters (what you approve must be exactly what runs)")
			}
		}
	}
	if n := len(strings.Join(s.Command, " ")); n > MaxCommandText {
		return fmt.Errorf("the command line is %d bytes; the limit is %d so the approval prompt can show all of it", n, MaxCommandText)
	}
	for _, n := range s.Inherit {
		if !envNameRE.MatchString(n) || strings.HasPrefix(n, "OP_") {
			return fmt.Errorf("inherit name %q is not allowed", n)
		}
	}
	if s.Timeout < 0 || s.Timeout > MaxTimeout {
		return fmt.Errorf("timeout must be between 1s and %s", MaxTimeout)
	}
	return nil
}

// EncodeRef encodes a spec for Provider.Get.
func EncodeRef(s Spec) string {
	b, _ := json.Marshal(s)
	return string(b)
}

// Command runs recipes.
type Command struct {
	// Environ is the environment the baseline and inherit names are taken from
	// (default: this process's).
	Environ []string
}

// limited stops accepting output past MaxOutput.
type limited struct {
	buf  bytes.Buffer
	over bool
}

var errTooLarge = errors.New("output too large")

func (l *limited) Write(p []byte) (int, error) {
	if l.buf.Len()+len(p) > MaxOutput {
		l.over = true
		return 0, errTooLarge
	}
	return l.buf.Write(p)
}

// Get runs the recipe in ref and returns its stdout minus one trailing newline.
func (c *Command) Get(ctx context.Context, _ providers.Account, ref string) ([]byte, error) {
	var spec Spec
	dec := json.NewDecoder(strings.NewReader(ref))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&spec); err != nil {
		return nil, errors.New("command recipe is not valid")
	}
	if err := spec.Validate(); err != nil {
		return nil, err
	}
	timeout := spec.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	environ := c.Environ
	if environ == nil {
		environ = os.Environ()
	}
	cmd := exec.CommandContext(ctx, spec.Command[0], spec.Command[1:]...)
	cmd.Dir = "/"
	cmd.Env = launchenv.Build(environ, nil, spec.Inherit)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return procgroup.KillAll(cmd.Process.Pid) }
	cmd.WaitDelay = 2 * time.Second // a helper that keeps stdout open must not hang us
	out := &limited{}
	cmd.Stdout = out // stdin and stderr stay nil: /dev/null
	err := cmd.Run()
	if out.over { // the writer refused, the child then died of SIGPIPE: report the cause
		return nil, errors.New("command output is too large")
	}
	if err != nil && !errors.Is(err, exec.ErrWaitDelay) {
		if ctx.Err() != nil {
			return nil, errors.New("command timed out")
		}
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return nil, fmt.Errorf("command failed (exit status %d)", ee.ExitCode())
		}
		return nil, errors.New("command could not be run")
	}
	v := bytes.TrimSuffix(bytes.TrimSuffix(out.buf.Bytes(), []byte("\n")), []byte("\r"))
	if len(v) == 0 {
		return nil, errors.New("command printed nothing")
	}
	return append([]byte(nil), v...), nil
}

var _ providers.Provider = (*Command)(nil)
