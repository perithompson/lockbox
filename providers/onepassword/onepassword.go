// Package onepassword resolves op:// references through the `op` CLI
// (read-only). Every call names its account explicitly with --account and
// runs with a scrubbed environment (no OP_*), so ambient OP_ACCOUNT or
// OP_SERVICE_ACCOUNT_TOKEN can never choose the account or credentials.
package onepassword

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"

	"github.com/perithompson/lockbox/internal/launchenv"
	"github.com/perithompson/lockbox/providers"
)

var accountIDRE = regexp.MustCompile(`^[A-Za-z0-9]+$`)

// OnePassword drives the op CLI at Bin (an absolute path). If Verify is set,
// Bin is checked with it before every run and the path it returns is what
// runs; the Broker sets it to VerifyBin.
type OnePassword struct {
	Bin    string
	Verify func(bin string) (string, error)
}

func (o *OnePassword) bin() (string, error) {
	if o.Verify == nil {
		return o.Bin, nil
	}
	return o.Verify(o.Bin)
}

func (o *OnePassword) env() []string {
	return launchenv.Build(os.Environ(), nil, nil)
}

func checkAccount(a providers.Account) error {
	if a.Kind != "desktop" {
		// service-account kind is planned (needs a token source) but not built
		return fmt.Errorf("1password account kind %q is not supported yet", a.Kind)
	}
	if !accountIDRE.MatchString(a.ID) {
		return errors.New("1password account id is not valid")
	}
	return nil
}

// Get reads one secret reference. Errors never include op's stderr, which
// can contain vault/item names or references.
func (o *OnePassword) Get(ctx context.Context, acct providers.Account, ref string) ([]byte, error) {
	if err := checkAccount(acct); err != nil {
		return nil, err
	}
	if !strings.HasPrefix(ref, "op://") {
		return nil, errors.New("1password reference must start with op://")
	}
	bin, err := o.bin()
	if err != nil {
		return nil, err
	}
	cmd := exec.CommandContext(ctx, bin, "read", "--no-newline", "--account", acct.ID, ref)
	cmd.Env = o.env()
	cmd.WaitDelay = 2 * time.Second // a killed op must not hang us via inherited pipes
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return nil, errors.New("1password request timed out (was an approval prompt left open?)")
		}
		return nil, fmt.Errorf("op read failed (%v)", exitText(err))
	}
	if out.Len() == 0 {
		return nil, errors.New("1password returned an empty value")
	}
	return out.Bytes(), nil
}

// Authorize makes the desktop app approve this account (used by unlock so the
// first prompt happens at the user's terminal). It runs `op vault list`, which
// needs access and so triggers approval; `op whoami` does not (it only reports
// existing sign-in state and fails with "not signed in"). Output is discarded.
func (o *OnePassword) Authorize(ctx context.Context, acct providers.Account) error {
	if err := checkAccount(acct); err != nil {
		return err
	}
	bin, err := o.bin()
	if err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, bin, "vault", "list", "--account", acct.ID, "--format", "json")
	cmd.Env = o.env()
	cmd.WaitDelay = 2 * time.Second
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("op vault list failed (%v)", exitText(err))
	}
	return nil
}

func exitText(err error) string {
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return fmt.Sprintf("exit status %d", ee.ExitCode())
	}
	return "could not run op"
}
