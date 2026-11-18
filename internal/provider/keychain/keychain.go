// Package keychain stores and reads secrets in the macOS keychain by driving
// /usr/bin/security (no cgo). Values never appear in a command line: writes go
// to `security -i` on stdin (hex encoded), reads come back on stdout.
//
// Limit: an item created this way is readable by any process of the user that
// runs `security find-generic-password -w` (the tool is the item's trusted
// application). A stronger access control list needs the Security framework
// and a signed binary; see ADR 0008.
package keychain

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/perithompson/lockbox/internal/launchenv"
	"github.com/perithompson/lockbox/internal/provider"
)

// Service is the keychain service name every lockbox item is stored under.
const Service = "lockbox"

// DefaultBin is the system tool; an absolute path so PATH cannot redirect it.
const DefaultBin = "/usr/bin/security"

var refRE = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)

// ValidRef reports whether ref is a usable item name.
func ValidRef(ref string) bool { return refRE.MatchString(ref) }

// ValidPath reports whether p is a keychain file path that can be passed to
// `security -i` safely: absolute, clean, no control characters, quotes or
// backslashes.
func ValidPath(p string) bool {
	if !filepath.IsAbs(p) || filepath.Clean(p) != p || len(p) > 1024 {
		return false
	}
	for _, r := range p {
		if r < 0x20 || r == 0x7f || r == '"' || r == '\\' {
			return false
		}
	}
	return true
}

// Keychain drives the security tool at Bin.
type Keychain struct {
	Bin string
}

func (k *Keychain) bin() string {
	if k.Bin == "" {
		return DefaultBin
	}
	return k.Bin
}

func (k *Keychain) env() []string { return launchenv.Build(os.Environ(), nil, nil) }

// target returns the keychain file argument for an account ("" = default).
func target(a provider.Account) (string, error) {
	switch a.Kind {
	case "login":
		return "", nil
	case "file":
		if !ValidPath(a.ID) {
			return "", errors.New("keychain account id is not a valid keychain file path")
		}
		return a.ID, nil
	}
	return "", fmt.Errorf("keychain account kind %q is not supported", a.Kind)
}

func exitText(err error) string {
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return fmt.Sprintf("exit status %d", ee.ExitCode())
	}
	return "could not run security"
}

// Get reads one secret. Errors never include the tool's stderr.
func (k *Keychain) Get(ctx context.Context, acct provider.Account, ref string) ([]byte, error) {
	kc, err := target(acct)
	if err != nil {
		return nil, err
	}
	if !ValidRef(ref) {
		return nil, errors.New("keychain reference is not a valid item name")
	}
	args := []string{"find-generic-password", "-s", Service, "-a", ref, "-w"}
	if kc != "" {
		args = append(args, kc)
	}
	cmd := exec.CommandContext(ctx, k.bin(), args...)
	cmd.Env = k.env()
	cmd.WaitDelay = 2 * time.Second
	var out bytes.Buffer
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return nil, errors.New("keychain request timed out (is an access prompt waiting?)")
		}
		return nil, fmt.Errorf("security find failed (%s)", exitText(err))
	}
	v := bytes.TrimSuffix(out.Bytes(), []byte("\n"))
	if len(v) == 0 {
		return nil, errors.New("keychain returned an empty value")
	}
	return append([]byte(nil), v...), nil
}

// Set stores or replaces a secret and reads it back to verify.
func (k *Keychain) Set(ctx context.Context, acct provider.Account, ref string, value []byte) error {
	kc, err := target(acct)
	if err != nil {
		return err
	}
	if !ValidRef(ref) {
		return errors.New("keychain reference is not a valid item name")
	}
	if len(value) == 0 {
		return errors.New("refusing to store an empty value")
	}
	line := fmt.Sprintf("add-generic-password -a %s -s %s -X %s -U", ref, Service, hex.EncodeToString(value))
	if kc != "" {
		line += fmt.Sprintf(" \"%s\"", kc)
	}
	cmd := exec.CommandContext(ctx, k.bin(), "-i")
	cmd.Env = k.env()
	cmd.WaitDelay = 2 * time.Second
	cmd.Stdin = strings.NewReader(line + "\n") // the value travels on stdin only
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("security add failed (%s)", exitText(err))
	}
	// `security -i` does not reliably report failure; verify by reading back.
	got, err := k.Get(ctx, acct, ref)
	if err != nil {
		return errors.New("stored value could not be read back")
	}
	if subtle.ConstantTimeCompare(got, value) != 1 {
		return errors.New("stored value does not match what was written")
	}
	return nil
}

// Delete removes a secret; provider.ErrNotFound if it does not exist.
func (k *Keychain) Delete(ctx context.Context, acct provider.Account, ref string) error {
	kc, err := target(acct)
	if err != nil {
		return err
	}
	if !ValidRef(ref) {
		return errors.New("keychain reference is not a valid item name")
	}
	args := []string{"delete-generic-password", "-s", Service, "-a", ref}
	if kc != "" {
		args = append(args, kc)
	}
	cmd := exec.CommandContext(ctx, k.bin(), args...)
	cmd.Env = k.env()
	cmd.WaitDelay = 2 * time.Second
	if err := cmd.Run(); err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) && ee.ExitCode() == 44 {
			return provider.ErrNotFound
		}
		return fmt.Errorf("security delete failed (%s)", exitText(err))
	}
	return nil
}

var _ provider.Storer = (*Keychain)(nil)
