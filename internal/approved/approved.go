// Package approved records the last policy the user approved, so a Broker
// restart cannot silently load a policy file that grants more than that.
//
// This is a guardrail, not a boundary: the record lives in the user's own
// ~/.lockbox directory, so a process running as the user that also forges
// this file defeats it (see ADR 0001 and docs/design.md).
package approved

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"

	"github.com/perithompson/lockbox/internal/policy"
)

// DefaultPath returns ~/.lockbox/approved-policy.json.
func DefaultPath() (string, error) {
	h, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(h, ".lockbox", "approved-policy.json"), nil
}

func checkDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !fi.IsDir() || fi.Mode().Perm() != 0o700 {
		return fmt.Errorf("%s must be a real directory with mode 0700", dir)
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && int(st.Uid) != os.Getuid() {
		return fmt.Errorf("%s is not owned by the current user", dir)
	}
	return nil
}

// Load reads the recorded policy. A missing record returns (nil, nil). An
// unreadable or invalid record returns (nil, err): callers treat it as "no
// record" and ask for full approval.
func Load(path string) (*policy.Policy, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("approved policy record: %w", err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, 4<<20))
	if err != nil {
		return nil, err
	}
	p, err := policy.Parse(data)
	if err != nil {
		return nil, fmt.Errorf("approved policy record is not a valid policy: %w", err)
	}
	return p, nil
}

// Save atomically records raw as the last approved policy (mode 0600).
func Save(path string, raw []byte) error {
	if err := checkDir(filepath.Dir(path)); err != nil {
		return err
	}
	if fi, err := os.Lstat(path); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%s is a symlink; refusing to write", path)
	}
	tmp := fmt.Sprintf("%s.tmp.%d", path, os.Getpid())
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(raw); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

// Gate decides whether the Broker may start with cur given the last approved
// policy snap (nil: none recorded). Starting is allowed without asking when
// cur grants nothing beyond snap; otherwise the user must approve the widening
// via approve. A nil approve, an error, or a "no" refuses.
func Gate(cur, snap *policy.Policy, approve func(summary string) (bool, error)) error {
	base, heading := snap, ""
	if snap == nil {
		base = &policy.Policy{}
		heading = fmt.Sprintf("no approved policy is recorded; approve ALL of this policy (%s)?", cur.Hash)
	} else {
		heading = fmt.Sprintf("the policy file (%s) grants MORE than the last approved policy (%s):", cur.Hash, snap.Hash)
	}
	ch := policy.Diff(base, cur)
	if len(ch.Widened) == 0 {
		return nil
	}
	if approve == nil {
		return errors.New("policy needs approval but there is no way to ask")
	}
	ok, err := approve(ch.Summary(heading))
	if err != nil {
		return fmt.Errorf("could not ask for approval: %w", err)
	}
	if !ok {
		return errors.New("policy not approved")
	}
	return nil
}
