// Package sysbin locates the system tools the Broker runs (git, ps) at fixed
// paths that only root can change.
//
// exec.Command resolves a bare name such as "git" with this process's PATH
// when the command is built; setting PATH in cmd.Env afterwards does not
// change which binary runs. A tool found that way can be a file any process of
// the user dropped into a user-writable PATH directory (~/.local/bin,
// ~/go/bin, /opt/homebrew/bin), and it would run inside the Broker on every
// request. So the Broker never runs a tool by bare name.
package sysbin

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// Git and PS are the candidate locations, first match wins.
var (
	Git = []string{"/usr/bin/git", "/bin/git"}
	PS  = []string{"/bin/ps", "/usr/bin/ps"}
)

// ErrNotFound means no candidate exists.
var ErrNotFound = errors.New("not found at any trusted location")

// Trusted resolves path to its real location and checks that the file and
// every directory above it are owned by root and not writable by group or
// others, so no unprivileged process can replace it. It returns the resolved
// path, which is what callers must execute.
func Trusted(path string) (string, error) {
	if !filepath.IsAbs(path) {
		return "", fmt.Errorf("%s is not an absolute path", path)
	}
	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", err
	}
	fi, err := os.Stat(real)
	if err != nil {
		return "", err
	}
	if !fi.Mode().IsRegular() || fi.Mode().Perm()&0o111 == 0 {
		return "", fmt.Errorf("%s is not an executable file", real)
	}
	for p := real; ; p = filepath.Dir(p) {
		if err := rootOwned(p); err != nil {
			return "", err
		}
		if p == "/" {
			return real, nil
		}
	}
}

func rootOwned(p string) error {
	fi, err := os.Lstat(p)
	if err != nil {
		return err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("%s: cannot read its owner", p)
	}
	if st.Uid != 0 {
		return fmt.Errorf("%s is not owned by root", p)
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%s is writable by group or others", p)
	}
	return nil
}

// Find returns the resolved path of the first candidate that exists and is
// Trusted. A candidate that exists but is not trusted is an error, not a
// reason to try the next one.
func Find(candidates []string) (string, error) {
	for _, c := range candidates {
		if _, err := os.Lstat(c); errors.Is(err, os.ErrNotExist) {
			continue
		}
		return Trusted(c)
	}
	return "", ErrNotFound
}
