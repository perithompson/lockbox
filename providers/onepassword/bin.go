package onepassword

import (
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"runtime"

	"github.com/perithompson/lockbox/internal/sysbin"
)

// TeamID is the Apple Developer Team ID that signs 1Password's binaries,
// including the op CLI (AgileBits Inc.).
const TeamID = "2BUA8C4S2C"

// signedBy1Password is the code requirement an op binary outside a root-owned
// directory must satisfy on macOS.
var signedBy1Password = `anchor apple generic and certificate leaf[subject.OU] = "` + TeamID + `"`

var codesignPaths = []string{"/usr/bin/codesign"}

// ResolveBin finds op on PATH and returns its verified real path (see
// VerifyBin). The Broker runs op inside the session the user approved at
// unlock, so an op planted earlier on PATH would see every reference and value.
func ResolveBin() (string, error) {
	p, err := exec.LookPath("op")
	if err != nil {
		return "", errors.New("`op` not found on PATH")
	}
	if p, err = filepath.Abs(p); err != nil {
		return "", err
	}
	return VerifyBin(p)
}

// VerifyBin accepts bin if no unprivileged process can have replaced it: the
// file and every directory above it are root-owned (a system install), or, on
// macOS, it carries a valid 1Password signature (a Homebrew install lives in a
// user-writable directory). It returns the resolved path, which is what must
// be executed. The signature case is checked again before every run, which
// narrows but does not close the window in which a user-writable file could be
// swapped.
func VerifyBin(bin string) (string, error) {
	real, terr := sysbin.Trusted(bin)
	if terr == nil {
		return real, nil
	}
	if runtime.GOOS == "darwin" {
		r, err := filepath.EvalSymlinks(bin)
		if err != nil {
			return "", err
		}
		serr := verifySignature(r, signedBy1Password)
		if serr == nil {
			return r, nil
		}
		return "", fmt.Errorf("refusing op at %s: it is not in a root-owned location (%v) and is not signed by 1Password (%v)", r, terr, serr)
	}
	return "", fmt.Errorf("refusing op at %s: it is not in a root-owned location (%v)", bin, terr)
}

// verifySignature checks path against a code requirement with the system
// codesign tool (itself found only at a root-owned path).
func verifySignature(path, requirement string) error {
	cs, err := sysbin.Find(codesignPaths)
	if err != nil {
		return fmt.Errorf("codesign: %v", err)
	}
	cmd := exec.Command(cs, "--verify", "--strict", "-R="+requirement, path)
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LC_ALL=C"}
	if err := cmd.Run(); err != nil {
		return errors.New("signature check failed")
	}
	return nil
}
