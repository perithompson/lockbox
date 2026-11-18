// Command lockbox: a policy-gated secret broker for coding agents and MCP
// servers. The CLI uses cobra (commands) and viper (settings only); the
// security-critical core in internal/ and providers/ uses neither.
package main

import (
	"errors"
	"fmt"
	"os"
)

// exitCode makes a command finish with a specific process exit code and no message.
type exitCode int

func (e exitCode) Error() string { return fmt.Sprintf("exit %d", int(e)) }

// usageError is a mistake in how the command was invoked (exit 64).
type usageError struct{ msg string }

func (u usageError) Error() string { return u.msg }

func main() {
	err := newRootCmd().Execute()
	if err == nil {
		return
	}
	var ec exitCode
	if errors.As(err, &ec) {
		os.Exit(int(ec))
	}
	var ue usageError
	if errors.As(err, &ue) {
		fmt.Fprintf(os.Stderr, "lockbox: %s\n(see 'lockbox --help')\n", ue.msg)
		os.Exit(64)
	}
	fmt.Fprintln(os.Stderr, "lockbox:", err)
	os.Exit(1)
}
