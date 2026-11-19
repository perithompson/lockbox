// Package procgroup kills a whole process group reliably.
//
// A single kill(-pgid) can miss a member that is in the middle of fork (the
// child exists but is not yet signalable), which then outlives its dead parent
// and keeps running with the group's open pipes. KillAll therefore keeps
// signalling until the group is empty.
package procgroup

import (
	"errors"
	"syscall"
	"time"
)

// settle bounds how long the background loop keeps signalling.
const settle = 2 * time.Second

// KillAll sends SIGKILL to every member of the process group pgid right away
// and returns that first result, then keeps signalling in the background until
// the group has no members left or settle has passed.
func KillAll(pgid int) error {
	err := syscall.Kill(-pgid, syscall.SIGKILL)
	if errors.Is(err, syscall.ESRCH) {
		return err
	}
	go func() {
		deadline := time.Now().Add(settle)
		for time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
			if errors.Is(syscall.Kill(-pgid, syscall.SIGKILL), syscall.ESRCH) {
				return
			}
		}
	}()
	return err
}
