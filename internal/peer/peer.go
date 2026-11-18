// Package peer obtains the PID of a unix socket peer from kernel-supplied
// credentials. Nothing the client sends is used.
package peer

import (
	"errors"
	"net"
	"syscall"
)

// PID returns the peer process ID of c.
func PID(c *net.UnixConn) (int, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return 0, err
	}
	var pid int
	var serr error
	if err := raw.Control(func(fd uintptr) { pid, serr = pidFromFD(int(fd)) }); err != nil {
		return 0, err
	}
	if serr != nil {
		return 0, serr
	}
	if pid <= 0 {
		return 0, errors.New("peer: no pid")
	}
	return pid, nil
}

var _ = syscall.EINVAL
