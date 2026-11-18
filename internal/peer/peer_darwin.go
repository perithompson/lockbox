//go:build darwin

package peer

import "syscall"

const (
	solLocal     = 0 // SOL_LOCAL
	localPeerPID = 2 // LOCAL_PEERPID
)

func pidFromFD(fd int) (int, error) {
	return syscall.GetsockoptInt(fd, solLocal, localPeerPID)
}
