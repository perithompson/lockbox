//go:build darwin

package main

import (
	"syscall"
	"unsafe"
)

// isTTY reports whether fd is a terminal (not merely a character device such
// as /dev/null).
func isTTY(fd uintptr) bool {
	var t syscall.Termios
	_, _, e := syscall.Syscall(syscall.SYS_IOCTL, fd, uintptr(syscall.TIOCGETA), uintptr(unsafe.Pointer(&t)))
	return e == 0
}
