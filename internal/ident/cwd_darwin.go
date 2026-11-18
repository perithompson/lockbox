//go:build darwin

package ident

import (
	"bufio"
	"bytes"
	"errors"
	"os/exec"
	"strconv"
)

// processCwd uses lsof because proc_pidinfo needs cgo. Probe-only; revisit.
func processCwd(pid int) (string, error) {
	out, err := exec.Command("/usr/sbin/lsof", "-a", "-p", strconv.Itoa(pid), "-d", "cwd", "-Fn").Output()
	if err != nil {
		return "", err
	}
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		if l := sc.Bytes(); len(l) > 1 && l[0] == 'n' {
			return string(l[1:]), nil
		}
	}
	return "", errors.New("ident: cwd not found")
}
