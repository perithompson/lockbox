// Package proxy runs a command as a child in its own process group and
// passes stdio through byte-for-byte (no redaction yet).
package proxy

import (
	"errors"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/perithompson/lockbox/internal/procgroup"
)

// Run starts argv, proxies stdio, forwards signals to the child's process
// group, kills any leftover group members on exit, and returns the exit code.
func Run(argv []string, stdin io.Reader, stdout, stderr io.Writer, env []string) (int, error) {
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Env = env
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	in, err := cmd.StdinPipe()
	if err != nil {
		return 0, err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return 0, err
	}
	errp, err := cmd.StderrPipe()
	if err != nil {
		return 0, err
	}
	// Register before Start so no signal is missed.
	sigs := make(chan os.Signal, 8)
	signal.Notify(sigs, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT)
	defer signal.Stop(sigs)
	if err := cmd.Start(); err != nil {
		return 0, err
	}
	pgid := cmd.Process.Pid
	done := make(chan struct{})
	go func() {
		for {
			select {
			case s := <-sigs:
				syscall.Kill(-pgid, s.(syscall.Signal))
			case <-done:
				return
			}
		}
	}()
	go func() { // stdin: close child's stdin when ours ends
		io.Copy(in, stdin)
		in.Close()
	}()
	// Fail closed: if an output filter or destination fails, kill the whole
	// group rather than let unfiltered output through.
	var failMu sync.Mutex
	var copyErr error
	fail := func(err error) {
		failMu.Lock()
		if copyErr == nil {
			copyErr = err
		}
		failMu.Unlock()
		procgroup.KillAll(pgid) // keeps killing until no member is left (see procgroup)
		// A straggler that escaped the group must not hold Run open forever.
		time.AfterFunc(2*time.Second, func() { out.Close(); errp.Close() })
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		if _, err := io.Copy(stdout, out); err != nil {
			fail(err)
			io.Copy(io.Discard, out)
		}
	}()
	go func() {
		defer wg.Done()
		if _, err := io.Copy(stderr, errp); err != nil {
			fail(err)
			io.Copy(io.Discard, errp)
		}
	}()
	wg.Wait() // StdoutPipe docs: finish reads before Wait
	werr := cmd.Wait()
	close(done)
	procgroup.KillAll(pgid) // never orphan the group; ESRCH is fine
	failMu.Lock()
	cerr := copyErr
	failMu.Unlock()
	if cerr != nil {
		return 0, errors.New("output filter failed, server terminated: " + cerr.Error())
	}
	if werr == nil {
		return 0, nil
	}
	if ee, ok := werr.(*exec.ExitError); ok {
		if ws, ok := ee.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
			return 128 + int(ws.Signal()), nil
		}
		return ee.ExitCode(), nil
	}
	return 0, werr
}
