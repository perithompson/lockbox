package proxy

import (
	"bytes"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestPassthroughByteIdentical(t *testing.T) {
	data := make([]byte, 1<<20)
	for i := range data {
		data[i] = byte(i * 7)
	}
	var out, errb bytes.Buffer
	code, err := Run([]string{"cat"}, bytes.NewReader(data), &out, &errb, os.Environ())
	if err != nil || code != 0 || !bytes.Equal(out.Bytes(), data) {
		t.Fatalf("code=%d err=%v equal=%v", code, err, bytes.Equal(out.Bytes(), data))
	}
}

func TestExitCodeAndStderr(t *testing.T) {
	var out, errb bytes.Buffer
	code, err := Run([]string{"sh", "-c", "echo oops >&2; exit 7"}, strings.NewReader(""), &out, &errb, os.Environ())
	if err != nil || code != 7 || errb.String() != "oops\n" {
		t.Fatalf("code=%d err=%v stderr=%q", code, err, errb.String())
	}
}

// A grandchild must not outlive Run, and a signal to us must reach the group.
func TestSignalForwardingAndNoOrphans(t *testing.T) {
	pr, pw := io.Pipe()
	var out bytes.Buffer
	res := make(chan int, 1)
	go func() {
		// shell spawns a background grandchild, prints its pid, then waits
		code, _ := Run([]string{"sh", "-c", "sleep 300 & echo $!; wait"}, strings.NewReader(""), pw, io.Discard, os.Environ())
		pw.Close()
		res <- code
	}()
	buf := make([]byte, 32)
	n, _ := pr.Read(buf)
	out.Write(buf[:n])
	gpid, err := strconv.Atoi(strings.TrimSpace(out.String()))
	if err != nil {
		t.Fatalf("grandchild pid %q", out.String())
	}
	go io.Copy(io.Discard, pr)
	time.Sleep(100 * time.Millisecond)
	syscall.Kill(os.Getpid(), syscall.SIGTERM) // forwarded to the group by Run
	select {
	case code := <-res:
		if code != 128+int(syscall.SIGTERM) {
			t.Errorf("code=%d", code)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return after SIGTERM")
	}
	time.Sleep(100 * time.Millisecond)
	if err := exec.Command("kill", "-0", strconv.Itoa(gpid)).Run(); err == nil {
		t.Errorf("grandchild %d still alive (orphan)", gpid)
	}
}
