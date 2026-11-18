package broker

import (
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/perithompson/lockbox/internal/ident"
	"github.com/perithompson/lockbox/internal/wire"
)

// Re-exec helper: acts as the client from inside a different process/cwd.
func TestMain(m *testing.M) {
	if sock := os.Getenv("LB_TEST_CLIENT_SOCK"); sock != "" {
		resp, _ := Identify(sock, map[string]string{"cwd": "/spoofed", "remote": "github.com/evil/x", "pid": "1"})
		json.NewEncoder(os.Stdout).Encode(resp)
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func shortDir(t *testing.T) string {
	t.Helper()
	d, err := os.MkdirTemp("/tmp", "lb") // unix socket paths are length-limited
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(d) })
	d, _ = filepath.EvalSymlinks(d)
	return d
}

func gitRepo(t *testing.T, dir, origin string) {
	t.Helper()
	os.MkdirAll(dir, 0o755)
	for _, args := range [][]string{{"init", "-q"}, {"remote", "add", "origin", origin}} {
		if out, err := exec.Command("git", append([]string{"-C", dir}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("%v %s", err, out)
		}
	}
}

func startBroker(t *testing.T, root string) string {
	t.Helper()
	sockDir := filepath.Join(shortDir(t), "s")
	sock := filepath.Join(sockDir, "broker.sock")
	ln, err := Listen(sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go (&Server{Resolver: ident.NewResolver([]string{root}, nil)}).Serve(ln)
	return sock
}

func clientIn(t *testing.T, sock, cwd string) (Response, int) {
	t.Helper()
	cmd := exec.Command(os.Args[0])
	cmd.Dir = cwd
	cmd.Env = append(os.Environ(), "LB_TEST_CLIENT_SOCK="+sock)
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	var r Response
	if err := json.Unmarshal(out, &r); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	return r, cmd.ProcessState.Pid()
}

func TestModes(t *testing.T) {
	root := shortDir(t)
	sock := startBroker(t, root)
	di, _ := os.Stat(filepath.Dir(sock))
	si, _ := os.Stat(sock)
	if di.Mode().Perm() != 0o700 || si.Mode().Perm() != 0o600 {
		t.Fatalf("modes dir=%o sock=%o", di.Mode().Perm(), si.Mode().Perm())
	}
}

func TestRefusesLooseDirAndLiveBroker(t *testing.T) {
	d := shortDir(t)
	loose := filepath.Join(d, "loose")
	os.Mkdir(loose, 0o755)
	os.Chmod(loose, 0o755)
	if _, err := Listen(filepath.Join(loose, "b.sock")); err == nil {
		t.Error("expected refusal for 0755 dir")
	}
	sock := startBroker(t, d)
	if _, err := Listen(sock); err == nil {
		t.Error("expected refusal while a broker is live")
	}
}

func TestPeerPIDNotClientSupplied(t *testing.T) {
	tmp := shortDir(t)
	root := filepath.Join(tmp, "code")
	repo := filepath.Join(root, "a")
	gitRepo(t, repo, "git@github.com:Org/A.git")
	sock := startBroker(t, root)

	r, pid := clientIn(t, sock, repo)
	if !r.OK || r.PID != pid || r.Project != "github.com/org/a" || r.Cwd != repo {
		t.Errorf("pid=%d resp=%+v", pid, r)
	}
	// Same remote but outside the root: denied despite the matching remote.
	other := filepath.Join(tmp, "other", "a")
	gitRepo(t, other, "git@github.com:Org/A.git")
	r, _ = clientIn(t, sock, other)
	if r.OK || r.Code != "denied" || r.Project != "" || r.RootOK {
		t.Errorf("outside root: %+v", r)
	}
}

func TestStrictRequest(t *testing.T) {
	sock := startBroker(t, shortDir(t))
	c, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	// client-supplied pid is not a field; strict decode must reject it
	if err := wire.Write(c, map[string]any{"v": 1, "op": "identify", "pid": 1}); err != nil {
		t.Fatal(err)
	}
	var r Response
	if err := wire.Read(c, &r); err != nil || r.OK || r.Code != "unavailable" {
		t.Errorf("got %+v %v", r, err)
	}
}

func TestNoBrokerIsLocked(t *testing.T) {
	r, err := Identify(filepath.Join(shortDir(t), "none.sock"), nil)
	if err == nil || r.Code != "locked" {
		t.Errorf("%+v %v", r, err)
	}
}
