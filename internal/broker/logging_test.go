package broker

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"

	"github.com/perithompson/lockbox/internal/audit"
	"github.com/perithompson/lockbox/internal/ident"
	"github.com/perithompson/lockbox/internal/policy"
	"github.com/perithompson/lockbox/internal/wire"
	"net"
)

// M-2: client-controlled strings must not reach the Broker log (the terminal
// where approval prompts appear) as raw control characters.
func TestClientStringsAreEscapedInTheBrokerLog(t *testing.T) {
	tmp := shortDir(t)
	root := filepath.Join(tmp, "code")
	repo := filepath.Join(root, "a")
	gitRepo(t, repo, "git@github.com:Org/A.git")
	p, err := policy.Parse([]byte(`{"servers": {"s": {"kind": "command", "executable": "/bin/echo", "args": ["x"]}},
	  "roots": [` + `"` + root + `"` + `],
	  "projects": {"github.com/org/a": [{"server": "s", "env": {}}]}}`))
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	auditPath := filepath.Join(tmp, "audit", "audit.log")
	al, err := audit.Open(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	defer al.Close()
	res := ident.NewResolver(p.Roots, p.RemoteAliases)
	res.Cwd = func(int) (string, error) { return repo, nil } // act as a caller inside the project
	sock := filepath.Join(tmp, "s", "b.sock")
	ln, err := Listen(sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go (&Server{Resolver: res, Policy: p, Log: &buf, Audit: al, ChainFn: func(int) []audit.Proc { return nil }}).Serve(ln)

	// identify with a hostile hint
	Identify(sock, map[string]string{"k": "\x1b[2J\x1b[H\nlockbox: approved"})
	// launch with a hostile, very long exe that matches nothing
	evil := "/bin/echo\x1b[2J\nforged line: approved" + strings.Repeat("A", 5000)
	c, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	wire.Write(c, Request{V: 1, Op: "launch", Exe: evil, Args: []string{"x"}})
	var r Response
	wire.Read(c, &r)
	c.Close()

	got := buf.String()
	if strings.Contains(got, "\x1b") {
		t.Errorf("a raw escape byte reached the Broker log: %q", got)
	}
	for _, line := range strings.Split(strings.TrimRight(got, "\n"), "\n") {
		if !strings.HasPrefix(line, "identify ") && !strings.HasPrefix(line, "launch ") {
			t.Errorf("a client string started its own log line: %q", line)
		}
	}
	if strings.Contains(got, strings.Repeat("A", 300)) {
		t.Error("the logged exe must be bounded")
	}
	// the audit event's exe is bounded too (M-5: flooding)
	evs, _, err := audit.Read(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, e := range evs {
		if e.Event == "launch" {
			found = true
			if len(e.Exe) > 300 {
				t.Errorf("audit exe is %d bytes; it must be bounded", len(e.Exe))
			}
		}
	}
	if !found {
		t.Error("the denied launch should be in the audit log")
	}
}

func TestClip(t *testing.T) {
	if got := clip("short", 10); got != "short" {
		t.Errorf("%q", got)
	}
	if got := clip(strings.Repeat("é", 100), 11); len([]rune(got)) != 6 || !strings.HasSuffix(got, "…") {
		t.Errorf("must cut on a rune boundary: %q", got)
	}
}
