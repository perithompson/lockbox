// Package procinfo reads a process's ancestry (pid and executable name only,
// never arguments) for the audit log. Best effort: an empty chain is valid.
package procinfo

import (
	"bytes"
	"context"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/perithompson/lockbox/internal/audit"
	"github.com/perithompson/lockbox/internal/sysbin"
)

// Chain returns pid and up to max-1 ancestors, nearest first.
func Chain(pid, max int) []audit.Proc {
	bin, err := sysbin.Find(sysbin.PS) // never a ps found on PATH
	if err != nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, "-axo", "pid=,ppid=,comm=")
	cmd.Env = []string{"PATH=/bin:/usr/bin", "LC_ALL=C"}
	out, err := cmd.Output()
	if err != nil {
		return nil
	}
	return walk(out, pid, max)
}

// walk parses `ps -axo pid=,ppid=,comm=` output and follows parents.
func walk(psOut []byte, pid, max int) []audit.Proc {
	type row struct {
		ppid int
		name string
	}
	rows := map[int]row{}
	for _, line := range bytes.Split(psOut, []byte("\n")) {
		f := strings.Fields(string(line))
		if len(f) < 3 {
			continue
		}
		p, e1 := strconv.Atoi(f[0])
		pp, e2 := strconv.Atoi(f[1])
		if e1 != nil || e2 != nil {
			continue
		}
		name := filepath.Base(strings.TrimPrefix(strings.Join(f[2:], " "), "-"))
		rows[p] = row{pp, name}
	}
	var chain []audit.Proc
	seen := map[int]bool{}
	for cur := pid; cur > 0 && len(chain) < max && !seen[cur]; {
		r, ok := rows[cur]
		if !ok {
			break
		}
		seen[cur] = true
		chain = append(chain, audit.Proc{PID: cur, Name: r.name})
		cur = r.ppid
	}
	return chain
}
