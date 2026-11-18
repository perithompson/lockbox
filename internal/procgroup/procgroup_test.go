package procgroup

import (
	"os/exec"
	"syscall"
	"testing"
	"time"
)

// alive reports whether the group still has a member.
func alive(pgid int) bool { return syscall.Kill(-pgid, 0) == nil }

func TestKillAllLeavesNoSurvivors(t *testing.T) {
	for i := 0; i < 30; i++ {
		// the shell keeps forking children while we kill: the case a single kill can miss
		cmd := exec.Command("sh", "-c", `for i in 1 2 3 4 5 6; do sleep 30 & done; while :; do sleep 30 & sleep 0.01; done`)
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		pgid := cmd.Process.Pid
		time.Sleep(time.Duration(5+i%7) * time.Millisecond)
		KillAll(pgid)
		cmd.Wait() // reap the leader so only real survivors keep the group alive
		deadline := time.Now().Add(3 * time.Second)
		for alive(pgid) && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}
		if alive(pgid) {
			syscall.Kill(-pgid, syscall.SIGKILL)
			t.Fatalf("round %d: group %d still has members after KillAll", i, pgid)
		}
	}
}

func TestKillAllOnAGoneGroup(t *testing.T) {
	cmd := exec.Command("true")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Run()
	if err := KillAll(cmd.Process.Pid); err == nil {
		t.Error("a group that no longer exists should report an error")
	}
}
