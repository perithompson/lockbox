package main

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/perithompson/lockbox/internal/broker"
)

// terminalApprover asks the human on the terminal running `lockbox unlock`.
// A single reader goroutine owns stdin so a timed-out prompt cannot steal the
// next prompt's answer; stale input is drained before asking.
type terminalApprover struct {
	lines chan string
}

func newTerminalApprover() *terminalApprover {
	a := &terminalApprover{lines: make(chan string, 8)}
	if isTerminal(os.Stdin) {
		go func() {
			sc := bufio.NewScanner(os.Stdin)
			for sc.Scan() {
				select {
				case a.lines <- sc.Text():
				default:
				}
			}
		}()
	}
	return a
}

func isTerminal(f *os.File) bool { return isTTY(f.Fd()) }

// Approve shows summary on stderr and waits for "y"/"yes". Anything else,
// or a timeout, is a denial. With no terminal it cannot ask and fails.
func (a *terminalApprover) Approve(summary string) (bool, error) {
	if !isTerminal(os.Stdin) {
		return false, errors.New("the broker has no terminal to ask on")
	}
	for { // drain stale input
		select {
		case <-a.lines:
			continue
		default:
		}
		break
	}
	fmt.Fprint(os.Stderr, summary)
	fmt.Fprintf(os.Stderr, "Apply this policy? [y/N] (denied automatically in %s): ", broker.ReloadTimeout)
	select {
	case l := <-a.lines:
		ok := strings.EqualFold(strings.TrimSpace(l), "y") || strings.EqualFold(strings.TrimSpace(l), "yes")
		if ok {
			fmt.Fprintln(os.Stderr, "approved")
		} else {
			fmt.Fprintln(os.Stderr, "denied")
		}
		return ok, nil
	case <-time.After(broker.ReloadTimeout):
		fmt.Fprintln(os.Stderr, "\ntimed out: denied")
		return false, nil
	}
}
