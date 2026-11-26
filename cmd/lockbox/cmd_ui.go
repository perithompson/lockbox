package main

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/perithompson/lockbox/internal/ui"
)

func newUICmd() *cobra.Command {
	var port int
	var open bool
	c := &cobra.Command{
		Use:   "ui",
		Short: "Local web editor for the policy file (writes it; see ADR 0012)",
		Long: `Start a localhost-only web server with a form editor for policy.json: add or
change accounts, secrets, servers, roots, remote aliases, and project/folder
grants, or edit the raw JSON directly. Saving validates with the same strict
loader as every other command and writes the file (backing up what was
there). It does not start a Broker and does not change what approval means:
a widening still needs your "y" on the unlock terminal, at "lockbox reload"
or the next "lockbox unlock". Stop it with Ctrl-C.`,
		Args: noArgs,
		RunE: func(*cobra.Command, []string) error { return runUI(port, open) },
	}
	settingFlag(c, "policy", "policy file (default ~/.config/lockbox/policy.json)")
	c.Flags().IntVar(&port, "port", 0, "TCP port on 127.0.0.1 (default: pick a free one)")
	c.Flags().BoolVar(&open, "open", true, "open the URL in a browser")
	return c
}

func runUI(port int, open bool) error {
	path := setting("policy")
	if abs, err := filepath.Abs(path); err == nil {
		path = abs
	}
	srv, err := ui.New(path)
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return fmt.Errorf("listening on 127.0.0.1: %w", err)
	}
	defer ln.Close()
	url := fmt.Sprintf("http://%s/?t=%s", ln.Addr().String(), srv.Token)
	fmt.Fprintf(os.Stderr, "lockbox: policy editor for %s\n%s\n(localhost only; the token in the URL is required on every request)\n", path, url)
	if open {
		openBrowser(url)
	}

	hs := &http.Server{Handler: srv.Handler()}
	errCh := make(chan error, 1)
	go func() { errCh <- hs.Serve(ln) }()

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	select {
	case err := <-errCh:
		if err != nil && err != http.ErrServerClosed {
			return err
		}
	case <-sig:
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		hs.Shutdown(ctx)
	}
	return nil
}

// openBrowser is best-effort convenience, not a privileged action: a failure
// is silent, and the URL above is printed regardless.
func openBrowser(url string) {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", url)
	case "linux":
		cmd = exec.Command("xdg-open", url)
	default:
		return
	}
	_ = cmd.Start()
}
