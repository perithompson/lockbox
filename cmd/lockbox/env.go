package main

import (
	"bufio"
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/perithompson/lockbox/internal/envfile"
	"github.com/perithompson/lockbox/internal/policy"
	"github.com/perithompson/lockbox/providers"
	"github.com/perithompson/lockbox/providers/keychain"
)

// envDeps are the pieces `lockbox env` needs, injectable for tests.
type envDeps struct {
	pol    *policy.Policy
	store  providers.Storer
	secret func(prompt string) ([]byte, error) // hidden input from the terminal
	line   func(prompt string) (string, error) // visible input from the terminal
	out    io.Writer
}

// keychainSecret resolves a policy secret name to its keychain account and item.
func (d *envDeps) keychainSecret(name string) (providers.Account, string, error) {
	sec, ok := d.pol.Secrets[name]
	if !ok {
		return providers.Account{}, "", fmt.Errorf("%q is not a secret in the policy", name)
	}
	if sec.Provider != "keychain" {
		return providers.Account{}, "", fmt.Errorf("%q is stored by %s, not the keychain", name, sec.Provider)
	}
	acc := d.pol.Accounts[sec.Account]
	return providers.Account{Alias: sec.Account, Kind: acc.Kind, ID: acc.ID}, sec.Ref, nil
}

func (d *envDeps) runSet(name string) error {
	acct, ref, err := d.keychainSecret(name)
	if err != nil {
		return err
	}
	v1, err := d.secret(fmt.Sprintf("Value for %s (hidden): ", name))
	if err != nil {
		return err
	}
	v2, err := d.secret("Again to confirm: ")
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare(v1, v2) != 1 {
		return errors.New("the two entries differ; nothing was stored")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := d.store.Set(ctx, acct, ref, v1); err != nil {
		return err
	}
	fmt.Fprintf(d.out, "stored %s\n", name)
	return nil
}

func (d *envDeps) runDelete(name string) error {
	acct, ref, err := d.keychainSecret(name)
	if err != nil {
		return err
	}
	ans, err := d.line(fmt.Sprintf("Delete %s from the keychain? [y/N] ", name))
	if err != nil {
		return err
	}
	if a := strings.ToLower(strings.TrimSpace(ans)); a != "y" && a != "yes" {
		fmt.Fprintln(d.out, "not deleted")
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	switch err := d.store.Delete(ctx, acct, ref); {
	case errors.Is(err, providers.ErrNotFound):
		fmt.Fprintf(d.out, "%s was not in the keychain\n", name)
	case err != nil:
		return err
	default:
		fmt.Fprintf(d.out, "deleted %s\n", name)
	}
	return nil
}

// runImport stores every KEY of a .env file that is a keychain secret in the
// policy, verifying each by reading it back. It prints names only, and offers
// to delete the file only if every entry was stored, and only on an exact
// typed confirmation.
func (d *envDeps) runImport(path string) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return errors.New("the .env path must be a regular file (symlinks are refused)")
	}
	if fi.Size() > 1<<20 {
		return errors.New("the .env file is larger than 1 MiB")
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	entries, err := envfile.Parse(f)
	f.Close()
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	var stored, skipped []string
	for _, e := range entries {
		acct, ref, kerr := d.keychainSecret(e.Key)
		if kerr != nil || e.Value == "" {
			skipped = append(skipped, e.Key)
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		serr := d.store.Set(ctx, acct, ref, []byte(e.Value))
		cancel()
		if serr != nil {
			fmt.Fprintf(d.out, "stored: %s\n", strings.Join(stored, ", "))
			return fmt.Errorf("could not store %s: %v; the file was left alone", e.Key, serr)
		}
		stored = append(stored, e.Key)
	}
	sort.Strings(stored)
	fmt.Fprintf(d.out, "stored and verified: %s\n", orNone(stored))
	if len(skipped) > 0 {
		fmt.Fprintf(d.out, "skipped (not a keychain secret in the policy, or empty): %s\n", strings.Join(skipped, ", "))
		fmt.Fprintln(d.out, "the file still holds those values, so it was not offered for deletion")
		return nil
	}
	if len(stored) == 0 {
		return nil
	}
	ans, err := d.line(fmt.Sprintf("Delete %s now? Type \"delete\" to confirm: ", path))
	if err != nil {
		fmt.Fprintf(d.out, "not deleting %s (%v)\n", path, err)
		return nil
	}
	if strings.TrimSpace(ans) != "delete" {
		fmt.Fprintf(d.out, "kept %s\n", path)
		return nil
	}
	if err := os.Remove(path); err != nil {
		return err
	}
	fmt.Fprintf(d.out, "deleted %s\n", path)
	return nil
}

func orNone(s []string) string {
	if len(s) == 0 {
		return "(none)"
	}
	return strings.Join(s, ", ")
}

// readHidden reads a line from the terminal with echo off.
func readHidden(prompt string) ([]byte, error) {
	if !isTerminal(os.Stdin) {
		return nil, errors.New("this needs a terminal: values are never read from a pipe or an argument")
	}
	fmt.Fprint(os.Stderr, prompt)
	restore, err := setEcho(os.Stdin.Fd(), false)
	if err != nil {
		return nil, err
	}
	done := make(chan struct{})
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		select {
		case <-sig:
			restore()
			fmt.Fprintln(os.Stderr)
			os.Exit(130)
		case <-done:
		}
	}()
	defer func() { close(done); signal.Stop(sig); restore(); fmt.Fprintln(os.Stderr) }()
	var buf []byte
	b := make([]byte, 1)
	for {
		n, err := os.Stdin.Read(b)
		if n == 1 {
			if b[0] == '\n' || b[0] == '\r' {
				return buf, nil
			}
			buf = append(buf, b[0])
		}
		if err != nil {
			if len(buf) > 0 {
				return buf, nil
			}
			return nil, err
		}
	}
}

// readVisible reads a line from the terminal.
func readVisible(prompt string) (string, error) {
	if !isTerminal(os.Stdin) {
		return "", errors.New("no terminal")
	}
	fmt.Fprint(os.Stderr, prompt)
	l, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil && l == "" {
		return "", err
	}
	return strings.TrimRight(l, "\r\n"), nil
}

func newEnvCmd() *cobra.Command {
	root := &cobra.Command{
		Use:   "env",
		Short: "Manage keychain secrets (macOS); values are only ever typed at the terminal",
	}
	mk := func(use, short, operand string, run func(*envDeps, string) error) *cobra.Command {
		c := &cobra.Command{
			Use:   use,
			Short: short,
			Args:  exactArgs(1, operand),
			RunE: func(_ *cobra.Command, args []string) error {
				if runtime.GOOS != "darwin" {
					return errors.New("the keychain provider is only available on macOS")
				}
				p, err := policy.Load(setting("policy"))
				if err != nil {
					return err
				}
				d := &envDeps{pol: p, store: &keychain.Keychain{}, secret: readHidden, line: readVisible, out: os.Stdout}
				return run(d, args[0])
			},
		}
		settingFlag(c, "policy", "policy file (default ~/.config/lockbox/policy.json)")
		return c
	}
	root.AddCommand(
		mk("set NAME", "Store a secret from a hidden terminal prompt (typed twice)", "a secret name from the policy",
			func(d *envDeps, n string) error { return d.runSet(n) }),
		mk("import FILE", "Store the keys of a .env file that are keychain secrets in the policy", "a .env file",
			func(d *envDeps, f string) error { return d.runImport(f) }),
		mk("delete NAME", "Delete a secret from the keychain (asks first)", "a secret name from the policy",
			func(d *envDeps, n string) error { return d.runDelete(n) }),
	)
	return root
}
