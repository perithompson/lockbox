package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"sort"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/perithompson/lockbox/internal/approved"
	"github.com/perithompson/lockbox/internal/audit"
	"github.com/perithompson/lockbox/internal/broker"
	"github.com/perithompson/lockbox/internal/ident"
	"github.com/perithompson/lockbox/internal/policy"
	"github.com/perithompson/lockbox/providers"
	"github.com/perithompson/lockbox/providers/command"
	"github.com/perithompson/lockbox/providers/keychain"
	"github.com/perithompson/lockbox/providers/onepassword"
)

func newUnlockCmd() *cobra.Command {
	c := &cobra.Command{
		Use:   "unlock",
		Short: "Start the broker in this terminal and authorize providers",
		Long: `Start the broker in this terminal. It loads the policy, refuses to start on a
policy wider than the last one you approved (asking here first), authorizes the
providers, and then serves until interrupted. Approvals for later reloads are
asked on this terminal too.`,
		Args: noArgs,
		RunE: func(*cobra.Command, []string) error { return runUnlock() },
	}
	settingFlag(c, "policy", "policy file (default ~/.config/lockbox/policy.json)")
	settingFlag(c, "socket", "broker socket (default ~/.lockbox/broker.sock)")
	settingFlag(c, "approved", "record of the last approved policy (default ~/.lockbox/approved-policy.json)")
	settingFlag(c, "audit", "audit log file (default ~/.lockbox/audit.log)")
	return c
}

func runUnlock() error {
	path := setting("policy")
	if abs, err := filepath.Abs(path); err == nil {
		path = abs // reload re-reads this file later
	}
	p, err := policy.Load(path)
	if err != nil {
		return err // fail to start on any validation error
	}
	approvedPath, auditPath := setting("approved"), setting("audit")
	alog, err := audit.Open(auditPath) // no audit log, no broker: decisions must be recorded
	if err != nil {
		return fmt.Errorf("cannot open the audit log: %w", err)
	}
	// A restart must not load a policy that grants more than the last one the
	// user approved without asking at this terminal first.
	snap, err := approved.Load(approvedPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "lockbox: warning: %v; treating the whole policy as unapproved\n", err)
		snap = nil
	}
	approver := newTerminalApprover()
	asked := false
	var gateAns bool
	gateApprover := func(summary string) (bool, error) {
		asked = true
		ok, err := approver.Approve(summary)
		gateAns = ok && err == nil
		return ok, err
	}
	gerr := approved.Gate(p, snap, gateApprover)
	if asked {
		out := "approved"
		if !gateAns {
			out = "declined"
		}
		old := ""
		if snap != nil {
			old = snap.Hash
		}
		alog.Log(audit.Event{Event: "policy_approval", Outcome: out, OldHash: old, PolicyHash: p.Hash})
	}
	if gerr != nil {
		return errors.New(gerr.Error() + "; not starting")
	}
	if err := approved.Save(approvedPath, p.Raw); err != nil {
		return fmt.Errorf("could not record the approved policy: %w", err)
	}
	reg, err := buildProviders(p)
	if err != nil {
		return err
	}
	sp := setting("socket")
	ln, err := broker.Listen(sp)
	if err != nil {
		return err
	}
	go func() {
		c := make(chan os.Signal, 1)
		signal.Notify(c, syscall.SIGINT, syscall.SIGTERM)
		<-c
		alog.Log(audit.Event{Event: "broker_stop", PolicyHash: p.Hash})
		ln.Close()
		os.Remove(sp)
		os.Exit(0)
	}()
	fmt.Fprintf(os.Stderr, "lockbox broker listening on %s\n", sp)
	s := &broker.Server{
		Resolver:   ident.NewResolver(p.Roots, p.RemoteAliases),
		Policy:     p,
		PolicyPath: path,
		Approver:   approver.Approve,
		Audit:      alog,
		OnApplied: func(np *policy.Policy) {
			if err := approved.Save(approvedPath, np.Raw); err != nil {
				fmt.Fprintf(os.Stderr, "lockbox: warning: could not record the approved policy: %v\n", err)
			}
		},
		Providers: reg,
		Log:       os.Stderr,
	}
	if err := alog.Log(audit.Event{Event: "broker_start", PolicyHash: p.Hash}); err != nil {
		return fmt.Errorf("cannot write the audit log: %w", err)
	}
	return s.Serve(ln)
}

// buildProviders registers the providers the policy needs and performs the
// first authorization at this terminal. Any failure (op missing, op exits
// non-zero) stops unlock: the broker does not start half-authorized.
func buildProviders(p *policy.Policy) (providers.Registry, error) {
	reg := providers.Registry{}
	used := map[string]bool{} // 1password account aliases referenced by secrets
	for _, s := range p.Secrets {
		switch s.Provider {
		case "1password":
			used[s.Account] = true
		case "command":
			reg["command"] = &command.Command{}
		case "keychain":
			if runtime.GOOS != "darwin" {
				return nil, errors.New("the policy has keychain secrets, but the keychain provider is only available on macOS")
			}
			reg["keychain"] = &keychain.Keychain{}
		}
	}
	if len(used) == 0 {
		return reg, nil
	}
	bin, err := onepassword.ResolveBin()
	if err != nil {
		return nil, fmt.Errorf("the policy has 1Password secrets, but: %v", err)
	}
	fmt.Fprintf(os.Stderr, "lockbox: using op at %s\n", bin)
	op := &onepassword.OnePassword{Bin: bin, Verify: onepassword.VerifyBin}
	reg["1password"] = op
	aliases := make([]string, 0, len(used))
	for a := range used {
		aliases = append(aliases, a)
	}
	sort.Strings(aliases)
	for _, alias := range aliases {
		acc := p.Accounts[alias]
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		err := op.Authorize(ctx, providers.Account{Alias: alias, Kind: acc.Kind, ID: acc.ID})
		cancel()
		if err != nil {
			return nil, fmt.Errorf("1password account %q not authorized: %v", alias, err)
		}
		fmt.Fprintf(os.Stderr, "lockbox: 1password account %q authorized\n", alias)
	}
	return reg, nil
}
