// Command lockbox.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/perithompson/lockbox/internal/approved"
	"github.com/perithompson/lockbox/internal/audit"
	"github.com/perithompson/lockbox/internal/broker"
	"github.com/perithompson/lockbox/internal/client"
	"github.com/perithompson/lockbox/internal/ident"
	"github.com/perithompson/lockbox/internal/policy"
	"github.com/perithompson/lockbox/internal/provider"
	"github.com/perithompson/lockbox/internal/provider/command"
	"github.com/perithompson/lockbox/internal/provider/keychain"
	"github.com/perithompson/lockbox/internal/provider/onepassword"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	switch os.Args[1] {
	case "unlock":
		unlock(os.Args[2:])
	case "lock":
		lockCmd(os.Args[2:])
	case "reload":
		reloadCmd(os.Args[2:])
	case "log":
		logCmd(os.Args[2:])
	case "env":
		envCmd(os.Args[2:])
	case "policy":
		policyCmd(os.Args[2:])
	case "run":
		runCmd(os.Args[2:])
	case "explain":
		explainCmd(os.Args[2:])
	default:
		usage()
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `usage:
  lockbox unlock [--policy FILE] [--socket P]   start the broker in this terminal and authorize providers
  lockbox lock [--socket P]                     wipe the secret cache
  lockbox log [--project P] [--server S] [--secret N] [--since 24h|TIME] [--denied] [--json] [--audit FILE]
  lockbox env set NAME | import FILE | delete NAME [--policy FILE]   (macOS keychain secrets; values only via the terminal)
  lockbox reload [--socket P]                   re-read the policy; widening changes need approval on the unlock terminal
  lockbox policy check [--policy FILE]          validate a policy without starting the broker
  lockbox policy from-link 'URL' --alias A --secret S [--field LABEL | --list-fields]
                                                print a policy snippet from a 1Password link (never writes policy)
  lockbox run [--socket P] [--kind mcp-stdio|command] -- CMD [ARGS...]
  lockbox explain [--socket P] [--json]`)
	os.Exit(64)
}

func unlock(args []string) {
	fs := flag.NewFlagSet("unlock", flag.ExitOnError)
	pol := fs.String("policy", "", "policy file (default ~/.config/lockbox/policy.json)")
	sock := fs.String("socket", "", "socket path (default ~/.lockbox/broker.sock)")
	appr := fs.String("approved", "", "record of the last approved policy (default ~/.lockbox/approved-policy.json)")
	aud := fs.String("audit", "", "audit log file (default ~/.lockbox/audit.log)")
	fs.Parse(args)
	path := *pol
	if path == "" {
		h, err := os.UserHomeDir()
		if err != nil {
			fatal(err.Error())
		}
		path = h + "/.config/lockbox/policy.json"
	}
	if abs, err := filepath.Abs(path); err == nil {
		path = abs // reload re-reads this file later
	}
	p, err := policy.Load(path)
	if err != nil {
		fatal(err.Error()) // fail to start on any validation error
	}
	// A restart must not load a policy that grants more than the last one the
	// user approved without asking at this terminal first.
	approvedPath := *appr
	if approvedPath == "" {
		if approvedPath, err = approved.DefaultPath(); err != nil {
			fatal(err.Error())
		}
	}
	auditPath := *aud
	if auditPath == "" {
		if auditPath, err = audit.DefaultPath(); err != nil {
			fatal(err.Error())
		}
	}
	alog, err := audit.Open(auditPath) // no audit log, no broker: decisions must be recorded
	if err != nil {
		fatal("cannot open the audit log: " + err.Error())
	}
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
		fatal(gerr.Error() + "; not starting")
	}
	if err := approved.Save(approvedPath, p.Raw); err != nil {
		fatal("could not record the approved policy: " + err.Error())
	}
	sp := socketPath(*sock)
	ln, err := broker.Listen(sp)
	if err != nil {
		fatal(err.Error())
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
		Providers: buildProviders(p),
		Log:       os.Stderr,
	}
	if err := alog.Log(audit.Event{Event: "broker_start", PolicyHash: p.Hash}); err != nil {
		fatal("cannot write the audit log: " + err.Error())
	}
	fatal(s.Serve(ln).Error())
}

// buildProviders registers the providers the policy needs and performs the
// first authorization at this terminal. Any failure (op missing, op exits
// non-zero) stops unlock: the broker does not start half-authorized.
func buildProviders(p *policy.Policy) provider.Registry {
	reg := provider.Registry{}
	used := map[string]bool{} // 1password account aliases referenced by secrets
	for _, s := range p.Secrets {
		switch s.Provider {
		case "1password":
			used[s.Account] = true
		case "command":
			reg["command"] = &command.Command{}
		case "keychain":
			if runtime.GOOS != "darwin" {
				fatal("the policy has keychain secrets, but the keychain provider is only available on macOS")
			}
			reg["keychain"] = &keychain.Keychain{}
		}
	}
	if len(used) == 0 {
		return reg
	}
	bin, err := exec.LookPath("op")
	if err != nil {
		fatal("`op` not found on PATH, but the policy has 1Password secrets")
	}
	if bin, err = filepath.Abs(bin); err != nil {
		fatal(err.Error())
	}
	op := &onepassword.OnePassword{Bin: bin}
	reg["1password"] = op
	aliases := make([]string, 0, len(used))
	for a := range used {
		aliases = append(aliases, a)
	}
	sort.Strings(aliases)
	for _, alias := range aliases {
		acc := p.Accounts[alias]
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		err := op.Authorize(ctx, provider.Account{Alias: alias, Kind: acc.Kind, ID: acc.ID})
		cancel()
		if err != nil {
			fatal(fmt.Sprintf("1password account %q not authorized: %v", alias, err))
		}
		fmt.Fprintf(os.Stderr, "lockbox: 1password account %q authorized\n", alias)
	}
	return reg
}

func policyCmd(args []string) {
	if len(args) > 0 && args[0] == "check" {
		fs := flag.NewFlagSet("policy check", flag.ExitOnError)
		pol := fs.String("policy", "", "policy file (default ~/.config/lockbox/policy.json)")
		fs.Parse(args[1:])
		path := *pol
		if path == "" {
			h, err := os.UserHomeDir()
			if err != nil {
				fatal(err.Error())
			}
			path = h + "/.config/lockbox/policy.json"
		}
		if _, err := policy.Load(path); err != nil {
			fatal(err.Error())
		}
		fmt.Println("policy ok:", path)
		return
	}
	if len(args) == 0 || args[0] != "from-link" {
		usage()
	}
	args = args[1:]
	link := ""
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") { // URL first, flags after
		link, args = args[0], args[1:]
	}
	fs := flag.NewFlagSet("policy from-link", flag.ExitOnError)
	alias := fs.String("alias", "", "account alias to use in policy (required)")
	secret := fs.String("secret", "", "secret name to use in policy (required)")
	field := fs.String("field", "", "field label (or section/label) to read")
	list := fs.Bool("list-fields", false, "list the item's field labels and types (never values) and exit")
	fs.Parse(args)
	if link == "" {
		link = fs.Arg(0)
	}
	if link == "" {
		fatal("missing link (quote it: the URL contains '&')")
	}
	l, err := onepassword.ParseLink(link)
	if err != nil {
		fatal(err.Error())
	}
	if *list {
		bin, err := exec.LookPath("op")
		if err != nil {
			fatal("`op` not found on PATH")
		}
		if bin, err = filepath.Abs(bin); err != nil {
			fatal(err.Error())
		}
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		fields, err := (&onepassword.OnePassword{Bin: bin}).ListFields(ctx,
			provider.Account{Alias: *alias, Kind: "desktop", ID: l.Account}, l.Vault, l.Item)
		if err != nil {
			fatal(err.Error())
		}
		for _, f := range fields {
			name := f.Label
			if f.Section != "" {
				name = f.Section + "/" + f.Label
			}
			fmt.Printf("%s\t%s\n", name, f.Type)
		}
		return
	}
	if *alias == "" || *secret == "" {
		fatal("--alias and --secret are required")
	}
	out, err := onepassword.Snippet(l, *alias, *secret, *field)
	if err != nil {
		fatal(err.Error())
	}
	fmt.Println(out)
	fmt.Fprintln(os.Stderr, "lockbox: snippet only; nothing was written. Merge it into policy.json yourself.")
	if *field == "" {
		fmt.Fprintln(os.Stderr, "lockbox: replace <field>, or rerun with --list-fields to see the labels.")
	}
}

func logCmd(args []string) {
	fs := flag.NewFlagSet("log", flag.ExitOnError)
	project := fs.String("project", "", "only this project (or \"folder <path>\")")
	server := fs.String("server", "", "only this server definition")
	secret := fs.String("secret", "", "only events about this secret")
	since := fs.String("since", "", "only events since a duration ago (24h) or an RFC 3339 time")
	denied := fs.Bool("denied", false, "only denials")
	asJSON := fs.Bool("json", false, "JSON lines")
	aud := fs.String("audit", "", "audit log file (default ~/.lockbox/audit.log)")
	fs.Parse(args)
	f := audit.Filter{Project: *project, Server: *server, Secret: *secret, DeniedOnly: *denied}
	if *since != "" {
		if d, err := time.ParseDuration(*since); err == nil {
			f.Since = time.Now().Add(-d)
		} else if t, err := time.Parse(time.RFC3339, *since); err == nil {
			f.Since = t
		} else {
			fatal("--since must be a duration like 24h or an RFC 3339 time")
		}
	}
	path := *aud
	if path == "" {
		var err error
		if path, err = audit.DefaultPath(); err != nil {
			fatal(err.Error())
		}
	}
	events, skipped, err := audit.Read(path)
	if err != nil {
		fatal("cannot read the audit log: " + err.Error())
	}
	for _, e := range events {
		if !f.Match(e) {
			continue
		}
		if *asJSON {
			b, _ := json.Marshal(e)
			fmt.Println(string(b))
		} else {
			fmt.Println(audit.Text(e))
		}
	}
	if skipped > 0 {
		fmt.Fprintf(os.Stderr, "lockbox: %d malformed audit lines skipped\n", skipped)
	}
}

func reloadCmd(args []string) {
	fs := flag.NewFlagSet("reload", flag.ExitOnError)
	sock := fs.String("socket", "", "socket path")
	fs.Parse(args)
	os.Exit(client.Reload(socketPath(*sock), os.Stdout, os.Stderr))
}

func lockCmd(args []string) {
	fs := flag.NewFlagSet("lock", flag.ExitOnError)
	sock := fs.String("socket", "", "socket path")
	fs.Parse(args)
	os.Exit(client.Lock(socketPath(*sock), os.Stdout, os.Stderr))
}

func runCmd(args []string) {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	sock := fs.String("socket", "", "socket path")
	kind := fs.String("kind", "", "hint: mcp-stdio shows the status stub on denial; display only, not a policy input")
	fs.Parse(args)
	argv := fs.Args()
	if len(argv) == 0 {
		usage()
	}
	if *kind != "" && *kind != "mcp-stdio" && *kind != "command" {
		fatal("--kind must be mcp-stdio or command")
	}
	os.Exit(client.Run(client.RunOptions{
		Socket: socketPath(*sock), Kind: *kind, Argv: argv, Environ: os.Environ(),
		Stdin: os.Stdin, Stdout: os.Stdout, Stderr: os.Stderr,
	}))
}

func explainCmd(args []string) {
	fs := flag.NewFlagSet("explain", flag.ExitOnError)
	sock := fs.String("socket", "", "socket path")
	asJSON := fs.Bool("json", false, "JSON output")
	fs.Parse(args)
	os.Exit(client.Explain(socketPath(*sock), *asJSON, os.Stdout, os.Stderr))
}

func socketPath(flagVal string) string {
	if flagVal != "" {
		return flagVal
	}
	p, err := broker.DefaultSocket()
	if err != nil {
		fatal(err.Error())
	}
	return p
}

func fatal(msg string) {
	fmt.Fprintln(os.Stderr, "lockbox:", msg)
	os.Exit(1)
}
