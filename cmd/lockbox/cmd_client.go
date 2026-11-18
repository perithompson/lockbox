package main

import (
	"os"

	"github.com/spf13/cobra"

	"github.com/perithompson/lockbox/internal/client"
)

func codeErr(code int) error {
	if code == 0 {
		return nil
	}
	return exitCode(code)
}

func newLockCmd() *cobra.Command {
	c := &cobra.Command{
		Use:   "lock",
		Short: "Wipe the secret cache (the broker keeps running)",
		Args:  noArgs,
		RunE: func(*cobra.Command, []string) error {
			return codeErr(client.Lock(setting("socket"), os.Stdout, os.Stderr))
		},
	}
	settingFlag(c, "socket", "broker socket (default ~/.lockbox/broker.sock)")
	return c
}

func newReloadCmd() *cobra.Command {
	c := &cobra.Command{
		Use:   "reload",
		Short: "Re-read the policy; widening changes need approval on the unlock terminal",
		Args:  noArgs,
		RunE: func(*cobra.Command, []string) error {
			return codeErr(client.Reload(setting("socket"), os.Stdout, os.Stderr))
		},
	}
	settingFlag(c, "socket", "broker socket (default ~/.lockbox/broker.sock)")
	return c
}

func newExplainCmd() *cobra.Command {
	var asJSON bool
	c := &cobra.Command{
		Use:   "explain",
		Short: "Show what the current folder or project is granted (names only, never values)",
		Args:  noArgs,
		RunE: func(*cobra.Command, []string) error {
			return codeErr(client.Explain(setting("socket"), asJSON, os.Stdout, os.Stderr))
		},
	}
	settingFlag(c, "socket", "broker socket (default ~/.lockbox/broker.sock)")
	c.Flags().BoolVar(&asJSON, "json", false, "JSON output")
	return c
}

func newRunCmd() *cobra.Command {
	var kind string
	c := &cobra.Command{
		Use:   "run [flags] -- COMMAND [ARGS...]",
		Short: "Run a command with only the secrets this folder or project is granted",
		Long: `Run a command with only the secrets this folder or project is granted.
Secrets arrive as environment variables, so a command that needs one on its
command line must read it inside a shell, in single quotes:

  lockbox run -- sh -c 'curl -H "Authorization: Bearer $API_TOKEN" https://api.example.com'`,
		Args: func(c *cobra.Command, a []string) error {
			if len(a) == 0 {
				return usageError{"lockbox run needs a command after --"}
			}
			return nil
		},
		RunE: func(_ *cobra.Command, argv []string) error {
			if kind != "" && kind != "mcp-stdio" && kind != "command" {
				return usageError{"--kind must be mcp-stdio or command"}
			}
			return codeErr(client.Run(client.RunOptions{
				Socket: setting("socket"), Kind: kind, Argv: argv, Environ: os.Environ(),
				Stdin: os.Stdin, Stdout: os.Stdout, Stderr: os.Stderr,
			}))
		},
	}
	// Stop flag parsing at the first non-flag argument, so the command's own
	// flags (sh -c ...) are never mistaken for lockbox flags, with or without "--".
	c.Flags().SetInterspersed(false)
	settingFlag(c, "socket", "broker socket (default ~/.lockbox/broker.sock)")
	c.Flags().StringVar(&kind, "kind", "", "hint: mcp-stdio shows the status stub on denial (display only, not a policy input)")
	return c
}
