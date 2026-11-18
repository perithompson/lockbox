package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"github.com/spf13/cobra"

	"github.com/perithompson/lockbox/internal/policy"
	"github.com/perithompson/lockbox/providers"
	"github.com/perithompson/lockbox/providers/onepassword"
)

func newPolicyCmd() *cobra.Command {
	root := &cobra.Command{Use: "policy", Short: "Check a policy or draft a snippet (never writes the policy)"}

	check := &cobra.Command{
		Use:   "check",
		Short: "Validate a policy without starting the broker",
		Args:  noArgs,
		RunE: func(*cobra.Command, []string) error {
			if _, err := policy.Load(setting("policy")); err != nil {
				return err
			}
			fmt.Println("policy ok:", setting("policy"))
			return nil
		},
	}
	settingFlag(check, "policy", "policy file (default ~/.config/lockbox/policy.json)")

	var alias, secret, field string
	var list bool
	fromLink := &cobra.Command{
		Use:   "from-link 'URL'",
		Short: "Print a policy snippet from a 1Password item link (quote the link: it contains '&')",
		Args:  exactArgs(1, "the 1Password link, in quotes"),
		RunE: func(_ *cobra.Command, args []string) error {
			l, err := onepassword.ParseLink(args[0])
			if err != nil {
				return err
			}
			if list {
				bin, err := exec.LookPath("op")
				if err != nil {
					return fmt.Errorf("`op` not found on PATH")
				}
				if bin, err = filepath.Abs(bin); err != nil {
					return err
				}
				ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
				defer cancel()
				fields, err := (&onepassword.OnePassword{Bin: bin}).ListFields(ctx,
					providers.Account{Alias: alias, Kind: "desktop", ID: l.Account}, l.Vault, l.Item)
				if err != nil {
					return err
				}
				for _, f := range fields {
					name := f.Label
					if f.Section != "" {
						name = f.Section + "/" + f.Label
					}
					fmt.Printf("%s\t%s\n", name, f.Type)
				}
				return nil
			}
			if alias == "" || secret == "" {
				return usageError{"--alias and --secret are required"}
			}
			out, err := onepassword.Snippet(l, alias, secret, field)
			if err != nil {
				return err
			}
			fmt.Println(out)
			fmt.Fprintln(os.Stderr, "lockbox: snippet only; nothing was written. Merge it into policy.json yourself.")
			if field == "" {
				fmt.Fprintln(os.Stderr, "lockbox: replace <field>, or rerun with --list-fields to see the labels.")
			}
			return nil
		},
	}
	fromLink.Flags().StringVar(&alias, "alias", "", "account alias to use in the policy (required)")
	fromLink.Flags().StringVar(&secret, "secret", "", "secret name to use in the policy (required)")
	fromLink.Flags().StringVar(&field, "field", "", "field label (or section/label) to read")
	fromLink.Flags().BoolVar(&list, "list-fields", false, "list the item's field labels and types (never values) and exit")

	root.AddCommand(check, fromLink)
	return root
}
