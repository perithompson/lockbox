package main

import (
	"encoding/json"
	"fmt"
	"os"
	"time"

	"github.com/spf13/cobra"

	"github.com/perithompson/lockbox/internal/audit"
)

func newLogCmd() *cobra.Command {
	var project, server, secret, since string
	var denied, asJSON bool
	c := &cobra.Command{
		Use:   "log",
		Short: "Show the audit log (names only, never values)",
		Args:  noArgs,
		RunE: func(*cobra.Command, []string) error {
			f := audit.Filter{Project: project, Server: server, Secret: secret, DeniedOnly: denied}
			if since != "" {
				if d, err := time.ParseDuration(since); err == nil {
					f.Since = time.Now().Add(-d)
				} else if t, err := time.Parse(time.RFC3339, since); err == nil {
					f.Since = t
				} else {
					return usageError{"--since must be a duration like 24h or an RFC 3339 time"}
				}
			}
			events, skipped, err := audit.Read(setting("audit"))
			if err != nil {
				return fmt.Errorf("cannot read the audit log: %w", err)
			}
			for _, e := range events {
				if !f.Match(e) {
					continue
				}
				if asJSON {
					b, _ := json.Marshal(e)
					fmt.Println(string(b))
				} else {
					fmt.Println(audit.Text(e))
				}
			}
			if skipped > 0 {
				fmt.Fprintf(os.Stderr, "lockbox: %d malformed audit lines skipped\n", skipped)
			}
			return nil
		},
	}
	settingFlag(c, "audit", "audit log file (default ~/.lockbox/audit.log)")
	c.Flags().StringVar(&project, "project", "", "only this project (or \"folder <path>\")")
	c.Flags().StringVar(&server, "server", "", "only this server definition")
	c.Flags().StringVar(&secret, "secret", "", "only events about this secret")
	c.Flags().StringVar(&since, "since", "", "only events since a duration ago (24h) or an RFC 3339 time")
	c.Flags().BoolVar(&denied, "denied", false, "only denials")
	c.Flags().BoolVar(&asJSON, "json", false, "JSON lines")
	return c
}
