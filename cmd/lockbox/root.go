package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
)

// settingKeys are the only settings: file paths. Everything else is a flag of
// one command. Precedence: flag, LOCKBOX_<KEY> environment variable, config
// file, built-in default.
var settingKeys = []string{"socket", "policy", "approved", "audit"}

// cfg holds the resolved settings for the running command.
var cfg = viper.New()

func newRootCmd() *cobra.Command {
	root := &cobra.Command{
		Use:   "lockbox",
		Short: "Policy-gated secrets for coding agents and MCP servers",
		Long: `Lockbox keeps secrets in a local broker and starts a command with only the
secrets its folder or project is granted.

Settings (socket, policy, approved, audit) come from flags, LOCKBOX_* environment
variables, or an optional config file (~/.config/lockbox/config.json, .yaml or
.toml, or --config FILE), in that order. The policy itself is strict JSON read by
lockbox's own loader, never by the settings library.`,
		SilenceUsage:  true,
		SilenceErrors: true,
		Version:       version,
		PersistentPreRunE: func(cmd *cobra.Command, _ []string) error {
			return loadSettings(cmd)
		},
	}
	root.PersistentFlags().String("config", "", "settings file (default ~/.config/lockbox/config.{json,yaml,toml})")
	root.SetFlagErrorFunc(func(_ *cobra.Command, err error) error { return usageError{err.Error()} })
	root.AddCommand(newUnlockCmd(), newLockCmd(), newReloadCmd(), newRunCmd(), newExplainCmd(),
		newLogCmd(), newEnvCmd(), newPolicyCmd(), newUICmd())
	return root
}

// version is set at build time (-ldflags "-X main.version=...").
var version = "dev"

// settingFlag registers a path setting flag on cmd. The default is empty on
// purpose: the real default lives in loadSettings so every source is ordered
// in one place.
func settingFlag(cmd *cobra.Command, key, usage string) {
	cmd.Flags().String(key, "", usage)
}

func loadSettings(cmd *cobra.Command) error {
	cfg = viper.New()
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	cfg.SetDefault("socket", filepath.Join(home, ".lockbox", "broker.sock"))
	cfg.SetDefault("policy", filepath.Join(home, ".config", "lockbox", "policy.json"))
	cfg.SetDefault("approved", filepath.Join(home, ".lockbox", "approved-policy.json"))
	cfg.SetDefault("audit", filepath.Join(home, ".lockbox", "audit.log"))
	cfg.SetEnvPrefix("LOCKBOX")
	cfg.AutomaticEnv()
	cmd.Flags().VisitAll(func(f *pflag.Flag) {
		for _, k := range settingKeys {
			if f.Name == k {
				cfg.BindPFlag(k, f)
			}
		}
	})
	if explicit, _ := cmd.Flags().GetString("config"); explicit != "" {
		cfg.SetConfigFile(explicit)
	} else {
		cfg.SetConfigName("config")
		cfg.AddConfigPath(filepath.Join(home, ".config", "lockbox"))
	}
	if err := cfg.ReadInConfig(); err != nil {
		var nf viper.ConfigFileNotFoundError
		if !errors.As(err, &nf) {
			return fmt.Errorf("settings file: %w", err)
		}
	}
	allowed := map[string]bool{}
	for _, k := range settingKeys {
		allowed[k] = true
	}
	for _, k := range cfg.AllKeys() {
		if !allowed[k] {
			return fmt.Errorf("settings file: unknown setting %q (allowed: socket, policy, approved, audit)", k)
		}
	}
	return nil
}

// setting returns a resolved path setting.
func setting(key string) string { return cfg.GetString(key) }

func exactArgs(n int, what string) cobra.PositionalArgs {
	return func(c *cobra.Command, a []string) error {
		if len(a) != n {
			return usageError{fmt.Sprintf("%s needs %s", c.CommandPath(), what)}
		}
		return nil
	}
}

func noArgs(c *cobra.Command, a []string) error {
	if len(a) != 0 {
		return usageError{fmt.Sprintf("%s takes no arguments", c.CommandPath())}
	}
	return nil
}
