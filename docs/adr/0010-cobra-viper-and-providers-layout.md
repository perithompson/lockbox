# 0010 — Cobra and viper for the CLI; providers as top-level packages

Status: accepted (user decision). Supersedes the "standard library only" constraint for `cmd/lockbox`; the core stays standard library only.

## Context
The first design (and ADR 0004) chose no third-party modules. The user wants a conventional CLI (cobra, viper) and the providers laid out on their own rather than under `internal/`.

## Decision
- **cobra** runs every command: flags, `--help`, shell completion, `--version`. Usage mistakes exit 64. `run` stops flag parsing at the first non-flag argument, so `lockbox run sh -c '…'` and `lockbox run -- sh -c '…'` both pass `-c` to the command.
- **viper supplies settings only**: `socket`, `policy`, `approved` and `audit` (file paths). Precedence is flag, then `LOCKBOX_<KEY>` environment variable, then an optional config file (`~/.config/lockbox/config.{json,yaml,toml}` or `--config FILE`), then the default. The settings file is strict about its keys: an unknown key is an error.
- **The policy never goes through viper.** Viper matches keys case-insensitively, merges sources, and keeps the last of duplicate keys; the policy relies on duplicate-key rejection, exact keys, and a hash of the raw bytes for diffs and the approved record. `policy.Load` stays the only reader.
- **Third-party modules are confined to `cmd/lockbox`.** `internal/` and `providers/` import only the standard library and this module; `internal/depcheck` fails the build if that changes.
- **Providers** live in `providers/`: the interface and registry in `providers/providers.go`, one package per backend (`onepassword`, `keychain`, `command`).

## Alternatives considered
- **Standard library only (the original choice):** smallest supply-chain surface, but hand-written subcommand parsing and no completion.
- **Cobra without viper:** fewer dependencies, but no environment or config-file settings.
- **Viper for the policy too:** rejected above.

## Consequences
- 31 modules appear in the build graph (cobra, viper and their transitives, including YAML and TOML parsers the policy format deliberately avoids). They are only reachable from the CLI, but they are in the binary. Keep them updated and scan them (`govulncheck`); a vulnerability scan was not run when this change was made.
- Settings can now be redirected by environment or config file. That includes the `approved` record path used by the start-up gate: a process that can set the Broker's environment or write `~/.config/lockbox/config.*` can already edit the policy and the record, so no new capability, but the config file is one more file to guard (the skill's deny rules cover `~/.config/lockbox/**`).
- `lockbox --help` and `lockbox completion` are new; flag names are unchanged.
