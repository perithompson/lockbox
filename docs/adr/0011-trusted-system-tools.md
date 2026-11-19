# 0011 — The Broker runs system tools only from root-owned paths, and op only if root-owned or signed by 1Password

Status: accepted

## Context
The Broker runs `git` (to identify every caller), `ps` (for the audit parent chain) and `op` (to fetch 1Password secrets). `git` and `ps` were run by bare name. `exec.Command` resolves a bare name with the Broker's own `PATH` when the command is built, so the `PATH` written into `cmd.Env` never chose the binary. `op` was found with `exec.LookPath` on the unlock terminal's `PATH`. Any process running as the user can drop a file into a user-writable `PATH` directory (`~/.local/bin`, `~/go/bin`, `/opt/homebrew/bin`). A planted `git` decided every caller's project; a planted `op` saw every reference and value, and its children ran in the session the user had approved for 1Password at unlock.

## Decision
- `git` and `ps` run only from fixed candidate paths (`/usr/bin/git`, `/bin/git`; `/bin/ps`, `/usr/bin/ps`), and only when the resolved file and every directory above it are owned by root and not writable by group or others (`internal/sysbin`). The resolved path is what runs. Without a trusted `git` no caller is a project (folder grants still work); without a trusted `ps` the audit chain is empty.
- `op` is still found on `PATH` (installations differ), then accepted only if it passes the same root-owned check, or, on macOS, its code signature satisfies `anchor apple generic and certificate leaf[subject.OU] = "2BUA8C4S2C"` (1Password's Team ID), checked with `/usr/bin/codesign`. Anything else stops `unlock` (and `policy from-link --list-fields`) with an error that names the path. `unlock` prints the path it will use. The check runs again before every `op` call, and the resolved path, not the `PATH` symlink, is what runs.

## Alternatives considered
- **Setting `PATH` in `cmd.Env`:** what the code did; it does not affect the lookup.
- **Pinning `op`'s path in the policy (shown in approval):** binds it, but a path in a user-writable directory can still have its file replaced; the ownership or signature check is what makes the binding mean something. It can be added later.
- **Refusing every `op` outside a root-owned directory:** simplest, but breaks the Homebrew cask install on macOS, which lives under the user-owned `/opt/homebrew`.

## Consequences
- An `op` installed under a user-owned directory on Linux (for example Homebrew on Linux) is refused; install the system package instead.
- On macOS the signature case is a time-of-check to time-of-use check on a user-writable file: re-checking before each run narrows the window, it does not close it. ADR 0001 still applies: a process running as the user can also replace the `lockbox` binary itself.
- Each `op` call outside a root-owned directory costs one short `codesign` run (fetches are cached, so this is rare).
- Not yet verified against a real 1Password-signed `op` here (none installed); the requirement mechanism is tested with Apple's own binaries.
