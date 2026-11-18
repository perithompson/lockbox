# 0008 — Keychain provider drives `/usr/bin/security`, not the Security framework

Status: accepted

## Context
The brief allows the macOS Keychain provider to write through the Security framework with cgo, or through the interactive form of the `security` tool, and requires that values never appear in a command line (other processes can read arguments). The project is standard library only, one binary, and meant to build without a C toolchain or a Mac-specific cross-compile.

## Decision
The provider shells out to `/usr/bin/security` (absolute path, so `PATH` cannot redirect it) and uses no cgo.
- **Write:** `security -i` with one command on **stdin**, the value hex-encoded (`add-generic-password -a <item> -s lockbox -X <hex> -U`). The value is never an argument. A keychain file path is double-quoted and restricted to characters that cannot break the line (no quotes, backslashes or control characters). `security -i` does not reliably report failure, so every write is read back and compared.
- **Read:** `find-generic-password -s lockbox -a <item> -w` (value on stdout); not found is exit 44. Errors never include the tool's stderr.
- **Items:** service `lockbox`, account = the policy secret's `ref` (letters, digits, `.`, `_`, `-`). A keychain account is `kind: "login"` (the default login keychain) or `kind: "file"` with an absolute keychain file as `id`, for a dedicated keychain with its own lock policy.
- `lockbox env set NAME` (hidden, twice), `env import FILE` (store, verify, print names, offer deletion only on a typed `delete`, and only when every entry was stored) and `env delete NAME` take values from the terminal only.

## Alternatives considered
- **cgo and the Security framework.** Allows an access control list that trusts only the lockbox binary, so other processes (including `security`) trigger a user prompt. Costs: a C toolchain, release builds on macOS runners, and a stable code signature (an unsigned Go binary's identity changes on every build, re-prompting). Deferred, not rejected.
- **`security add-generic-password -w <value>`:** puts the value in argv. Forbidden.
- **`security ... -w` with no value (terminal prompt):** reads from `/dev/tty`, so it cannot be driven without a pseudo-terminal.

## Consequences
- **Weaker access control than a trusted-application ACL:** an item created through `security` is readable by any process of the user that runs `security find-generic-password -w` (the tool is the item's trusted application, so no prompt). The Keychain provider hides secrets from files and the environment; it does not stop a process that knows the item name. A dedicated keychain file (locked when idle) or the future cgo path narrows this.
- Item names (the policy `ref`s) are not secret but are discoverable through the keychain.
- A non-UTF-8 value may be returned by `-w` in a different form; values are expected to be text.
- Builds everywhere; the provider only works on macOS (`unlock` refuses a policy with keychain secrets elsewhere).
