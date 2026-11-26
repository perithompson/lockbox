# lockbox

**Policy-gated secrets for coding agents and MCP servers.**

Lockbox keeps secrets in a local broker and starts a command with only the secrets its *folder or project* is granted. No `.env` files, no ambient shell secrets, and agents never need to talk to your password manager.

![lockbox demo](demo/demo.gif)

> The demo uses fake secrets and a stand-in for the 1Password CLI. Re-record it with `demo/record.sh`.

## Why

Coding agents and MCP servers need API keys, but the usual ways of giving them out leak:

- `.env` files sit in plaintext inside repos and get read, committed or pasted.
- Exported shell variables reach every process an agent starts.
- Password-manager CLIs often refuse, or cannot authenticate, when an agent calls them.

Lockbox puts one human-controlled policy between agents and secrets.

## How it works

```
 agent / Claude Code ──► lockbox run -- <command> ──► Broker ──► provider (1Password via `op`)
                                  │                      │
                                  │             policy.json decides:
                                  │             who (git project or exact folder),
                                  │             what (program), which secrets
                                  ▼
              command runs with ONLY the granted secrets in its environment;
              anything it prints is scrubbed of those values
```

- **Identity** comes from the operating system, not from what a client claims: the caller's process, working directory and git remote. A project is a git remote *and* an allowed checkout root; a plain folder can be granted by exact path.
- **Launch is all-or-nothing.** If any secret fails to load, the command never starts.
- **Output is redacted** (exact values, raw and JSON-escaped, even split across chunks). Redaction is best-effort; see the security notes.
- **You approve widening.** New access takes effect only after you say yes at the terminal running `lockbox unlock`, on reload and on restart.
- When a launch is denied, agents get a stable `{code, reason, next_step}` (or a one-tool MCP stub) telling them to stop and ask you.

## Quick start

Requires Go 1.25+ and, for 1Password, the `op` CLI with desktop-app integration. Developed and tested on macOS; Linux is untested.

```sh
git clone https://github.com/perithompson/lockbox && cd lockbox
go build -o lockbox ./cmd/lockbox          # put it on your PATH
```

Write `~/.config/lockbox/policy.json` (strict JSON; unknown or duplicate keys are rejected):

```json
{
  "accounts": {"work": {"provider": "1password", "kind": "desktop", "id": "<your account id>"}},
  "secrets":  {"api_token": {"provider": "1password", "account": "work", "ref": "op://<vault-id>/<item-id>/credential"}},
  "servers":  {"shell": {"kind": "command", "executable": "any", "args": "any"}},
  "roots":    ["/Users/me/code"],
  "projects": {"github.com/acme/api": [{"server": "shell", "env": {"API_TOKEN": "api_token"}}]}
}
```

```sh
lockbox policy check            # validate without starting anything
lockbox unlock                  # start the broker in this terminal; approve the policy
lockbox explain                 # in a project: what it is granted (names only)
lockbox log --denied            # what was refused, and why (audit log)
lockbox run -- sh -c 'curl -H "Authorization: Bearer $API_TOKEN" https://api.example.com/x'
```

Settings (`--socket`, `--policy`, `--approved`, `--audit`) can also come from `LOCKBOX_*` environment variables or `~/.config/lockbox/config.{json,yaml,toml}`; `lockbox --help` lists everything and `lockbox completion` prints shell completions.

Put `$API_TOKEN` in single quotes: secrets arrive only as environment variables, never on the command line. After editing the policy, run `lockbox reload`; a widening change waits for your `y` in the `unlock` terminal.

Prefer a form to hand-editing JSON? `lockbox ui` starts a localhost-only web editor for `policy.json` (accounts, secrets, servers, roots, grants, or the raw JSON) and opens it in your browser; saving validates and backs up the file the same as everywhere else, but applying the change is still `lockbox reload`. See [ADR 0012](docs/adr/0012-policy-writer-local-web-ui.md).

No password manager? Use the macOS Keychain: give the secret `"provider": "keychain"` (see [ADR 0008](docs/adr/0008-keychain-via-security-tool.md)), then `lockbox env set api_token` stores it from a hidden terminal prompt, and `lockbox env import .env` moves a `.env` file in (it asks before deleting the file).

Already use `pass`, `age`, `sops`, `vault` or a cloud CLI? A secret can be a command lockbox runs for you (scrubbed environment, no terminal, output never logged; you approve the full command line):

```json
"secrets": {"api_key": {"provider": "command", "command": ["/opt/homebrew/bin/pass", "show", "work/api-key"], "inherit": ["PASSWORD_STORE_DIR"]}}
```

Typical recipes (`pass show …`, `age -d -i key.txt file.age`, `sops -d --extract '["key"]' file.yaml`) fit this shape; only the macOS `security` tool has been tried here. Details in [ADR 0009](docs/adr/0009-command-provider.md).

Have a 1Password item link? `lockbox policy from-link '<link>' --alias work --secret api_token --list-fields` lists the item's field labels (never values) and prints the policy snippet to paste.

### MCP servers

```sh
claude mcp add my-server -- lockbox run --kind mcp-stdio -- /abs/path/to/server --read-only
```

Grant the server by executable in `servers` (`"kind": "mcp-stdio"`, an absolute path and an argument prefix). Where it appears is Claude Code's setting; where it gets secrets is your policy. Without a grant it connects as a one-tool stub that explains why.

### Agent skill

`skills/lockbox-policy/SKILL.md` teaches an agent the error contract and the add-a-secret flow. Install it with `ln -s "$PWD/skills/lockbox-policy" ~/.claude/skills/lockbox-policy`.

## Security notes

Lockbox is a **guardrail, not a boundary against malware running as you** ([ADR 0001](docs/adr/0001-project-scoping-is-a-guardrail.md)).

- It stops accidents and ambient leakage: secrets in the wrong repo, in `.env` files, in an agent's transcript, in unrelated processes.
- A process that already runs as you in a granted place can still use that grant, and today the broker hands secret values to a client that passes the identity check. [The broker-spawns-servers proposal](docs/proposals/broker-spawns-servers.md) would close that gap.
- `"executable": "any"` means every program run in that place receives the secrets ([ADR 0007](docs/adr/0007-unbound-command-servers.md)). Prefer bound servers for credentials that must stay with one tool.
- Redaction is best-effort: base64, URL-encoded or split values can evade it.

## Status

Early and in daily use by its author. Working: policy, `unlock`/`lock`/`reload`/`run`/`explain`, 1Password provider (desktop app), macOS Keychain provider with `lockbox env set/import/delete`, command provider (any program that prints the secret), TTL cache, exact-folder and project grants, approved-policy record, MCP stub, audit log with `lockbox log`, a local web policy editor with `lockbox ui`. Planned: environment capture, `doctor`, request queue, release packaging. See [docs/design.md](docs/design.md) for status and open questions.

## Docs

[Design](docs/design.md) · [Glossary](GLOSSARY.md) · [Decisions (ADRs)](docs/adr/) · [Proposals](docs/proposals/)

## Contributing

The security-critical core (`internal/`, `providers/`) is standard library only; cobra and viper are confined to `cmd/lockbox` ([ADR 0010](docs/adr/0010-cobra-viper-and-providers-layout.md)). `go vet ./... && go test -race -count=1 ./...`. Read [AGENTS.md](AGENTS.md) for the invariants (secrets never printed or logged, policy belongs to the human, fail closed) before changing behaviour.

## License

[MIT](LICENSE)
