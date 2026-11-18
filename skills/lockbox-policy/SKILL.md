---
name: lockbox-policy
description: Lockbox grants. Use when the user wants a secret, API key or 1Password item available to a folder, repo or MCP server through lockbox; when `lockbox run` answers denied, locked or unavailable; or when editing lockbox's policy.json.
---

# Lockbox policy

Lockbox holds secrets in a local Broker and starts commands with only the secrets their caller is granted. The policy file decides who gets what; the human approves every widening.

## Contract when lockbox answers

`lockbox run` replies with JSON `{code, reason, next_step}` (or, for MCP servers, a `lockbox_status` tool saying the same). Follow `next_step`:

- `denied`: stop. Ask the user to add the grant. The value lives only where lockbox puts it.
- `locked`: ask the user to run `lockbox unlock` in their own terminal, then retry once.
- `unavailable`: retry once; if it repeats, tell the user.

## Add a secret for a place (the user gave a 1Password link)

Done when `lockbox explain` run in the target place lists the new env var names and a test launch prints them redacted.

1. Pick the place: a git project (covers all its worktrees), or an exact folder (`folders`, no subfolders) for non-git directories.
2. List the item's field labels: `lockbox policy from-link '<link>' --alias <account> --secret <name> --list-fields`. Quote the link (it contains `&`).
3. Ask the user which field is which when the labels are ambiguous. Map each secret to the env var name the program reads (`grep` for `process.env.` or the tool's docs).
4. Print the snippet: `lockbox policy from-link '<link>' --alias <account> --secret <name> --field <label>`. Merge it into the policy file the user named (default `~/.config/lockbox/policy.json`).
5. Add or reuse a server definition and a grant (below). Back the file up first.
6. `lockbox policy check --policy <file>`; fix every error it names.
7. Tell the user to run `lockbox reload` (or restart with `lockbox unlock` when the lockbox build changed). A widening reload waits for their `y` on the unlock terminal.
8. Verify with a launch that prints only lengths or redacted values.

Secret values stay out of this conversation: list labels with `--list-fields`, and read values only inside lockbox.

## Policy shapes

```json
{
  "accounts": {"work": {"provider": "1password", "kind": "desktop", "id": "<account id from the link>"}},
  "secrets":  {"api_key": {"provider": "1password", "account": "work", "ref": "op://<vault-id>/<item-id>/<field>"}},
  "servers":  {
    "tool":   {"kind": "mcp-stdio", "executable": "/abs/resolved/path", "args": ["--read-only"], "inherit": ["BASE_URL"]},
    "shell":  {"kind": "command", "executable": "any", "args": "any"}
  },
  "roots":    ["/abs/dir/holding/checkouts"],
  "projects": {"github.com/org/repo": [{"server": "shell", "env": {"API_KEY": "api_key"}}]},
  "folders":  {"/abs/exact/folder": [{"server": "tool", "env": {"API_KEY": "api_key"}}]}
}
```

- Bound server: absolute resolved executable plus a non-empty args prefix. Use it for MCP servers.
- `"args": "any"` and `"executable": "any"` (command kind only) are explicit opt-ins that every `explain` flags: any command in that place receives the secrets. Offer them for ad-hoc work such as `curl`, and say what they expose.
- Project keys are `host/org/repo`, lowercase, no `.git`; a project also needs its checkout directory under `roots`.
- `inherit` names non-secret variables passed from the caller (explicit names only). Everything else in the caller's environment is dropped.

## Running something with a secret

Secrets arrive only as environment variables, so a command line that needs one reads it inside a shell, in single quotes:

```
lockbox run -- sh -c 'curl -H "Authorization: Bearer $API_KEY" https://api.example.com/x'
```

Double quotes expand the variable in the caller's shell first, giving an empty value.

For an MCP server in Claude Code, point the entry at `lockbox run --kind mcp-stdio -- /abs/path/to/server <args>`. The Claude config decides where the server shows up; the policy decides where it gets secrets. A global entry without a grant shows only `lockbox_status` outside granted places.

## Gotchas

- To see what lockbox allowed or refused, run `lockbox log --denied` (names only; `--project`, `--server`, `--secret`, `--since 24h` narrow it).
- Policy changes need `lockbox reload`; the Broker reads the file only at start and on reload.
- Executables are resolved paths: a Homebrew `Cellar/<name>/<version>` path changes on upgrade and launches are denied until the policy is updated.
- `"args": []` is rejected; use a non-empty prefix or `"any"`.
- The user edits or approves the policy. Propose changes, apply them only when the user asked for that change in this conversation, and never answer an approval prompt for them.
