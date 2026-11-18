# 0002 — Servers are first-class catalogue entries, bound to a resolved executable

Status: accepted

## Context
MCP servers are normally configured in editable files (`.mcp.json`, `~/.claude.json`). If a grant said only "this Project may have secret X for command Y as written in `.mcp.json`", an agent editing that file could redirect the secret to `curl` or any other program.

## Decision
Servers are catalogue entries in policy with a kind (`mcp-stdio`, `command`), a **resolved executable** and an argument prefix. Every Launch is bound to that executable; Grants reference Server definitions by name. `"args": "any"` is permitted only as an explicit opt-in, never the default, and is flagged by `explain` and `doctor`.

## Alternatives considered
- **Trust the command line from the MCP config**: simplest, but defeated by editing the config.
- **Allowlist by command name only**: PATH-dependent and spoofable; resolved executable is stronger.
- **Per-secret allowlist of commands**: duplicates information across secrets; servers as the unit is easier to audit.

## Consequences
- More up-front policy writing: every server must be defined before it can be granted.
- Argument prefixes can be too strict for tools with variable args; `"args": "any"` is the escape hatch, with visible cost.
- Binding to the executable does not stop a permitted program from misusing a secret it legitimately receives.
- Open: how "resolved executable" is verified (path only vs. also hash) is not decided; see design.md open questions.
