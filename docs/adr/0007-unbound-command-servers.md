# 0007 — Unbound command servers (`"executable": "any"`)

Status: accepted (user decision)

## Context
ADR 0002 binds every launch to a resolved executable so an editable `.mcp.json` cannot redirect secrets to `curl`. For the user's ad-hoc use case (run `curl`, scripts, or any tool in a trusted folder with an API token) that binding gets in the way: they want "this folder may use this secret, whatever it runs", which is how `op run -- <anything>` behaves, but limited to a folder or project.

## Decision
A `command` server may set `"executable": "any"` (and must then set `"args": "any"`; an argument prefix means nothing without a program). Any program launched by a caller that holds the grant receives the grant's secrets. It is an explicit opt-in, never a default, flagged by `explain` (warning and an "ANY PROGRAM" label), and a policy change that introduces it is a widening that needs approval on the unlock terminal. It is rejected for `mcp-stdio` servers, which stay bound. When both a named-executable server and an unbound server match a launch, the named one is preferred if the caller holds its grant.

## Alternatives considered
- **A `sh -c` server with `"args": "any"`**: works without a new concept, but still binds to one shell and needs a wrapper for every command, so it hides the real trade-off rather than naming it.
- **Substituting secrets into command-line arguments** (`{{TOKEN}}`): rejected; values in argv are visible to other processes and break the "never in argv" rule.

## Consequences
- Whoever can run a command in the granted folder (including an agent) can read the secret by running any program that prints its environment. Redaction hides raw values in output but is best-effort (ADR 0005). This is the same exposure `op run` has, bounded here by the folder/project grant.
- Use it only for places and secrets where that is acceptable; prefer bound servers for credentials that must stay with one tool.
- The secret still reaches the program only as an environment variable, so a command that needs it in a header must read it from the environment (`sh -c 'curl -H "Authorization: Bearer $TOKEN" …'`, with the variable inside single quotes so the caller's shell does not expand it first).
