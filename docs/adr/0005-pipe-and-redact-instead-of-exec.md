# 0005 — Pipe-and-redact instead of exec for launched servers

Status: accepted

## Context
`lockbox run -- <command>` could `exec` the target, leaving Lockbox out of the picture, or stay as a parent and proxy stdio. Output from servers lands in agent transcripts, so a server that echoes its environment would leak secrets to the model.

## Decision
`lockbox run` runs the Server as a child and proxies stdio for both kinds. It redacts exact injected values (raw and JSON-escaped, above a minimum length) from stdout/stderr, including values split across read chunks. Redaction failure fails closed: the Server is terminated. Signals are forwarded promptly to the child's process group (Claude Code sends SIGINT, then SIGTERM after ~100 ms, SIGKILL after ~500 ms), and servers must not be orphaned. No PTY.

## Alternatives considered
- **exec**: simplest and most transparent, but no chance to redact or to fail closed.
- **PTY wrapper**: changes stdio semantics for MCP framing; rejected.

## Consequences
- Redaction is best-effort and must be documented as such: base64, URL-encoded or split values evade it.
- Engineering risks accepted: MCP framing must not be corrupted, chunk-boundary handling, signal-forwarding timing against Claude Code's escalation, and secret values persisting in Lockbox's memory for the Server's lifetime.
- An extra process and a small latency in the stdio path.
- Why accepted: the leak-to-transcript path is real and `exec` removes any defence against it.
