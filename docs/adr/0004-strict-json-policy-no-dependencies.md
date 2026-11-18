# 0004 — Strict JSON policy, standard library only

Status: accepted

## Context
The policy is the security-relevant input. It should be parseable with the Go standard library, fail loudly, and be hard to misread. Lockbox is a single binary with no third-party modules.

## Decision
Policy is JSON at `~/.config/lockbox/policy.json` (never in a repo). Parsing is strict: unknown and duplicate keys are rejected and any validation error prevents start. Every entry may carry an optional `note` string, used instead of comments. Evaluation goes through a single `Decide(caller, server, secret) → allow|deny + reason` function, the seam where another evaluator could be swapped in later. No Rego/OPA, YAML or TOML.

## Alternatives considered
- **Rego (OPA)**: powerful but a large dependency and a second language; rejected for v1.
- **YAML**: implicit typing, anchors and no stdlib parser.
- **TOML**: no stdlib parser; would add a dependency.

## Consequences
- No comments in the file itself; `note` is the substitute.
- Duplicate-key detection requires a custom token-level check since `encoding/json` accepts duplicates.
- Policy is more verbose than YAML would be.
- The `Decide` seam keeps the option open without paying for it now.
