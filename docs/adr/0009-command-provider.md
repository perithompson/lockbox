# 0009 — Command provider: a policy-named program, scrubbed, bounded, approved in full

Status: accepted

## Context
The brief's last provider runs a configured command and reads stdout, so `pass`, `age`, `sops`, `vault`, cloud CLIs or any recipe can supply a secret. It also records that lockbox will not own a custom encrypted format or crypto. A recipe needs a program and arguments, which a single `ref` string does not hold well, and running a program from policy is a grant of code execution.

## Decision
A secret with `"provider": "command"` carries `command` (an argv list: `command[0]` a clean absolute path), optional `inherit` (non-secret environment names, never `OP_*`) and optional `timeout` (default 15s, maximum 25s). It names no `account` and no `ref`; the command provider has no accounts. The Broker hands the provider the encoded recipe in place of a ref, so the common `Provider` interface is unchanged.

Execution is constrained: scrubbed environment (the baseline plus the secret's `inherit` names, taken from the Broker's own environment), working directory `/`, stdin and stderr `/dev/null`, stdout capped at 1 MiB, the process group killed on timeout, and a helper that keeps stdout open (a gpg agent) does not hang the run or fail a good one. One trailing newline is trimmed; empty output is an error. Errors say only "exit status N", "timed out", "too large" or "printed nothing", never the program's output or arguments, and the audit log records the secret name and provider only.

Because policy now names code to run, a policy reload that adds or changes a command, its `inherit` names or its timeout is a widening, and the approval prompt shows the **full command line**. Changing a recipe also drops that secret's cached value.

## Alternatives considered
- **A `ref` holding a shell string:** needs a shell and quoting; a command line should be an argv list, never parsed by a shell.
- **Per-account command templates (`pass show {ref}`):** two places to read to know what runs; the full recipe on the secret keeps the approval prompt honest.
- **Letting the command read the client's environment:** the command runs for the Broker, so it sees the Broker's non-secret environment, not the caller's.

## Consequences
- A command secret is arbitrary code execution as the user, approved once in policy. Policy authors must keep secret values out of `command` (it is displayed in approval prompts and is not redacted from policy).
- No terminal and no stdin: a recipe that must prompt (a passphrase-protected age identity on a tty) fails; one that uses a GUI agent (pinentry on macOS) can work within the 25 second limit.
- Only the macOS `security` tool has been exercised as a real recipe here; `pass`, `age` and `sops` lines in the README are typical shapes, not tested.
