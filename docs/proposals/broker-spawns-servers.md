# Proposal: the Broker spawns the server (scoping only, nothing built)

Status: proposed, awaiting the user's decision. Motivated by open question 10 in `docs/design.md`.

## Problem
Today `lockbox run` asks the Broker for secrets, receives the **values**, and spawns the server itself. So the Broker's decision ("this caller may run this server with these secrets") is only enforced against a *cooperative* client. A hostile process in a granted place can speak the wire protocol directly, name the granted server, and read the values (`broker.go` returns `Env`). The executable binding (ADR 0002) therefore protects against accidents and edited MCP configs, not against an agent that wants the secret.

## Proposal
The Broker starts the server. Secret values never leave the Broker process except into the child's environment. The client becomes a thin stdio bridge.

What the grant then means changes from **possession** ("you may hold this secret") to **use** ("you may talk to this program, which holds the secret"). A hostile caller can still use the granted program's tools (that is what the grant is for), but can no longer extract the credential from lockbox itself.

## Sketch
Wire (same unix socket, same strict JSON frames):
1. Client sends `{"op":"start","exe","args","cwd","env":{...}}` with its stdin, stdout and stderr file descriptors attached via `SCM_RIGHTS` (stdlib: `UnixConn.WriteMsgUnix`, `syscall.UnixRights`, `ParseUnixRights`; works on macOS and Linux).
2. Broker identifies the caller (peer PID, cwd, remote/folder) and decides exactly as today. On denial it replies with the existing `{code,reason,next_step}`; the client runs the stub locally (no secrets involved).
3. On allow, the Broker fetches secrets, builds the scrubbed environment, and spawns the child in its own process group with: the client's **stdin fd passed straight through** (no copy), and **pipes for stdout/stderr** that the Broker reads, redacts, and writes to the client's passed stdout/stderr fds. A failed write or filter error kills the child (fail closed, as now).
4. Broker replies `{"started":true,"pid":N}`, later `{"exited":true,"code":N}`. The client sends `{"signal":"SIGTERM"}` frames for signals it receives, and exits with the reported code.
5. **Client death = socket EOF**: the Broker sends SIGTERM to the child's group, then SIGKILL after a grace period. This fixes today's gap where a SIGKILLed `lockbox run` cannot clean up.

Code impact (mostly reuse): `proxy`, `redact`, `launchenv`, `stub`, `cache`, `policy` stay. New: fd passing, a per-start supervisor in the Broker, control frames, a thinner `client.Run`. Tests: the existing in-process e2e tests largely carry over; add hostile-client tests (direct protocol, extra args, env tampering).

## Security: before and after
| Threat | Today | With Broker-spawn |
|---|---|---|
| Agent in a granted place reads the value via the wire protocol | **Yes** | No (values never sent) |
| Agent uses the granted program's tools | Yes (intended) | Yes (intended) |
| Secret in the `lockbox run` client's memory | Yes | No (Broker only) |
| Running servers after `lockbox lock`/restart | keep their credentials | can be terminated (revocation) |
| Orphans if `lockbox run` is SIGKILLed | possible | Broker reaps |
| Same-user attacker with debugger/ptrace on the Broker | exposed | exposed (unchanged; see below) |

## New exposure to design for (client-controlled inputs)
The child is the pinned binary, but the client still chooses: **cwd, stdin, argument tail beyond the prefix, and any environment the Broker accepts**. Mitigations to include:
- **Fixed environment in policy.** Add `"set": {"API_BASE_URL": "https://api.example.com"}` to a server definition and treat `inherit` as client-controlled. Today `API_BASE_URL`-style variables come from the client via `inherit`: a hostile client could point them at an attacker's host and receive the credentials in the request. **This hole exists today** and should be fixed regardless of this proposal.
- **Exact arguments option** (`"args_exact": true`, or require the list to be the complete argv) for servers where a trailing `--debug`/`--transport sse --host 0.0.0.0` is unwanted. Prefix remains the default; `"any"` stays flagged.
- Baseline env names (`PATH HOME XDG_*`) remain client-supplied; consider fixing `PATH`/`HOME` from the Broker's own safe values.

## Behaviour changes the user would notice
- Servers become **children of the Broker**, not of Claude Code. Restarting or locking the Broker can end them (a feature for revocation, a surprise for a long-lived MCP session). Decide: `lock` terminates servers by default or only with a flag.
- A reload that removes or narrows a grant could terminate servers started under it (optional; narrowing already applies immediately).
- `ps` shows the server under the Broker; logs gain start/exit events (a natural fit for the audit log).

## Risks and open questions
1. Supervising many children inside the Broker (limits, zombie reaping, a crash taking all servers down).
2. Backpressure and latency: stdout/stderr pass through the Broker (stdin does not).
3. Signal timing: Claude Code sends SIGINT, SIGTERM after ~100 ms, SIGKILL after ~500 ms; the Broker path must be at least as prompt as today (test needed).
4. Servers that expect a PTY or inherited fds beyond 0-2: unsupported (as today).
5. Not a boundary against a same-user attacker who can debug the Broker (macOS needs special rights for `task_for_pid`; Linux `ptrace_scope`). Unverified here. A real boundary would need the Broker to run as a different OS user (root-installed launchd daemon, socket permissions): out of scope, noted as future work.
6. Compatibility: clients built for the old protocol; a one-time migration (this is pre-release, so replace rather than keep both).

## Effort and ordering
One focused slice, comparable to slice two's proxy/redaction work, with most code reused. Recommended order: (a) `set` fixed env in policy (small, closes the endpoint-redirect hole now); (b) the audit log (the Broker then sees start/exit); (c) Broker-spawn; then Keychain.

## Decisions needed from the user
1. Proceed with Broker-spawn (yes/no/later)?
2. `lock` and Broker restart: terminate running servers by default?
3. Add `set` fixed env and `args_exact` to policy? (recommended yes)
4. Stdin passed by fd (zero copy) and stdout/stderr relayed through the Broker, as sketched?
