# 0001 — Project scoping is a guardrail, not a security boundary

Status: accepted

## Context
The Broker must decide which Secrets a caller may receive. Callers are coding agents running as the same OS user as the human. Anything an agent can do, local malware running as that user can also do, so a hard boundary between same-user processes is not achievable here.

## Decision
Scoping exists to stop *accidents and ambient leakage* (an agent grabbing secrets from another project, `.env` files, the shell), not to defeat a malicious same-user process.

Identity of the caller is: PID (from socket peer credentials) → working directory → git remote. A caller is a Project only if **both** the normalized `origin` remote **and** an allowed Checkout root match; otherwise deny. No `origin` means no secrets. A fork's origin does not inherit upstream's grants. Client-supplied fields are display hints only.

## Alternatives considered
- **Remote only**: rejected; an agent can run `git remote set-url` and spoof it.
- **Path only**: rejected; worktrees and clones move, and path alone says nothing about which repo it is.
- **Per-process attestation / code signing**: not available for arbitrary agent processes; out of scope.

## Consequences
Residual risks, accepted and to be documented:
- A same-user attacker who can reach the socket and present a valid identity gets that Project's grants.
- An agent that can `chdir` and edit git config can spoof a Project's remote; this is bounded by the root check and by Server binding (ADR 0002), not eliminated.
- A directory inside an allowed root that the agent can create or clone into is inside the trust boundary; root choice matters.
