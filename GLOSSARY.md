# Lockbox

A local, policy-gated secret broker for coding agents and MCP servers on a laptop. This file is vocabulary only; behaviour lives in `docs/design.md`.

## Language

**Lockbox**:
The tool as a whole.
_Avoid_: vault, keychain (the latter is a Provider)

**Broker**:
The long-lived local daemon that holds secrets and decides launches.
_Avoid_: agent, daemon, server (a Server is something else)

**Project**:
A git repository identified by its normalized `origin` remote, located inside an allowed Checkout root. All worktrees of a repo are the same Project.
_Avoid_: repo, workspace

**Checkout root**:
A directory tree that policy designates as holding real checkouts.
_Avoid_: workspace root, base dir

**Provider**:
A backend that resolves Secret references (Keychain, environment capture, 1Password, command).
_Avoid_: backend, store, vault

**Account**:
An allowed identity within a Provider, named by an alias (1Password accounts are pinned by UUID).
_Avoid_: profile, login

**Secret**:
A catalogue entry naming a Provider, an Account, a Secret reference and a TTL.
_Avoid_: credential, key, token, value

**Secret reference**:
The Provider's pointer to a value (e.g. an `op://` ref).
_Avoid_: path, locator

**Server definition**:
A catalogue entry for an MCP server or command, bound to a resolved executable and argument prefix. Kinds: `mcp-stdio`, `command`.
_Avoid_: tool config, MCP entry

**Server**:
The running process launched from a Server definition.
_Avoid_: process, child

**Grant**:
A Project's permission to launch a Server definition, with a mapping of Secrets to environment variable names for it.
_Avoid_: permission, entitlement, allowlist entry

**Launch**:
One request to start a Server.
_Avoid_: run, spawn, exec

**Request**:
An agent's proposal for a new Grant. Only a human can approve it.
_Avoid_: ticket, ask
