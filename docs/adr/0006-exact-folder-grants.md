# 0006 — Exact-folder grants for plain folders

Status: accepted (user decision, after the first five ADRs)

## Context
ADR 0001 makes a Project the only caller identity: normalized `origin` remote AND an allowed checkout root. The user wants a plain folder (a coordinator directory) that is not a git repository to launch a server with secrets. With no `origin` the caller gets nothing, by design.

## Decision
Policy gains a `folders` section: absolute, clean directory path → list of grants (same shape as a project's). A grant applies only when the caller's working directory, with symlinks resolved, **is exactly** that folder. Subfolders do not inherit it, so worktrees under the folder are not covered. A caller that is also an identified Project gets its project grants first; a folder caller never receives project grants. `explain` reports the folder and its grants.

## Alternatives considered
- **`git init` the folder with a dummy `origin`**: no lockbox change, but changes the user's folder and the "remote" is a fake string, no stronger than this and less honest.
- **Subtree match (cwd under the folder)**: convenient, but every worktree and scratch directory below the folder would inherit the secrets.
- **Use a real repo instead**: no design change; the user preferred the folder.

## Consequences
- This is weaker than a Project grant: there is no remote to cross-check, only the working directory. Any process whose cwd is exactly that folder gets the grant, including an agent that runs `cd` into that folder before `lockbox run`. Project identity has the same chdir exposure but is additionally bounded by the remote and the root.
- It relies on the MCP client starting the server with the intended working directory (a fact still to verify for Claude Code).
- Use it for the user's own coordinator folders, not for directories agents or untrusted tools can freely create or move into.
