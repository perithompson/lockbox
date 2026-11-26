# Lockbox design

Status: design only, no code. Vocabulary is in [GLOSSARY.md](../GLOSSARY.md); decisions are in [docs/adr/](adr/). Personal project.

## What it is
A local, policy-gated secret broker for coding agents and MCP servers on a laptop. A long-lived **Broker** holds secrets in memory; `lockbox run -- <command>` launches an allowed command or MCP server with only the secrets its Project is granted. It replaces plaintext `.env` files and ambient shell secrets, and means an agent never needs to call `op` itself (agents often refuse or cannot authenticate to `op`).

Single binary, Go 1.25+ (the standard-library-only rule now applies to the core; see ADR 0010), macOS (arm64/amd64) and Linux. Prior art: `github.com/antoniomika/lend` (zero-dependency Go SSH-agent proxy with local approval). Habits to borrow: strict JSON decoding, `0700` socket dirs, `O_NOFOLLOW` private files, peer credentials, escaped prompts.

## Policy
- Strict JSON; unknown and duplicate keys rejected; optional `note` string on every entry. Lives at `~/.config/lockbox/policy.json`, never in a repo. Broker fails to start on any validation error. (ADR 0004)
- Layers: `defaults` (optional; currently only `ttl`, a duration string such as `"8h"`), `accounts` (alias → provider, kind, id), `secrets` (name → provider, account, ref, ttl), `servers` (name → kind, resolved executable, args prefix or `"args": "any"`, optional `inherit` env list), `roots`, `remote_aliases`, `projects` (normalized remote → list of grants: server + `{env var: secret name}`), and `folders` (exact absolute directory → list of grants, for plain non-git folders; ADR 0006).
- `"executable": "any"` (command kind only, with `"args": "any"`) is an explicit opt-in that drops the executable binding (ADR 0007).
- `"args": "any"` must be explicit, never the default, and flagged by `explain` and `doctor`; `"args": []` is rejected for the same reason. (ADR 0002)
- Broker loads policy at start. `lockbox reload` shows a diff of new/widened grants and requires local approval; narrowed or removed grants apply immediately.
- One `Decide(caller, server, secret) → allow|deny + reason` function is the seam for a different evaluator later. No Rego, YAML or TOML.

## Behaviour
- **Caller identity**: PID from socket peer credentials → process working directory → git remote. Normalize `git@host:Org/repo.git` and `https://host/org/repo` to `host/org/repo`, lowercased, no `.git`. SSH host aliases need an explicit `remote_aliases` entry. Project = remote AND checkout root both match, else deny. No `origin` → no secrets. A fork's origin does not inherit upstream's grants. Client-supplied fields are display hints only. (ADR 0001)
- **Transport**: unix socket `~/.lockbox/broker.sock` in a `0700` dir, socket `0600`, refuse to start otherwise. Length-prefixed strict JSON frames.
- **Starting**: user runs `lockbox unlock` in their own terminal (starts Broker, performs first provider authorization). `lockbox run` never starts a Broker; with none running it returns `locked`. Optional launchd agent later.
- **Cache**: in memory only; lazy fill; fixed TTL from fetch (default 8h via `defaults.ttl`, per-secret `ttl` override), not extended by use; refreshed only on the next request after expiry; wiped on `lockbox lock`, restart and best-effort screen lock. A fetch still running when the cache is wiped (or its secret dropped by a reload) hands its value to the launch that asked but does not cache it, so a lock is never undone by a late fetch. Environment-captured secrets cannot refresh: expiry means re-capture. (ADR 0003)
- **Launching**: all-or-nothing (any secret fetch failure aborts; no optional secrets in v1; never start the real server without its secrets). Environment injection only. The launched environment is scrubbed: baseline (`PATH HOME USER SHELL LANG LC_* TERM TMPDIR XDG_*`) plus granted secrets plus the definition's `inherit` list. Everything else dropped, including `OP_*`.
- **Piping**: `lockbox run` runs the server as a child and proxies stdio for both kinds. Redacts exact injected values (raw and JSON-escaped, above a minimum length) from stdout/stderr, including values split across read chunks; redaction failure fails closed. Forwards signals to the child's process group promptly (Claude Code: SIGINT, SIGTERM after ~100 ms, SIGKILL after ~500 ms total); must not orphan servers. No PTY. Redaction is best-effort and must be documented as such (base64/URL-encoded/split values evade it). (ADR 0005)
- **Denial for agents**: for `mcp-stdio`, on denial or provider failure `lockbox run` runs a tiny built-in stub MCP server exposing one tool `lockbox_status` that explains what happened and what to do, using text lockbox wrote, covering only the caller's own project, never other projects/secrets/refs/values. For `command` kind: print to stderr and exit with a distinct code.
- **Error contract**: stable JSON `{code, reason, next_step}` and distinct exit codes: `denied` (stop, do not retry, do not look for the value elsewhere, ask the user to add the grant), `locked` (ask the user to unlock; one retry after), `unavailable` (transient; one retry).
- **Request queue**: `lockbox request --server X --secret Y --reason "…"` appends to a capped, rate-limited pending queue and grants nothing. The human reviews with `lockbox requests` and approves through the reload-style diff flow. Reason text is untrusted: escaped on display and length-capped.
- **Agent surface**: `lockbox agent-help` prints a short stable block for CLAUDE.md/AGENTS.md/a skill describing the contract. `lockbox explain --json` in a project lists that project's servers, env var names and account aliases; never values, never other projects.
- **Audit**: JSONL, one line per event (broker start/stop/lock/reload with policy-diff hash, launch allowed/denied with reason, fetch hit/miss, provider failure). Fields: version, timestamp, project, server name, resolved executable, caller PID and parent chain, secret name, provider, account alias. Never values, never `op://` refs, never server arguments. `0600` in a `0700` dir, rotated at 10 MiB keeping 5. Denials logged. No hash-chaining in v1.
- **Read commands**: `explain`, `who-can-see <secret>`, `log` (filters `--project --server --secret --since --denied`). Text by default, `--json` everywhere. No command ever prints a secret value.
- **Doctor** (read-only; names and findings only): scans Claude Code MCP config in all scopes (`~/.claude.json` local and user entries, project `.mcp.json`) for servers not wrapped by `lockbox run`, wrapped servers whose command is not in policy, and secret-looking literals in `env` blocks; `.env*` files with secret-looking values in project checkouts; secret-looking variables exported in the current shell; missing Claude permission deny rules for reading `.env*` and running `op` (suggest, never write unless asked). Blocking unwrapped servers is Claude Code's job, not lockbox's.

## Providers (build order matters)
(Implementation order was revised: 1Password first; see Build order.)
1. **Keychain (macOS)**: read/write; `lockbox env set NAME` (terminal prompt, never an argument), `env import .env` (store, read back to verify, print names only, offer to delete the file only after explicit confirmation, never automatically), `env delete`. Write via the Security framework through cgo (or the interactive prompt form of `security`); never put values in argv. Provider interface gains an optional `store` capability.
2. **Environment capture**: `lockbox unlock --capture NAME`; the client reads its own environment and sends the value over the socket; memory-only; the Broker never reads its own environ. `env import --from-env NAME` persists it into the Keychain store.
3. **1Password** via the `op` CLI (read-only). Accounts pinned by UUID alias; every secret names an account; no implicit default. Always pass `--account <uuid>`; scrub `OP_ACCOUNT` / `OP_SERVICE_ACCOUNT_TOKEN` from the child environment. Desktop-app kind first, service-account kind second.
4. **Command**: runs a configured command and reads stdout (age, sops, pass recipes). No custom encrypted file format; decided against owning crypto.

## Build order
Revised by the user after slice two: 1Password now comes before the Keychain, because the user's real credentials live in 1Password and agents need `op` handled for them.
1. **Probe** (done): caller identification, project resolution against a real checkout and root, transparent stdio passthrough.
2. **Core** (done): policy, `explain`, scrubbed launch, piping with redaction, the stub, error codes.
3. **1Password + cache + unlock** (done, see status below): `op` provider with account pinning, TTL cache, `lockbox unlock`/`lock`. Still to do from this step: the test of whether a background (launchd-started) Broker can obtain desktop-app approval; the audit log.
4. **Local secrets**: Keychain provider with `env set/import/delete`, environment capture, audit log.
5. **Agent surface and checks**: `log`, `who-can-see`, `doctor`, request queue, `agent-help`, `reload` with unlock-terminal approval.
6. **Distribution**: command provider; tag-driven release workflow (checksummed archives macOS/Linux, generated formula) and the `perithompson/homebrew-tap` repo before the first tag; review before the repo goes public.

## Facts to verify (do not assume)
- Does Claude Code start a stdio MCP server with the project directory as its working directory?
- Where does a wrapper's stderr appear in Claude Code, and does the model see it? (Decides how much the stub matters.)
- Can a background/launchd Broker trigger 1Password desktop approval? (Docs say approval covers a terminal session and its sub-shells; unconfirmed for background processes. Fallback: service-account kind.)
- Does `op --account` override ambient `OP_ACCOUNT`? (We scrub regardless.)
- Security framework write path for the Keychain through cgo.
- Exact Claude Code permission setting names `doctor` should check.
- Whether Go 1.24 stdlib `crypto/pbkdf2` / `crypto/hkdf` exist as believed (only relevant if a crypto need ever arises; currently none).

## Unconfirmed assumptions
Platforms macOS + Linux; one Broker per user; module path `github.com/perithompson/lockbox`; Go 1.25 (raised from 1.24 to take fixed `golang.org/x/text`/`x/sys` releases); standard library only in the core.

## Open questions
Items the brief leaves unclear or in tension; none are decided here.
1. ~~**cgo vs. "single binary, stdlib only" and cross-platform releases.**~~ **Resolved for now** (ADR 0008): the Keychain provider drives `/usr/bin/security` with no cgo. A cgo/Security-framework version (an ACL trusting only the lockbox binary) remains a future option.
2. **Linux local provider.** Keychain is macOS-only and the command provider is not built, so Linux has no local secret store yet (only 1Password).
3. ~~What "local approval" means~~ **Resolved** (see Decisions since bootstrap).
4. **Request approval to policy.** The brief says requests are approved "through the reload-style diff flow" but not whether approving edits `policy.json` itself or a separate overlay file.
5. **"Resolved executable" verification**: path only, or also a content hash? (ADR 0002.)
6. **Redaction minimum length** is unspecified.
7. **Stub when no Broker is running (`locked`).** The stub is described for denial and provider failure; whether it also covers `locked`/`unavailable` is not stated.
8. **Roots scope.** `roots` is a global layer; unclear whether a Project can be restricted to a specific root.
9. **Doctor on Linux/other agents.** Only Claude Code config is scanned; other agent configs are out of scope as written.

## Slice one (probe) status
Implemented: `cmd/lockbox` (`probe-broker`, `run [--enforce]`), `internal/{wire,peer,ident,broker,proxy}`. Tests pass on macOS arm64 with Go 1.27.4 (`go.mod` says `go 1.24`; the machine's `/usr/local/go` is 1.22.1, so use `/opt/homebrew/bin/go`).

Known probe shortcuts, to revisit in slice two:
- macOS cwd lookup shells out to `lsof` (`proc_pidinfo` needs cgo; see open question 1).
- No explicit peer-UID check; protection is the `0700` dir and `0600` socket.
- `proxy.Run` waits for the child's stdout/stderr to close before `Wait`, so a grandchild that keeps them open after the child exits can delay return (the group is SIGKILLed afterwards). It also cannot protect against `lockbox` itself being SIGKILLed.
- The probe does not scrub the environment and `run` continues after a denial unless `--enforce` is given.
- The "real MCP server in Claude Code" check (cwd, where stderr appears, whether the model sees it) is still to be done by hand.

## Decisions since bootstrap
- **Local approval (was open question 3), decided by the user:** approval prompts appear only on the terminal where `lockbox unlock` is running (the Broker's own terminal). `lockbox reload` or a Request approval run from any other process does not prompt there; it queues the diff for approval on the unlock terminal. Widened/new grants always need this; narrowed or removed grants still apply immediately.
- Known limit, consistent with ADR 0001: this raises the bar against agents approving their own grants but does not stop a same-user attacker. Still to specify: how the unlock terminal is identified and how pending diffs are shown there (mechanics for slice two).
- **TTL (user feedback: hourly re-auth is the pain point):** default TTL raised from 1h to 8h (a working day). Configurable globally with `defaults.ttl` and per secret with `ttl`; durations are strings like `"30m"`, `"8h"`, `"24h"`, or the literal `"until-lock"` (no time expiry; wiped only on `lockbox lock`, restart or best-effort screen lock). Still fixed from fetch, not extended by use, refreshed only on the next request after expiry. Trade-off: a longer TTL means a secret stays in Broker memory longer (ADR 0003). **Confirmed by the user:** 8h default and the `"until-lock"` value. Not decided: an upper bound on `ttl` (`max_ttl`; leaning no for now) and a minimum. `until-lock` is still subject to the refresh-on-expiry rule only in the sense that it never expires; environment-captured secrets with `until-lock` are held until lock/restart.
- 1Password's own desktop approval is a separate, additional check on fetch for 1Password-backed secrets; it does not replace Lockbox approval.

## Slice two (core) status
Implemented: `internal/policy` (strict load, `Decide`, server matching), `internal/redact`, `internal/launchenv` (scrubbed env), `internal/stub` (`lockbox_status`), `internal/client` (`run`, `explain`), broker ops `launch` and `explain`. Commands: `lockbox broker --policy FILE`, `lockbox run [--kind mcp-stdio|command] -- CMD`, `lockbox explain [--json]`. Tests pass on macOS arm64 (including `-race`); Linux is untested. No provider is implemented, so launches that need a secret report `unavailable` until slice three. Not built here: `reload`, `unlock`, cache, audit log.

Choices made while building (please confirm or change):
- **`"args": []` is rejected.** An empty prefix would silently allow any arguments, defeating "any must be explicit". Use a non-empty prefix or `"args": "any"`.
- **Match by command, not by name.** `lockbox run -- CMD ARGS` is matched against the catalogue by resolved executable and argument prefix; if several match, the most specific that the Project is granted wins. The client resolves `argv[0]` via its own PATH and symlinks, and execs that resolved path.
- **`--kind` hint.** The broker only knows a server's kind when a definition matched. For denials with no match, and for `locked`, `lockbox run --kind mcp-stdio` (set in the MCP config) tells the client to show the stub instead of stderr. It is a display hint only, never a policy input.
- **Redaction minimum length is 8 bytes** (values shorter are injected but not filtered). Tails that might be the start of a secret are held back only when they are a proper prefix of one, so normal output is not delayed.
- **`inherit` may not contain `OP_*`** (rejected at load). Every secret must name an account, including local providers.
- Exit codes: denied 70, locked 71, unavailable 72, command-not-found 127, internal/fail-closed 1. A child's own exit code passes through.

New open questions:
10. **Binding is enforced by a cooperative client.** `lockbox run` spawns the child itself after the broker returns secrets, so a hostile same-user client could request secrets for a definition and then exec something else. The binding stops accidents and edited `.mcp.json` files, not a malicious caller (consistent with ADR 0001), but it is weaker than "the broker only ever releases secrets to a verified process". The alternative is the broker spawning the child, which costs the cwd/stdio semantics the client has today.
11. **Local-provider accounts.** Requiring an account for Keychain/env/command secrets forces a pseudo-account (e.g. `kind: login`). Make `account` optional for them?
12. **1Password account ID format.** A 1Password item link the user shared shows account IDs are 26-character uppercase base32 strings, not RFC UUIDs, so the brief's "UUID" wording is wrong. Policy only requires a non-empty `id` for now; decide whether to validate the format and rename "UUID" in the docs/ADRs. Still to confirm with `op account list`.
13. **Case sensitivity.** `encoding/json` matches struct field names case-insensitively, so `"TTL"` is accepted as `"ttl"` and duplicate detection treats them as different keys.
14. **Held secrets in memory.** Resolved secret values live in the client process and the redactor for the server's lifetime (ADR 0005).

## Slice three (1Password) status
Implemented: `providers/onepassword` (`op read --no-newline --account <id> <ref>`, always explicit account, environment scrubbed of `OP_*`, errors never carry `op`'s stderr or the ref, 2s `WaitDelay` so a killed `op` cannot hang the Broker), `internal/cache` (lazy fill, fixed TTL from fetch not extended by use, `until-lock`, wipe on `lock`), `lockbox unlock` (loads policy, finds `op`, runs `op vault list --account` (output discarded; `op whoami` only reports existing sign-in state and does not trigger approval) for each referenced account at the user's terminal, then serves; **any authorization failure, or a missing `op`, makes `unlock` exit 1 without starting the Broker** (user decision, replacing an earlier warn-and-continue choice)), `lockbox lock` (wipes the cache; the Broker keeps running). Fetches are serialized so an approval prompt is never doubled. Policy now requires `op://` refs and an alphanumeric account `id` for 1Password.

Verified against `op` 2.41.1: `--account` is a global flag that takes an account ID; `op read` has `--no-newline`. Not verified: whether `--account` overrides ambient `OP_ACCOUNT` (we scrub regardless), and any real approval flow (tests use a fake `op`; no real secret was fetched).

Not built: service-account kind (rejected with a clear error), screen-lock wipe, audit log, `reload`.

## `lockbox policy from-link <url>` (approved by the user; implemented)
Parses a 1Password private link (`https://start.1password.com/open/i?a=<account>&v=<vault>&i=<item>&h=<host>`) and prints a paste-ready `accounts` + `secrets` snippet using `op://<vault-id>/<item-id>/<field>`. It never writes `policy.json` (widening a policy needs the user's approval on the unlock terminal; see Decisions since bootstrap). The link has no field name, so with the user's go it may list the item's field labels and types (via `op item get`, discarding values immediately and printing labels only) for the user to pick from. Open: the account alias and secret name are chosen by the user (flags), not guessed; whether to validate the link's host against a known sign-in address.

Implemented as `lockbox policy from-link 'URL' --alias A --secret S [--field LABEL | --list-fields]` (quote the URL: it contains `&`). Accepts only `https://start.1password.{com,ca,eu}/open/i` with alphanumeric `a`/`v`/`i`. Prints the snippet to stdout and a "nothing was written" notice to stderr; without `--field` it leaves a visible `<field>` placeholder. `--list-fields` runs `op item get … --format json` and prints only `label<TAB>type` (`section/label` for sectioned fields); values are never decoded into any structure and the buffer is zeroed. Tested with a fake `op` only; `--list-fields` has not been run against the real 1Password item. Open: field labels containing `/` are ambiguous with sections.

## Policy check, folder grants and lessons from real wiring
`lockbox policy check [--policy FILE]` validates a policy without starting the Broker (not in the brief).
- **Folder grants** (ADR 0006): `folders` keys are clean absolute paths; match is the caller's real cwd equalling the folder exactly (no subfolders). Implemented in policy (`FolderFor`, `GrantForCaller`, validation), the broker (`caller`, `explain`) and tests (exact match, subfolder denied, other dir denied). Weaker than project identity; see ADR 0006.
- **Resolved executable paths and upgrades.** Because the client resolves symlinks, a package-manager path that embeds a version (for example a Homebrew `Cellar/<name>/<version>/bin/<name>`) changes on upgrade and launches are denied until the policy is updated; `doctor` should flag it. Open: bind to a stable path, or allow a version-insensitive match.
- **Non-secret settings (an API base URL, a region) arrive via `inherit` from the client.** See `docs/proposals/broker-spawns-servers.md` for why a fixed `set` value is safer for endpoints.
- A plaintext `.env` in a granted folder is exactly what `doctor` (not built) is meant to flag.

## `lockbox reload` (implemented)
`lockbox reload` makes the Broker re-read its policy file (the path given to `unlock`, made absolute). The new file is fully validated first; an invalid file is refused with code `invalid_policy` (exit 73) and the old policy stays active. The old and new policies are compared as capabilities (grants, env-var-to-secret mappings, the server definitions, secrets and accounts that grants use, checkout roots, remote aliases, and effective secret TTLs). Notes and definitions no grant uses are ignored.
- **Widening** (anything new, repointed, or a longer exposure, e.g. a longer TTL, `until-lock`, `args` widened to `any`, an added `inherit` name, a new root or remote alias) is shown on the unlock terminal and applied only on `y`. A reload from any other process waits for that answer; no answer within 2 minutes, a non-`y` answer, a non-terminal Broker, or any error means **denied and the policy is unchanged**.
- **Narrowing-only** reloads apply immediately. A mixed reload (some widening, some narrowing) is all-or-nothing: if declined, nothing applies (the narrowing is not applied separately).
- Cache: entries for secrets whose provider, account, account identity or reference changed (or that were removed) are dropped; all others stay, so no provider re-prompt. A TTL change does not retroactively change an existing entry's expiry.
- Displayed text is built by lockbox from policy names only (no references or values) and escaped/capped (`SafeText`), since policy text can be agent-written. Each log line has the old/new policy hash and counts.
- Exit codes: applied 0; denied 70; invalid policy 73.
- Tested end to end with a fake approver (decline, approve, no terminal, invalid file, narrowing, no-op, cache retention). **The interactive terminal prompt itself has not been exercised** (needs a real TTY).

New open questions:
16. ~~**A restart loads the file without approval.**~~ **Resolved** (see "Approved-policy record"). An agent could edit the policy, have `reload` declined, and the widened file would still be loaded at the next `unlock`. Options: record the last approved policy hash/snapshot and diff against it on start.
17. **Prompt spam.** Any same-user process can trigger `reload` prompts (each waits up to 2 minutes, one at a time). No rate limit yet.
18. **Mixed reloads are all-or-nothing** (a deliberate simplification).

## Unbound command servers (implemented, user decision, ADR 0007)
`"executable": "any"` lets any program run by a granted caller receive the grant's secrets (the `op run` model, limited to a folder or project). Only for `command` servers, requires `"args": "any"`, flagged by `explain`, and introducing it is a reload widening. Named-executable servers are preferred when both match. Reload classification now also treats a server definition that only became **more restrictive** (e.g. binding an "any program" server to one executable, a longer argument prefix, fewer inherited names) as a narrowing that applies without approval.

## Agent skill (in the repo)
`skills/lockbox-policy/SKILL.md` is a model-invoked skill that teaches an agent the error contract, the add-a-secret-for-a-place flow (`from-link`, `policy check`, `reload`, verify) and the policy shapes, and keeps secret values and approval prompts with the human. It is the hand-written counterpart of the planned `lockbox agent-help`. It is not installed anywhere; installing it is the user's step (see README). Revisit once `lockbox policy add` or `agent-help` exist.

Denial wording for unbound servers: because an `"executable": "any"` server matches every command, a no-grant denial for it says "<caller> has no grant for this command" and omits the server name (and the `server` field), so a caller cannot enumerate unbound servers. A named server is the command the caller itself ran, so its name still appears.

## Approved-policy record (closes open question 16)
The Broker records the last policy the user approved in `~/.lockbox/approved-policy.json` (`--approved FILE` overrides; directory `0700`, file `0600`, atomic write, symlinks refused). `lockbox unlock` loads the policy file and compares it with that record **before** starting providers or listening:
- Nothing beyond the record (same, notes only, or narrower): starts without asking, so an unattended restart still works. A narrower policy becomes the new record.
- Wider than the record, or **no record at all** (first run, a corrupt record, or an old install): the widening, or for a first run the whole policy, is shown at the terminal and needs `y`. No terminal, a `n`, an error, or a 2-minute timeout means `unlock` exits 1 without starting and without changing the record.
- A reload that is applied (approved widening, narrowing or notes-only) updates the record, so the next restart does not ask again. Declined and invalid reloads change nothing.

Limitation, stated plainly: the record is a file in the user's own directory. A process running as the user that edits the policy **and** rewrites the record (or that runs `unlock` itself with a terminal it controls) defeats this. It stops the realistic case (an agent edits `policy.json`, the Broker restarts later); it is not a boundary (ADR 0001). Stronger options: keep the record out of the user's reach (root-owned) or run the Broker as another OS user.

Also fixed while testing this: the terminal check treated any character device (including `/dev/null`) as a terminal, so an unattended Broker would have waited out the 2-minute prompt; it now uses a real TTY check (`ioctl`), so a Broker without a terminal refuses at once. Verified under a pseudo-terminal: first-run prompt with `y`, and a widened file with `n`.

Note for the user's own setup: the first `unlock` with this build has no record, so it will show the whole current policy once and ask for approval.

## Audit log (implemented)
`~/.lockbox/audit.log` (`unlock --audit FILE`, `log --audit FILE`): JSONL, one event per line, directory `0700`, file `0600` (opened with `O_NOFOLLOW`, a loose mode is refused), rotated at 10 MiB keeping 5 files (`audit.log.1` to `.5`). The `Event` type has no field for a secret value, a secret reference or a server's arguments, so none can be written; error text from providers is never logged (`reason` is a fixed "provider error"). No hash-chaining (v1).
- **Events:** `broker_start`, `broker_stop`, `policy_approval` (start-up gate: approved or declined), `lock`, `reload` (applied, declined or invalid, with old and new policy hash and widened/narrowed counts), `launch` (allowed with the secret names, denied or failed, each with a reason), `fetch` (cache hit or miss, with provider and account alias) and `provider_failure`.
- **Fields:** schema version, UTC timestamp, project (or `folder <path>`), server name, the executable as presented to the Broker, the caller's PID and a **parent chain** of up to six processes (pid and executable name from one `ps` call; best effort, never arguments), secret name, provider, account alias, policy hashes.
- **Fail closed:** `unlock` will not start without an openable audit log, and a launch whose `allowed` event cannot be written is refused with `unavailable` and releases nothing. Other events (fetch, lock, reload) log a warning on failure instead.
- **`lockbox log`** reads the files directly (no Broker needed): `--project`, `--server`, `--secret` (also matches a launch's secret list), `--since` (a duration such as `24h`, or an RFC 3339 time), `--denied` (denials and declined approvals), and `--json`. Text output is escaped, because the file is plain text a process could edit. Malformed lines are skipped and counted.
- **Not logged:** `identify`/`explain` requests, and a child's exit (the client spawns the child, so the Broker does not see it; the broker-spawn proposal would add that).

Limits: the log is a file in the user's own directory, so a process running as the user can truncate or edit it (no tamper-evidence in v1). The `exe` field is what the client presented and is matched against policy; it is not independently verified.

New open questions:
19. **Audit failure policy.** Refusing launches when the log cannot be written is the safe default but turns a full disk into an outage. Alternatives: a bounded in-memory buffer, or refuse only after N failures.
20. **Parent chain via `ps`** costs one short process spawn per launch and names are from `comm` (no arguments). A native `proc_pidinfo`/`/proc` reader would be cheaper but needs cgo on macOS.
21. **Tamper-evidence:** hash-chaining, or shipping events somewhere the user's own processes cannot rewrite.

## Guarding the policy and state files (skill guidance; `doctor` to check)
`skills/lockbox-policy/SKILL.md` suggests Claude Code deny rules for `~/.config/lockbox/**` and `~/.lockbox/**` (`Read` and `Edit`, `~/` prefix), plus convenience Bash rules for `lockbox reload` and `op`. Facts taken from the Claude Code permissions and sandboxing docs, checked once and not tested here: `Edit` covers Write and NotebookEdit; a leading `/` is relative to the settings file; deny beats allow across scopes; Read/Edit rules cover some Bash file commands and redirections but not scripts that open files themselves; a Bash deny is not a boundary; `sandbox.filesystem.denyRead`/`denyWrite` give OS enforcement for shell commands only. The planned `doctor` should check that these rules (and the sandbox settings) are present and suggest them without writing them. Still unverified: `**` versus `*` semantics beyond "gitignore", and sandbox `denyRead` behaviour on macOS. A hard guarantee needs root-owned files or running the Broker as another OS user.

## Keychain provider (implemented, ADR 0008)
`providers/keychain` (no cgo) and `lockbox env set|import|delete`. Accounts: `{"provider":"keychain","kind":"login","id":"login"}` or `{"kind":"file","id":"/abs/path.keychain-db"}`; a secret's `ref` is the item name (service `lockbox`). The optional `providers.Storer` capability (Set/Delete) is what 1Password does not have. `unlock` registers the provider when the policy has keychain secrets and refuses on non-macOS.
- **Values never in argv:** writes use `security -i` on stdin (hex), reads use stdout, and every write is read back and compared. `env set` reads the value hidden from the terminal and asks twice; `env import` accepts only keys that are keychain secrets in the policy (names are the secret names), prints names only, offers to delete the file only after every entry was stored and the user types `delete`, and never deletes without a terminal. Without a terminal, `set` and `delete` refuse.
- **Tested:** unit tests with a fake `security` (argv never contains a value, plain or hex), a real-tool test in a throwaway keychain file (`LOCKBOX_KEYCHAIN_TEST=1`, covers a path with a space and in-place update), and a full run in a sandbox: `env set` and `env import` under a pseudo-terminal, `unlock`, `run` (token redacted in output), the audit log (names only) and `env delete`.
- **Not yet checked:** behaviour when the login keychain is locked or an access prompt is waiting (the call times out after 30 seconds with an error that says so), and large or non-text values.

New open questions:
22. **Weaker ACL than a trusted-application item** (ADR 0008): any process of the user can read an item through `security`. Worth recommending a dedicated, idle-locking keychain file for sensitive secrets, and `doctor` should say so.
23. **`env import` item names.** Keys must equal policy secret names; a prefix or mapping flag may be wanted.
24. **Overwrite behaviour:** `env set` replaces an existing item without asking (the update flag); confirm that is wanted.

## Command provider (implemented, ADR 0009)
`providers/command`; policy secrets with `"provider": "command"`, `command` (argv, absolute program), optional `inherit` and `timeout` (default 15s, max 25s), no `account`, no `ref`. Runs with a scrubbed environment (baseline plus `inherit`, from the Broker's environment), cwd `/`, no stdin, stderr discarded, output capped at 1 MiB, the process group killed on timeout; errors carry only an exit status or cause. A reload that adds or changes a command is a widening and the prompt shows the full command line; `explain` shows `(command)` and never the command line.
- **Tested:** unit tests (scrubbing, inherit, cwd, stdin, no leak in errors, timeout kills the group, output cap, a lingering helper, strict recipe decoding), policy validation and diff tests, an end-to-end run, and a real recipe in a sandbox: the macOS `security` tool reading a throwaway keychain, through `unlock` and `run`, with the audit log and the Broker log free of the value and the command line.
- **Not exercised:** `pass`, `age` and `sops` (not installed here), a recipe that prompts through a GUI agent, and unlock-time pre-warming of agents.

New open questions:
25. **Pre-warming.** `unlock` authorizes 1Password but not command recipes, so a first fetch may show a pinentry prompt mid-launch (within the 25s limit). An optional `"warm": true` run at unlock could move that to the unlock terminal.
26. **Command line in audit?** Only the secret name and provider are logged; the approved command line is in policy and in the reload diff.

## CLI and layout (user decision, ADR 0010)
The CLI is cobra (flags, help, completion, `--version`; usage errors exit 64; `run` stops flag parsing at the first non-flag argument) with viper for four path settings only (`socket`, `policy`, `approved`, `audit`): flag, then `LOCKBOX_*` environment, then an optional strict config file, then the default. The policy is still read only by `policy.Load`. Providers moved to a top-level `providers/` (interface and registry plus one package per backend). Third-party modules are confined to `cmd/lockbox` and `internal/depcheck` fails the build otherwise. Earlier sections that say "standard library only" describe the core. A vulnerability scan of the new dependencies was not run.

## Security review follow-up (fixes H-3, M-1, M-2 and part of M-5)
A security review (report kept locally in `security_report/`, not committed) found three High and six Medium issues. Fixed so far:
- **H-3 (approval text hid part of a command):** approval lines are never truncated. Load-time validation requires every displayed value (names, paths, references, command elements) to be printable and bounded (names 128 bytes, paths 512, a whole command line 512) so what is shown is exactly what runs; a `command` line also shows its argument count and a short id.
- **M-1 (diff keys could collide):** diff items are keyed by length-prefixed tuples. A pairwise property test covers ambiguous names such as `s:A` with `/x` versus `A` with `/x:s`.
- **M-2 (log injection into the unlock terminal):** the display-only `hint` is no longer logged and client-derived strings go through `%q` and a length cap.
- **M-5 (audit flooding), partly:** the audit `exe` field is capped at 256 bytes. Rate limiting and coalescing denials are still open.
- **Dependencies:** `golang.org/x/text` v0.41.0 and `x/sys` v0.44.0 clear all three `govulncheck` findings; the minimum Go version is now 1.25.

Still open (see the review): H-1 (project identity from an agent-writable `.git/config`), H-2 (values released to any caller that passes identity), M-3 (writable terminal device), M-4 (unauthenticated `lock`/`reload`), M-5 (rate limiting), M-6 (client trusts the Broker), and the Low items.

## Process-group kill race (found by the first CI run)
`TestFailsClosedWhenOutputPathBreaks` failed on the macOS runner and reproduced locally under repetition: a single `kill(-pgid)` can miss a child that is mid-fork, so it outlived its killed parent and kept the output pipe (and the server) alive. `internal/procgroup.KillAll` now signals immediately and keeps signalling until the group is empty (used by `proxy` for the fail-closed and cleanup paths and by the command provider's timeout), and the fail-closed path also closes the pipes after 2 seconds so a straggler cannot hold `lockbox run` open. The test passes 200 of 200 repeated runs (idle and under CPU stress). This also narrows security review item L-4.

## Trusted system tools (ADR 0011)
Found in a code review after the security review: `exec.Command("git")` and `exec.Command("ps")` resolved the name with the Broker's own `PATH` (setting `PATH` in `cmd.Env` does not change the lookup), and `op` came from the unlock terminal's `PATH`, so a binary planted in a user-writable `PATH` directory decided caller identity or saw every 1Password value. `internal/sysbin` now runs `git` and `ps` only from fixed, root-owned paths, and `op` is accepted only if root-owned or (macOS) signed by 1Password's Team ID, re-checked before each call. Tested with planted `git`, `ps` and `op` on `PATH` (unit tests and an end-to-end Broker run). Not yet exercised with a real 1Password-signed `op`.

## Policy writer: `lockbox ui` (implemented, ADR 0012)
A localhost-only (`127.0.0.1`, random port by default) HTTP server, `internal/ui`, with a single-page form editor (Accounts, Secrets, Servers, Roots, Remote aliases, Projects, Folders, Defaults, plus a Raw JSON tab) served from an embedded file, standard library only. It is the first command that writes `policy.json` directly, replacing hand-editing; `policy check` and `policy from-link` still only read or print. Saving re-validates with `policy.Parse` (identical to every other path) and previews the `policy.Diff` against the file on disk before writing, so what it calls "widening" is exactly what `reload` will ask the user to approve — the UI never touches the Broker, the approved-policy record, or the reload/approval gate itself; applying a saved change is still `lockbox reload` or a restart. Every save backs up the previous file first (`policy.json.bak.<UTC timestamp>`, 0600), then does a temp-file-plus-rename write refusing symlinks, matching `internal/approved`'s pattern. Every request (page and API) must carry a random per-run token (`?t=` or `X-Lockbox-Token`, constant-time compared) since a loopback-bound port is reachable by any other process of the same OS user, which nothing in lockbox previously had to consider (the rest of the tool uses a `0700`/`0600` unix socket instead).

New open questions:
27. **Multi-user machines.** The loopback bind plus token stops another OS user who cannot see this process's stdout/argv; it does not stop one who can (a guardrail, not a boundary, consistent with ADR 0001).
28. **Writing through the Broker instead of the file**, so a save could request reload-style approval inline rather than leaving "now run `lockbox reload`" as a manual step the user has to remember. Not done: it would need the UI to speak the broker's socket protocol and the approval terminal to accept a non-TTY approver.
29. **Formatting churn.** The UI writes `JSON.stringify(doc, null, 2)`; the existing hand-written files in this repo use one-space indentation, so the first save through the UI reformats the whole file (semantically a no-op, but a large diff).
