# lockbox

A local, policy-gated secret broker for coding agents and MCP servers. Go, standard library only. Behaviour lives in [docs/design.md](docs/design.md), the vocabulary in [GLOSSARY.md](GLOSSARY.md) (use those terms), the reasons in [docs/adr/](docs/adr/).

## Build and test
- Go 1.25 or newer (`go version`); check with `go vet ./... && go test -race -count=1 ./...`.
- Tests run real `git`, a fake `op`, and put unix sockets under `/tmp` (socket paths are length-limited). Several chdir the test process, so keep them serial.
- Build to a path outside the repo: `go build -o <path> ./cmd/lockbox`.

## Invariants
- The core (`internal/`, `providers/`) is standard library only; cobra and viper are confined to `cmd/lockbox` (`internal/depcheck` enforces it). Add no other third-party module.
- Secret values exist only in Broker memory and the launched child's environment (and, at rest, in the provider: never in a file, argument or log). Logs, errors, `explain`, policy diffs, argv and test output carry names, lengths and `[REDACTED]`.
- The policy belongs to the human. Code and agents propose changes; widening takes effect after the human approves at the unlock terminal (reload, or the start-up gate against the approved-policy record).
- Deny by default and fail closed: a failed fetch, output filter or approval stops the launch.
- Caller identity comes from kernel-supplied peer credentials; client-sent fields are display hints.
- Parse every input strictly (unknown and duplicate keys rejected).
- Approval text shows exactly what will run: never truncated, never rewritten. Anything displayed in it is validated at load as printable and bounded (`internal/policy/load.go`), and diff keys are length-prefixed tuples, never joined strings.
- Client-derived strings reach the Broker log only through `%q`/`clip`, and audit fields are bounded; the log is the terminal where approvals happen.
- The Broker never runs a tool by bare name: `exec.Command` resolves it with the Broker's own `PATH`, whatever `cmd.Env` says. System tools come from `internal/sysbin` (root-owned paths); `op` must pass `onepassword.VerifyBin` (ADR 0011).
- The audit `Event` type carries names only; add a field only if it can never hold a value, reference or argument.

## Layout
`cmd/lockbox` is the cobra CLI (`unlock`, `lock`, `reload`, `run`, `explain`, `log`, `env`, `policy`); viper supplies only the `socket`, `policy`, `approved` and `audit` path settings, never the policy. `internal/`: `policy` (load, `Decide`, `Diff`), `broker` (socket server, launch, reload), `client` (`run`, `explain`), `ident` (caller to project), `cache`, `redact`, `launchenv`, `proxy`, `stub`, `approved`, `audit`, `procinfo`, `envfile`, `wire`, `peer`, `depcheck`, `sysbin` (root-owned paths for the system tools the Broker runs). `providers/` holds the provider interface and registry, with one package per backend (`onepassword`, `keychain`, `command`). `skills/lockbox-policy` is the agent skill; `docs/` holds the design, ADRs and proposals; `demo/` re-records the README GIF (`demo/record.sh`, fake secrets in a throwaway HOME).

## Working here
- Record a hard-to-reverse, surprising decision as the next ADR in `docs/adr/`; keep `docs/design.md` status and open questions current.
- Test behaviour end to end first: `internal/client` tests run a real Broker with fake providers.
- Work on a branch and open a pull request into `main`; CI (vet, `go test -race`, gofmt, `go mod verify`, `govulncheck`) must pass and merges are squash-only. Write the body with the PR template (Summary, Evidence, Merge Danger). Push and merge only when the user asks.
