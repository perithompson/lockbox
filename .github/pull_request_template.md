## Summary

<!-- Smallest view that makes the point: pseudocode, call tree, file tree, diff sketch or a Mermaid diagram. -->

## Evidence

- **Before:**
  **After:**

## Merge Danger

**Door:** <!-- one-way or two-way -->

**Blast Radius:** <!-- one word -->

---

- [ ] `go vet ./... && go test -race -count=1 ./...` pass (CI also runs `govulncheck` and `golangci-lint` on the diff)
- [ ] No secret value, reference or argument can reach a log, error, `explain`, audit event or test output
- [ ] Anything that widens access shows exactly what it grants in the approval text
- [ ] Docs and the relevant `docs/design.md` status are updated
- [ ] If this is a hard-to-reverse or surprising decision, it has its own ADR in `docs/adr/` (CI leaves a reminder on `internal/`/`providers/` changes with no new ADR file, but whether one is warranted is a judgement call, not something CI decides)
