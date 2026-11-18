## Summary

<!-- Smallest view that makes the point: pseudocode, call tree, file tree, diff sketch or a Mermaid diagram. -->

## Evidence

- **Before:**
  **After:**

## Merge Danger

**Door:** <!-- one-way or two-way -->

**Blast Radius:** <!-- one word -->

---

- [ ] `go vet ./... && go test -race -count=1 ./...` pass (CI also runs `govulncheck`)
- [ ] No secret value, reference or argument can reach a log, error, `explain`, audit event or test output
- [ ] Anything that widens access shows exactly what it grants in the approval text
- [ ] Docs, the relevant ADR and `docs/design.md` status are updated, and a new hard-to-reverse decision has an ADR
