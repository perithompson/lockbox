// Package depcheck holds a test that keeps the security-critical core free of
// third-party modules: cobra and viper belong to cmd/lockbox only.
package depcheck

import (
	"os/exec"
	"strings"
	"testing"
)

const module = "github.com/perithompson/lockbox"

func TestCoreImportsOnlyTheStandardLibraryAndItself(t *testing.T) {
	out, err := exec.Command("go", "list", "-f", `{{.ImportPath}} {{join .Imports " "}}`, module+"/internal/...", module+"/providers/...").Output()
	if err != nil {
		t.Fatalf("go list: %v", err)
	}
	checked := 0
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		checked++
		for _, imp := range f[1:] {
			first := strings.SplitN(imp, "/", 2)[0]
			stdlib := !strings.Contains(first, ".")
			if !stdlib && !strings.HasPrefix(imp, module+"/") {
				t.Errorf("%s imports %s: third-party modules are allowed in cmd/lockbox only", f[0], imp)
			}
			if strings.HasPrefix(imp, module+"/cmd/") {
				t.Errorf("%s imports %s: the core must not depend on the CLI", f[0], imp)
			}
		}
	}
	if checked < 15 {
		t.Errorf("expected to check the core packages, only saw %d", checked)
	}
}
