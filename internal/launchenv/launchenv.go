// Package launchenv builds the scrubbed environment for a launched server.
package launchenv

import (
	"sort"
	"strings"
)

var baseline = map[string]bool{
	"PATH": true, "HOME": true, "USER": true, "SHELL": true,
	"LANG": true, "TERM": true, "TMPDIR": true,
}

func inBaseline(name string) bool {
	return baseline[name] || strings.HasPrefix(name, "LC_") || strings.HasPrefix(name, "XDG_")
}

// Build returns KEY=VALUE entries: baseline names from environ, the
// definition's inherit list from environ, then granted secrets (which win).
// Everything else, including OP_*, is dropped.
func Build(environ []string, secrets map[string]string, inherit []string) []string {
	keep := map[string]bool{}
	for _, n := range inherit {
		if !strings.HasPrefix(n, "OP_") {
			keep[n] = true
		}
	}
	out := map[string]string{}
	for _, kv := range environ {
		k, v, ok := strings.Cut(kv, "=")
		if !ok || strings.HasPrefix(k, "OP_") {
			continue
		}
		if inBaseline(k) || keep[k] {
			out[k] = v
		}
	}
	for k, v := range secrets {
		out[k] = v
	}
	keys := make([]string, 0, len(out))
	for k := range out {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	res := make([]string, 0, len(keys))
	for _, k := range keys {
		res = append(res, k+"="+out[k])
	}
	return res
}
