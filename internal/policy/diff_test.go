package policy

import (
	"strings"
	"testing"
)

func load(t *testing.T, s string) *Policy {
	t.Helper()
	p, err := Parse([]byte(s))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestDiffClassification(t *testing.T) {
	base := load(t, good)
	cases := []struct {
		name         string
		edit         [2]string
		wantW, wantN bool
		contains     string
	}{
		{"no change", [2]string{`"note": "x"`, `"note": "changed note"`}, false, false, ""},
		{"unused secret ttl change ignored", [2]string{`"ttl": "30m"`, `"ttl": "24h"`}, false, false, ""},
		{"unused server added", [2]string{`"servers": {`, `"servers": {"unused": {"kind":"command","executable":"/bin/ls","args":"any"},`}, false, false, ""},
		{"new project grant", [2]string{`"projects": {`, `"projects": {"github.com/org/new": [{"server":"anyargs","env":{"X":"gh"}}],`}, true, false, "project github.com/org/new"},
		{"env var added", [2]string{`{"GITHUB_TOKEN": "gh"}`, `{"GITHUB_TOKEN": "gh", "EXTRA": "db"}`}, true, false, "EXTRA <- secret db"},
		{"env var removed", [2]string{`{"GITHUB_TOKEN": "gh"}`, `{}`}, false, true, "GITHUB_TOKEN"},
		{"env now another secret", [2]string{`{"GITHUB_TOKEN": "gh"}`, `{"GITHUB_TOKEN": "db"}`}, true, true, "GITHUB_TOKEN <- secret db"},
		{"grant removed", [2]string{`"projects": {"github.com/org/repo": [{"server": "gh-mcp", "env": {"GITHUB_TOKEN": "gh"}, "note": "x"}]}`, `"projects": {}`}, false, true, "gh-mcp"},
		{"server executable changed", [2]string{`/usr/local/bin/gh-mcp`, `/usr/local/bin/evil`}, true, true, "evil"},
		{"server args narrowed from any", [2]string{`"args": ["--stdio"]`, `"args": ["--stdio", "--extra"]`}, false, true, "more restricted"},
		{"server args widened to any", [2]string{`"args": ["--stdio"]`, `"args": "any"`}, true, true, "args any"},
		{"server inherit added", [2]string{`"inherit": ["HTTPS_PROXY"]`, `"inherit": ["HTTPS_PROXY", "AWS_SECRET_ACCESS_KEY"]`}, true, true, "AWS_SECRET_ACCESS_KEY"},
		{"secret ref repointed", [2]string{`"ref": "gh-token"`, `"ref": "other-token"`}, true, true, "secret gh"},
		{"account repointed", [2]string{`"kind": "login", "id": "login"`, `"kind": "file", "id": "/tmp/other.keychain-db"`}, true, true, "account local"},
		{"ttl longer", [2]string{`"ref": "p"`, `"ref": "p", "ttl": "24h"`}, true, false, "stays cached longer"},
		{"ttl shorter", [2]string{`"ref": "p"`, `"ref": "p", "ttl": "5m"`}, false, true, "less time"},
		{"ttl until-lock", [2]string{`"ref": "p"`, `"ref": "p", "ttl": "until-lock"`}, true, false, "until-lock"},
		{"default ttl longer", [2]string{`"defaults": {"ttl": "8h"`, `"defaults": {"ttl": "72h"`}, true, false, "plain"},
		{"root added", [2]string{`"roots": ["/Users/me/Code"]`, `"roots": ["/Users/me/Code", "/tmp"]`}, true, false, "checkout root /tmp"},
		{"root removed", [2]string{`"roots": ["/Users/me/Code"]`, `"roots": []`}, false, true, "checkout root"},
		{"alias added", [2]string{`"remote_aliases": {"gh-work": "github.com"}`, `"remote_aliases": {"gh-work": "github.com", "x": "evil.com"}`}, true, false, "remote alias x"},
		{"folder grant added", [2]string{`"folders": {`, `"folders": {"/tmp/x": [{"server":"anyargs","env":{}}],`}, true, false, "folder /tmp/x"},
	}
	for _, c := range cases {
		next := load(t, strings.Replace(good, c.edit[0], c.edit[1], 1))
		if c.name != "no change" && !strings.Contains(good, c.edit[0]) {
			t.Fatalf("%s: edit target missing", c.name)
		}
		ch := Diff(base, next)
		if (len(ch.Widened) > 0) != c.wantW || (len(ch.Narrowed) > 0) != c.wantN {
			t.Errorf("%s: widened=%v narrowed=%v", c.name, ch.Widened, ch.Narrowed)
			continue
		}
		all := strings.Join(append(append([]string{}, ch.Widened...), ch.Narrowed...), "\n")
		if c.contains != "" && !strings.Contains(all, c.contains) {
			t.Errorf("%s: want %q in:\n%s", c.name, c.contains, all)
		}
	}
	if !Diff(base, base).Empty() {
		t.Error("identical policies must have no changes")
	}
}

func TestDiffTextIsEscapedAndHasNoRefs(t *testing.T) {
	evil := strings.Replace(good, `"project"`, `"project"`, 1)
	evil = strings.Replace(evil, `"GITHUB_TOKEN": "gh"`, `"GITHUB_TOKEN": "gh", "EXTRA": "db"`, 1)
	ch := Diff(load(t, good), load(t, evil))
	all := strings.Join(ch.Widened, "\n")
	if strings.Contains(all, "op://") || strings.Contains(all, "gh-token") {
		t.Errorf("diff must not show references: %s", all)
	}
	if got := SafeText("a\x1b[31mb\nc"); strings.ContainsAny(got, "\x1b\n") {
		t.Errorf("not escaped: %q", got)
	}
	if got := SafeText(strings.Repeat("x", 500)); len(got) > 170 {
		t.Errorf("not capped: %d", len(got))
	}
}

func TestChangedSecrets(t *testing.T) {
	old := load(t, good)
	next := load(t, strings.Replace(good, `"ref": "gh-token"`, `"ref": "rotated"`, 1))
	if got := ChangedSecrets(old, next); len(got) != 1 || got[0] != "gh" {
		t.Errorf("%v", got)
	}
	same := load(t, strings.Replace(good, `"note": "x"`, `"note": "y"`, 1))
	if got := ChangedSecrets(old, same); len(got) != 0 {
		t.Errorf("note change must not invalidate cache: %v", got)
	}
}

func TestHashSet(t *testing.T) {
	if p := load(t, good); len(p.Hash) != 12 {
		t.Errorf("hash %q", p.Hash)
	}
}
