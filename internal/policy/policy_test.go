package policy

import (
	"strings"
	"testing"
	"time"
)

const good = `{
 "defaults": {"ttl": "8h", "note": "n"},
 "accounts": {"local": {"provider": "keychain", "kind": "login", "id": "login"},
              "work": {"provider": "1password", "kind": "desktop", "id": "ABC123"}},
 "secrets": {"gh": {"provider": "keychain", "account": "local", "ref": "gh-token", "ttl": "until-lock"},
             "db": {"provider": "1password", "account": "work", "ref": "op://v/i/f", "ttl": "30m"},
             "plain": {"provider": "keychain", "account": "local", "ref": "p"}},
 "servers": {"gh-mcp": {"kind": "mcp-stdio", "executable": "/usr/local/bin/gh-mcp", "args": ["--stdio"], "inherit": ["HTTPS_PROXY"]},
             "anyargs": {"kind": "command", "executable": "/bin/echo", "args": "any"},
             "echoflag": {"kind": "command", "executable": "/bin/echo", "args": ["-n"]}},
 "roots": ["/Users/me/Code"],
 "remote_aliases": {"gh-work": "github.com"},
 "projects": {"github.com/org/repo": [{"server": "gh-mcp", "env": {"GITHUB_TOKEN": "gh"}, "note": "x"}]},
 "folders": {"/Users/me/home": [{"server": "anyargs", "env": {"TOK": "plain"}}]}
}`

func TestParseGood(t *testing.T) {
	p, err := Parse([]byte(good))
	if err != nil {
		t.Fatal(err)
	}
	if !p.TTLFor("gh").Until || p.TTLFor("db").D != 30*time.Minute || p.TTLFor("plain").D != 8*time.Hour {
		t.Errorf("ttls: %+v %+v %+v", p.TTLFor("gh"), p.TTLFor("db"), p.TTLFor("plain"))
	}
	p.Defaults.TTL = nil
	if p.TTLFor("plain").D != DefaultTTL {
		t.Error("built-in default should be 8h")
	}
}

func mut(old, new string) []byte { return []byte(strings.Replace(good, old, new, 1)) }

func TestRejects(t *testing.T) {
	cases := map[string][]byte{
		"unknown key":          mut(`"roots"`, `"bogus": 1, "roots"`),
		"unknown nested key":   mut(`"ref": "p"`, `"ref": "p", "extra": 1`),
		"duplicate key":        mut(`"roots": ["/Users/me/Code"]`, `"roots": [], "roots": []`),
		"duplicate nested key": mut(`"kind": "login",`, `"kind": "login", "kind": "x",`),
		"args missing":         mut(`"args": ["-n"]`, `"note": ""`),
		"args bad string":      mut(`"args": "any"`, `"args": "all"`),
		"args null":            mut(`"args": ["-n"]`, `"args": null`),
		"args empty list":      mut(`"args": ["-n"]`, `"args": []`),
		"relative executable":  mut(`/bin/echo", "args": "any"`, `echo", "args": "any"`),
		"unclean executable":   mut(`/usr/local/bin/gh-mcp`, `/usr/local/../local/bin/gh-mcp`),
		"bad kind":             mut(`"mcp-stdio"`, `"daemon"`),
		"bad ttl":              mut(`"30m"`, `"soon"`),
		"zero ttl":             mut(`"30m"`, `"0s"`),
		"unknown account":      mut(`"account": "work"`, `"account": "nope"`),
		"provider mismatch":    mut(`"provider": "1password", "account": "work"`, `"provider": "keychain", "account": "work"`),
		"unknown server":       mut(`"server": "gh-mcp"`, `"server": "nope"`),
		"unknown secret":       mut(`"GITHUB_TOKEN": "gh"`, `"GITHUB_TOKEN": "nope"`),
		"bad env name":         mut(`"GITHUB_TOKEN"`, `"1BAD"`),
		"unnormalized project": mut(`github.com/org/repo`, `GitHub.com/Org/Repo`),
		"inherit OP_":          mut(`"HTTPS_PROXY"`, `"OP_SERVICE_ACCOUNT_TOKEN"`),
		"1p bad kind":          mut(`"kind": "desktop"`, `"kind": "cli"`),
		"relative root":        mut(`/Users/me/Code`, `Code`),
		"trailing data":        []byte(good + ` {}`),
		"folder relative":      mut(`"/Users/me/home"`, `"home"`),
		"folder unclean":       mut(`"/Users/me/home"`, `"/Users/me/../me/home"`),
		"folder root":          mut(`"/Users/me/home"`, `"/"`),
		"folder unknown srv":   mut(`"server": "anyargs", "env": {"TOK"`, `"server": "nope", "env": {"TOK"`),
		"folder unknown sec":   mut(`"TOK": "plain"`, `"TOK": "nope"`),
		"not json":             []byte(`nope`),
		"missing ref":          mut(`"ref": "p"`, `"ref": ""`),
		"duplicate server def": mut(`"echoflag": {"kind": "command", "executable": "/bin/echo", "args": ["-n"]}`, `"echoflag": {"kind": "command", "executable": "/bin/echo", "args": "any"}`),
	}
	for name, data := range cases {
		if _, err := Parse(data); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}

func TestDecide(t *testing.T) {
	p, err := Parse([]byte(good))
	if err != nil {
		t.Fatal(err)
	}
	ok := Caller{Project: "github.com/org/repo", RootOK: true}
	cases := []struct {
		name   string
		c      Caller
		server string
		secret string
		want   bool
	}{
		{"granted", ok, "gh-mcp", "gh", true},
		{"secret not in grant", ok, "gh-mcp", "db", false},
		{"server not granted", ok, "anyargs", "gh", false},
		{"unknown server", ok, "zzz", "gh", false},
		{"other project", Caller{Project: "github.com/org/other", RootOK: true}, "gh-mcp", "gh", false},
		{"root not ok", Caller{Project: "github.com/org/repo"}, "gh-mcp", "gh", false},
		{"no project", Caller{RootOK: true}, "gh-mcp", "gh", false},
	}
	for _, c := range cases {
		if d := p.Decide(c.c, c.server, c.secret); d.Allow != c.want {
			t.Errorf("%s: %+v", c.name, d)
		}
	}
}

func TestMatchServers(t *testing.T) {
	p, _ := Parse([]byte(good))
	if got := p.MatchServers("/usr/local/bin/gh-mcp", []string{"--stdio", "x"}); len(got) != 1 || got[0] != "gh-mcp" {
		t.Errorf("prefix match: %v", got)
	}
	if got := p.MatchServers("/usr/local/bin/gh-mcp", []string{"--other"}); len(got) != 0 {
		t.Errorf("prefix mismatch must not match: %v", got)
	}
	if got := p.MatchServers("/usr/local/bin/gh-mcp", nil); len(got) != 0 {
		t.Errorf("missing prefix must not match: %v", got)
	}
	// explicit prefix beats "any"
	if got := p.MatchServers("/bin/echo", []string{"hi"}); len(got) != 1 || got[0] != "anyargs" {
		t.Errorf("echo hi: %v", got)
	}
	if got := p.MatchServers("/bin/echo", []string{"-n", "hi"}); len(got) != 2 || got[0] != "echoflag" {
		t.Errorf("specific first: %v", got)
	}
	if got := p.MatchServers("/bin/curl", nil); len(got) != 0 {
		t.Errorf("curl must not match: %v", got)
	}
}

func TestFolderGrants(t *testing.T) {
	p, err := Parse([]byte(good))
	if err != nil {
		t.Fatal(err)
	}
	if got := p.FolderFor("/Users/me/home"); got != "/Users/me/home" {
		t.Errorf("exact folder: %q", got)
	}
	for _, no := range []string{"/Users/me/home/sub", "/Users/me/hom", "/Users/me", "/Users/me/home2", "/"} {
		if got := p.FolderFor(no); got != "" {
			t.Errorf("%s must not match (exact only): %q", no, got)
		}
	}
	c := Caller{Folder: "/Users/me/home"}
	if d := p.Decide(c, "anyargs", "plain"); !d.Allow {
		t.Errorf("folder grant: %+v", d)
	}
	if d := p.Decide(c, "anyargs", "gh"); d.Allow {
		t.Error("secret outside the folder grant must be denied")
	}
	if d := p.Decide(c, "gh-mcp", "gh"); d.Allow {
		t.Error("project grants must not leak to a folder caller")
	}
	if d := p.Decide(Caller{}, "anyargs", "plain"); d.Allow {
		t.Error("no identity must be denied")
	}
	// a project caller with no matching root and no folder gets nothing
	if d := p.Decide(Caller{Project: "github.com/org/repo"}, "gh-mcp", "gh"); d.Allow {
		t.Error("project without root match must be denied")
	}
}

const anyExePolicy = `{
 "accounts": {"local": {"provider": "keychain", "kind": "login", "id": "login"}},
 "secrets": {"tok": {"provider": "keychain", "account": "local", "ref": "t"}},
 "servers": {"unbound": {"kind": "command", "executable": "any", "args": "any"},
             "gh": {"kind": "command", "executable": "/usr/bin/gh", "args": ["api"]}},
 "folders": {"/Users/me/work": [{"server": "unbound", "env": {"API_TOKEN": "tok"}}]}
}`

func TestExecutableAny(t *testing.T) {
	p, err := Parse([]byte(anyExePolicy))
	if err != nil {
		t.Fatal(err)
	}
	// matches any program, with any args
	for _, exe := range []string{"/bin/sh", "/usr/bin/curl", "/opt/x/anything"} {
		if got := p.MatchServers(exe, []string{"-c", "x"}); len(got) == 0 || got[len(got)-1] != "unbound" {
			t.Errorf("%s should match the unbound server: %v", exe, got)
		}
	}
	// a named program is listed before the unbound one
	if got := p.MatchServers("/usr/bin/gh", []string{"api", "x"}); len(got) != 2 || got[0] != "gh" || got[1] != "unbound" {
		t.Errorf("specific first: %v", got)
	}
	c := Caller{Folder: "/Users/me/work"}
	if d := p.Decide(c, "unbound", "tok"); !d.Allow {
		t.Errorf("%+v", d)
	}
	bad := map[string]string{
		"any exe with mcp-stdio":   `"kind": "command", "executable": "any"`,
		"any exe with prefix args": `"executable": "any", "args": "any"`,
	}
	_ = bad
	for name, edit := range map[string][2]string{
		"any exe with mcp-stdio":   {`"unbound": {"kind": "command"`, `"unbound": {"kind": "mcp-stdio"`},
		"any exe with prefix args": {`"executable": "any", "args": "any"`, `"executable": "any", "args": ["-c"]`},
		"any exe without args":     {`"executable": "any", "args": "any"`, `"executable": "any"`},
		"typo is not any":          {`"executable": "any"`, `"executable": "ANY"`},
		"relative still rejected":  {`"/usr/bin/gh"`, `"gh"`},
	} {
		if _, err := Parse([]byte(strings.Replace(anyExePolicy, edit[0], edit[1], 1))); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}

func TestDiffExecutableAnyIsWidening(t *testing.T) {
	bound := strings.Replace(anyExePolicy, `"executable": "any", "args": "any"`, `"executable": "/usr/bin/curl", "args": "any"`, 1)
	ch := Diff(load(t, bound), load(t, anyExePolicy))
	if len(ch.Widened) == 0 || !strings.Contains(strings.Join(ch.Widened, "\n"), "any") {
		t.Errorf("binding removal must be a widening: %+v", ch)
	}
	if back := Diff(load(t, anyExePolicy), load(t, bound)); len(back.Widened) != 0 {
		t.Errorf("binding a server must not need approval: %+v", back)
	}
}

func TestKeychainValidation(t *testing.T) {
	ok := `{"accounts": {"kc": {"provider": "keychain", "kind": "file", "id": "/tmp/my keychain.keychain-db"},
                       "login": {"provider": "keychain", "kind": "login", "id": "login"}},
         "secrets": {"a": {"provider": "keychain", "account": "kc", "ref": "My_secret-1.v2"}}}`
	if _, err := Parse([]byte(ok)); err != nil {
		t.Fatalf("valid keychain policy rejected: %v", err)
	}
	for name, edit := range map[string][2]string{
		"login with other id": {`"kind": "login", "id": "login"`, `"kind": "login", "id": "other"`},
		"file relative":       {`"/tmp/my keychain.keychain-db"`, `"relative.keychain-db"`},
		"file with quote":     {`"/tmp/my keychain.keychain-db"`, `"/tmp/a\"b"`},
		"file with backslash": {`"/tmp/my keychain.keychain-db"`, `"/tmp/a\\b"`},
		"unknown kind":        {`"kind": "file"`, `"kind": "icloud"`},
		"ref with space":      {`"My_secret-1.v2"`, `"my secret"`},
		"ref with slash":      {`"My_secret-1.v2"`, `"a/b"`},
		"ref empty":           {`"My_secret-1.v2"`, `""`},
	} {
		if _, err := Parse([]byte(strings.Replace(ok, edit[0], edit[1], 1))); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestCommandSecrets(t *testing.T) {
	ok := `{"secrets": {"pw": {"provider": "command", "command": ["/opt/homebrew/bin/pass", "show", "work/api"], "inherit": ["PASSWORD_STORE_DIR"], "timeout": "10s"},
                         "plain": {"provider": "command", "command": ["/bin/echo", "x"]}},
         "servers": {"s": {"kind": "command", "executable": "any", "args": "any"}},
         "folders": {"/tmp/work": [{"server": "s", "env": {"API_KEY": "pw"}}]}}`
	p, err := Parse([]byte(ok))
	if err != nil {
		t.Fatalf("valid command policy rejected: %v", err)
	}
	ref := p.Secrets["pw"].ProviderRef()
	if !strings.Contains(ref, `"/opt/homebrew/bin/pass"`) || !strings.Contains(ref, `"PASSWORD_STORE_DIR"`) || !strings.Contains(ref, "10000000000") {
		t.Errorf("provider ref: %s", ref)
	}
	for name, edit := range map[string][2]string{
		"relative program":     {`"/opt/homebrew/bin/pass"`, `"pass"`},
		"no command":           {`"command": ["/bin/echo", "x"]`, `"command": []`},
		"account on a command": {`"provider": "command", "command": ["/bin/echo", "x"]`, `"provider": "command", "account": "a", "command": ["/bin/echo", "x"]`},
		"ref on a command":     {`"provider": "command", "command": ["/bin/echo", "x"]`, `"provider": "command", "ref": "r", "command": ["/bin/echo", "x"]`},
		"bad timeout":          {`"10s"`, `"soon"`},
		"timeout too long":     {`"10s"`, `"1h"`},
		"inherit OP_":          {`"PASSWORD_STORE_DIR"`, `"OP_ACCOUNT"`},
		"multiline argument":   {`"work/api"`, `"a\nb"`},
	} {
		if _, err := Parse([]byte(strings.Replace(ok, edit[0], edit[1], 1))); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
	// command fields on other providers, and accounts for the command provider
	other := `{"accounts": {"k": {"provider": "keychain", "kind": "login", "id": "login"}},
               "secrets": {"a": {"provider": "keychain", "account": "k", "ref": "x", "command": ["/bin/echo"]}}}`
	if _, err := Parse([]byte(other)); err == nil {
		t.Error("command on a keychain secret must be refused")
	}
	acct := `{"accounts": {"c": {"provider": "command", "kind": "x", "id": "y"}}}`
	if _, err := Parse([]byte(acct)); err == nil {
		t.Error("the command provider has no accounts")
	}
}

func TestCommandChangeIsAWideningThatShowsTheFullCommand(t *testing.T) {
	base := `{"secrets": {"pw": {"provider": "command", "command": ["/bin/echo", "old"]}},
              "servers": {"s": {"kind": "command", "executable": "any", "args": "any"}},
              "folders": {"/tmp/w": [{"server": "s", "env": {"K": "pw"}}]}}`
	changed := strings.Replace(base, `"old"`, `"new-arg"`, 1)
	ch := Diff(load(t, base), load(t, changed))
	all := strings.Join(ch.Widened, "\n")
	if len(ch.Widened) == 0 || !strings.Contains(all, "RUNS: /bin/echo new-arg") {
		t.Errorf("a changed command must widen and show what runs: %+v", ch)
	}
	if got := ChangedSecrets(load(t, base), load(t, changed)); len(got) != 1 || got[0] != "pw" {
		t.Errorf("a changed command invalidates the cached value: %v", got)
	}
	inh := strings.Replace(base, `"command": ["/bin/echo", "old"]`, `"command": ["/bin/echo", "old"], "inherit": ["HOME"]`, 1)
	if ch := Diff(load(t, base), load(t, inh)); len(ch.Widened) == 0 {
		t.Error("a new inherit name must widen")
	}
}
