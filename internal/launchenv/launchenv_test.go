package launchenv

import (
	"strings"
	"testing"
)

func TestScrub(t *testing.T) {
	environ := []string{
		"PATH=/bin", "HOME=/h", "USER=u", "SHELL=/bin/zsh", "LANG=C", "LC_ALL=C", "TERM=xterm",
		"TMPDIR=/t", "XDG_CONFIG_HOME=/x", "HTTPS_PROXY=p", "AWS_SECRET_ACCESS_KEY=leak",
		"OP_SERVICE_ACCOUNT_TOKEN=leak", "OP_ACCOUNT=leak", "GITHUB_TOKEN=ambient", "MALFORMED",
	}
	got := Build(environ, map[string]string{"GITHUB_TOKEN": "granted"}, []string{"HTTPS_PROXY", "OP_ACCOUNT"})
	joined := "\n" + strings.Join(got, "\n") + "\n"
	for _, want := range []string{"PATH=/bin", "HOME=/h", "LC_ALL=C", "XDG_CONFIG_HOME=/x", "HTTPS_PROXY=p", "GITHUB_TOKEN=granted"} {
		if !strings.Contains(joined, "\n"+want+"\n") {
			t.Errorf("missing %s in %v", want, got)
		}
	}
	for _, leak := range []string{"AWS_SECRET", "OP_", "ambient", "MALFORMED"} {
		if strings.Contains(joined, leak) {
			t.Errorf("leaked %s in %v", leak, got)
		}
	}
}
