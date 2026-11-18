package onepassword

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

const goodLink = "https://start.1password.com/open/i?a=ACCT123&v=vault456&i=item789&h=example.1password.com"

func TestParseLink(t *testing.T) {
	l, err := ParseLink(goodLink)
	if err != nil || l.Account != "ACCT123" || l.Vault != "vault456" || l.Item != "item789" || l.Host != "example.1password.com" {
		t.Fatalf("%+v %v", l, err)
	}
	bad := []string{
		"http://start.1password.com/open/i?a=A&v=V&i=I",
		"https://evil.example/open/i?a=A&v=V&i=I",
		"https://start.1password.com/other?a=A&v=V&i=I",
		"https://start.1password.com/open/i?a=A&v=V",
		"https://start.1password.com/open/i?a=A&v=V%20x&i=I",
		"https://start.1password.com/open/i?a=--help&v=V&i=I",
		"https://start.1password.com/open/i?a=A&v=V&i=I&h=bad host",
		"op://v/i/f",
		"",
	}
	for _, b := range bad {
		if _, err := ParseLink(b); err == nil {
			t.Errorf("expected error for %q", b)
		}
	}
}

func TestSnippetIsValidJSONWithRef(t *testing.T) {
	l, _ := ParseLink(goodLink)
	s, err := Snippet(l, "work", "api_token", "credential")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Accounts map[string]struct{ ID, Kind, Provider, Note string }
		Secrets  map[string]struct{ Account, Ref, Provider string }
	}
	// keys are lowercase in the output; decode case-insensitively
	if err := json.Unmarshal([]byte(s), &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Accounts["work"].ID != "ACCT123" || doc.Accounts["work"].Kind != "desktop" ||
		doc.Secrets["api_token"].Ref != "op://vault456/item789/credential" || doc.Secrets["api_token"].Account != "work" {
		t.Errorf("snippet: %s", s)
	}
	ph, _ := Snippet(l, "work", "g", "")
	if !strings.Contains(ph, "<field>") {
		t.Error("missing field must leave a visible placeholder")
	}
	for _, bad := range [][3]string{{"a b", "s", "f"}, {"a", "s\"x", "f"}, {"a", "s", "f?attribute=otp"}, {"a", "s", "/x"}} {
		if _, err := Snippet(l, bad[0], bad[1], bad[2]); err == nil {
			t.Errorf("expected error for %v", bad)
		}
	}
	// a section/label field is allowed
	if s, err := Snippet(l, "a", "s", "Section/label with space"); err != nil || !strings.Contains(s, "op://vault456/item789/Section/label with space") {
		t.Errorf("%v %s", err, s)
	}
}

func TestListFieldsDropsValues(t *testing.T) {
	bin, rec, mode := fakeOp(t)
	os.WriteFile(mode, []byte("item"), 0o600)
	fs, err := (&OnePassword{Bin: bin}).ListFields(context.Background(), acct, "vault456", "item789")
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 3 || fs[1].Label != "credential" || fs[1].Type != "CONCEALED" || fs[2].Section != "ssh" {
		t.Errorf("%+v", fs)
	}
	if strings.Contains(strings.ReplaceAll(strings.Join([]string{fs[0].Label, fs[1].Label, fs[2].Label, fs[0].Type, fs[1].Type, fs[2].Type, fs[2].Section}, " "), "", ""), "TOPSECRET") {
		t.Error("value leaked into Field")
	}
	b, _ := os.ReadFile(rec)
	if !strings.Contains(string(b), "ARGS: item get item789 --vault vault456 --account ACCTEXAMPLE0123456789ABCD --format json") {
		t.Errorf("args: %s", b)
	}
	if _, err := (&OnePassword{Bin: bin}).ListFields(context.Background(), acct, "v;rm", "i"); err == nil {
		t.Error("non-ID vault must be refused")
	}
}
