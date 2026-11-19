package onepassword

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os/exec"
	"regexp"
	"strings"
	"time"

	"github.com/perithompson/lockbox/providers"
)

var (
	idRE   = regexp.MustCompile(`^[A-Za-z0-9]+$`)
	nameRE = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)
	hosts  = map[string]bool{"start.1password.com": true, "start.1password.ca": true, "start.1password.eu": true}
)

// Link is what a 1Password private link carries. It has no field name.
type Link struct {
	Account string // a=
	Vault   string // v=
	Item    string // i=
	Host    string // h= (sign-in address), informational
}

// ParseLink validates a https://start.1password.<tld>/open/i?a=&v=&i=&h= link.
func ParseLink(raw string) (Link, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return Link{}, fmt.Errorf("not a valid URL: %w", err)
	}
	if u.Scheme != "https" || !hosts[u.Host] || u.Path != "/open/i" {
		return Link{}, errors.New("not a 1Password item link (expected https://start.1password.com/open/i?a=…&v=…&i=…)")
	}
	q := u.Query()
	l := Link{Account: q.Get("a"), Vault: q.Get("v"), Item: q.Get("i"), Host: q.Get("h")}
	for name, v := range map[string]string{"a (account)": l.Account, "v (vault)": l.Vault, "i (item)": l.Item} {
		if !idRE.MatchString(v) {
			return Link{}, fmt.Errorf("link parameter %s is missing or not an ID", name)
		}
	}
	if l.Host != "" && !regexp.MustCompile(`^[A-Za-z0-9.-]+$`).MatchString(l.Host) {
		return Link{}, errors.New("link parameter h (sign-in address) is not a host name")
	}
	return l, nil
}

// Snippet renders the accounts+secrets JSON to paste into policy.json. field
// is the label (or section/label) to read; empty leaves a visible placeholder.
func Snippet(l Link, alias, secret, field string) (string, error) {
	if !nameRE.MatchString(alias) || !nameRE.MatchString(secret) {
		return "", errors.New("alias and secret names may use letters, digits, '_', '.', '-' only")
	}
	if strings.ContainsAny(field, "?\n\r\t") || strings.HasPrefix(field, "/") || strings.HasSuffix(field, "/") {
		return "", errors.New("field name has characters that cannot appear in an op:// reference")
	}
	if field == "" {
		field = "<field>"
	}
	acct := map[string]any{"provider": "1password", "kind": "desktop", "id": l.Account}
	if l.Host != "" {
		acct["note"] = l.Host
	}
	doc := map[string]any{
		"accounts": map[string]any{alias: acct},
		"secrets": map[string]any{secret: map[string]any{
			"provider": "1password", "account": alias,
			"ref": "op://" + l.Vault + "/" + l.Item + "/" + field,
		}},
	}
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false) // keep <field> and & readable
	enc.SetIndent("", "  ")
	if err := enc.Encode(doc); err != nil {
		return "", err
	}
	return strings.TrimSuffix(b.String(), "\n"), nil
}

// Field is the non-secret description of an item field.
type Field struct {
	Label   string
	Type    string
	Section string
}

// ListFields runs `op item get` and returns labels, types and sections only.
// The values are decoded into nothing (the struct has no value field) and the
// raw output is dropped when this returns.
func (o *OnePassword) ListFields(ctx context.Context, acct providers.Account, vault, item string) ([]Field, error) {
	if err := checkAccount(acct); err != nil {
		return nil, err
	}
	if !idRE.MatchString(vault) || !idRE.MatchString(item) {
		return nil, errors.New("vault and item must be IDs")
	}
	bin, err := o.bin()
	if err != nil {
		return nil, err
	}
	cmd := exec.CommandContext(ctx, bin, "item", "get", item, "--vault", vault, "--account", acct.ID, "--format", "json")
	cmd.Env = o.env()
	cmd.WaitDelay = 2 * time.Second
	out, err := cmd.Output() // stderr is discarded (Output captures it only into ExitError)
	if err != nil {
		return nil, fmt.Errorf("op item get failed (%v)", exitText(err))
	}
	var doc struct {
		Fields []struct {
			Label   string `json:"label"`
			Type    string `json:"type"`
			Section *struct {
				Label string `json:"label"`
			} `json:"section"`
		} `json:"fields"`
	}
	if err := json.Unmarshal(out, &doc); err != nil {
		return nil, errors.New("could not read op's item output")
	}
	for i := range out { // best effort: do not leave values in the buffer
		out[i] = 0
	}
	fs := make([]Field, 0, len(doc.Fields))
	for _, f := range doc.Fields {
		fl := Field{Label: f.Label, Type: f.Type}
		if f.Section != nil {
			fl.Section = f.Section.Label
		}
		fs = append(fs, fl)
	}
	return fs, nil
}
