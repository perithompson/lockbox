// Package envfile parses .env files (KEY=VALUE lines) for `lockbox env import`.
// Errors name a line number and a reason, never the line's content.
package envfile

import (
	"bufio"
	"fmt"
	"io"
	"regexp"
	"strings"
)

var keyRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// Entry is one variable.
type Entry struct {
	Key   string
	Value string
}

// Parse reads KEY=VALUE lines. Supported: blank lines, # comments, an optional
// leading `export `, unquoted values (a trailing ` # comment` is dropped),
// single-quoted values (literal) and double-quoted values (\n \t \" \\ escapes).
// Duplicate keys are an error.
func Parse(r io.Reader) ([]Entry, error) {
	var out []Entry
	seen := map[string]int{}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimPrefix(line, "export ")
		k, v, ok := strings.Cut(line, "=")
		k = strings.TrimSpace(k)
		if !ok || !keyRE.MatchString(k) {
			return nil, fmt.Errorf("line %d: expected KEY=VALUE", n)
		}
		val, err := value(strings.TrimSpace(v))
		if err != nil {
			return nil, fmt.Errorf("line %d: %v", n, err)
		}
		if prev, dup := seen[k]; dup {
			return nil, fmt.Errorf("line %d: %s was already set on line %d", n, k, prev)
		}
		seen[k] = n
		out = append(out, Entry{k, val})
	}
	return out, sc.Err()
}

func value(v string) (string, error) {
	if v == "" {
		return "", nil
	}
	switch v[0] {
	case '\'':
		end := strings.IndexByte(v[1:], '\'')
		if end < 0 {
			return "", fmt.Errorf("unterminated single quote")
		}
		return v[1 : 1+end], nil
	case '"':
		var b strings.Builder
		for i := 1; i < len(v); i++ {
			switch c := v[i]; c {
			case '\\':
				i++
				if i >= len(v) {
					return "", fmt.Errorf("unterminated escape")
				}
				switch v[i] {
				case 'n':
					b.WriteByte('\n')
				case 't':
					b.WriteByte('\t')
				case '"', '\\':
					b.WriteByte(v[i])
				default:
					b.WriteByte('\\')
					b.WriteByte(v[i])
				}
			case '"':
				return b.String(), nil
			default:
				b.WriteByte(c)
			}
		}
		return "", fmt.Errorf("unterminated double quote")
	}
	if i := strings.Index(v, " #"); i >= 0 {
		v = strings.TrimSpace(v[:i])
	}
	return v, nil
}
