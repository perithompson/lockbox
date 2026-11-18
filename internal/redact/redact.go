// Package redact filters exact secret values (raw and JSON-escaped) out of a
// byte stream, including values split across writes. Best-effort: base64,
// URL-encoded or otherwise transformed values are NOT detected.
package redact

import (
	"bytes"
	"encoding/json"
	"io"
)

// MinLen is the shortest value that will be redacted. Shorter values are
// still injected but not filtered (too many false positives).
const MinLen = 8

const Token = "[REDACTED]"

type Redactor struct {
	pats  [][]byte
	first [256]bool
}

// New builds a redactor for values of at least MinLen bytes.
func New(values []string) *Redactor {
	r := &Redactor{}
	seen := map[string]bool{}
	add := func(s string) {
		if len(s) < MinLen || seen[s] {
			return
		}
		seen[s] = true
		r.pats = append(r.pats, []byte(s))
		r.first[s[0]] = true
	}
	for _, v := range values {
		if len(v) < MinLen {
			continue
		}
		add(v)
		for _, esc := range []bool{false, true} {
			var b bytes.Buffer
			enc := json.NewEncoder(&b)
			enc.SetEscapeHTML(esc)
			if enc.Encode(v) == nil {
				s := bytes.TrimSuffix(b.Bytes(), []byte("\n"))
				add(string(s[1 : len(s)-1])) // strip quotes
			}
		}
	}
	return r
}

// Empty reports whether nothing will be redacted.
func (r *Redactor) Empty() bool { return len(r.pats) == 0 }

// Writer wraps w. Close flushes any held tail; do not Close after a failure
// (the held bytes may be a secret prefix).
func (r *Redactor) Writer(w io.Writer) *Writer { return &Writer{r: r, w: w} }

type Writer struct {
	r    *Redactor
	w    io.Writer
	held []byte
}

func (w *Writer) Write(p []byte) (int, error) {
	if w.r.Empty() {
		return w.w.Write(p)
	}
	if err := w.process(append(w.held, p...), false); err != nil {
		return 0, err
	}
	return len(p), nil
}

// process redacts buf and writes it, holding back a trailing proper prefix of
// a pattern unless final. At end of stream a held tail may itself be a
// complete (shorter) pattern, so it must be scanned again with final set.
func (w *Writer) process(buf []byte, final bool) error {
	out := make([]byte, 0, len(buf))
	i := 0
loop:
	for i < len(buf) {
		if !w.r.first[buf[i]] {
			out = append(out, buf[i])
			i++
			continue
		}
		rest := buf[i:]
		if !final {
			// A proper prefix of a pattern at the very end: hold it back
			// until more data arrives (prefer the longer pattern).
			for _, pat := range w.r.pats {
				if len(rest) < len(pat) && bytes.HasPrefix(pat, rest) {
					break loop
				}
			}
		}
		best := 0
		for _, pat := range w.r.pats {
			if len(pat) > best && bytes.HasPrefix(rest, pat) {
				best = len(pat)
			}
		}
		if best > 0 {
			out = append(out, Token...)
			i += best
			continue
		}
		out = append(out, buf[i])
		i++
	}
	w.held = append([]byte(nil), buf[i:]...)
	if len(out) > 0 {
		if _, err := w.w.Write(out); err != nil {
			return err
		}
	}
	return nil
}

// Close flushes the held tail after redacting it (it may be a complete
// shorter secret). Do not call after a failure.
func (w *Writer) Close() error {
	if len(w.held) == 0 || w.r.Empty() {
		return nil
	}
	return w.process(w.held, true)
}
