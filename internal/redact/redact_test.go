package redact

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

const secret = "s3cr3t-Value/with+chars"

func filter(t *testing.T, vals []string, chunks ...string) string {
	t.Helper()
	var out bytes.Buffer
	w := New(vals).Writer(&out)
	for _, c := range chunks {
		if n, err := w.Write([]byte(c)); err != nil || n != len(c) {
			t.Fatalf("write: %d %v", n, err)
		}
	}
	w.Close()
	return out.String()
}

func TestRawAndEscaped(t *testing.T) {
	v := "pa\"ss<word>\nline2"
	got := filter(t, []string{v}, "raw: "+v+" json: "+`"pa\"ss<word>\nline2"`+" json2: pa\\\"ss<word>\\nline2")
	if strings.Contains(got, "ss<word") || strings.Contains(got, `ss<`) || strings.Contains(got, "line2") {
		t.Errorf("leaked: %q", got)
	}
	if strings.Count(got, Token) != 3 {
		t.Errorf("want 3 redactions: %q", got)
	}
}

func TestSplitAcrossEveryBoundary(t *testing.T) {
	msg := "before " + secret + " after"
	for i := 1; i < len(msg); i++ {
		if got := filter(t, []string{secret}, msg[:i], msg[i:]); got != "before "+Token+" after" {
			t.Errorf("split at %d: %q", i, got)
		}
	}
	// one byte at a time
	var chunks []string
	for _, b := range []byte(msg) {
		chunks = append(chunks, string(b))
	}
	if got := filter(t, []string{secret}, chunks...); got != "before "+Token+" after" {
		t.Errorf("bytewise: %q", got)
	}
}

func TestNoStallOnNormalOutput(t *testing.T) {
	var out bytes.Buffer
	w := New([]string{secret}).Writer(&out)
	w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{}}` + "\n"))
	if out.String() != `{"jsonrpc":"2.0","id":1,"result":{}}`+"\n" {
		t.Errorf("a normal line must be emitted immediately, got %q", out.String())
	}
}

func TestPartialPrefixFlushedOnClose(t *testing.T) {
	var out bytes.Buffer
	w := New([]string{secret}).Writer(&out)
	w.Write([]byte("end s3cr3"))
	if out.String() != "end " {
		t.Errorf("held prefix expected, got %q", out.String())
	}
	w.Close()
	if out.String() != "end s3cr3" {
		t.Errorf("close must flush: %q", out.String())
	}
}

func TestShortValuesNotRedacted(t *testing.T) {
	if got := filter(t, []string{"short"}, "a short value"); got != "a short value" {
		t.Errorf("%q", got)
	}
	if !New([]string{"short"}).Empty() {
		t.Error("expected empty")
	}
}

func TestMultipleAndOverlapping(t *testing.T) {
	a, b := "AAAAAAAA-1", "AAAAAAAA-1-LONGER"
	if got := filter(t, []string{a, b}, "x "+b+" y "+a); got != "x "+Token+" y "+Token {
		t.Errorf("%q", got)
	}
	if got := filter(t, []string{a, b}, "x AAAAAAAA-1", "-LONGER y"); got != "x "+Token+" y" {
		t.Errorf("longest wins across chunks: %q", got)
	}
}

func TestKnownLimit_EncodedValuesEvade(t *testing.T) {
	// Documented: base64/URL-encoded values are NOT detected.
	got := filter(t, []string{secret}, "b64: czNjcjN0LVZhbHVlL3dpdGgrY2hhcnM= url: s3cr3t-Value%2Fwith%2Bchars")
	if strings.Contains(got, Token) {
		t.Errorf("unexpected redaction of an encoded value: %q", got)
	}
}

type failW struct{}

func (failW) Write([]byte) (int, error) { return 0, errors.New("boom") }

func TestDestinationErrorPropagates(t *testing.T) {
	w := New([]string{secret}).Writer(failW{})
	if _, err := w.Write([]byte("hello")); err == nil {
		t.Error("destination error must surface so the caller can fail closed")
	}
}
