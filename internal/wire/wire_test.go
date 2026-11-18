package wire

import (
	"bytes"
	"encoding/binary"
	"io"
	"strings"
	"testing"
)

type msg struct {
	A string `json:"a"`
}

func TestRoundTrip(t *testing.T) {
	var b bytes.Buffer
	if err := Write(&b, msg{"x"}); err != nil {
		t.Fatal(err)
	}
	var m msg
	if err := Read(&b, &m); err != nil || m.A != "x" {
		t.Fatalf("got %v %v", m, err)
	}
}

func frame(body string) *bytes.Buffer {
	var b bytes.Buffer
	var h [4]byte
	binary.BigEndian.PutUint32(h[:], uint32(len(body)))
	b.Write(h[:])
	b.WriteString(body)
	return &b
}

func TestRejects(t *testing.T) {
	cases := map[string]string{
		"unknown field": `{"a":"x","b":1}`,
		"trailing":      `{"a":"x"} {}`,
		"not json":      `nope`,
	}
	for name, body := range cases {
		var m msg
		if err := Read(frame(body), &m); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}

func TestOversizeAndTruncated(t *testing.T) {
	var h [4]byte
	binary.BigEndian.PutUint32(h[:], MaxFrame+1)
	var m msg
	if err := Read(bytes.NewReader(h[:]), &m); err != ErrFrameTooLarge {
		t.Errorf("oversize: %v", err)
	}
	b := frame(`{"a":"x"}`)
	trunc := io.LimitReader(b, int64(b.Len()-2))
	if err := Read(trunc, &m); err != io.ErrUnexpectedEOF {
		t.Errorf("truncated: %v", err)
	}
	if err := Write(io.Discard, msg{strings.Repeat("x", MaxFrame)}); err != ErrFrameTooLarge {
		t.Errorf("write oversize: %v", err)
	}
}
