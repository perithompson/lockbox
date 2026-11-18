package stub

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func exchange(t *testing.T, st Status, in string) []map[string]any {
	t.Helper()
	var out bytes.Buffer
	if err := Serve(strings.NewReader(in), &out, st); err != nil {
		t.Fatal(err)
	}
	var res []map[string]any
	for _, l := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		if l == "" {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(l), &m); err != nil {
			t.Fatalf("bad json %q", l)
		}
		res = append(res, m)
	}
	return res
}

func TestHandshakeListAndCall(t *testing.T) {
	st := Status{Code: "denied", Reason: "project github.com/org/r has no grant for server s", NextStep: "ask the user to add the grant"}
	in := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}
{"jsonrpc":"2.0","method":"notifications/initialized"}
{"jsonrpc":"2.0","id":2,"method":"tools/list"}
{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"lockbox_status"}}
{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"other"}}
{"jsonrpc":"2.0","id":5,"method":"nope"}
{"jsonrpc":"2.0","id":6,"method":"ping"}
`
	r := exchange(t, st, in)
	if len(r) != 6 { // notification gets no reply
		t.Fatalf("want 6 replies, got %d: %v", len(r), r)
	}
	if r[0]["result"].(map[string]any)["protocolVersion"] != "2024-11-05" {
		t.Errorf("must echo protocol version: %v", r[0])
	}
	tools := r[1]["result"].(map[string]any)["tools"].([]any)
	if len(tools) != 1 || tools[0].(map[string]any)["name"] != "lockbox_status" {
		t.Errorf("tools: %v", tools)
	}
	text := r[2]["result"].(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
	for _, w := range []string{"denied", "no grant for server s", "ask the user to add the grant"} {
		if !strings.Contains(text, w) {
			t.Errorf("status text missing %q: %q", w, text)
		}
	}
	if r[3]["error"] == nil || r[4]["error"] == nil || r[5]["error"] != nil {
		t.Errorf("error handling: %v %v %v", r[3], r[4], r[5])
	}
}

func TestSanitizesAndCaps(t *testing.T) {
	txt := Status{Code: "denied", Reason: "bad\x1b[31m\nreason" + strings.Repeat("x", 1000), NextStep: "n"}.Text()
	if strings.ContainsRune(txt, 0x1b) || len(txt) > 1000 {
		t.Errorf("not sanitized/capped: %d %q", len(txt), txt)
	}
}

func TestParseErrorAndEOF(t *testing.T) {
	r := exchange(t, Status{}, "not json\n")
	if len(r) != 1 || r[0]["error"] == nil {
		t.Errorf("%v", r)
	}
}
