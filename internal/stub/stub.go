// Package stub is the tiny built-in MCP server lockbox runs in place of a
// real mcp-stdio server when a launch is denied or fails. It exposes one tool,
// lockbox_status, whose text is written by lockbox about the caller's own
// project only. MCP stdio transport is newline-delimited JSON-RPC.
package stub

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"unicode"
)

// Status is what to tell the agent.
type Status struct {
	Code     string // denied | locked | unavailable
	Reason   string
	NextStep string
}

const maxField = 300

func clean(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return ' '
	}, s)
	if len(s) > maxField {
		s = s[:maxField] + "…"
	}
	return s
}

// Text renders the status message.
func (s Status) Text() string {
	return fmt.Sprintf("Lockbox did not start this MCP server.\nCode: %s\nReason: %s\nNext step: %s\n",
		clean(s.Code), clean(s.Reason), clean(s.NextStep))
}

type rpc struct {
	ID     json.RawMessage `json:"id"`
	Method string          `json:"method"`
	Params json.RawMessage `json:"params"`
}

type rpcErr struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type reply struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcErr         `json:"error,omitempty"`
}

// Serve answers MCP requests until r reaches EOF.
func Serve(r io.Reader, w io.Writer, st Status) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 4<<20)
	send := func(rep reply) error {
		rep.JSONRPC = "2.0"
		b, err := json.Marshal(rep)
		if err != nil {
			return err
		}
		_, err = w.Write(append(b, '\n'))
		return err
	}
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var m rpc
		if json.Unmarshal([]byte(line), &m) != nil {
			if err := send(reply{ID: json.RawMessage("null"), Error: &rpcErr{-32700, "parse error"}}); err != nil {
				return err
			}
			continue
		}
		if len(m.ID) == 0 { // notification: no reply
			continue
		}
		var err error
		switch m.Method {
		case "initialize":
			var p struct {
				ProtocolVersion string `json:"protocolVersion"`
			}
			json.Unmarshal(m.Params, &p)
			if p.ProtocolVersion == "" {
				p.ProtocolVersion = "2025-03-26"
			}
			err = send(reply{ID: m.ID, Result: map[string]any{
				"protocolVersion": p.ProtocolVersion,
				"capabilities":    map[string]any{"tools": map[string]any{}},
				"serverInfo":      map[string]any{"name": "lockbox-stub", "version": "0"},
				"instructions":    "This is a lockbox status stub, not the real server. Call lockbox_status for what happened and what to do.",
			}})
		case "ping":
			err = send(reply{ID: m.ID, Result: map[string]any{}})
		case "tools/list":
			err = send(reply{ID: m.ID, Result: map[string]any{"tools": []any{map[string]any{
				"name":        "lockbox_status",
				"description": "Explains why lockbox did not start the real MCP server and what to do next.",
				"inputSchema": map[string]any{"type": "object", "properties": map[string]any{}},
			}}}})
		case "tools/call":
			var p struct {
				Name string `json:"name"`
			}
			json.Unmarshal(m.Params, &p)
			if p.Name != "lockbox_status" {
				err = send(reply{ID: m.ID, Error: &rpcErr{-32602, "unknown tool"}})
				break
			}
			err = send(reply{ID: m.ID, Result: map[string]any{
				"content": []any{map[string]any{"type": "text", "text": st.Text()}},
				"isError": false,
			}})
		default:
			err = send(reply{ID: m.ID, Error: &rpcErr{-32601, "method not found"}})
		}
		if err != nil {
			return err
		}
	}
	return sc.Err()
}
