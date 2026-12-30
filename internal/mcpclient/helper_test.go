package mcpclient

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/auditscan-sh/mcpproof/internal/wire"
)

// Raw tool objects the helper writes verbatim on pages one and two. They
// carry members outside the basic fields so tests can confirm the client
// preserves the server's bytes instead of re-encoding them.
const (
	helperAlphaTool = `{"name":"alpha","title":"Alpha","description":"First helper tool.","inputSchema":{"type":"object","properties":{"q":{"type":"string"}},"required":["q"]},"annotations":{"readOnlyHint":true},"x-helper":{"kept":[1,2,3]}}`
	helperBetaTool  = `{"name":"beta","description":"Second helper tool.","inputSchema":{"type":"object"},"x-helper-tag":"beta"}`
)

// TestHelperProcess is not a real test. Client tests re-execute this test
// binary with MCPPROOF_MCPCLIENT_HELPER=1 so Fetch talks to an ordinary
// subprocess over real pipes. MCPPROOF_MCPCLIENT_MODE selects the behavior.
func TestHelperProcess(t *testing.T) {
	if os.Getenv("MCPPROOF_MCPCLIENT_HELPER") != "1" {
		return
	}
	// Exit inside the test function so the testing package never prints its
	// summary onto the protocol stdout.
	os.Exit(helperMain())
}

func helperMain() int {
	mode := os.Getenv("MCPPROOF_MCPCLIENT_MODE")
	switch mode {
	case "exitearly":
		return 0
	case "huge":
		out := bufio.NewWriter(os.Stdout)
		line := `{"jsonrpc":"2.0","id":1,"result":{"junk":"` + strings.Repeat("x", 16384) + `"}}` + "\n"
		if _, err := out.WriteString(line); err != nil {
			return 1
		}
		if err := out.Flush(); err != nil {
			return 1
		}
		return 0
	case "hang":
		// Hold the connection open without answering; the client's deadline or
		// cancellation has to end the exchange.
		_, _ = io.Copy(io.Discard, os.Stdin)
		return 0
	}

	h := &helper{
		in:  bufio.NewReaderSize(os.Stdin, 64<<10),
		out: bufio.NewWriter(os.Stdout),
	}
	return h.serve(mode)
}

type helper struct {
	in          *bufio.Reader
	out         *bufio.Writer
	initialized bool
	page        int
}

func (h *helper) serve(mode string) int {
	for {
		msg, err := h.read()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return 0
			}
			fmt.Fprintf(os.Stderr, "helper: read: %v\n", err)
			return 1
		}
		if msg.IsNotification() {
			if msg.Method == "notifications/initialized" {
				h.initialized = true
			}
			continue
		}
		if msg.IsResponse() || !msg.IsRequest() {
			continue
		}
		switch msg.Method {
		case "server/discover":
			if mode != "modern" {
				if !h.writeRaw(string(wire.ErrorResponse(msg.ID, wire.CodeMethodNotFound, "method not found: "+msg.Method))) {
					return 1
				}
				continue
			}
			if !h.discover(msg) {
				return 1
			}
		case "initialize":
			if !h.initialize(msg, mode) {
				return 1
			}
		case "tools/list":
			if mode != "modern" && !h.initialized {
				fmt.Fprintln(os.Stderr, "helper: tools/list arrived before notifications/initialized")
				return 1
			}
			if !h.toolsList(msg, mode) {
				return 1
			}
		default:
			if !h.writeRaw(string(wire.ErrorResponse(msg.ID, wire.CodeMethodNotFound, "method not found: "+msg.Method))) {
				return 1
			}
		}
	}
}

func (h *helper) read() (*wire.Message, error) {
	frame, err := wire.ReadFrame(h.in, 0)
	if err != nil {
		return nil, err
	}
	return wire.Parse(frame)
}

func (h *helper) writeRaw(line string) bool {
	if _, err := h.out.WriteString(line); err != nil {
		return false
	}
	return h.out.Flush() == nil
}

func (h *helper) writeJSON(v any) bool {
	raw, err := json.Marshal(v)
	if err != nil {
		return false
	}
	return h.writeRaw(string(raw) + "\n")
}

func (h *helper) initialize(msg *wire.Message, mode string) bool {
	var params struct {
		ProtocolVersion string         `json:"protocolVersion"`
		Capabilities    map[string]any `json:"capabilities"`
		ClientInfo      struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"clientInfo"`
	}
	if err := json.Unmarshal(msg.Params, &params); err != nil {
		fmt.Fprintf(os.Stderr, "helper: initialize params: %v\n", err)
		return false
	}
	if params.ProtocolVersion == "" || params.Capabilities == nil || params.ClientInfo.Name != ClientName || params.ClientInfo.Version == "" {
		fmt.Fprintf(os.Stderr, "helper: unexpected initialize params: %+v\n", params)
		return false
	}

	if mode == "error" || mode == "modern" {
		return h.writeRaw(string(wire.ErrorResponse(msg.ID, wire.CodeMethodNotFound, "nope")))
	}
	if mode == "badinit" {
		return h.writeJSON(map[string]any{
			"jsonrpc": "2.0",
			"id":      json.RawMessage(msg.ID),
			"result": map[string]any{
				"protocolVersion": params.ProtocolVersion,
				"capabilities":    map[string]any{},
				"serverInfo":      map[string]any{"version": "1.2.3"},
			},
		})
	}
	return h.writeJSON(map[string]any{
		"jsonrpc": "2.0",
		"id":      json.RawMessage(msg.ID),
		"result": map[string]any{
			"protocolVersion": params.ProtocolVersion,
			"capabilities":    map[string]any{"tools": map[string]any{}},
			"serverInfo":      map[string]any{"name": "helper", "version": "1.2.3"},
		},
	})
}

func (h *helper) discover(msg *wire.Message) bool {
	var params struct {
		Meta map[string]any `json:"_meta"`
	}
	if err := json.Unmarshal(msg.Params, &params); err != nil {
		fmt.Fprintf(os.Stderr, "helper: discover params: %v\n", err)
		return false
	}
	if params.Meta["io.modelcontextprotocol/protocolVersion"] != "2026-07-28" {
		fmt.Fprintf(os.Stderr, "helper: discover missing modern _meta: %+v\n", params.Meta)
		return false
	}
	return h.writeJSON(map[string]any{
		"jsonrpc": "2.0",
		"id":      json.RawMessage(msg.ID),
		"result": map[string]any{
			"resultType":        "complete",
			"supportedVersions": []string{"2026-07-28"},
			"capabilities":      map[string]any{"tools": map[string]any{}},
			"_meta": map[string]any{
				"io.modelcontextprotocol/serverInfo": map[string]any{"name": "helper-modern", "version": "1.2.3"},
			},
		},
	})
}

func (h *helper) toolsList(msg *wire.Message, mode string) bool {
	var params struct {
		Cursor string `json:"cursor"`
	}
	if len(msg.Params) > 0 {
		if err := json.Unmarshal(msg.Params, &params); err != nil {
			fmt.Fprintf(os.Stderr, "helper: tools/list params: %v\n", err)
			return false
		}
	}
	id := string(msg.ID)

	if mode == "modern" {
		var params struct {
			Cursor string         `json:"cursor"`
			Meta   map[string]any `json:"_meta"`
		}
		if err := json.Unmarshal(msg.Params, &params); err != nil {
			fmt.Fprintf(os.Stderr, "helper: modern tools/list params: %v\n", err)
			return false
		}
		if params.Meta["io.modelcontextprotocol/protocolVersion"] != "2026-07-28" || params.Meta["io.modelcontextprotocol/clientInfo"] == nil {
			fmt.Fprintf(os.Stderr, "helper: modern tools/list missing _meta: %+v\n", params.Meta)
			return false
		}
		if params.Cursor == "" {
			return h.writeRaw(`{"jsonrpc":"2.0","id":` + id + `,"result":{"resultType":"complete","tools":[` + helperAlphaTool + `],"nextCursor":"p2","ttlMs":60000,"cacheScope":"private"}}` + "\n")
		}
		if params.Cursor == "p2" {
			return h.writeRaw(`{"jsonrpc":"2.0","id":` + id + `,"result":{"resultType":"complete","tools":[` + helperBetaTool + `],"nextCursor":null,"ttlMs":60000,"cacheScope":"private"}}` + "\n")
		}
		fmt.Fprintf(os.Stderr, "helper: unexpected modern tools/list cursor %q\n", params.Cursor)
		return false
	}

	switch mode {
	case "loop":
		return h.writeRaw(`{"jsonrpc":"2.0","id":` + id + `,"result":{"tools":[],"nextCursor":"same"}}` + "\n")
	case "manypages":
		h.page++
		return h.writeRaw(fmt.Sprintf(`{"jsonrpc":"2.0","id":%s,"result":{"tools":[{"name":"tool-%d","inputSchema":{"type":"object"}}],"nextCursor":"p%d"}}`+"\n", id, h.page, h.page+1))
	case "manytools":
		return h.writeRaw(`{"jsonrpc":"2.0","id":` + id + `,"result":{"tools":[{"name":"one"},{"name":"two"},{"name":"three"}]}}` + "\n")
	case "missingtools":
		return h.writeRaw(`{"jsonrpc":"2.0","id":` + id + `,"result":{}}` + "\n")
	case "emptytools":
		return h.writeRaw(`{"jsonrpc":"2.0","id":` + id + `,"result":{"tools":[]}}` + "\n")
	}

	if params.Cursor == "" {
		// Interleave a server notification and a server-initiated request
		// before the first page so the client has to skip one and refuse the
		// other before it can see the result.
		if !h.writeRaw(`{"jsonrpc":"2.0","method":"notifications/message","params":{"level":"info","data":"helper"}}` + "\n") {
			return false
		}
		if !h.writeRaw(`{"jsonrpc":"2.0","id":99,"method":"roots/list"}` + "\n") {
			return false
		}
		if !h.awaitRootsError() {
			return false
		}
		return h.writeRaw(`{"jsonrpc":"2.0","id":` + id + `,"result":{"tools":[` + helperAlphaTool + `],"nextCursor":"p2"}}` + "\n")
	}
	if params.Cursor == "p2" {
		return h.writeRaw(`{"jsonrpc":"2.0","id":` + id + `,"result":{"tools":[` + helperBetaTool + `],"nextCursor":null}}` + "\n")
	}
	fmt.Fprintf(os.Stderr, "helper: unexpected tools/list cursor %q\n", params.Cursor)
	return false
}

// awaitRootsError waits for the client's reply to the roots/list request and
// requires a method-not-found error, so a passing fetch proves the client did
// not stall on a server-initiated request.
func (h *helper) awaitRootsError() bool {
	type result struct {
		msg *wire.Message
		err error
	}
	ch := make(chan result, 1)
	go func() {
		msg, err := h.read()
		ch <- result{msg, err}
	}()

	select {
	case r := <-ch:
		if r.err != nil {
			fmt.Fprintf(os.Stderr, "helper: waiting for roots/list response: %v\n", r.err)
			return false
		}
		if !r.msg.IsResponse() || string(r.msg.ID) != "99" {
			fmt.Fprintf(os.Stderr, "helper: expected response id 99 to roots/list, got id=%s method=%q\n", r.msg.ID, r.msg.Method)
			return false
		}
		var obj struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		}
		if len(r.msg.Error) == 0 || json.Unmarshal(r.msg.Error, &obj) != nil || obj.Code != wire.CodeMethodNotFound {
			fmt.Fprintf(os.Stderr, "helper: expected method-not-found error for roots/list, got error=%s result=%s\n", r.msg.Error, r.msg.Result)
			return false
		}
		return true
	case <-time.After(10 * time.Second):
		fmt.Fprintln(os.Stderr, "helper: timed out waiting for client reply to roots/list")
		return false
	}
}
