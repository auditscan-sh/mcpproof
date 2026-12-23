package proxy

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/auditscan-sh/mcpproof/internal/protocol"
	"github.com/auditscan-sh/mcpproof/internal/wire"
)

// TestHelperProcess is not a real test. Proxy tests re-execute this test binary
// with MCPPROOF_HELPER=1 so the relay talks to an ordinary child process over
// real pipes. Modes are selected with the other MCPPROOF_HELPER_* variables.
func TestHelperProcess(t *testing.T) {
	if os.Getenv("MCPPROOF_HELPER") != "1" {
		return
	}
	// Exit from inside the test function so the testing package never prints
	// its own summary onto the protocol stdout.
	os.Exit(helperMain())
}

func helperMain() int {
	// Raw loopback mode: whatever reaches the helper's stdin is written back
	// unchanged, which lets tests compare the relay's output with its input.
	if os.Getenv("MCPPROOF_HELPER_ECHO") == "1" {
		if _, err := io.Copy(os.Stdout, os.Stdin); err != nil {
			return 1
		}
		return 0
	}

	unknownFields := os.Getenv("MCPPROOF_HELPER_UNKNOWN") == "1"
	hugeFirst := os.Getenv("MCPPROOF_HELPER_HUGE") == "1"
	exitCode := 0
	if raw := os.Getenv("MCPPROOF_HELPER_EXIT"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil {
			return 1
		}
		exitCode = n
	}

	out := bufio.NewWriter(os.Stdout)
	if hugeFirst {
		// Emitted before reading any input so the relay's stdout pump has to
		// drop this line and then keep going on the next frame.
		huge := `{"jsonrpc":"2.0","id":0,"result":{"junk":"` + strings.Repeat("x", 4096) + `"}}` + "\n"
		if _, err := out.WriteString(huge); err != nil {
			return 1
		}
		if err := out.Flush(); err != nil {
			return 1
		}
	}

	r := bufio.NewReader(os.Stdin)
	for {
		frame, err := wire.ReadFrame(r, 0)
		if err != nil {
			if errors.Is(err, io.EOF) {
				return exitCode
			}
			if errors.Is(err, wire.ErrMessageTooLarge) {
				// No current test sends the helper oversized input; skipping the
				// line keeps framing aligned if one is added later.
				continue
			}
			return 1
		}

		msg, err := wire.Parse(frame)
		if err != nil {
			if !helperWrite(out, wire.ErrorResponse(nil, wire.CodeParseError, "parse error")) {
				return 1
			}
			continue
		}
		// Notifications and client-bound responses never get an answer.
		if !msg.IsRequest() {
			continue
		}
		if !helperWrite(out, helperResponse(msg, unknownFields)) {
			return 1
		}
	}
}

func helperWrite(out *bufio.Writer, payload []byte) bool {
	if _, err := out.Write(payload); err != nil {
		return false
	}
	return out.Flush() == nil
}

func helperResponse(msg *wire.Message, unknownFields bool) []byte {
	switch msg.Method {
	case "initialize":
		var params struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		_ = json.Unmarshal(msg.Params, &params)
		resp, err := wire.ResultResponse(msg.ID, map[string]any{
			"protocolVersion": protocol.Negotiate(params.ProtocolVersion),
			"capabilities":    map[string]any{"tools": map[string]any{}},
			"serverInfo":      map[string]any{"name": "mcpproof-helper", "version": "test"},
		})
		if err != nil {
			return wire.ErrorResponse(msg.ID, wire.CodeInternalError, "encode failed")
		}
		return resp

	case "ping":
		if unknownFields {
			// Hand-built and CRLF-terminated with unknown top-level and nested
			// members so the fidelity test can compare exact bytes.
			return []byte(`{"jsonrpc":"2.0","id":` + string(msg.ID) + `,"result":{},"x-helper":"kept","x-nested":{"keep":[1,2,3],"flag":true}}` + "\r\n")
		}
		resp, err := wire.ResultResponse(msg.ID, struct{}{})
		if err != nil {
			return wire.ErrorResponse(msg.ID, wire.CodeInternalError, "encode failed")
		}
		return resp

	case "tools/list":
		resp, err := wire.ResultResponse(msg.ID, map[string]any{
			"tools": []map[string]any{
				{"name": "echo", "inputSchema": map[string]any{"type": "object"}},
				{"name": "notes.write", "inputSchema": map[string]any{"type": "object"}},
				{"name": "time.sum", "inputSchema": map[string]any{"type": "object"}},
			},
		})
		if err != nil {
			return wire.ErrorResponse(msg.ID, wire.CodeInternalError, "encode failed")
		}
		return resp

	case "tools/call":
		resp, err := wire.ResultResponse(msg.ID, map[string]any{
			"content": []map[string]any{{"type": "text", "text": "helper"}},
			"isError": false,
		})
		if err != nil {
			return wire.ErrorResponse(msg.ID, wire.CodeInternalError, "encode failed")
		}
		return resp

	default:
		return wire.ErrorResponse(msg.ID, wire.CodeMethodNotFound, "method not found: "+msg.Method)
	}
}

// helperCommand builds the argv that re-enters the test binary as the helper.
func helperCommand(t *testing.T) []string {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	return []string{exe, "-test.run=^TestHelperProcess$"}
}
