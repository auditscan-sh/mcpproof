package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/auditscan-sh/mcpproof/internal/wire"
)

// syncBuffer is a goroutine-safe sink for stderr. It deliberately exposes only
// Write and String: embedding bytes.Buffer would promote ReadFrom, which
// os/exec calls from its stderr-copy goroutine and which must not run
// alongside the relay's own diagnostics.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) Len() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Len()
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type parsedResponse struct {
	IDKey  string
	Result json.RawMessage
	Error  *rpcError
}

type initializeInfo struct {
	ProtocolVersion string                     `json:"protocolVersion"`
	Capabilities    map[string]json.RawMessage `json:"capabilities"`
	ServerInfo      struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	} `json:"serverInfo"`
}

// decodeResponseLine parses one relayed output line with wire.Parse and then
// decodes the pieces tests assert on.
func decodeResponseLine(t *testing.T, line string) parsedResponse {
	t.Helper()
	msg, err := wire.Parse([]byte(line + "\n"))
	if err != nil {
		t.Fatalf("parse response line %q: %v", line, err)
	}
	if !msg.IsResponse() {
		t.Fatalf("line %q is classified as %q, want response", line, msg.Kind())
	}
	if string(msg.Raw) != line {
		t.Fatalf("wire.Parse changed the line: Raw=%q, line=%q", msg.Raw, line)
	}
	var body struct {
		Error *rpcError `json:"error"`
	}
	if err := json.Unmarshal(msg.Raw, &body); err != nil {
		t.Fatalf("decode response line %q: %v", line, err)
	}
	return parsedResponse{IDKey: msg.IDKey(), Result: msg.Result, Error: body.Error}
}

func responseLines(t *testing.T, out string) []string {
	t.Helper()
	if out == "" {
		t.Fatal("client stdout is empty, want at least one response")
	}
	if !strings.HasSuffix(out, "\n") {
		t.Fatalf("client stdout does not end with a newline: %q", out)
	}
	return strings.Split(strings.TrimSuffix(out, "\n"), "\n")
}

func responsesByID(t *testing.T, out string) map[string]parsedResponse {
	t.Helper()
	lines := responseLines(t, out)
	got := make(map[string]parsedResponse, len(lines))
	for _, line := range lines {
		resp := decodeResponseLine(t, line)
		if _, dup := got[resp.IDKey]; dup {
			t.Fatalf("duplicate response id %s in output %q", resp.IDKey, out)
		}
		got[resp.IDKey] = resp
	}
	return got
}

func decodeResult[T any](t *testing.T, resp parsedResponse, dst *T) {
	t.Helper()
	if resp.Error != nil {
		t.Fatalf("response %s is an error: %+v", resp.IDKey, *resp.Error)
	}
	if err := json.Unmarshal(resp.Result, dst); err != nil {
		t.Fatalf("decode result for id %s: %v (raw %q)", resp.IDKey, err, resp.Result)
	}
}

// toolText returns the single text block and isError flag of a tools/call
// result.
func toolText(t *testing.T, resp parsedResponse) (string, bool) {
	t.Helper()
	if resp.Error != nil {
		t.Fatalf("tools/call response %s is a protocol error: %+v", resp.IDKey, *resp.Error)
	}
	var result struct {
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
		IsError bool `json:"isError"`
	}
	if err := json.Unmarshal(resp.Result, &result); err != nil {
		t.Fatalf("decode tool result %s: %v (raw %q)", resp.IDKey, err, resp.Result)
	}
	if len(result.Content) != 1 || result.Content[0].Type != "text" {
		t.Fatalf("tool result %s content = %+v, want one text block", resp.IDKey, result.Content)
	}
	return result.Content[0].Text, result.IsError
}

func jsonLines(lines ...string) string {
	return strings.Join(lines, "\n") + "\n"
}

func runProxy(t *testing.T, command []string, input string) string {
	t.Helper()
	var stdout bytes.Buffer
	var stderr syncBuffer
	code, err := Run(context.Background(), Options{
		Command: command,
		Stdin:   strings.NewReader(input),
		Stdout:  &stdout,
		Stderr:  &stderr,
	})
	if err != nil || code != 0 {
		t.Fatalf("Run(%v) = (%d, %v), want (0, nil); stderr=%q", command, code, err, stderr.String())
	}
	if stderr.Len() != 0 {
		t.Errorf("stderr = %q, want empty on normal traffic", stderr.String())
	}
	return stdout.String()
}

func TestRelayByteFidelityRawEcho(t *testing.T) {
	t.Setenv("MCPPROOF_HELPER", "1")
	t.Setenv("MCPPROOF_HELPER_ECHO", "1")

	// Mixed line endings, unknown members, a blank line, multibyte text, and a
	// final frame without a newline must all survive the round trip unchanged.
	input := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"ping","x-trace":{"n":7}}` + "\r\n",
		`{"jsonrpc":"2.0","method":"notifications/initialized"}` + "\n",
		"\r\n",
		`{"jsonrpc":"2.0","id":"é","result":{"text":"日本語"}}` + "\r\n",
		`{"jsonrpc":"2.0","id":2,"method":"ping"}`,
	}, "")

	var stdout bytes.Buffer
	var stderr syncBuffer
	code, err := Run(context.Background(), Options{
		Command: helperCommand(t),
		Stdin:   strings.NewReader(input),
		Stdout:  &stdout,
		Stderr:  &stderr,
	})
	if err != nil || code != 0 {
		t.Fatalf("Run = (%d, %v), want (0, nil); stderr=%q", code, err, stderr.String())
	}
	if stdout.String() != input {
		t.Fatalf("relayed bytes differ from input:\n got %q\nwant %q", stdout.String(), input)
	}
	if stderr.Len() != 0 {
		t.Errorf("stderr = %q, want empty on normal traffic", stderr.String())
	}
}

func TestHelperByteFidelity(t *testing.T) {
	t.Setenv("MCPPROOF_HELPER", "1")
	t.Setenv("MCPPROOF_HELPER_UNKNOWN", "1")

	input := `{"jsonrpc":"2.0","id":1,"method":"ping","x-client":"opaque","x-meta":{"n":7}}` + "\r\n"
	want := `{"jsonrpc":"2.0","id":1,"result":{},"x-helper":"kept","x-nested":{"keep":[1,2,3],"flag":true}}` + "\r\n"

	var stdout bytes.Buffer
	var stderr syncBuffer
	code, err := Run(context.Background(), Options{
		Command: helperCommand(t),
		Stdin:   strings.NewReader(input),
		Stdout:  &stdout,
		Stderr:  &stderr,
	})
	if err != nil || code != 0 {
		t.Fatalf("Run = (%d, %v), want (0, nil); stderr=%q", code, err, stderr.String())
	}
	if stdout.String() != want {
		t.Fatalf("client stdout = %q, want helper's bytes unchanged %q", stdout.String(), want)
	}
	if stderr.Len() != 0 {
		t.Errorf("stderr = %q, want empty on normal traffic", stderr.String())
	}

	// The relayed response still parses and exposes the helper's extensions.
	m, err := wire.Parse([]byte(want))
	if err != nil {
		t.Fatalf("wire.Parse(relayed response) error = %v", err)
	}
	if !m.IsResponse() || m.IDKey() != "1" || string(m.Result) != "{}" || m.Error != nil {
		t.Fatalf("relayed response = (kind %q, id %q, result %q, error %q)", m.Kind(), m.IDKey(), m.Result, m.Error)
	}
	if len(m.Unknown) != 2 {
		t.Errorf("Unknown members = %v, want x-helper and x-nested", m.Unknown)
	}
}

func TestOversizeClientFrame(t *testing.T) {
	t.Setenv("MCPPROOF_HELPER", "1")

	const max = 256
	huge := `{"jsonrpc":"2.0","id":99,"method":"ping","params":{"pad":"` + strings.Repeat("x", 300) + `"}}`
	ping := `{"jsonrpc":"2.0","id":1,"method":"ping"}`
	if len(huge) <= max {
		t.Fatalf("test input is %d bytes, want it above the %d byte limit", len(huge), max)
	}

	var stdout bytes.Buffer
	var stderr syncBuffer
	code, err := Run(context.Background(), Options{
		Command:         helperCommand(t),
		Stdin:           strings.NewReader(huge + "\n" + ping + "\n"),
		Stdout:          &stdout,
		Stderr:          &stderr,
		MaxMessageBytes: max,
	})
	if err != nil || code != 0 {
		t.Fatalf("Run = (%d, %v), want (0, nil); stderr=%q", code, err, stderr.String())
	}

	lines := responseLines(t, stdout.String())
	if len(lines) != 2 {
		t.Fatalf("got %d output lines, want 2 (synthesized error then ping result): %q", len(lines), stdout.String())
	}

	// The error is written before the ping is forwarded, so the order is fixed.
	first := decodeResponseLine(t, lines[0])
	if first.IDKey != "null" || first.Error == nil || first.Error.Code != wire.CodeMessageTooLarge || first.Result != nil {
		t.Errorf("first response = %+v, want id null with error code %d and no result", first, wire.CodeMessageTooLarge)
	}
	second := decodeResponseLine(t, lines[1])
	if second.IDKey != "1" || second.Error != nil || string(second.Result) != "{}" {
		t.Errorf("second response = %+v, want ping result {} for id 1", second)
	}
	if strings.Contains(stdout.String(), "xxxx") {
		t.Errorf("oversized payload leaked to client stdout: %q", stdout.String())
	}
	if _, leaked := responsesByID(t, stdout.String())["99"]; leaked {
		t.Error("the oversized request was forwarded to the server and answered")
	}
	if want := "mcpproof: dropped oversized message from client\n"; stderr.String() != want {
		t.Errorf("stderr = %q, want exactly %q", stderr.String(), want)
	}
}

func TestOversizeServerFrame(t *testing.T) {
	t.Setenv("MCPPROOF_HELPER", "1")
	t.Setenv("MCPPROOF_HELPER_HUGE", "1")

	ping := `{"jsonrpc":"2.0","id":1,"method":"ping"}` + "\n"
	var stdout bytes.Buffer
	var stderr syncBuffer
	code, err := Run(context.Background(), Options{
		Command:         helperCommand(t),
		Stdin:           strings.NewReader(ping),
		Stdout:          &stdout,
		Stderr:          &stderr,
		MaxMessageBytes: 256,
	})
	if err != nil || code != 0 {
		t.Fatalf("Run = (%d, %v), want (0, nil); stderr=%q", code, err, stderr.String())
	}

	lines := responseLines(t, stdout.String())
	if len(lines) != 2 {
		t.Fatalf("got %d output lines, want 2 (synthesized error then ping result): %q", len(lines), stdout.String())
	}
	first := decodeResponseLine(t, lines[0])
	if first.IDKey != "null" || first.Error == nil || first.Error.Code != wire.CodeMessageTooLarge || first.Result != nil {
		t.Errorf("first response = %+v, want id null with error code %d and no result", first, wire.CodeMessageTooLarge)
	}
	second := decodeResponseLine(t, lines[1])
	if second.IDKey != "1" || second.Error != nil || string(second.Result) != "{}" {
		t.Errorf("second response = %+v, want ping result {} for id 1", second)
	}
	if strings.Contains(stdout.String(), "junk") || strings.Contains(stdout.String(), "xxxx") {
		t.Errorf("oversized server payload leaked to client stdout: %q", stdout.String())
	}
	if len(stdout.String()) > 256 {
		t.Errorf("client stdout is %d bytes; oversized frame was not bounded", stdout.Len())
	}
	if want := "mcpproof: dropped oversized message from server\n"; stderr.String() != want {
		t.Errorf("stderr = %q, want exactly %q", stderr.String(), want)
	}
}

func TestChildExitCode(t *testing.T) {
	t.Setenv("MCPPROOF_HELPER", "1")
	t.Setenv("MCPPROOF_HELPER_EXIT", "7")

	var stdout bytes.Buffer
	var stderr syncBuffer
	code, err := Run(context.Background(), Options{
		Command: helperCommand(t),
		Stdin:   strings.NewReader(""),
		Stdout:  &stdout,
		Stderr:  &stderr,
	})
	if err != nil {
		t.Fatalf("Run error = %v, want nil for a normal non-zero child exit", err)
	}
	if code != 7 {
		t.Fatalf("Run code = %d, want child's exit code 7", code)
	}
	if stdout.Len() != 0 || stderr.Len() != 0 {
		t.Errorf("stdout = %q, stderr = %q, want both empty", stdout.String(), stderr.String())
	}
}

func TestStartFailure(t *testing.T) {
	var stdout bytes.Buffer
	var stderr syncBuffer
	code, err := Run(context.Background(), Options{
		Command: []string{"mcpproof-no-such-binary-xyz"},
		Stdin:   strings.NewReader(""),
		Stdout:  &stdout,
		Stderr:  &stderr,
	})
	if err == nil {
		t.Fatal("Run error = nil, want start failure")
	}
	if code != 0 {
		t.Errorf("Run code = %d, want 0 when the child never starts", code)
	}
	if !strings.Contains(err.Error(), "mcpproof-no-such-binary-xyz") {
		t.Errorf("error = %v, want it to name the missing command", err)
	}
	if stdout.Len() != 0 {
		t.Errorf("stdout = %q, want empty", stdout.String())
	}
}

func TestEmptyCommand(t *testing.T) {
	for _, command := range [][]string{nil, {}, {""}} {
		code, err := Run(context.Background(), Options{
			Command: command,
			Stdin:   strings.NewReader(""),
			Stdout:  io.Discard,
			Stderr:  io.Discard,
		})
		if err == nil {
			t.Errorf("Run(Command=%q) error = nil, want validation error", command)
		}
		if code != 0 {
			t.Errorf("Run(Command=%q) code = %d, want 0", command, code)
		}
	}
}

func TestAlreadyCancelledContext(t *testing.T) {
	t.Setenv("MCPPROOF_HELPER", "1")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	var stdout bytes.Buffer
	var stderr syncBuffer
	code, err := Run(ctx, Options{
		Command: helperCommand(t),
		Stdin:   strings.NewReader(""),
		Stdout:  &stdout,
		Stderr:  &stderr,
	})
	if code != 1 || !errors.Is(err, context.Canceled) {
		t.Fatalf("Run = (%d, %v), want (1, context.Canceled)", code, err)
	}
	if stdout.Len() != 0 {
		t.Errorf("stdout = %q, want empty", stdout.String())
	}
}

func TestContextCancel(t *testing.T) {
	t.Setenv("MCPPROOF_HELPER", "1")
	command := helperCommand(t)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	pr, pw := io.Pipe()
	defer pw.Close()
	defer pr.Close()

	var stdout bytes.Buffer
	var stderr syncBuffer
	type outcome struct {
		code int
		err  error
	}
	done := make(chan outcome, 1)
	go func() {
		code, err := Run(ctx, Options{
			Command: command,
			Stdin:   pr,
			Stdout:  &stdout,
			Stderr:  &stderr,
		})
		done <- outcome{code: code, err: err}
	}()

	// Let the helper start and block on its still-open stdin, then cancel.
	time.Sleep(200 * time.Millisecond)
	cancel()

	select {
	case got := <-done:
		if got.code != 1 || !errors.Is(got.err, context.Canceled) {
			t.Fatalf("Run = (%d, %v), want (1, context.Canceled)", got.code, got.err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not return within 10s of context cancellation")
	}
}

func fixtureScript(parts ...string) string {
	return filepath.Join(append([]string{"..", "..", "fixtures", "servers"}, parts...)...)
}

func lookPathAny(t *testing.T, names ...string) string {
	t.Helper()
	for _, name := range names {
		if path, err := exec.LookPath(name); err == nil {
			return path
		}
	}
	t.Skipf("none of %s found on PATH", strings.Join(names, ", "))
	return ""
}

func sortedToolNames(t *testing.T, resp parsedResponse) []string {
	t.Helper()
	var list struct {
		Tools []struct {
			Name        string          `json:"name"`
			InputSchema json.RawMessage `json:"inputSchema"`
		} `json:"tools"`
	}
	decodeResult(t, resp, &list)
	names := make([]string, 0, len(list.Tools))
	for _, tool := range list.Tools {
		if tool.Name == "" || len(tool.InputSchema) == 0 {
			t.Errorf("tools/list entry is incomplete: %+v", tool)
		}
		names = append(names, tool.Name)
	}
	sort.Strings(names)
	return names
}

func checkResponseIDs(t *testing.T, got map[string]parsedResponse, wantIDs ...string) {
	t.Helper()
	if len(got) != len(wantIDs) {
		t.Fatalf("got %d responses with ids %v, want %d responses with ids %v", len(got), sortedKeys(got), len(wantIDs), wantIDs)
	}
	for _, id := range wantIDs {
		if _, ok := got[id]; !ok {
			t.Errorf("missing response for id %s", id)
		}
	}
}

func sortedKeys(m map[string]parsedResponse) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func TestFixtures(t *testing.T) {
	t.Run("notes", func(t *testing.T) {
		python := lookPathAny(t, "python", "python3")
		script := fixtureScript("notes", "server.py")
		if _, err := os.Stat(script); err != nil {
			t.Fatalf("fixture script missing: %v", err)
		}

		input := jsonLines(
			`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"mcpproof-proxy-test","version":"0"}}}`,
			`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
			`{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}`,
			`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"echo","arguments":{"text":"hello"}}}`,
			`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"notes.write","arguments":{"key":"k1","body":"v1"}}}`,
			`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"notes.read","arguments":{"key":"k1"}}}`,
			`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"notes.read","arguments":{"key":"missing"}}}`,
			`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"no.such.tool","arguments":{}}}`,
			`{"jsonrpc":"2.0","id":8,"method":"no/such/method"}`,
			`{"jsonrpc":"2.0","id":9,"method":"ping"}`,
		)

		got := responsesByID(t, runProxy(t, []string{python, script}, input))
		checkResponseIDs(t, got, "1", "2", "3", "4", "5", "6", "7", "8", "9")

		var init initializeInfo
		decodeResult(t, got["1"], &init)
		if init.ProtocolVersion != "2025-06-18" {
			t.Errorf("initialize protocolVersion = %q, want 2025-06-18", init.ProtocolVersion)
		}
		if init.ServerInfo.Name != "fixture-notes" || init.ServerInfo.Version == "" {
			t.Errorf("initialize serverInfo = %+v, want fixture-notes with a version", init.ServerInfo)
		}
		if _, ok := init.Capabilities["tools"]; !ok {
			t.Errorf("initialize capabilities = %v, want a tools entry", init.Capabilities)
		}

		wantTools := []string{"echo", "notes.list", "notes.read", "notes.write"}
		if names := sortedToolNames(t, got["2"]); !reflect.DeepEqual(names, wantTools) {
			t.Errorf("tools/list names = %v, want %v", names, wantTools)
		}

		text, isErr := toolText(t, got["3"])
		if text != "hello" || isErr {
			t.Errorf("echo result = (%q, isError=%v), want (\"hello\", false)", text, isErr)
		}
		text, isErr = toolText(t, got["4"])
		if text != "stored" || isErr {
			t.Errorf("notes.write result = (%q, isError=%v), want (\"stored\", false)", text, isErr)
		}
		text, isErr = toolText(t, got["5"])
		if text != "v1" || isErr {
			t.Errorf("notes.read result = (%q, isError=%v), want (\"v1\", false)", text, isErr)
		}
		text, isErr = toolText(t, got["6"])
		if text != "note not found: missing" || !isErr {
			t.Errorf("notes.read missing result = (%q, isError=%v), want tool-level error", text, isErr)
		}
		text, isErr = toolText(t, got["7"])
		if text != "unknown tool: no.such.tool" || !isErr {
			t.Errorf("unknown tool result = (%q, isError=%v), want tool-level error", text, isErr)
		}

		unknown := got["8"]
		if unknown.Error == nil || unknown.Error.Code != wire.CodeMethodNotFound || !strings.Contains(unknown.Error.Message, "no/such/method") {
			t.Errorf("unknown method response = %+v, want error %d naming the method", unknown, wire.CodeMethodNotFound)
		}
		if unknown.Result != nil {
			t.Errorf("unknown method response has both result and error: %+v", unknown)
		}

		if ping := got["9"]; ping.Error != nil || string(ping.Result) != "{}" {
			t.Errorf("ping response = %+v, want result {}", ping)
		}
	})

	t.Run("time", func(t *testing.T) {
		node := lookPathAny(t, "node")
		script := fixtureScript("time", "server.mjs")
		if _, err := os.Stat(script); err != nil {
			t.Fatalf("fixture script missing: %v", err)
		}

		input := jsonLines(
			`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"mcpproof-proxy-test","version":"0"}}}`,
			`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
			`{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}`,
			`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"sum","arguments":{"a":2,"b":3}}}`,
			`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"time.now","arguments":{"tz":"UTC"}}}`,
			`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"sum","arguments":{"a":1}}}`,
			`{"jsonrpc":"2.0","id":6,"method":"does/not/exist"}`,
			`{"jsonrpc":"2.0","id":7,"method":"ping"}`,
		)

		got := responsesByID(t, runProxy(t, []string{node, script}, input))
		checkResponseIDs(t, got, "1", "2", "3", "4", "5", "6", "7")

		var init initializeInfo
		decodeResult(t, got["1"], &init)
		if init.ProtocolVersion != "2025-11-25" {
			t.Errorf("initialize protocolVersion = %q, want 2025-11-25", init.ProtocolVersion)
		}
		if init.ServerInfo.Name != "fixture-clock" || init.ServerInfo.Version == "" {
			t.Errorf("initialize serverInfo = %+v, want fixture-clock with a version", init.ServerInfo)
		}
		if _, ok := init.Capabilities["tools"]; !ok {
			t.Errorf("initialize capabilities = %v, want a tools entry", init.Capabilities)
		}

		wantTools := []string{"sum", "time.now"}
		if names := sortedToolNames(t, got["2"]); !reflect.DeepEqual(names, wantTools) {
			t.Errorf("tools/list names = %v, want %v", names, wantTools)
		}

		text, isErr := toolText(t, got["3"])
		if text != "5" || isErr {
			t.Errorf("sum result = (%q, isError=%v), want (\"5\", false)", text, isErr)
		}
		text, isErr = toolText(t, got["4"])
		if isErr || !strings.HasSuffix(text, " UTC (tz: UTC)") {
			t.Errorf("time.now result = (%q, isError=%v), want a UTC timestamp labelled with the requested tz", text, isErr)
		}

		invalid := got["5"]
		if invalid.Error == nil || invalid.Error.Code != wire.CodeInvalidParams {
			t.Errorf("invalid params response = %+v, want error %d", invalid, wire.CodeInvalidParams)
		}
		if invalid.Result != nil {
			t.Errorf("invalid params response has both result and error: %+v", invalid)
		}

		unknown := got["6"]
		if unknown.Error == nil || unknown.Error.Code != wire.CodeMethodNotFound || !strings.Contains(unknown.Error.Message, "does/not/exist") {
			t.Errorf("unknown method response = %+v, want error %d naming the method", unknown, wire.CodeMethodNotFound)
		}
		if unknown.Result != nil {
			t.Errorf("unknown method response has both result and error: %+v", unknown)
		}

		if ping := got["7"]; ping.Error != nil || string(ping.Result) != "{}" {
			t.Errorf("ping response = %+v, want result {}", ping)
		}
	})
}
