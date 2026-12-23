package protocol

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/auditscan-sh/mcpproof/internal/wire"
)

func transcriptPath(revision string) string {
	return filepath.Join("testdata", "transcripts", revision+".json")
}

func exchangeByNote(t *testing.T, tr *Transcript, note string) Exchange {
	t.Helper()
	for _, ex := range tr.Exchanges {
		if ex.Note == note {
			return ex
		}
	}
	t.Fatalf("transcript %s has no exchange with note %q", tr.Revision, note)
	return Exchange{}
}

type initializeParams struct {
	ProtocolVersion string `json:"protocolVersion"`
}

type initializeResult struct {
	ProtocolVersion string                     `json:"protocolVersion"`
	Capabilities    map[string]json.RawMessage `json:"capabilities"`
	ServerInfo      struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	} `json:"serverInfo"`
}

type toolListResult struct {
	Tools []struct {
		Name        string          `json:"name"`
		Description string          `json:"description"`
		InputSchema json.RawMessage `json:"inputSchema"`
	} `json:"tools"`
}

type toolCallParams struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments"`
}

type toolCallResult struct {
	Content []struct {
		Type string `json:"type"`
		Text string `json:"text"`
	} `json:"content"`
	IsError bool `json:"isError"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func parseLine(t *testing.T, what, line string) *wire.Message {
	t.Helper()
	if strings.ContainsAny(line, "\r\n") {
		t.Fatalf("%s is not a single line: %q", what, line)
	}
	m, err := wire.Parse([]byte(line))
	if err != nil {
		t.Fatalf("%s does not parse: %v (line %q)", what, err, line)
	}
	if string(m.Raw) != line {
		t.Fatalf("%s Raw = %q, want the exact transcript text %q", what, m.Raw, line)
	}
	return m
}

func unmarshalInto(t *testing.T, what string, raw json.RawMessage, dst any) {
	t.Helper()
	if err := json.Unmarshal(raw, dst); err != nil {
		t.Fatalf("unmarshal %s: %v (raw %q)", what, err, raw)
	}
}

func clientCall(t *testing.T, tr *Transcript, note string) (Exchange, *wire.Message) {
	t.Helper()
	ex := exchangeByNote(t, tr, note)
	if ex.Client == "" {
		t.Fatalf("exchange %q has no client line", note)
	}
	return ex, parseLine(t, "client line for "+note, ex.Client)
}

func serverCall(t *testing.T, tr *Transcript, note string) *wire.Message {
	t.Helper()
	ex := exchangeByNote(t, tr, note)
	if ex.Server == "" {
		t.Fatalf("exchange %q has no server line", note)
	}
	return parseLine(t, "server line for "+note, ex.Server)
}

func TestTranscripts(t *testing.T) {
	for _, revision := range PrimaryVersions() {
		t.Run(revision, func(t *testing.T) {
			tr, err := LoadTranscript(transcriptPath(revision))
			if err != nil {
				t.Fatalf("LoadTranscript: %v", err)
			}
			if tr.Revision != revision {
				t.Fatalf("transcript revision = %q, want %q", tr.Revision, revision)
			}
			if len(tr.Exchanges) == 0 {
				t.Fatal("transcript has no exchanges")
			}
			if tr.Exchanges[0].Note != "initialize" {
				t.Errorf("first exchange note = %q, want initialize", tr.Exchanges[0].Note)
			}

			// Every exchange must be internally consistent and use only known
			// client-originated methods, with Raw equal to the recorded text.
			notes := make(map[string]bool, len(tr.Exchanges))
			for i, ex := range tr.Exchanges {
				if ex.Note == "" {
					t.Errorf("exchange %d has no note", i)
				} else if notes[ex.Note] {
					t.Errorf("exchange note %q appears more than once", ex.Note)
				}
				notes[ex.Note] = true

				if ex.Client == "" {
					t.Errorf("exchange %q has an empty client line", ex.Note)
					continue
				}
				client := parseLine(t, "client line for "+ex.Note, ex.Client)
				if !client.IsRequest() && !client.IsNotification() {
					t.Errorf("client line for %q classified as %q", ex.Note, client.Kind())
				}
				if defined, ok := Lookup(client.Method); ok {
					if defined.Direction != ClientToServer {
						t.Errorf("client line for %q uses %s method %q", ex.Note, defined.Direction, client.Method)
					}
					wantRequest := defined.Kind == Request
					if client.IsRequest() != wantRequest {
						t.Errorf("client line for %q has kind %q, registry says %q", ex.Note, client.Kind(), defined.Kind)
					}
				}

				if ex.Server == "" {
					if !client.IsNotification() {
						t.Errorf("request %q has no server response", ex.Note)
					}
					continue
				}
				if !client.IsRequest() {
					t.Errorf("notification %q unexpectedly has a server response", ex.Note)
				}
				server := parseLine(t, "server line for "+ex.Note, ex.Server)
				if !server.IsResponse() {
					t.Errorf("server line for %q classified as %q, want response", ex.Note, server.Kind())
				}
				if server.IDKey() != client.IDKey() {
					t.Errorf("exchange %q id mismatch: client %q, server %q", ex.Note, client.IDKey(), server.IDKey())
				}
				if (server.Result != nil) == (server.Error != nil) {
					t.Errorf("exchange %q response must carry exactly one of result or error", ex.Note)
				}
			}

			// initialize: the requested revision is echoed and is negotiable.
			ex, client := clientCall(t, tr, "initialize")
			if !client.IsRequest() || client.Method != "initialize" || client.IDKey() != "1" {
				t.Errorf("initialize client = (%q, %q, id %q), want request initialize id 1", client.Kind(), client.Method, client.IDKey())
			}
			var params initializeParams
			unmarshalInto(t, "initialize params", client.Params, &params)
			if params.ProtocolVersion != revision {
				t.Errorf("initialize protocolVersion = %q, want %q", params.ProtocolVersion, revision)
			}
			if got := Negotiate(params.ProtocolVersion); got != revision {
				t.Errorf("Negotiate(%q) = %q, want %q", params.ProtocolVersion, got, revision)
			}

			server := parseLine(t, "initialize response", ex.Server)
			var initResult initializeResult
			unmarshalInto(t, "initialize result", server.Result, &initResult)
			if initResult.ProtocolVersion != Negotiate(params.ProtocolVersion) {
				t.Errorf("server protocolVersion = %q, want negotiated %q", initResult.ProtocolVersion, Negotiate(params.ProtocolVersion))
			}
			if initResult.ServerInfo.Name == "" || initResult.ServerInfo.Version == "" {
				t.Errorf("serverInfo is incomplete: %+v", initResult.ServerInfo)
			}
			if _, ok := initResult.Capabilities["tools"]; !ok {
				t.Errorf("capabilities missing tools: %v", initResult.Capabilities)
			}

			// initialized notification: no id, no response.
			ex, client = clientCall(t, tr, "initialized notification")
			if !client.IsNotification() || client.HasID || client.Method != "notifications/initialized" {
				t.Errorf("initialized = (kind %q, hasID %v, method %q), want id-less notifications/initialized", client.Kind(), client.HasID, client.Method)
			}
			if ex.Server != "" {
				t.Errorf("initialized notification has a server response: %q", ex.Server)
			}

			// tools/list: known tool names.
			_, listClient := clientCall(t, tr, "tools/list")
			if !listClient.IsRequest() || listClient.Method != "tools/list" || listClient.IDKey() != "2" {
				t.Errorf("tools/list client = (%q, %q, id %q), want request tools/list id 2", listClient.Kind(), listClient.Method, listClient.IDKey())
			}
			var listResult toolListResult
			unmarshalInto(t, "tools/list result", serverCall(t, tr, "tools/list").Result, &listResult)
			toolNames := make(map[string]bool, len(listResult.Tools))
			for _, tool := range listResult.Tools {
				if tool.Name == "" || tool.Description == "" || len(tool.InputSchema) == 0 {
					t.Errorf("tool entry is incomplete: %+v", tool)
				}
				toolNames[tool.Name] = true
			}
			for _, want := range []string{"echo", "notes.write"} {
				if !toolNames[want] {
					t.Errorf("tools/list missing tool %q (got %v)", want, toolNames)
				}
			}

			// tools/call echo: normal text result.
			_, echoClient := clientCall(t, tr, "tools/call echo")
			if !echoClient.IsRequest() || echoClient.Method != "tools/call" || echoClient.IDKey() != "3" {
				t.Errorf("echo call = (%q, %q, id %q), want tools/call id 3", echoClient.Kind(), echoClient.Method, echoClient.IDKey())
			}
			var callParams toolCallParams
			unmarshalInto(t, "echo call params", echoClient.Params, &callParams)
			if callParams.Name != "echo" {
				t.Errorf("echo call name = %q, want echo", callParams.Name)
			}
			var echoResult toolCallResult
			unmarshalInto(t, "echo call result", serverCall(t, tr, "tools/call echo").Result, &echoResult)
			if echoResult.IsError || len(echoResult.Content) != 1 || echoResult.Content[0].Type != "text" || echoResult.Content[0].Text != "hello" {
				t.Errorf("echo result = %+v, want one text block \"hello\" with isError false", echoResult)
			}

			// Unknown tools are tool-level errors inside a normal result.
			var unknownResult toolCallResult
			unmarshalInto(t, "unknown tool result", serverCall(t, tr, "tools/call unknown tool").Result, &unknownResult)
			if !unknownResult.IsError {
				t.Errorf("unknown tool result isError = false, want true")
			}
			if len(unknownResult.Content) != 1 || unknownResult.Content[0].Text != "unknown tool: missing.tool" {
				t.Errorf("unknown tool content = %+v, want \"unknown tool: missing.tool\"", unknownResult.Content)
			}

			// Invalid params produce a JSON-RPC error, not a result.
			invalid := serverCall(t, tr, "tools/call invalid params")
			if invalid.Result != nil || invalid.Error == nil {
				t.Errorf("invalid params response = (result %q, error %q), want error only", invalid.Result, invalid.Error)
			}
			var rpcErr rpcError
			unmarshalInto(t, "invalid params error", invalid.Error, &rpcErr)
			if rpcErr.Code != wire.CodeInvalidParams {
				t.Errorf("invalid params code = %d, want %d", rpcErr.Code, wire.CodeInvalidParams)
			}

			// ping: empty object result.
			pingServer := serverCall(t, tr, "ping")
			if pingServer.Error != nil || string(pingServer.Result) != "{}" {
				t.Errorf("ping response = (result %q, error %q), want result {}", pingServer.Result, pingServer.Error)
			}

			// Unknown methods produce method-not-found.
			unknownMethod := serverCall(t, tr, "unknown method")
			var notFound rpcError
			unmarshalInto(t, "unknown method error", unknownMethod.Error, &notFound)
			if notFound.Code != wire.CodeMethodNotFound || !strings.Contains(notFound.Message, "no/such/method") {
				t.Errorf("unknown method error = %+v, want code %d mentioning no/such/method", notFound, wire.CodeMethodNotFound)
			}
		})
	}
}

func TestTranscriptCancelledNotification(t *testing.T) {
	for _, revision := range PrimaryVersions() {
		t.Run(revision, func(t *testing.T) {
			tr, err := LoadTranscript(transcriptPath(revision))
			if err != nil {
				t.Fatalf("LoadTranscript: %v", err)
			}
			ex := exchangeByNote(t, tr, "cancelled notification")
			if ex.Server != "" {
				t.Fatalf("cancelled notification has a server line: %q", ex.Server)
			}
			m := parseLine(t, "cancelled notification", ex.Client)
			if !m.IsNotification() || m.HasID || m.Method != "notifications/cancelled" {
				t.Fatalf("cancelled notification = (kind %q, hasID %v, method %q)", m.Kind(), m.HasID, m.Method)
			}
			var params struct {
				RequestID int    `json:"requestId"`
				Reason    string `json:"reason"`
			}
			unmarshalInto(t, "cancelled params", m.Params, &params)
			if params.RequestID != 99 || params.Reason != "done" {
				t.Errorf("cancelled params = %+v, want requestId 99 and reason done", params)
			}
			defined, ok := Lookup(m.Method)
			if !ok || defined.Kind != Notification || defined.Direction != ClientToServer {
				t.Errorf("Lookup(%q) = (%+v, %v), want a client-to-server notification", m.Method, defined, ok)
			}
		})
	}
}

func TestAllTranscriptClientMethodsKnownExceptUnknownMethodProbe(t *testing.T) {
	for _, revision := range PrimaryVersions() {
		tr, err := LoadTranscript(transcriptPath(revision))
		if err != nil {
			t.Fatalf("LoadTranscript(%s): %v", revision, err)
		}
		for _, ex := range tr.Exchanges {
			m := parseLine(t, "client line for "+ex.Note, ex.Client)
			if _, ok := Lookup(m.Method); !ok && m.Method != "no/such/method" {
				t.Errorf("%s/%s uses %q which is neither registered nor the deliberate unknown-method probe", revision, ex.Note, m.Method)
			}
		}
	}
}

func TestLoadTranscriptErrors(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
		return path
	}

	t.Run("missing file", func(t *testing.T) {
		if tr, err := LoadTranscript(filepath.Join(dir, "absent.json")); err == nil || tr != nil {
			t.Fatalf("LoadTranscript(missing) = (%+v, %v), want error", tr, err)
		}
	})
	t.Run("invalid json", func(t *testing.T) {
		path := write("bad.json", "{")
		if tr, err := LoadTranscript(path); err == nil || tr != nil {
			t.Fatalf("LoadTranscript(invalid json) = (%+v, %v), want error", tr, err)
		}
	})
	t.Run("unsupported revision", func(t *testing.T) {
		path := write("old.json", `{"revision":"1999-01-01","exchanges":[{"note":"x","client":"{}","server":""}]}`)
		if tr, err := LoadTranscript(path); err == nil || tr != nil {
			t.Fatalf("LoadTranscript(unsupported revision) = (%+v, %v), want error", tr, err)
		}
	})
	t.Run("missing revision", func(t *testing.T) {
		path := write("norev.json", `{"exchanges":[{"note":"x","client":"{}","server":""}]}`)
		if tr, err := LoadTranscript(path); err == nil || tr != nil {
			t.Fatalf("LoadTranscript(missing revision) = (%+v, %v), want error", tr, err)
		}
	})
	t.Run("no exchanges", func(t *testing.T) {
		path := write("empty.json", `{"revision":"2025-06-18","exchanges":[]}`)
		if tr, err := LoadTranscript(path); err == nil || tr != nil {
			t.Fatalf("LoadTranscript(no exchanges) = (%+v, %v), want error", tr, err)
		}
	})
	t.Run("valid minimal transcript", func(t *testing.T) {
		path := write("minimal.json", `{"revision":"2024-11-05","exchanges":[{"note":"ping","client":"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}","server":"{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}"}]}`)
		tr, err := LoadTranscript(path)
		if err != nil {
			t.Fatalf("LoadTranscript(valid) error = %v", err)
		}
		if tr.Revision != Version2024_11_05 || len(tr.Exchanges) != 1 || tr.Exchanges[0].Note != "ping" {
			t.Errorf("loaded transcript = %+v", tr)
		}
	})
}
