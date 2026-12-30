package httpwrap

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/auditscan-sh/mcpproof/internal/gate"
	"github.com/auditscan-sh/mcpproof/internal/protocol"
)

func modernEchoBody(id int, clientName, clientVersion string) []byte {
	body, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0", "id": id, "method": "tools/call",
		"params": map[string]any{
			"name":      "echo",
			"arguments": map[string]any{"text": "hello"},
			"_meta": map[string]any{
				protocol.MetaProtocolVersion:    protocol.Version2026_07_28,
				protocol.MetaClientInfo:         map[string]any{"name": clientName, "version": clientVersion},
				protocol.MetaClientCapabilities: map[string]any{},
			},
		},
	})
	return body
}

func TestModernStatelessRequestsGetPerClientGates(t *testing.T) {
	f := newHTTPFixture(t, false, false)
	f.srv.gateFactory = f.gate.Fork
	headers := func(clientName, clientVersion string) map[string]string {
		return map[string]string{
			"MCP-Protocol-Version": protocol.Version2026_07_28,
			"Mcp-Method":           "tools/call",
			"Mcp-Name":             "echo",
		}
	}
	for i, client := range []struct{ name, version string }{{"client-a", "1.0"}, {"client-b", "2.0"}, {"client-a", "1.0"}} {
		resp, data := f.do(t, http.MethodPost, "/mcp", "application/json", modernEchoBody(i+1, client.name, client.version), headers(client.name, client.version))
		if resp.StatusCode != http.StatusOK || !strings.Contains(string(data), "echo-ok") {
			t.Fatalf("request %d (%s): status=%d body=%s", i, client.name, resp.StatusCode, data)
		}
	}
	f.srv.sessionsMu.Lock()
	defer f.srv.sessionsMu.Unlock()
	if len(f.srv.sessions) != 2 {
		t.Fatalf("modern sessions = %v, want 2 keys", f.srv.sessions)
	}
	var gates []*gate.Gate
	for _, g := range f.srv.sessions {
		gates = append(gates, g)
	}
	if gates[0] == gates[1] || gates[0].SessionID() == gates[1].SessionID() {
		t.Fatal("different modern clients share a gate/session id")
	}
}
