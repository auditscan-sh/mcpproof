package httpwrap

import (
	"net/http"
	"strings"
	"testing"

	"github.com/auditscan-sh/mcpproof/internal/protocol"
)

func TestUpstreamBearerTokenReplacesClientAuthorization(t *testing.T) {
	f := newHTTPFixture(t, false, false)
	f.srv.token = "local-token"
	f.srv.upstreamToken = "upstream-token"
	headers := map[string]string{
		"Authorization":        "Bearer local-token",
		"MCP-Protocol-Version": protocol.Version2026_07_28,
		"Mcp-Method":           "tools/call",
		"Mcp-Name":             "echo",
	}
	resp, data := f.do(t, http.MethodPost, "/mcp", "application/json", modernEchoBody(1, "client-a", "1.0"), headers)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(data), "echo-ok") {
		t.Fatalf("status=%d body=%s", resp.StatusCode, data)
	}
	f.fake.mu.Lock()
	defer f.fake.mu.Unlock()
	if len(f.fake.authHeaders) == 0 {
		t.Fatal("upstream saw no request")
	}
	got := f.fake.authHeaders[len(f.fake.authHeaders)-1]
	if got != "Bearer upstream-token" {
		t.Fatalf("upstream Authorization = %q, want Bearer upstream-token", got)
	}
}
