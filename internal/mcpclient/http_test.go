package mcpclient

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

type testRPCRequest struct {
	ID     *int            `json:"id"`
	Method string          `json:"method"`
	Params json.RawMessage `json:"params"`
}

func writeTestJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func TestFetchURLJSONSessionAndPagination(t *testing.T) {
	var mu sync.Mutex
	var seen []string
	var initAuth string
	var sse bool
	_ = sse
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := new(testRPCRequest)
		if err := json.NewDecoder(r.Body).Decode(body); err != nil {
			http.Error(w, "bad body", http.StatusBadRequest)
			return
		}
		mu.Lock()
		seen = append(seen, body.Method)
		mu.Unlock()
		if body.Method == "initialize" {
			initAuth = r.Header.Get("Authorization")
			if r.Header.Get("Mcp-Session-Id") != "" {
				t.Errorf("initialize must not send session id")
			}
			w.Header().Set("Mcp-Session-Id", "sess-1")
			writeTestJSON(w, map[string]any{
				"jsonrpc": "2.0", "id": *body.ID,
				"result": map[string]any{
					"protocolVersion": "2025-06-18",
					"serverInfo":      map[string]any{"name": "fixture-http", "version": "1.2.3"},
					"capabilities":    map[string]any{"tools": map[string]any{}},
				},
			})
			return
		}
		if r.Header.Get("Mcp-Session-Id") != "sess-1" {
			t.Errorf("%s missing session header: %q", body.Method, r.Header.Get("Mcp-Session-Id"))
		}
		if body.Method == "notifications/initialized" {
			if r.Header.Get("MCP-Protocol-Version") != "2025-06-18" {
				t.Errorf("notification missing negotiated protocol header")
			}
			w.WriteHeader(http.StatusAccepted)
			return
		}
		if body.Method == "tools/list" {
			if r.Header.Get("MCP-Protocol-Version") != "2025-06-18" {
				t.Errorf("tools/list missing protocol header")
			}
			var p struct {
				Cursor string `json:"cursor"`
			}
			_ = json.Unmarshal(body.Params, &p)
			if p.Cursor == "" {
				writeTestJSON(w, map[string]any{
					"jsonrpc": "2.0", "id": *body.ID,
					"result": map[string]any{
						"tools":      []any{map[string]any{"name": "one"}},
						"nextCursor": "page-2",
					},
				})
				return
			}
			if p.Cursor != "page-2" {
				t.Errorf("unexpected cursor %q", p.Cursor)
			}
			writeTestJSON(w, map[string]any{
				"jsonrpc": "2.0", "id": *body.ID,
				"result": map[string]any{
					"tools": []any{map[string]any{"name": "two"}},
				},
			})
			return
		}
		t.Errorf("unexpected method %q", body.Method)
		http.Error(w, "unexpected", http.StatusBadRequest)
	}))
	defer srv.Close()

	m, err := FetchURL(context.Background(), Options{
		URL:     srv.URL + "/mcp",
		Headers: map[string]string{"Authorization": "Bearer test-token"},
		Timeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("FetchURL: %v", err)
	}
	if m.ServerName != "fixture-http" || m.ServerVersion != "1.2.3" || m.ProtocolVersion != "2025-06-18" {
		t.Fatalf("unexpected manifest header: %+v", m)
	}
	if m.Pages != 2 || len(m.Tools) != 2 {
		t.Fatalf("unexpected pages/tools: pages=%d tools=%d", m.Pages, len(m.Tools))
	}
	if !strings.Contains(string(m.Tools[1]), `"two"`) {
		t.Fatalf("second page not collected: %s", m.Tools[1])
	}
	if initAuth != "Bearer test-token" {
		t.Fatalf("authorization header not sent: %q", initAuth)
	}
	if strings.Join(seen, ",") != "initialize,notifications/initialized,tools/list,tools/list" {
		t.Fatalf("unexpected call order: %v", seen)
	}
}

func TestFetchURLModernFallbackAndHeaders(t *testing.T) {
	var mu sync.Mutex
	var seen []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := new(testRPCRequest)
		if err := json.NewDecoder(r.Body).Decode(body); err != nil {
			http.Error(w, "bad body", http.StatusBadRequest)
			return
		}
		mu.Lock()
		seen = append(seen, body.Method)
		mu.Unlock()
		if body.Method == "initialize" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			writeTestJSON(w, map[string]any{"jsonrpc": "2.0", "id": *body.ID, "error": map[string]any{"code": -32601, "message": "modern only"}})
			return
		}
		if r.Header.Get("MCP-Protocol-Version") != "2026-07-28" || r.Header.Get("Mcp-Method") != body.Method {
			t.Errorf("%s headers: protocol=%q method=%q", body.Method, r.Header.Get("MCP-Protocol-Version"), r.Header.Get("Mcp-Method"))
		}
		var params struct {
			Cursor string         `json:"cursor"`
			Meta   map[string]any `json:"_meta"`
		}
		if err := json.Unmarshal(body.Params, &params); err != nil {
			t.Errorf("%s params: %v", body.Method, err)
		}
		if params.Meta["io.modelcontextprotocol/protocolVersion"] != "2026-07-28" {
			t.Errorf("%s missing modern _meta: %+v", body.Method, params.Meta)
		}
		switch body.Method {
		case "server/discover":
			writeTestJSON(w, map[string]any{
				"jsonrpc": "2.0", "id": *body.ID,
				"result": map[string]any{
					"resultType":        "complete",
					"supportedVersions": []string{"2026-07-28"},
					"capabilities":      map[string]any{"tools": map[string]any{}},
					"_meta": map[string]any{
						"io.modelcontextprotocol/serverInfo": map[string]any{"name": "modern-http", "version": "2.0.0"},
					},
				},
			})
		case "tools/list":
			if r.Header.Get("Mcp-Session-Id") != "" {
				t.Errorf("modern tools/list must not send session id")
			}
			if params.Cursor == "" {
				writeTestJSON(w, map[string]any{"jsonrpc": "2.0", "id": *body.ID, "result": map[string]any{
					"resultType": "complete", "tools": []any{map[string]any{"name": "one"}}, "nextCursor": "p2",
				}})
				return
			}
			writeTestJSON(w, map[string]any{"jsonrpc": "2.0", "id": *body.ID, "result": map[string]any{
				"resultType": "complete", "tools": []any{map[string]any{"name": "two"}}, "nextCursor": nil,
			}})
		default:
			t.Errorf("unexpected method %q", body.Method)
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	m, err := FetchURL(context.Background(), Options{URL: srv.URL, Headers: map[string]string{"Authorization": "Bearer test"}})
	if err != nil {
		t.Fatalf("FetchURL: %v", err)
	}
	if m.ServerName != "modern-http" || m.ServerVersion != "2.0.0" || m.ProtocolVersion != "2026-07-28" {
		t.Fatalf("manifest = %+v", m)
	}
	if len(m.Tools) != 2 || m.Pages != 2 {
		t.Fatalf("tools=%d pages=%d", len(m.Tools), m.Pages)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(seen) != 4 || seen[0] != "initialize" || seen[1] != "server/discover" || seen[2] != "tools/list" || seen[3] != "tools/list" {
		t.Fatalf("seen methods = %v", seen)
	}
}

func TestMcpHeaderValueEncoding(t *testing.T) {
	if got := mcpHeaderValue("tools/call"); got != "tools/call" {
		t.Errorf("plain = %q", got)
	}
	if got := mcpHeaderValue("Hello 世界"); got != "=?base64?SGVsbG8g5LiW55WM?=" {
		t.Errorf("unicode = %q", got)
	}
	if got := mcpHeaderValue("=?base64?literal?="); got != "=?base64?PT9iYXNlNjQ/bGl0ZXJhbD89?=" {
		t.Errorf("sentinel = %q", got)
	}
}

func TestFetchURLSSE(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := new(testRPCRequest)
		if err := json.NewDecoder(r.Body).Decode(body); err != nil {
			http.Error(w, "bad", http.StatusBadRequest)
			return
		}
		switch body.Method {
		case "initialize":
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			fmt.Fprintf(w, "event: message\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{}}\n\n")
			fmt.Fprintf(w, "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":%d,\"result\":{\"protocolVersion\":\"2025-06-18\",\"serverInfo\":{\"name\":\"sse-srv\",\"version\":\"1.0.0\"}}}\n\n", *body.ID)
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
		case "notifications/initialized":
			w.WriteHeader(http.StatusAccepted)
		case "tools/list":
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			// Split a JSON data payload across two SSE data lines.
			fmt.Fprintf(w, "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":%d,\n", *body.ID)
			fmt.Fprintf(w, "data: \"result\":{\"tools\":[{\"name\":\"sse-tool\"}]}}\n\n")
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
		default:
			http.Error(w, "unexpected", http.StatusBadRequest)
		}
	}))
	defer srv.Close()
	m, err := FetchURL(context.Background(), Options{URL: srv.URL, Timeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("FetchURL SSE: %v", err)
	}
	if m.ServerName != "sse-srv" || len(m.Tools) != 1 || !strings.Contains(string(m.Tools[0]), "sse-tool") {
		t.Fatalf("unexpected SSE manifest: %+v", m)
	}
}

func TestFetchURLErrors(t *testing.T) {
	if _, err := FetchURL(context.Background(), Options{URL: "ftp://example.com/mcp"}); err == nil {
		t.Fatal("non-http URL accepted")
	}
	if _, err := FetchURL(context.Background(), Options{URL: ""}); err == nil {
		t.Fatal("empty URL accepted")
	}
	cases := []struct {
		name    string
		handler http.HandlerFunc
		want    string
	}{
		{"http 500", func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, "nope", http.StatusInternalServerError)
		}, "HTTP 500"},
		{"missing result", func(w http.ResponseWriter, r *http.Request) {
			body := new(testRPCRequest)
			_ = json.NewDecoder(r.Body).Decode(body)
			if body.Method == "initialize" {
				writeTestJSON(w, map[string]any{"jsonrpc": "2.0", "id": *body.ID, "result": map[string]any{"protocolVersion": "2025-06-18", "serverInfo": map[string]any{"name": "s", "version": "1"}}})
				return
			}
			if body.Method == "notifications/initialized" {
				w.WriteHeader(http.StatusAccepted)
				return
			}
			writeTestJSON(w, map[string]any{"jsonrpc": "2.0", "id": *body.ID})
		}, "result or error"},
		{"rpc error", func(w http.ResponseWriter, r *http.Request) {
			body := new(testRPCRequest)
			_ = json.NewDecoder(r.Body).Decode(body)
			writeTestJSON(w, map[string]any{"jsonrpc": "2.0", "id": *body.ID, "error": map[string]any{"code": -32601, "message": "no init"}})
		}, "no init"},
		{"cursor loop", func(w http.ResponseWriter, r *http.Request) {
			body := new(testRPCRequest)
			_ = json.NewDecoder(r.Body).Decode(body)
			if body.Method == "initialize" {
				writeTestJSON(w, map[string]any{"jsonrpc": "2.0", "id": *body.ID, "result": map[string]any{"protocolVersion": "2025-06-18", "serverInfo": map[string]any{"name": "s", "version": "1"}}})
				return
			}
			if body.Method == "notifications/initialized" {
				w.WriteHeader(http.StatusAccepted)
				return
			}
			writeTestJSON(w, map[string]any{"jsonrpc": "2.0", "id": *body.ID, "result": map[string]any{"tools": []any{}, "nextCursor": "same"}})
		}, "cursor loop"},
		{"sse eof", func(w http.ResponseWriter, r *http.Request) {
			body := new(testRPCRequest)
			_ = json.NewDecoder(r.Body).Decode(body)
			if body.Method == "initialize" {
				writeTestJSON(w, map[string]any{"jsonrpc": "2.0", "id": *body.ID, "result": map[string]any{"protocolVersion": "2025-06-18", "serverInfo": map[string]any{"name": "s", "version": "1"}}})
				return
			}
			if body.Method == "notifications/initialized" {
				w.WriteHeader(http.StatusAccepted)
				return
			}
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			fmt.Fprint(w, "event: message\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\"}\n\n")
		}, "SSE stream ended"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(tc.handler)
			defer srv.Close()
			_, err := FetchURL(context.Background(), Options{URL: srv.URL, Timeout: 5 * time.Second})
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want error containing %q, got %v", tc.want, err)
			}
		})
	}
}
