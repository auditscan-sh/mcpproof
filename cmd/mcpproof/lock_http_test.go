package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/auditscan-sh/mcpproof/internal/lockfile"
)

func TestCLILockHTTP(t *testing.T) {
	tools := []any{map[string]any{"name": "ping", "description": "Ping.", "inputSchema": map[string]any{"type": "object", "properties": map[string]any{}}, "annotations": map[string]any{"readOnlyHint": true}}}
	var authSeen string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authSeen = r.Header.Get("Authorization")
		var req struct {
			ID     any             `json:"id"`
			Method string          `json:"method"`
			Params json.RawMessage `json:"params"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req.Method == "notifications/initialized" {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch req.Method {
		case "initialize":
			w.Header().Set("Mcp-Session-Id", "test-sess")
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": map[string]any{
				"protocolVersion": "2025-06-18",
				"serverInfo":      map[string]any{"name": "remote-fixture", "version": "1.0.0"},
			}})
		case "tools/list":
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": map[string]any{"tools": tools}})
		default:
			http.Error(w, "unexpected", http.StatusBadRequest)
		}
	}))
	defer srv.Close()

	dir := t.TempDir()
	lockPath := filepath.Join(dir, "mcp.lock")
	var out, errb bytes.Buffer
	code := run([]string{"lock", "--url", srv.URL + "/mcp", "--header", "Authorization: Bearer secret", "--lock", lockPath, "--id", "remote", "--yes", "--json"}, strings.NewReader(""), &out, &errb)
	if code != 0 {
		t.Fatalf("lock --url exit=%d out=%s err=%s", code, out.String(), errb.String())
	}
	if authSeen != "Bearer secret" {
		t.Fatalf("header not sent: %q", authSeen)
	}
	l, err := lockfile.Load(lockPath)
	if err != nil {
		t.Fatal(err)
	}
	srvEntry, ok := l.Servers["remote"]
	if !ok {
		t.Fatalf("remote entry missing: %+v", l.Servers)
	}
	if srvEntry.Transport != "http_streamable" || srvEntry.URL != srv.URL+"/mcp" || len(srvEntry.Tools) != 1 {
		t.Fatalf("unexpected HTTP lock entry: %+v", srvEntry)
	}

	// verify and diff use the stored URL with supplied headers.
	out.Reset()
	errb.Reset()
	code = run([]string{"verify", "--lock", lockPath, "--header", "Authorization: Bearer secret", "--json"}, strings.NewReader(""), &out, &errb)
	if code != 0 || !strings.Contains(out.String(), `"ok":true`) {
		t.Fatalf("verify HTTP lock: exit=%d out=%s err=%s", code, out.String(), errb.String())
	}

	// Same manifest is a no-op.
	out.Reset()
	errb.Reset()
	code = run([]string{"lock", "--url", srv.URL + "/mcp", "--header", "Authorization: Bearer secret", "--lock", lockPath, "--id", "remote", "--yes", "--json"}, strings.NewReader(""), &out, &errb)
	if code != 0 || !strings.Contains(out.String(), `"action":"unchanged"`) {
		t.Fatalf("unchanged lock failed: exit=%d out=%s err=%s", code, out.String(), errb.String())
	}

	// Changed manifest requires --update.
	tools[0].(map[string]any)["description"] = "Ping changed."
	out.Reset()
	errb.Reset()
	code = run([]string{"verify", "--lock", lockPath, "--header", "Authorization: Bearer secret", "--json"}, strings.NewReader(""), &out, &errb)
	if code != exitFailure || !strings.Contains(out.String(), `"description_changed"`) {
		t.Fatalf("verify drift: exit=%d out=%s err=%s", code, out.String(), errb.String())
	}
	out.Reset()
	errb.Reset()
	code = run([]string{"diff", "--lock", lockPath, "--header", "Authorization: Bearer secret", "--json"}, strings.NewReader(""), &out, &errb)
	if code != 0 || !strings.Contains(out.String(), `"drift_count":1`) {
		t.Fatalf("diff drift: exit=%d out=%s err=%s", code, out.String(), errb.String())
	}
	out.Reset()
	errb.Reset()
	code = run([]string{"lock", "--url", srv.URL + "/mcp", "--header", "Authorization: Bearer secret", "--lock", lockPath, "--id", "remote", "--yes", "--json"}, strings.NewReader(""), &out, &errb)
	if code != exitFailure {
		t.Fatalf("drift without --update exit=%d out=%s", code, out.String())
	}
	out.Reset()
	errb.Reset()
	code = run([]string{"lock", "--url", srv.URL + "/mcp", "--header", "Authorization: Bearer secret", "--lock", lockPath, "--id", "remote", "--yes", "--update", "--json"}, strings.NewReader(""), &out, &errb)
	if code != 0 || !strings.Contains(out.String(), `"action":"updated"`) {
		t.Fatalf("update lock failed: exit=%d out=%s err=%s", code, out.String(), errb.String())
	}

	// Combining --url with a command is a usage error.
	out.Reset()
	errb.Reset()
	code = run([]string{"lock", "--url", srv.URL + "/mcp", "--lock", lockPath, "--", "echo", "x"}, strings.NewReader(""), &out, &errb)
	if code != exitUsage {
		t.Fatalf("url+command exit=%d", code)
	}
}
