package lockfile

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/auditscan-sh/mcpproof/internal/lock"
)

func readTestdata(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatalf("read testdata: %v", err)
	}
	return data
}

func TestFromYashSnapshotFixture(t *testing.T) {
	raw := readTestdata(t, "yash-snapshot.json")
	now := time.Date(2026, 2, 3, 4, 5, 6, 0, time.UTC)
	id, srv, err := FromYashSnapshot(raw, "", now)
	if err != nil {
		t.Fatalf("FromYashSnapshot: %v", err)
	}
	if id != "fixture-notes-imported" || srv.Identity.ServerName != id {
		t.Fatalf("unexpected id/name: %q %q", id, srv.Identity.ServerName)
	}
	if srv.Transport != "stdio" || srv.Command != "python" || !reflect.DeepEqual(srv.Args, []string{"fixtures/servers/notes/server.py"}) {
		t.Fatalf("unexpected command: %+v", srv)
	}
	if srv.Identity.ServerVersion != ImportedServerVersion || !reflect.DeepEqual(srv.Identity.ProtocolVersions, []string{ImportedProtocolVersion}) {
		t.Fatalf("unexpected placeholder identity: %+v", srv.Identity)
	}
	if srv.Approved.Method != "import:mcplock-yash-v1" || srv.Approved.By != "local-operator" || srv.Approved.At != "2026-02-03T04:05:06Z" {
		t.Fatalf("unexpected approval: %+v", srv.Approved)
	}
	if len(srv.Tools) != 2 || srv.Tools[0].Name != "alpha" || srv.Tools[1].Name != "beta" {
		t.Fatalf("tools not sorted or missing: %+v", srv.Tools)
	}
	alphaRaw, _ := json.Marshal(map[string]any{
		"name":        "alpha",
		"description": "Alpha reads a value.",
		"inputSchema": map[string]any{"type": "object", "properties": map[string]any{"key": map[string]any{"type": "string"}}, "required": []any{"key"}},
		"annotations": map[string]any{"readOnlyHint": true},
	})
	alpha, err := lock.HashTool(alphaRaw)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(srv.Tools[0], alpha) {
		t.Fatalf("alpha hashes differ:\n got %+v\nwant %+v", srv.Tools[0], alpha)
	}
	betaRaw := json.RawMessage(`{"name":"beta","inputSchema":null}`)
	beta, err := lock.HashTool(betaRaw)
	if err != nil {
		t.Fatal(err)
	}
	if srv.Tools[1] != beta {
		t.Fatalf("beta hashes differ:\n got %+v\nwant %+v", srv.Tools[1], beta)
	}
	// The server must drop into a real lock cleanly.
	l := New("mcpproof/test", now)
	l.Servers[id] = srv
	if err := l.Validate(); err != nil {
		t.Fatalf("imported server should validate: %v", err)
	}
}

func TestFromYashSnapshotOverride(t *testing.T) {
	raw := readTestdata(t, "yash-snapshot.json")
	id, srv, err := FromYashSnapshot(raw, "override", time.Date(2026, 2, 3, 4, 5, 6, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	if id != "override" || srv.Identity.ServerName != "override" {
		t.Fatalf("override not applied: %q %q", id, srv.Identity.ServerName)
	}
}

func TestFromYashSnapshotErrors(t *testing.T) {
	base := `{"schema_version":1,"hash_model_version":1,"server_id":"srv","transport":"stdio","connection":"python server.py","tools":{"t":{"tool_name":"t","raw_description":"d","raw_schema":{"type":"object"},"raw_annotations":null}}}`
	var generic map[string]any
	if err := json.Unmarshal([]byte(base), &generic); err != nil {
		t.Fatal(err)
	}
	clone := func() map[string]any {
		b, _ := json.Marshal(generic)
		var m map[string]any
		_ = json.Unmarshal(b, &m)
		return m
	}
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	cases := []struct {
		name   string
		mutate func(map[string]any)
	}{
		{"schema_version", func(m map[string]any) { m["schema_version"] = 2 }},
		{"hash_model_version", func(m map[string]any) { m["hash_model_version"] = 2 }},
		{"transport", func(m map[string]any) { m["transport"] = "http" }},
		{"missing server id", func(m map[string]any) { delete(m, "server_id") }},
		{"empty server id", func(m map[string]any) { m["server_id"] = " " }},
		{"missing connection", func(m map[string]any) { delete(m, "connection") }},
		{"empty connection", func(m map[string]any) { m["connection"] = " " }},
		{"unterminated quote", func(m map[string]any) { m["connection"] = `python "server.py` }},
		{"empty tools", func(m map[string]any) { m["tools"] = map[string]any{} }},
		{"missing tools", func(m map[string]any) { delete(m, "tools") }},
		{"missing raw description", func(m map[string]any) {
			tool := m["tools"].(map[string]any)["t"].(map[string]any)
			delete(tool, "raw_description")
		}},
		{"missing raw schema", func(m map[string]any) {
			tool := m["tools"].(map[string]any)["t"].(map[string]any)
			delete(tool, "raw_schema")
		}},
		{"missing raw annotations", func(m map[string]any) {
			tool := m["tools"].(map[string]any)["t"].(map[string]any)
			delete(tool, "raw_annotations")
		}},
		{"wrong tool name", func(m map[string]any) {
			tool := m["tools"].(map[string]any)["t"].(map[string]any)
			tool["tool_name"] = "other"
		}},
		{"non-string description", func(m map[string]any) {
			tool := m["tools"].(map[string]any)["t"].(map[string]any)
			tool["raw_description"] = 42
		}},
		{"non-object annotations", func(m map[string]any) {
			tool := m["tools"].(map[string]any)["t"].(map[string]any)
			tool["raw_annotations"] = []any{}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := clone()
			tc.mutate(m)
			raw, _ := json.Marshal(m)
			if _, _, err := FromYashSnapshot(raw, "", now); err == nil {
				t.Fatal("expected error")
			}
		})
	}
	// Invalid JSON.
	if _, _, err := FromYashSnapshot([]byte("{"), "", now); err == nil {
		t.Fatal("expected invalid JSON error")
	}
	// Missing server_id is allowed when an override is supplied.
	m := clone()
	delete(m, "server_id")
	raw, _ := json.Marshal(m)
	if id, srv, err := FromYashSnapshot(raw, "provided", now); err != nil {
		t.Fatalf("override with missing server_id: %v", err)
	} else if id != "provided" || srv.Identity.ServerName != "provided" {
		t.Fatalf("unexpected override result: %q %q", id, srv.Identity.ServerName)
	}
}

func TestFromYashSnapshotNullDescriptionAndAnnotations(t *testing.T) {
	raw := `{"schema_version":1,"hash_model_version":1,"server_id":"s","transport":"stdio","connection":"python s.py","tools":{"only":{"tool_name":"only","raw_description":null,"raw_schema":{"type":"object"},"raw_annotations":null}}}`
	_, srv, err := FromYashSnapshot([]byte(raw), "", time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("FromYashSnapshot: %v", err)
	}
	wantRaw := json.RawMessage(`{"name":"only","inputSchema":{"type":"object"}}`)
	want, err := lock.HashTool(wantRaw)
	if err != nil {
		t.Fatal(err)
	}
	if len(srv.Tools) != 1 || srv.Tools[0] != want {
		t.Fatalf("hash mismatch: %+v vs %+v", srv.Tools, want)
	}
}

func TestSplitCommandLine(t *testing.T) {
	ok := []struct {
		in   string
		want []string
	}{
		{"python server.py", []string{"python", "server.py"}},
		{"  python\t server.py  ", []string{"python", "server.py"}},
		{"python 'my server.py' --x", []string{"python", "my server.py", "--x"}},
		{`python "my server.py"`, []string{"python", "my server.py"}},
		{`cmd "a\"b"`, []string{"cmd", `a"b`}},
		{`cmd "a\\b"`, []string{"cmd", `a\b`}},
		{`cmd "C:\Program Files\srv.exe"`, []string{"cmd", `C:\Program Files\srv.exe`}},
		{`cmd a\ b`, []string{"cmd", "a b"}},
		{`cmd ""`, []string{"cmd", ""}},
	}
	for _, tc := range ok {
		got, err := splitCommandLine(tc.in)
		if err != nil {
			t.Fatalf("splitCommandLine(%q): %v", tc.in, err)
		}
		if !reflect.DeepEqual(got, tc.want) {
			t.Fatalf("splitCommandLine(%q) = %#v want %#v", tc.in, got, tc.want)
		}
	}
	bad := []string{"", "   ", `python "unterminated`, `python 'unterminated`, `python trailing\`, `""`}
	for _, in := range bad {
		if got, err := splitCommandLine(in); err == nil {
			t.Fatalf("splitCommandLine(%q) = %#v, want error", in, got)
		}
	}
}

func TestImportedEntrySealsAndLoads(t *testing.T) {
	raw := readTestdata(t, "yash-snapshot.json")
	now := time.Date(2026, 2, 3, 4, 5, 6, 0, time.UTC)
	id, srv, err := FromYashSnapshot(raw, "", now)
	if err != nil {
		t.Fatal(err)
	}
	l := New("mcpproof/test", now)
	l.Servers[id] = srv
	path := filepath.Join(t.TempDir(), "mcp.lock")
	if err := l.Save(path); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := loaded.VerifyIntegrity(); err != nil {
		t.Fatal(err)
	}
	if loaded.Servers[id].Approved.Method != "import:mcplock-yash-v1" {
		t.Fatalf("approval method lost: %+v", loaded.Servers[id].Approved)
	}
}
