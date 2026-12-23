package lockfile

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/auditscan-sh/mcpproof/internal/jcs"
	"github.com/auditscan-sh/mcpproof/internal/lock"
)

var testNow = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

func testTool(t *testing.T, name string) lock.ToolHashes {
	t.Helper()
	raw := json.RawMessage(`{"name":"` + name + `","description":"Does ` + name + ` things.","inputSchema":{"type":"object","properties":{"value":{"type":"string"}}},"annotations":{"readOnlyHint":true,"destructiveHint":false}}`)
	tool, err := lock.HashTool(raw)
	if err != nil {
		t.Fatalf("HashTool(%s): %v", name, err)
	}
	return tool
}

func validServer(t *testing.T) Server {
	t.Helper()
	tools := []lock.ToolHashes{testTool(t, "echo"), testTool(t, "note")}
	return Server{
		Transport: "stdio",
		Command:   "python",
		Args:      []string{"server.py"},
		Identity: lock.Identity{
			ServerName:       "fixture-notes",
			ServerVersion:    "0.1.0",
			ProtocolVersions: []string{"2025-06-18"},
		},
		Approved: Approved{
			By:     "local-operator",
			At:     "2026-01-02T03:04:05Z",
			Method: "flag:yes",
		},
		Tools: tools,
	}
}

func validLock(t *testing.T) *Lock {
	t.Helper()
	l := New("mcpproof/test", testNow)
	l.Servers["notes"] = validServer(t)
	return l
}

func saveValid(t *testing.T) (string, *Lock) {
	t.Helper()
	l := validLock(t)
	path := filepath.Join(t.TempDir(), "mcp.lock")
	if err := l.Save(path); err != nil {
		t.Fatalf("Save: %v", err)
	}
	return path, l
}

func TestSaveLoadRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nested", "mcp.lock")
	l := validLock(t)
	if l.Integrity != nil {
		t.Fatal("new lock should not have integrity yet")
	}
	if err := l.Save(path); err != nil {
		t.Fatalf("Save: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if !bytes.HasSuffix(data, []byte("\n")) {
		t.Fatal("lock file should end with a newline")
	}
	if !json.Valid(data) {
		t.Fatal("saved lock is not valid JSON")
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if loaded.Schema != SchemaV1 || loaded.LockVersion != LockVersion {
		t.Fatalf("unexpected header: %q %d", loaded.Schema, loaded.LockVersion)
	}
	if loaded.GeneratedBy != "mcpproof/test" || loaded.GeneratedAt != "2026-01-02T03:04:05Z" {
		t.Fatalf("unexpected generated metadata: %q %q", loaded.GeneratedBy, loaded.GeneratedAt)
	}
	if loaded.Integrity == nil || loaded.Integrity.Note != IntegrityNote {
		t.Fatalf("unexpected integrity: %+v", loaded.Integrity)
	}
	if !strings.HasPrefix(loaded.Integrity.Checksum, "sha256:") || len(loaded.Integrity.Checksum) != len("sha256:")+64 {
		t.Fatalf("bad checksum shape: %q", loaded.Integrity.Checksum)
	}
	if err := loaded.VerifyIntegrity(); err != nil {
		t.Fatalf("VerifyIntegrity: %v", err)
	}
	if loaded.Servers["notes"].Command != "python" || len(loaded.Servers["notes"].Tools) != 2 {
		t.Fatalf("unexpected loaded server: %+v", loaded.Servers["notes"])
	}
	before, err := json.Marshal(loaded)
	if err != nil {
		t.Fatal(err)
	}
	twin := validLock(t)
	twin.Integrity = loaded.Integrity
	after, err := json.Marshal(twin)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("round-trip changed the lock structure")
	}
}

func TestSaveDeterministicAndChecksumsStable(t *testing.T) {
	l := validLock(t)
	first, err := l.ComputeChecksum()
	if err != nil {
		t.Fatalf("ComputeChecksum: %v", err)
	}
	if l.Integrity != nil {
		t.Fatal("ComputeChecksum must not mutate the receiver")
	}
	second, err := l.ComputeChecksum()
	if err != nil || first != second {
		t.Fatalf("checksum not deterministic: %q %q %v", first, second, err)
	}
	path := filepath.Join(t.TempDir(), "mcp.lock")
	if err := l.Save(path); err != nil {
		t.Fatalf("Save: %v", err)
	}
	a, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Save(path); err != nil {
		t.Fatalf("Save second: %v", err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a, b) {
		t.Fatal("two saves of the same lock produced different bytes")
	}
}

func TestChecksumCoversCanonicalLock(t *testing.T) {
	l := validLock(t)
	got, err := l.ComputeChecksum()
	if err != nil {
		t.Fatal(err)
	}
	unsigned := *l
	unsigned.Integrity = nil
	raw, err := json.Marshal(&unsigned)
	if err != nil {
		t.Fatal(err)
	}
	canonical, err := jcs.CanonicalizeJSON(raw)
	if err != nil {
		t.Fatal(err)
	}
	if want := lock.DigestBytes(canonical); got != want {
		t.Fatalf("checksum %q want %q", got, want)
	}
}

func TestVerifyIntegrityMissing(t *testing.T) {
	l := validLock(t)
	if err := l.VerifyIntegrity(); !errors.Is(err, ErrIntegrityMissing) {
		t.Fatalf("expected ErrIntegrityMissing, got %v", err)
	}
}

func TestVerifyIntegrityTamperInMemory(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*Lock)
	}{
		{"description hash", func(l *Lock) {
			s := l.Servers["notes"]
			s.Tools[0].DescriptionHash = "sha256:" + strings.Repeat("a", 64)
			l.Servers["notes"] = s
		}},
		{"identity version", func(l *Lock) {
			s := l.Servers["notes"]
			s.Identity.ServerVersion = "9.9.9"
			l.Servers["notes"] = s
		}},
		{"approved at", func(l *Lock) {
			s := l.Servers["notes"]
			s.Approved.At = "2026-01-03T00:00:00Z"
			l.Servers["notes"] = s
		}},
		{"server id rename", func(l *Lock) {
			s := l.Servers["notes"]
			delete(l.Servers, "notes")
			l.Servers["renamed"] = s
		}},
		{"tool order", func(l *Lock) {
			s := l.Servers["notes"]
			s.Tools[0], s.Tools[1] = s.Tools[1], s.Tools[0]
			l.Servers["notes"] = s
		}},
		{"stored checksum", func(l *Lock) {
			l.Integrity.Checksum = "sha256:" + strings.Repeat("b", 64)
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			l := validLock(t)
			if err := l.UpdateIntegrity(); err != nil {
				t.Fatal(err)
			}
			tc.mutate(l)
			if err := l.VerifyIntegrity(); !errors.Is(err, ErrIntegrity) {
				t.Fatalf("expected ErrIntegrity, got %v", err)
			}
		})
	}
}

func TestLoadDoesNotVerifyChecksum(t *testing.T) {
	path, l := saveValid(t)
	if err := l.VerifyIntegrity(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	tampered := bytes.Replace(data, []byte(l.Integrity.Checksum), []byte("sha256:"+strings.Repeat("0", 64)), 1)
	if bytes.Equal(data, tampered) {
		t.Fatal("failed to tamper checksum")
	}
	if err := os.WriteFile(path, tampered, 0o644); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatalf("Load should accept syntactically valid tampered lock: %v", err)
	}
	if err := loaded.VerifyIntegrity(); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("expected ErrIntegrity, got %v", err)
	}
}

func TestLoadRejectsMalformedFiles(t *testing.T) {
	dir := t.TempDir()
	if _, err := Load(filepath.Join(dir, "missing.lock")); err == nil {
		t.Fatal("expected error for missing file")
	}
	cases := map[string]string{
		"empty":          "",
		"invalid json":   "{",
		"array":          "[]",
		"trailing value": `{"schema":"x"} {"schema":"y"}`,
		"unknown field":  `{"schema":"mcpproof/mcp.lock/v1","unknown":true}`,
	}
	for name, content := range cases {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(dir, strings.ReplaceAll(name, " ", "_")+".lock")
			if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
				t.Fatal(err)
			}
			if _, err := Load(path); err == nil {
				t.Fatalf("expected Load error for %s", name)
			}
		})
	}
	// Unknown fields inside nested server objects must also fail.
	path, _ := saveValid(t)
	raw, _ := os.ReadFile(path)
	var generic map[string]any
	if err := json.Unmarshal(raw, &generic); err != nil {
		t.Fatal(err)
	}
	server := generic["servers"].(map[string]any)["notes"].(map[string]any)
	server["unexpected"] = 1
	bad, _ := json.Marshal(generic)
	if err := os.WriteFile(path, bad, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil {
		t.Fatal("expected error for unknown server field")
	}
}

func TestValidateFailures(t *testing.T) {
	write := func(t *testing.T, path string, content string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	base := `{"schema":"mcpproof/mcp.lock/v1","lock_version":1,"generated_by":"mcpproof/test","generated_at":"2026-01-02T03:04:05Z","servers":{}}`
	validOne := func() *Lock { return validLock(t) }
	cases := []struct {
		name   string
		mutate func(*Lock)
	}{
		{"schema", func(l *Lock) { l.Schema = "other/v1" }},
		{"lock version", func(l *Lock) { l.LockVersion = 2 }},
		{"generated by", func(l *Lock) { l.GeneratedBy = "  " }},
		{"generated at", func(l *Lock) { l.GeneratedAt = "yesterday" }},
		{"nil servers", func(l *Lock) { l.Servers = nil }},
		{"no servers", func(l *Lock) { l.Servers = map[string]Server{} }},
		{"empty server id", func(l *Lock) { l.Servers[" "] = l.Servers["notes"] }},
		{"bad transport", func(l *Lock) { s := l.Servers["notes"]; s.Transport = "websocket"; l.Servers["notes"] = s }},
		{"stdio no command", func(l *Lock) { s := l.Servers["notes"]; s.Command = " "; l.Servers["notes"] = s }},
		{"http no url", func(l *Lock) {
			s := l.Servers["notes"]
			s.Transport = "http_streamable"
			s.Command = ""
			s.URL = ""
			l.Servers["notes"] = s
		}},
		{"empty server name", func(l *Lock) { s := l.Servers["notes"]; s.Identity.ServerName = ""; l.Servers["notes"] = s }},
		{"empty server version", func(l *Lock) { s := l.Servers["notes"]; s.Identity.ServerVersion = " "; l.Servers["notes"] = s }},
		{"no protocol versions", func(l *Lock) { s := l.Servers["notes"]; s.Identity.ProtocolVersions = nil; l.Servers["notes"] = s }},
		{"blank protocol version", func(l *Lock) {
			s := l.Servers["notes"]
			s.Identity.ProtocolVersions = []string{"2025-06-18", " "}
			l.Servers["notes"] = s
		}},
		{"approved by", func(l *Lock) { s := l.Servers["notes"]; s.Approved.By = ""; l.Servers["notes"] = s }},
		{"approved at", func(l *Lock) { s := l.Servers["notes"]; s.Approved.At = "now"; l.Servers["notes"] = s }},
		{"approved method", func(l *Lock) { s := l.Servers["notes"]; s.Approved.Method = ""; l.Servers["notes"] = s }},
		{"no tools", func(l *Lock) { s := l.Servers["notes"]; s.Tools = nil; l.Servers["notes"] = s }},
		{"blank tool name", func(l *Lock) { s := l.Servers["notes"]; s.Tools[0].Name = " "; l.Servers["notes"] = s }},
		{"duplicate tool", func(l *Lock) { s := l.Servers["notes"]; s.Tools[1].Name = s.Tools[0].Name; l.Servers["notes"] = s }},
		{"description hash", func(l *Lock) {
			s := l.Servers["notes"]
			s.Tools[0].DescriptionHash = "sha256:xyz"
			l.Servers["notes"] = s
		}},
		{"input hash", func(l *Lock) { s := l.Servers["notes"]; s.Tools[0].InputSchemaHash = "md5:abc"; l.Servers["notes"] = s }},
		{"annotations hash", func(l *Lock) { s := l.Servers["notes"]; s.Tools[0].AnnotationsHash = ""; l.Servers["notes"] = s }},
		{"canonical hash", func(l *Lock) {
			s := l.Servers["notes"]
			s.Tools[0].CanonicalHash = "sha256:" + strings.Repeat("A", 64)
			l.Servers["notes"] = s
		}},
		{"output hash", func(l *Lock) { s := l.Servers["notes"]; s.Tools[0].OutputSchemaHash = "nope"; l.Servers["notes"] = s }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			l := validOne()
			tc.mutate(l)
			if err := l.Validate(); err == nil {
				t.Fatal("expected Validate error")
			}
		})
	}
	if err := (*Lock)(nil).Validate(); err == nil {
		t.Fatal("nil lock should fail validation")
	}
	// Structural validity through Load of an empty servers object is rejected too.
	dir := t.TempDir()
	p := filepath.Join(dir, "empty.lock")
	write(t, p, base)
	if _, err := Load(p); err == nil {
		t.Fatal("expected Load to reject empty servers")
	}
}

func TestValidateAcceptsOptionalFieldsAndHTTP(t *testing.T) {
	l := validLock(t)
	s := l.Servers["notes"]
	s.Transport = "http_streamable"
	s.Command = ""
	s.Args = nil
	s.URL = "https://example.test/mcp"
	s.Tools[0].Title = "Echo"
	out := "sha256:" + strings.Repeat("c", 64)
	s.Tools[0].OutputSchemaHash = out
	s.Tools[0].AnnotationsObserved = &lock.AnnotationsObserved{}
	l.Servers["notes"] = s
	if err := l.Validate(); err != nil {
		t.Fatalf("optional/http fields should validate: %v", err)
	}
}

func TestServerSnapshot(t *testing.T) {
	l := validLock(t)
	s := l.Servers["notes"]
	snap, err := s.Snapshot()
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	if snap.Identity.ServerName != "fixture-notes" || len(snap.Tools) != 2 {
		t.Fatalf("unexpected snapshot: %+v", snap)
	}
	s.Identity.ProtocolVersions[0] = "mutated"
	if snap.Identity.ProtocolVersions[0] != "2025-06-18" {
		t.Fatal("snapshot must not alias protocol versions")
	}
	bad := s
	bad.Tools = []lock.ToolHashes{{Name: " "}}
	if _, err := bad.Snapshot(); err == nil {
		t.Fatal("expected error for blank tool name")
	}
	bad.Tools = []lock.ToolHashes{{Name: "dup"}, {Name: "dup"}}
	if _, err := bad.Snapshot(); err == nil {
		t.Fatal("expected error for duplicate tools")
	}
}

func TestServerIDs(t *testing.T) {
	l := validLock(t)
	s := validServer(t)
	l.Servers["alpha"] = s
	l.Servers["zeta"] = s
	ids := l.ServerIDs()
	want := []string{"alpha", "notes", "zeta"}
	if strings.Join(ids, ",") != strings.Join(want, ",") {
		t.Fatalf("ids %v want %v", ids, want)
	}
	ids[0] = "changed"
	if _, ok := l.Servers["alpha"]; !ok {
		t.Fatal("ServerIDs exposed the lock map")
	}
	if (*Lock)(nil).ServerIDs() != nil {
		t.Fatal("nil lock should return nil ids")
	}
}
