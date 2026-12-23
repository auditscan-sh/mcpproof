package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/auditscan-sh/mcpproof/internal/lock"
	"github.com/auditscan-sh/mcpproof/internal/lockfile"
	"github.com/auditscan-sh/mcpproof/internal/version"
)

func snapshotConnection(command []string) string {
	quoted := make([]string, len(command))
	for i, part := range command {
		quoted[i] = strconv.Quote(part)
	}
	return strings.Join(quoted, " ")
}

// writeEchoSnapshot writes a yash/mcplock snapshot describing one tool whose
// raw fields reconstruct the fixture's echo tool.
func writeEchoSnapshot(t *testing.T, path, connection, serverID, description string) {
	t.Helper()
	snapshot := map[string]any{
		"schema_version":     1,
		"hash_model_version": 1,
		"server_id":          serverID,
		"transport":          "stdio",
		"connection":         connection,
		"tools": map[string]any{
			"echo": map[string]any{
				"tool_name":       "echo",
				"raw_description": description,
				"raw_schema": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"text": map[string]any{"type": "string", "description": "Text to echo."},
					},
					"required":             []any{"text"},
					"additionalProperties": false,
				},
				"raw_annotations": map[string]any{
					"readOnlyHint":    true,
					"destructiveHint": false,
					"idempotentHint":  true,
					"openWorldHint":   false,
				},
			},
		},
	}
	data, err := json.MarshalIndent(snapshot, "", "  ")
	if err != nil {
		t.Fatalf("marshal snapshot: %v", err)
	}
	data = append(data, '\n')
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatalf("write snapshot: %v", err)
	}
}

func expectedEchoHashes(t *testing.T) lock.ToolHashes {
	t.Helper()
	raw := []byte(`{"name":"echo","description":"Return the provided text unchanged.","inputSchema":{"type":"object","properties":{"text":{"type":"string","description":"Text to echo."}},"required":["text"],"additionalProperties":false},"annotations":{"readOnlyHint":true,"destructiveHint":false,"idempotentHint":true,"openWorldHint":false}}`)
	hashes, err := lock.HashTool(raw)
	if err != nil {
		t.Fatalf("hash expected tool: %v", err)
	}
	return hashes
}

func TestImportYashSnapshot(t *testing.T) {
	notes := notesCommand(t)
	dir := t.TempDir()
	lockPath := filepath.Join(dir, "mcp.lock")
	snapPath := filepath.Join(dir, "snapshot.json")
	writeEchoSnapshot(t, snapPath, snapshotConnection(notes), "imported-notes", "Return the provided text unchanged.")

	importArgs := []string{"import", "--format", "yash-snapshot", "--input", snapPath, "--yes", "--lock", lockPath, "--json"}
	code, stdout, stderr := runCLI(importArgs, "")
	if code != 0 {
		t.Fatalf("import exit = %d, want 0; stdout=%q stderr=%q", code, stdout, stderr)
	}
	if stderr != "" {
		t.Errorf("import stderr = %q, want empty", stderr)
	}
	obj := decodeJSONObject(t, stdout)
	if !fieldBool(t, obj, "ok") {
		t.Error("import ok = false, want true")
	}
	if !fieldBool(t, obj, "imported") {
		t.Error("import imported = false, want true")
	}
	if got := fieldString(t, obj, "lock"); got != lockPath {
		t.Errorf("import lock = %q, want %q", got, lockPath)
	}
	if got := fieldString(t, obj, "server"); got != "imported-notes" {
		t.Errorf("import server = %q, want imported-notes", got)
	}
	if got := fieldInt(t, obj, "tools"); got != 1 {
		t.Errorf("import tools = %d, want 1", got)
	}
	note := fieldString(t, obj, "note")
	for _, want := range []string{"server_version=imported", "protocol_versions=[unknown]", "re-lock live before enforcing"} {
		if !strings.Contains(note, want) {
			t.Errorf("import note = %q, want it to contain %q", note, want)
		}
	}

	l, err := lockfile.Load(lockPath)
	if err != nil {
		t.Fatalf("load imported lock: %v", err)
	}
	if err := l.VerifyIntegrity(); err != nil {
		t.Fatalf("imported lock integrity: %v", err)
	}
	if want := "mcpproof/" + version.Version; l.GeneratedBy != want {
		t.Errorf("generated_by = %q, want %q", l.GeneratedBy, want)
	}
	if ids := l.ServerIDs(); !slices.Equal(ids, []string{"imported-notes"}) {
		t.Fatalf("server ids = %v, want [imported-notes]", ids)
	}
	srv, ok := l.Servers["imported-notes"]
	if !ok {
		t.Fatal("lock has no imported-notes entry")
	}
	if srv.Transport != "stdio" {
		t.Errorf("transport = %q, want stdio", srv.Transport)
	}
	if srv.Command != notes[0] {
		t.Errorf("command = %q, want %q", srv.Command, notes[0])
	}
	if !slices.Equal(srv.Args, notes[1:]) {
		t.Errorf("args = %q, want %q", srv.Args, notes[1:])
	}
	if srv.Identity.ServerName != "imported-notes" {
		t.Errorf("identity.server_name = %q, want imported-notes", srv.Identity.ServerName)
	}
	if srv.Identity.ServerVersion != lockfile.ImportedServerVersion {
		t.Errorf("identity.server_version = %q, want %q", srv.Identity.ServerVersion, lockfile.ImportedServerVersion)
	}
	if !slices.Equal(srv.Identity.ProtocolVersions, []string{lockfile.ImportedProtocolVersion}) {
		t.Errorf("identity.protocol_versions = %v, want [%s]", srv.Identity.ProtocolVersions, lockfile.ImportedProtocolVersion)
	}
	if srv.Approved.By != "local-operator" || srv.Approved.Method != "import:mcplock-yash-v1" {
		t.Errorf("approved = %+v, want local-operator via import:mcplock-yash-v1", srv.Approved)
	}
	if _, err := time.Parse(time.RFC3339, srv.Approved.At); err != nil {
		t.Errorf("approved.at = %q, not RFC 3339: %v", srv.Approved.At, err)
	}
	if len(srv.Tools) != 1 {
		t.Fatalf("tools = %d, want 1", len(srv.Tools))
	}
	want := expectedEchoHashes(t)
	if !reflect.DeepEqual(srv.Tools[0], want) {
		t.Errorf("imported tool hashes = %+v, want %+v", srv.Tools[0], want)
	}

	// Re-importing the same server id is refused and leaves the lock untouched.
	before, err := os.ReadFile(lockPath)
	if err != nil {
		t.Fatalf("read lock: %v", err)
	}
	code, stdout, stderr = runCLI(importArgs, "")
	if code != 1 {
		t.Fatalf("re-import exit = %d, want 1; stdout=%q stderr=%q", code, stdout, stderr)
	}
	obj = decodeJSONObject(t, stdout)
	if fieldBool(t, obj, "ok") {
		t.Error("re-import ok = true, want false")
	}
	if errText := fieldString(t, obj, "error"); !strings.Contains(errText, "already exists in lock") {
		t.Errorf("re-import error = %q, want already exists in lock", errText)
	}
	if !strings.Contains(stderr, "already exists in lock") {
		t.Errorf("re-import stderr = %q, want already exists in lock", stderr)
	}
	after, err := os.ReadFile(lockPath)
	if err != nil {
		t.Fatalf("read lock: %v", err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("refused re-import modified the lock")
	}

	// --id overrides the snapshot id and human output carries the placeholder note.
	overrideLock := filepath.Join(dir, "override.lock")
	overrideArgs := []string{"import", "--format", "yash-snapshot", "--input", snapPath, "--id", "custom-notes", "--yes", "--lock", overrideLock}
	code, stdout, stderr = runCLI(overrideArgs, "")
	if code != 0 {
		t.Fatalf("override import exit = %d, want 0; stdout=%q stderr=%q", code, stdout, stderr)
	}
	if stderr != "" {
		t.Errorf("override import stderr = %q, want empty", stderr)
	}
	for _, want := range []string{
		"imported custom-notes (1 tool) -> " + overrideLock,
		"note: identity placeholders: server_version=imported, protocol_versions=[unknown]; re-lock live before enforcing",
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("override import stdout = %q, want it to contain %q", stdout, want)
		}
	}
	l, err = lockfile.Load(overrideLock)
	if err != nil {
		t.Fatalf("load override lock: %v", err)
	}
	if err := l.VerifyIntegrity(); err != nil {
		t.Fatalf("override lock integrity: %v", err)
	}
	if ids := l.ServerIDs(); !slices.Equal(ids, []string{"custom-notes"}) {
		t.Errorf("override server ids = %v, want [custom-notes]", ids)
	}
	if srv := l.Servers["custom-notes"]; srv.Identity.ServerName != "custom-notes" {
		t.Errorf("override identity.server_name = %q, want custom-notes", srv.Identity.ServerName)
	}
}

func TestImportApproval(t *testing.T) {
	notes := notesCommand(t)
	dir := t.TempDir()
	snapPath := filepath.Join(dir, "snapshot.json")
	writeEchoSnapshot(t, snapPath, snapshotConnection(notes), "imported-notes", "Return the provided text unchanged.")
	lockPath := filepath.Join(dir, "mcp.lock")
	args := []string{"import", "--format", "yash-snapshot", "--input", snapPath, "--lock", lockPath, "--json"}

	// Non-interactive without --yes fails without writing.
	code, stdout, stderr := runCLI(args, "y\n")
	if code != 1 {
		t.Fatalf("import without approval exit = %d, want 1; stdout=%q stderr=%q", code, stdout, stderr)
	}
	if _, err := os.Stat(lockPath); !os.IsNotExist(err) {
		t.Fatalf("lock file exists after refused import (stat err = %v)", err)
	}
	obj := decodeJSONObject(t, stdout)
	if fieldBool(t, obj, "ok") {
		t.Error("import without approval ok = true, want false")
	}
	if errText := fieldString(t, obj, "error"); !strings.Contains(errText, "approval required") {
		t.Errorf("import without approval error = %q, want approval required", errText)
	}

	// Interactive terminal: decline, then accept.
	withTerminal(t, true)
	code, stdout, stderr = runCLI(args, "n\n")
	if code != 1 {
		t.Fatalf("declined import exit = %d, want 1; stdout=%q stderr=%q", code, stdout, stderr)
	}
	if _, err := os.Stat(lockPath); !os.IsNotExist(err) {
		t.Fatalf("lock file exists after declined import (stat err = %v)", err)
	}
	if !strings.Contains(stderr, "Approve this manifest? [y/N] ") || !strings.Contains(stderr, "import server imported-notes from yash-snapshot") {
		t.Errorf("declined import stderr = %q, want summary and prompt", stderr)
	}
	obj = decodeJSONObject(t, stdout)
	if fieldBool(t, obj, "ok") {
		t.Error("declined import ok = true, want false")
	}
	if got := fieldString(t, obj, "error"); !strings.Contains(got, "approval declined") {
		t.Errorf("declined import error = %q, want approval declined", got)
	}

	code, stdout, stderr = runCLI(args, "y\n")
	if code != 0 {
		t.Fatalf("confirmed import exit = %d, want 0; stdout=%q stderr=%q", code, stdout, stderr)
	}
	if !strings.Contains(stderr, "Approve this manifest? [y/N] ") {
		t.Errorf("confirmed import stderr = %q, want prompt", stderr)
	}
	obj = decodeJSONObject(t, stdout)
	if !fieldBool(t, obj, "ok") || !fieldBool(t, obj, "imported") {
		t.Errorf("confirmed import result = %v, want ok and imported true", obj)
	}
	if got := fieldString(t, obj, "server"); got != "imported-notes" {
		t.Errorf("confirmed import server = %q, want imported-notes", got)
	}
	l, err := lockfile.Load(lockPath)
	if err != nil {
		t.Fatalf("load confirmed lock: %v", err)
	}
	if err := l.VerifyIntegrity(); err != nil {
		t.Fatalf("confirmed lock integrity: %v", err)
	}
	srv := l.Servers["imported-notes"]
	if srv.Approved.By != "local-operator" || srv.Approved.Method != "import:mcplock-yash-v1" {
		t.Errorf("confirmed import approved = %+v, want local-operator via import:mcplock-yash-v1", srv.Approved)
	}
}

func TestImportRejectsBadInput(t *testing.T) {
	dir := t.TempDir()
	lockPath := filepath.Join(dir, "mcp.lock")

	// Missing input file.
	code, stdout, stderr := runCLI([]string{"import", "--format", "yash-snapshot", "--input", filepath.Join(dir, "absent.json"), "--yes", "--lock", lockPath, "--json"}, "")
	if code != 1 {
		t.Fatalf("missing input exit = %d, want 1; stdout=%q stderr=%q", code, stdout, stderr)
	}
	obj := decodeJSONObject(t, stdout)
	if fieldBool(t, obj, "ok") || fieldString(t, obj, "error") == "" || stderr == "" {
		t.Errorf("missing input result = %v stderr=%q, want ok false and error", obj, stderr)
	}
	if _, err := os.Stat(lockPath); !os.IsNotExist(err) {
		t.Error("lock file created for missing input")
	}

	// Invalid snapshot: unsupported transport and corrupt JSON.
	badPath := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(badPath, []byte(`{"schema_version":1,"hash_model_version":1,"server_id":"x","transport":"http_streamable","connection":"whatever","tools":{}}`), 0o644); err != nil {
		t.Fatalf("write bad snapshot: %v", err)
	}
	badArgs := []string{"import", "--format", "yash-snapshot", "--input", badPath, "--yes", "--lock", lockPath, "--json"}
	code, stdout, stderr = runCLI(badArgs, "")
	if code != 1 {
		t.Fatalf("bad snapshot exit = %d, want 1; stdout=%q stderr=%q", code, stdout, stderr)
	}
	obj = decodeJSONObject(t, stdout)
	if fieldBool(t, obj, "ok") {
		t.Error("bad snapshot ok = true, want false")
	}
	if errText := fieldString(t, obj, "error"); !strings.Contains(errText, "not supported") {
		t.Errorf("bad snapshot error = %q, want not supported", errText)
	}
	if _, err := os.Stat(lockPath); !os.IsNotExist(err) {
		t.Error("lock file created for bad snapshot")
	}

	if err := os.WriteFile(badPath, []byte("{oops"), 0o644); err != nil {
		t.Fatalf("write corrupt snapshot: %v", err)
	}
	code, stdout, stderr = runCLI(badArgs, "")
	if code != 1 {
		t.Fatalf("corrupt snapshot exit = %d, want 1; stdout=%q stderr=%q", code, stdout, stderr)
	}
	obj = decodeJSONObject(t, stdout)
	if fieldBool(t, obj, "ok") || fieldString(t, obj, "error") == "" {
		t.Errorf("corrupt snapshot result = %v, want ok false and error", obj)
	}

	// Import refuses to modify an existing lock whose integrity check fails.
	notes := notesCommand(t)
	snapPath := filepath.Join(dir, "snapshot.json")
	writeEchoSnapshot(t, snapPath, snapshotConnection(notes), "imported-notes", "Return the provided text unchanged.")
	goodLock := filepath.Join(dir, "good.lock")
	runLockOK(t, goodLock, []string{"--id", "notes"}, notes)
	original, err := os.ReadFile(goodLock)
	if err != nil {
		t.Fatalf("read good lock: %v", err)
	}
	tampered := tamperDigest(t, original)
	if err := os.WriteFile(goodLock, tampered, 0o644); err != nil {
		t.Fatalf("write tampered lock: %v", err)
	}
	args := []string{"import", "--format", "yash-snapshot", "--input", snapPath, "--yes", "--lock", goodLock, "--json"}
	code, stdout, stderr = runCLI(args, "")
	if code != 1 {
		t.Fatalf("import into tampered lock exit = %d, want 1; stdout=%q stderr=%q", code, stdout, stderr)
	}
	obj = decodeJSONObject(t, stdout)
	if fieldBool(t, obj, "ok") {
		t.Error("import into tampered lock ok = true, want false")
	}
	if errText := fieldString(t, obj, "error"); !strings.Contains(errText, "integrity") {
		t.Errorf("import into tampered lock error = %q, want integrity", errText)
	}
	if !strings.Contains(stderr, "integrity") {
		t.Errorf("import into tampered lock stderr = %q, want integrity", stderr)
	}
	after, err := os.ReadFile(goodLock)
	if err != nil {
		t.Fatalf("read tampered lock: %v", err)
	}
	if !bytes.Equal(tampered, after) {
		t.Fatal("import into tampered lock rewrote the file")
	}
}
