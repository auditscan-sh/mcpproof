package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/auditscan-sh/mcpproof/internal/lockfile"
	"github.com/auditscan-sh/mcpproof/internal/version"
)

const testTimeoutFlag = "30s"

func notesCommand(t *testing.T) []string {
	t.Helper()
	python := findProgram(t, "python", "python3")
	return []string{python, filepath.Join("..", "..", "fixtures", "servers", "notes", "server.py")}
}

func clockCommand(t *testing.T) []string {
	t.Helper()
	node := findProgram(t, "node")
	return []string{node, filepath.Join("..", "..", "fixtures", "servers", "time", "server.mjs")}
}

func withFixedNow(t *testing.T, at time.Time) {
	t.Helper()
	original := now
	now = func() time.Time { return at }
	t.Cleanup(func() { now = original })
}

func withTerminal(t *testing.T, terminal bool) {
	t.Helper()
	original := isTerminal
	isTerminal = func(io.Reader) bool { return terminal }
	t.Cleanup(func() { isTerminal = original })
}

func decodeJSONObject(t *testing.T, s string) map[string]any {
	t.Helper()
	if !strings.HasSuffix(s, "\n") {
		t.Fatalf("JSON output is not newline terminated: %q", s)
	}
	if n := strings.Count(s, "\n"); n != 1 {
		t.Fatalf("JSON output has %d lines, want one: %q", n, s)
	}
	var obj map[string]any
	if err := json.Unmarshal([]byte(s), &obj); err != nil {
		t.Fatalf("stdout is not a JSON object: %v (%q)", err, s)
	}
	return obj
}

func fieldString(t *testing.T, obj map[string]any, key string) string {
	t.Helper()
	v, ok := obj[key]
	if !ok {
		t.Fatalf("JSON missing %q: %v", key, obj)
	}
	s, ok := v.(string)
	if !ok {
		t.Fatalf("JSON %q = %#v, want string", key, v)
	}
	return s
}

func fieldBool(t *testing.T, obj map[string]any, key string) bool {
	t.Helper()
	v, ok := obj[key]
	if !ok {
		t.Fatalf("JSON missing %q: %v", key, obj)
	}
	b, ok := v.(bool)
	if !ok {
		t.Fatalf("JSON %q = %#v, want boolean", key, v)
	}
	return b
}

func fieldInt(t *testing.T, obj map[string]any, key string) int {
	t.Helper()
	v, ok := obj[key]
	if !ok {
		t.Fatalf("JSON missing %q: %v", key, obj)
	}
	f, ok := v.(float64)
	if !ok || f != float64(int(f)) {
		t.Fatalf("JSON %q = %#v, want integer", key, v)
	}
	return int(f)
}

func fieldArray(t *testing.T, obj map[string]any, key string) []any {
	t.Helper()
	v, ok := obj[key]
	if !ok {
		t.Fatalf("JSON missing %q: %v", key, obj)
	}
	arr, ok := v.([]any)
	if !ok {
		t.Fatalf("JSON %q = %#v, want array", key, v)
	}
	return arr
}

func driftKinds(t *testing.T, drifts []any) map[string]map[string]any {
	t.Helper()
	out := make(map[string]map[string]any, len(drifts))
	for i, raw := range drifts {
		d, ok := raw.(map[string]any)
		if !ok {
			t.Fatalf("drift %d = %#v, want object", i, raw)
		}
		kind := fieldString(t, d, "kind")
		severity := fieldString(t, d, "severity")
		if severity == "" {
			t.Errorf("drift %d (%s) has empty severity", i, kind)
		}
		if fieldString(t, d, "summary") == "" {
			t.Errorf("drift %d (%s) has empty summary", i, kind)
		}
		out[kind] = d
	}
	return out
}

func runLockOK(t *testing.T, lockPath string, extra []string, command []string) map[string]any {
	t.Helper()
	args := []string{"lock", "--yes", "--lock", lockPath, "--timeout", testTimeoutFlag, "--json"}
	args = append(args, extra...)
	args = append(args, "--")
	args = append(args, command...)
	code, stdout, stderr := runCLI(args, "")
	if code != 0 {
		t.Fatalf("lock exit = %d, want 0; stdout=%q stderr=%q", code, stdout, stderr)
	}
	if stderr != "" {
		t.Errorf("lock stderr = %q, want empty", stderr)
	}
	return decodeJSONObject(t, stdout)
}

// tamperDigest flips one hex digit of the first description_hash so the lock
// stays structurally valid but no longer matches its checksum.
func tamperDigest(t *testing.T, data []byte) []byte {
	t.Helper()
	marker := []byte(`"description_hash": "sha256:`)
	idx := bytes.Index(data, marker)
	if idx < 0 {
		t.Fatal("lock has no description_hash digest")
	}
	pos := idx + len(marker)
	if pos >= len(data) {
		t.Fatal("lock ends inside a digest")
	}
	out := bytes.Clone(data)
	if out[pos] == '0' {
		out[pos] = '1'
	} else {
		out[pos] = '0'
	}
	return out
}

func writeLockWithoutIntegrity(t *testing.T, src, dst string) {
	t.Helper()
	l, err := lockfile.Load(src)
	if err != nil {
		t.Fatalf("load %s: %v", src, err)
	}
	if err := l.VerifyIntegrity(); err != nil {
		t.Fatalf("verify %s: %v", src, err)
	}
	l.Integrity = nil
	data, err := json.MarshalIndent(l, "", "  ")
	if err != nil {
		t.Fatalf("marshal lock: %v", err)
	}
	data = append(data, '\n')
	if err := os.WriteFile(dst, data, 0o644); err != nil {
		t.Fatalf("write %s: %v", dst, err)
	}
}

func TestLockCreatesAndIsIdempotent(t *testing.T) {
	notes := notesCommand(t)
	withFixedNow(t, time.Date(2026, 1, 2, 3, 4, 5, 987654321, time.UTC))
	dir := t.TempDir()
	lockPath := filepath.Join(dir, "nested", "mcp.lock")

	args := []string{"lock", "--yes", "--id", "notes", "--lock", lockPath, "--timeout", testTimeoutFlag, "--json", "--"}
	args = append(args, notes...)
	code, stdout, stderr := runCLI(args, "")
	if code != 0 {
		t.Fatalf("lock exit = %d, want 0; stdout=%q stderr=%q", code, stdout, stderr)
	}
	if stderr != "" {
		t.Errorf("stderr = %q, want empty", stderr)
	}
	obj := decodeJSONObject(t, stdout)
	if !fieldBool(t, obj, "ok") {
		t.Errorf("ok = false, want true")
	}
	if got := fieldString(t, obj, "lock"); got != lockPath {
		t.Errorf("lock = %q, want %q", got, lockPath)
	}
	if got := fieldString(t, obj, "server"); got != "notes" {
		t.Errorf("server = %q, want notes", got)
	}
	if got := fieldString(t, obj, "action"); got != "created" {
		t.Errorf("action = %q, want created", got)
	}
	if got := fieldInt(t, obj, "tools"); got != 4 {
		t.Errorf("tools = %d, want 4", got)
	}
	if drifts := fieldArray(t, obj, "drifts"); len(drifts) != 0 {
		t.Errorf("drifts = %v, want empty", drifts)
	}

	l, err := lockfile.Load(lockPath)
	if err != nil {
		t.Fatalf("load lock: %v", err)
	}
	if err := l.VerifyIntegrity(); err != nil {
		t.Fatalf("lock integrity: %v", err)
	}
	if want := "mcpproof/" + version.Version; l.GeneratedBy != want {
		t.Errorf("generated_by = %q, want %q", l.GeneratedBy, want)
	}
	if want := "2026-01-02T03:04:05Z"; l.GeneratedAt != want {
		t.Errorf("generated_at = %q, want %q", l.GeneratedAt, want)
	}
	if ids := l.ServerIDs(); !slices.Equal(ids, []string{"notes"}) {
		t.Fatalf("server ids = %v, want [notes]", ids)
	}
	srv, ok := l.Servers["notes"]
	if !ok {
		t.Fatal("lock has no notes entry")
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
	if srv.Identity.ServerName != "fixture-notes" || srv.Identity.ServerVersion != "0.1.0" {
		t.Errorf("identity = %+v, want fixture-notes 0.1.0", srv.Identity)
	}
	if !slices.Equal(srv.Identity.ProtocolVersions, []string{"2025-06-18"}) {
		t.Errorf("protocol_versions = %v, want [2025-06-18]", srv.Identity.ProtocolVersions)
	}
	var toolNames []string
	for _, tool := range srv.Tools {
		toolNames = append(toolNames, tool.Name)
	}
	if !slices.Equal(toolNames, []string{"echo", "notes.list", "notes.read", "notes.write"}) {
		t.Errorf("tools = %v, want echo, notes.list, notes.read, notes.write", toolNames)
	}
	if srv.Approved.By != "local-operator" || srv.Approved.Method != "flag:yes" {
		t.Errorf("approved = %+v, want local-operator via flag:yes", srv.Approved)
	}
	if srv.Approved.At != "2026-01-02T03:04:05Z" {
		t.Errorf("approved.at = %q, want 2026-01-02T03:04:05Z", srv.Approved.At)
	}

	before, err := os.ReadFile(lockPath)
	if err != nil {
		t.Fatalf("read lock: %v", err)
	}

	// A second identical lock is a no-op with the same bytes.
	code, stdout, stderr = runCLI(args, "")
	if code != 0 {
		t.Fatalf("second lock exit = %d, want 0; stdout=%q stderr=%q", code, stdout, stderr)
	}
	if stderr != "" {
		t.Errorf("second lock stderr = %q, want empty", stderr)
	}
	obj = decodeJSONObject(t, stdout)
	if !fieldBool(t, obj, "ok") {
		t.Errorf("second lock ok = false, want true")
	}
	if got := fieldString(t, obj, "action"); got != "unchanged" {
		t.Errorf("second lock action = %q, want unchanged", got)
	}
	if got := fieldInt(t, obj, "tools"); got != 4 {
		t.Errorf("second lock tools = %d, want 4", got)
	}
	if drifts := fieldArray(t, obj, "drifts"); len(drifts) != 0 {
		t.Errorf("second lock drifts = %v, want empty", drifts)
	}
	after, err := os.ReadFile(lockPath)
	if err != nil {
		t.Fatalf("read lock: %v", err)
	}
	if !bytes.Equal(before, after) {
		t.Fatalf("identical lock rewrote the file:\nbefore=%q\nafter=%q", before, after)
	}

	// The same no-op is reported in human mode and needs no approval flag.
	humanArgs := []string{"lock", "--id", "notes", "--lock", lockPath, "--timeout", testTimeoutFlag, "--"}
	humanArgs = append(humanArgs, notes...)
	code, stdout, stderr = runCLI(humanArgs, "")
	if code != 0 {
		t.Fatalf("human unchanged lock exit = %d, want 0; stdout=%q stderr=%q", code, stdout, stderr)
	}
	if stderr != "" {
		t.Errorf("human unchanged lock stderr = %q, want empty", stderr)
	}
	if want := fmt.Sprintf("unchanged notes (4 tools) -> %s\n", lockPath); stdout != want {
		t.Errorf("stdout = %q, want %q", stdout, want)
	}
	after, err = os.ReadFile(lockPath)
	if err != nil {
		t.Fatalf("read lock: %v", err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("unchanged human lock rewrote the file")
	}
}

func TestLockHumanOutput(t *testing.T) {
	notes := notesCommand(t)
	dir := t.TempDir()
	lockPath := filepath.Join(dir, "mcp.lock")
	args := []string{"lock", "--yes", "--id", "notes", "--lock", lockPath, "--timeout", testTimeoutFlag, "--"}
	args = append(args, notes...)
	code, stdout, stderr := runCLI(args, "")
	if code != 0 {
		t.Fatalf("lock exit = %d, want 0; stdout=%q stderr=%q", code, stdout, stderr)
	}
	if stderr != "" {
		t.Errorf("stderr = %q, want empty", stderr)
	}
	if want := fmt.Sprintf("locked notes (4 tools) -> %s\n", lockPath); stdout != want {
		t.Errorf("stdout = %q, want %q", stdout, want)
	}
}

func TestLockRequiresApproval(t *testing.T) {
	notes := notesCommand(t)
	dir := t.TempDir()
	lockPath := filepath.Join(dir, "mcp.lock")
	args := []string{"lock", "--id", "notes", "--lock", lockPath, "--timeout", testTimeoutFlag, "--json", "--"}
	args = append(args, notes...)

	// Stdin is not a terminal, so a typed answer cannot substitute for --yes.
	code, stdout, stderr := runCLI(args, "y\n")
	if code != 1 {
		t.Fatalf("lock exit = %d, want 1; stdout=%q stderr=%q", code, stdout, stderr)
	}
	if _, err := os.Stat(lockPath); !os.IsNotExist(err) {
		t.Fatalf("lock file exists after refused approval (stat err = %v)", err)
	}
	obj := decodeJSONObject(t, stdout)
	if fieldBool(t, obj, "ok") {
		t.Errorf("ok = true, want false")
	}
	errText := fieldString(t, obj, "error")
	for _, want := range []string{"approval required", "--yes"} {
		if !strings.Contains(errText, want) {
			t.Errorf("JSON error = %q, want it to contain %q", errText, want)
		}
	}
	if !strings.Contains(stderr, "mcpproof: lock:") || !strings.Contains(stderr, "approval required") {
		t.Errorf("stderr = %q, want a lock approval error", stderr)
	}
	if got := fieldString(t, obj, "server"); got != "notes" {
		t.Errorf("JSON server = %q, want notes", got)
	}
}

func TestLockInteractiveApproval(t *testing.T) {
	notes := notesCommand(t)
	withTerminal(t, true)
	dir := t.TempDir()
	lockPath := filepath.Join(dir, "mcp.lock")
	args := []string{"lock", "--id", "notes", "--lock", lockPath, "--timeout", testTimeoutFlag, "--json", "--"}
	args = append(args, notes...)

	code, stdout, stderr := runCLI(args, "n\n")
	if code != 1 {
		t.Fatalf("declined lock exit = %d, want 1; stdout=%q stderr=%q", code, stdout, stderr)
	}
	if _, err := os.Stat(lockPath); !os.IsNotExist(err) {
		t.Fatalf("lock file exists after declined approval (stat err = %v)", err)
	}
	if !strings.Contains(stderr, "Approve this manifest? [y/N] ") || !strings.Contains(stderr, "server notes") {
		t.Errorf("stderr = %q, want the manifest summary and prompt", stderr)
	}
	obj := decodeJSONObject(t, stdout)
	if fieldBool(t, obj, "ok") {
		t.Errorf("declined ok = true, want false")
	}
	if got := fieldString(t, obj, "error"); !strings.Contains(got, "approval declined") {
		t.Errorf("declined error = %q, want approval declined", got)
	}

	code, stdout, stderr = runCLI(args, "YES\n")
	if code != 0 {
		t.Fatalf("confirmed lock exit = %d, want 0; stdout=%q stderr=%q", code, stdout, stderr)
	}
	if !strings.Contains(stderr, "Approve this manifest? [y/N] ") {
		t.Errorf("stderr = %q, want the approval prompt", stderr)
	}
	obj = decodeJSONObject(t, stdout)
	if got := fieldString(t, obj, "action"); got != "created" {
		t.Errorf("action = %q, want created", got)
	}
	l, err := lockfile.Load(lockPath)
	if err != nil {
		t.Fatalf("load lock: %v", err)
	}
	if err := l.VerifyIntegrity(); err != nil {
		t.Fatalf("lock integrity: %v", err)
	}
	srv := l.Servers["notes"]
	if srv.Approved.By != "local-operator" || srv.Approved.Method != "tty-confirm" {
		t.Errorf("approved = %+v, want local-operator via tty-confirm", srv.Approved)
	}
	if _, err := time.Parse(time.RFC3339, srv.Approved.At); err != nil {
		t.Errorf("approved.at = %q, not RFC 3339: %v", srv.Approved.At, err)
	}
}

func TestLockDriftAndUpdate(t *testing.T) {
	notes := notesCommand(t)
	clock := clockCommand(t)
	dir := t.TempDir()
	lockPath := filepath.Join(dir, "mcp.lock")

	created := runLockOK(t, lockPath, []string{"--id", "notes"}, notes)
	if got := created["action"]; got != "created" {
		t.Fatalf("initial action = %v, want created", got)
	}
	before, err := os.ReadFile(lockPath)
	if err != nil {
		t.Fatalf("read lock: %v", err)
	}

	// A different manifest under the same id is drift and refuses without --update.
	driftArgs := []string{"lock", "--yes", "--id", "notes", "--lock", lockPath, "--timeout", testTimeoutFlag, "--json", "--"}
	driftArgs = append(driftArgs, clock...)
	code, stdout, stderr := runCLI(driftArgs, "")
	if code != 1 {
		t.Fatalf("drift lock exit = %d, want 1; stdout=%q stderr=%q", code, stdout, stderr)
	}
	obj := decodeJSONObject(t, stdout)
	if fieldBool(t, obj, "ok") {
		t.Errorf("drift lock ok = true, want false")
	}
	errText := fieldString(t, obj, "error")
	for _, want := range []string{"manifest drifted", "--update"} {
		if !strings.Contains(errText, want) {
			t.Errorf("drift error = %q, want it to contain %q", errText, want)
		}
	}
	rawDrifts := fieldArray(t, obj, "drifts")
	if len(rawDrifts) == 0 {
		t.Fatal("drift lock result has no drifts")
	}
	kinds := driftKinds(t, rawDrifts)
	if d := kinds["server_identity_changed"]; d == nil || d["severity"] != "critical" {
		t.Errorf("server_identity_changed drift = %v, want critical", d)
	}
	if d := kinds["tool_added"]; d == nil || d["severity"] != "high" {
		t.Errorf("tool_added drift = %v, want high", d)
	}
	if d := kinds["tool_removed"]; d == nil || d["severity"] != "medium" {
		t.Errorf("tool_removed drift = %v, want medium", d)
	}
	if !strings.Contains(stderr, "manifest drifted; rerun with --update to review and re-approve") {
		t.Errorf("stderr = %q, want the drift refusal message", stderr)
	}
	after, err := os.ReadFile(lockPath)
	if err != nil {
		t.Fatalf("read lock: %v", err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("drift lock without --update modified the lock")
	}

	// Human mode reports one line per drift and also refuses.
	humanDrift := []string{"lock", "--id", "notes", "--lock", lockPath, "--timeout", testTimeoutFlag, "--"}
	humanDrift = append(humanDrift, clock...)
	code, stdout, stderr = runCLI(humanDrift, "")
	if code != 1 {
		t.Fatalf("human drift lock exit = %d, want 1; stdout=%q stderr=%q", code, stdout, stderr)
	}
	if stdout != "" {
		t.Errorf("human drift stdout = %q, want empty", stdout)
	}
	for _, want := range []string{"critical", "server name changed", "high", "new tool", "(tool ", "manifest drifted"} {
		if !strings.Contains(stderr, want) {
			t.Errorf("human drift stderr = %q, want it to contain %q", stderr, want)
		}
	}
	after, err = os.ReadFile(lockPath)
	if err != nil {
		t.Fatalf("read lock: %v", err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("human drift lock without --update modified the lock")
	}

	// --update --yes replaces the entry with the reviewed manifest.
	updateArgs := []string{"lock", "--yes", "--update", "--id", "notes", "--lock", lockPath, "--timeout", testTimeoutFlag, "--json", "--"}
	updateArgs = append(updateArgs, clock...)
	code, stdout, stderr = runCLI(updateArgs, "")
	if code != 0 {
		t.Fatalf("update lock exit = %d, want 0; stdout=%q stderr=%q", code, stdout, stderr)
	}
	if stderr != "" {
		t.Errorf("update lock stderr = %q, want empty", stderr)
	}
	obj = decodeJSONObject(t, stdout)
	if !fieldBool(t, obj, "ok") {
		t.Errorf("update ok = false, want true")
	}
	if got := fieldString(t, obj, "action"); got != "updated" {
		t.Errorf("update action = %q, want updated", got)
	}
	if got := fieldInt(t, obj, "tools"); got != 2 {
		t.Errorf("update tools = %d, want 2", got)
	}
	if updateDrifts := fieldArray(t, obj, "drifts"); len(updateDrifts) == 0 {
		t.Error("update result has no drifts")
	}

	l, err := lockfile.Load(lockPath)
	if err != nil {
		t.Fatalf("load updated lock: %v", err)
	}
	if err := l.VerifyIntegrity(); err != nil {
		t.Fatalf("updated lock integrity: %v", err)
	}
	if ids := l.ServerIDs(); !slices.Equal(ids, []string{"notes"}) {
		t.Errorf("server ids = %v, want [notes]", ids)
	}
	srv := l.Servers["notes"]
	if srv.Identity.ServerName != "fixture-clock" || srv.Identity.ServerVersion != "0.1.0" {
		t.Errorf("identity = %+v, want fixture-clock 0.1.0", srv.Identity)
	}
	if !slices.Equal(srv.Identity.ProtocolVersions, []string{"2025-06-18"}) {
		t.Errorf("protocol_versions = %v, want [2025-06-18]", srv.Identity.ProtocolVersions)
	}
	if srv.Command != clock[0] || !slices.Equal(srv.Args, clock[1:]) {
		t.Errorf("command = %q %q, want %q %q", srv.Command, srv.Args, clock[0], clock[1:])
	}
	var names []string
	for _, tool := range srv.Tools {
		names = append(names, tool.Name)
	}
	if !slices.Equal(names, []string{"sum", "time.now"}) {
		t.Errorf("updated tools = %v, want [sum time.now]", names)
	}
	if srv.Approved.By != "local-operator" || srv.Approved.Method != "flag:yes" {
		t.Errorf("updated approved = %+v, want local-operator via flag:yes", srv.Approved)
	}

	// --update with no drift stays unchanged and needs no approval.
	updatedBytes, err := os.ReadFile(lockPath)
	if err != nil {
		t.Fatalf("read lock: %v", err)
	}
	reArgs := []string{"lock", "--update", "--id", "notes", "--lock", lockPath, "--timeout", testTimeoutFlag, "--json", "--"}
	reArgs = append(reArgs, clock...)
	code, stdout, stderr = runCLI(reArgs, "")
	if code != 0 {
		t.Fatalf("repeat update exit = %d, want 0; stdout=%q stderr=%q", code, stdout, stderr)
	}
	if stderr != "" {
		t.Errorf("repeat update stderr = %q, want empty", stderr)
	}
	obj = decodeJSONObject(t, stdout)
	if got := fieldString(t, obj, "action"); got != "unchanged" {
		t.Errorf("repeat update action = %q, want unchanged", got)
	}
	if got := fieldString(t, obj, "server"); got != "notes" {
		t.Errorf("repeat update server = %q, want notes", got)
	}
	after, err = os.ReadFile(lockPath)
	if err != nil {
		t.Fatalf("read lock: %v", err)
	}
	if !bytes.Equal(updatedBytes, after) {
		t.Fatal("unchanged --update rewrote the lock")
	}

	// Human update prints drift lines followed by the updated summary.
	backArgs := []string{"lock", "--yes", "--update", "--id", "notes", "--lock", lockPath, "--timeout", testTimeoutFlag, "--"}
	backArgs = append(backArgs, notes...)
	code, stdout, stderr = runCLI(backArgs, "")
	if code != 0 {
		t.Fatalf("human update exit = %d, want 0; stdout=%q stderr=%q", code, stdout, stderr)
	}
	if stderr != "" {
		t.Errorf("human update stderr = %q, want empty", stderr)
	}
	for _, want := range []string{"critical", "(tool ", fmt.Sprintf("updated notes (4 tools) -> %s\n", lockPath)} {
		if !strings.Contains(stdout, want) {
			t.Errorf("human update stdout = %q, want it to contain %q", stdout, want)
		}
	}
	l, err = lockfile.Load(lockPath)
	if err != nil {
		t.Fatalf("load human-updated lock: %v", err)
	}
	if err := l.VerifyIntegrity(); err != nil {
		t.Fatalf("human-updated lock integrity: %v", err)
	}
	if srv := l.Servers["notes"]; srv.Identity.ServerName != "fixture-notes" || len(srv.Tools) != 4 {
		t.Errorf("human-updated entry = %s with %d tools, want fixture-notes with 4", srv.Identity.ServerName, len(srv.Tools))
	}
}

func TestLockRefusesUnusableExistingLock(t *testing.T) {
	notes := notesCommand(t)
	clock := clockCommand(t)
	dir := t.TempDir()
	lockPath := filepath.Join(dir, "mcp.lock")
	runLockOK(t, lockPath, []string{"--id", "notes"}, notes)

	original, err := os.ReadFile(lockPath)
	if err != nil {
		t.Fatalf("read lock: %v", err)
	}
	tampered := tamperDigest(t, original)
	if err := os.WriteFile(lockPath, tampered, 0o644); err != nil {
		t.Fatalf("write tampered lock: %v", err)
	}

	args := []string{"lock", "--yes", "--update", "--id", "notes", "--lock", lockPath, "--timeout", testTimeoutFlag, "--json", "--"}
	args = append(args, clock...)
	code, stdout, stderr := runCLI(args, "")
	if code != 1 {
		t.Fatalf("tampered lock exit = %d, want 1; stdout=%q stderr=%q", code, stdout, stderr)
	}
	obj := decodeJSONObject(t, stdout)
	if fieldBool(t, obj, "ok") {
		t.Error("tampered lock ok = true, want false")
	}
	if errText := fieldString(t, obj, "error"); !strings.Contains(errText, "integrity") {
		t.Errorf("tampered error = %q, want it to mention integrity", errText)
	}
	if !strings.Contains(stderr, "integrity") {
		t.Errorf("tampered stderr = %q, want it to mention integrity", stderr)
	}
	after, err := os.ReadFile(lockPath)
	if err != nil {
		t.Fatalf("read lock: %v", err)
	}
	if !bytes.Equal(tampered, after) {
		t.Fatal("tampered lock was rewritten")
	}

	// A lock without its integrity member is refused too.
	goodPath := filepath.Join(dir, "good.lock")
	if err := os.WriteFile(goodPath, original, 0o644); err != nil {
		t.Fatalf("write good lock: %v", err)
	}
	unsignedPath := filepath.Join(dir, "unsigned.lock")
	writeLockWithoutIntegrity(t, goodPath, unsignedPath)
	unsigned, err := os.ReadFile(unsignedPath)
	if err != nil {
		t.Fatalf("read unsigned lock: %v", err)
	}
	unsignedArgs := []string{"lock", "--yes", "--update", "--id", "notes", "--lock", unsignedPath, "--timeout", testTimeoutFlag, "--json", "--"}
	unsignedArgs = append(unsignedArgs, clock...)
	code, stdout, stderr = runCLI(unsignedArgs, "")
	if code != 1 {
		t.Fatalf("unsigned lock exit = %d, want 1; stdout=%q stderr=%q", code, stdout, stderr)
	}
	obj = decodeJSONObject(t, stdout)
	if fieldBool(t, obj, "ok") {
		t.Error("unsigned lock ok = true, want false")
	}
	if errText := fieldString(t, obj, "error"); !strings.Contains(errText, "integrity") {
		t.Errorf("unsigned error = %q, want it to mention integrity", errText)
	}
	after, err = os.ReadFile(unsignedPath)
	if err != nil {
		t.Fatalf("read unsigned lock: %v", err)
	}
	if !bytes.Equal(unsigned, after) {
		t.Fatal("unsigned lock was rewritten")
	}

	// Corrupt JSON is refused without being overwritten.
	corrupt := []byte("{not json\n")
	if err := os.WriteFile(lockPath, corrupt, 0o644); err != nil {
		t.Fatalf("write corrupt lock: %v", err)
	}
	code, stdout, stderr = runCLI(args, "")
	if code != 1 {
		t.Fatalf("corrupt lock exit = %d, want 1; stdout=%q stderr=%q", code, stdout, stderr)
	}
	obj = decodeJSONObject(t, stdout)
	if fieldBool(t, obj, "ok") {
		t.Error("corrupt lock ok = true, want false")
	}
	if fieldString(t, obj, "error") == "" {
		t.Error("corrupt lock error is empty")
	}
	after, err = os.ReadFile(lockPath)
	if err != nil {
		t.Fatalf("read corrupt lock: %v", err)
	}
	if !bytes.Equal(corrupt, after) {
		t.Fatal("corrupt lock was overwritten")
	}
}

func runStoredNotesLock(t *testing.T) string {
	t.Helper()
	notes := notesCommand(t)
	dir := t.TempDir()
	lockPath := filepath.Join(dir, "mcp.lock")
	runLockOK(t, lockPath, []string{"--id", "notes"}, notes)
	return lockPath
}

func TestVerifyIntegrityChecks(t *testing.T) {
	lockPath := runStoredNotesLock(t)
	dir := filepath.Dir(lockPath)
	good, err := os.ReadFile(lockPath)
	if err != nil {
		t.Fatalf("read lock: %v", err)
	}

	// Valid lock, integrity only.
	code, stdout, stderr := runCLI([]string{"verify", "--lock", lockPath, "--no-live", "--json"}, "")
	if code != 0 {
		t.Fatalf("verify --no-live exit = %d, want 0; stdout=%q stderr=%q", code, stdout, stderr)
	}
	if stderr != "" {
		t.Errorf("verify --no-live stderr = %q, want empty", stderr)
	}
	obj := decodeJSONObject(t, stdout)
	if !fieldBool(t, obj, "ok") {
		t.Error("verify --no-live ok = false, want true")
	}
	if fieldBool(t, obj, "live") {
		t.Error("verify --no-live live = true, want false")
	}
	if got := fieldString(t, obj, "integrity"); got != "ok" {
		t.Errorf("integrity = %q, want ok", got)
	}
	if got := fieldString(t, obj, "server"); got != "notes" {
		t.Errorf("server = %q, want notes", got)
	}
	if got := fieldString(t, obj, "lock"); got != lockPath {
		t.Errorf("lock = %q, want %q", got, lockPath)
	}
	if _, hasDrifts := obj["drifts"]; hasDrifts {
		t.Errorf("--no-live result has drifts: %v", obj)
	}

	// Human integrity-only output.
	code, stdout, stderr = runCLI([]string{"verify", "--lock", lockPath, "--no-live"}, "")
	if code != 0 {
		t.Fatalf("human verify --no-live exit = %d, want 0; stderr=%q", code, stderr)
	}
	if stderr != "" {
		t.Errorf("human verify --no-live stderr = %q, want empty", stderr)
	}
	for _, want := range []string{"integrity ok", lockPath, "notes"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("human verify --no-live stdout = %q, want it to contain %q", stdout, want)
		}
	}

	// Tampered digest fails the integrity check.
	tamperedPath := filepath.Join(dir, "tampered.lock")
	if err := os.WriteFile(tamperedPath, tamperDigest(t, good), 0o644); err != nil {
		t.Fatalf("write tampered lock: %v", err)
	}
	code, stdout, stderr = runCLI([]string{"verify", "--lock", tamperedPath, "--no-live", "--json"}, "")
	if code != 1 {
		t.Fatalf("tampered verify exit = %d, want 1; stdout=%q stderr=%q", code, stdout, stderr)
	}
	obj = decodeJSONObject(t, stdout)
	if fieldBool(t, obj, "ok") {
		t.Error("tampered verify ok = true, want false")
	}
	if errText := fieldString(t, obj, "error"); !strings.Contains(errText, "integrity") {
		t.Errorf("tampered verify error = %q, want it to mention integrity", errText)
	}
	if !strings.Contains(stderr, "integrity") {
		t.Errorf("tampered verify stderr = %q, want it to mention integrity", stderr)
	}
	code, stdout, stderr = runCLI([]string{"verify", "--lock", tamperedPath, "--no-live"}, "")
	if code != 1 {
		t.Fatalf("human tampered verify exit = %d, want 1", code)
	}
	if stdout != "" {
		t.Errorf("human tampered verify stdout = %q, want empty", stdout)
	}
	if !strings.Contains(stderr, "integrity") {
		t.Errorf("human tampered verify stderr = %q, want it to mention integrity", stderr)
	}

	// Missing integrity member is reported as an integrity failure.
	missingPath := filepath.Join(dir, "missing-integrity.lock")
	writeLockWithoutIntegrity(t, lockPath, missingPath)
	code, stdout, stderr = runCLI([]string{"verify", "--lock", missingPath, "--no-live", "--json"}, "")
	if code != 1 {
		t.Fatalf("missing integrity verify exit = %d, want 1; stdout=%q stderr=%q", code, stdout, stderr)
	}
	obj = decodeJSONObject(t, stdout)
	if fieldBool(t, obj, "ok") {
		t.Error("missing integrity ok = true, want false")
	}
	if errText := fieldString(t, obj, "error"); !strings.Contains(errText, "integrity") {
		t.Errorf("missing integrity error = %q, want it to mention integrity", errText)
	}

	// Corrupt JSON is a load error.
	corruptPath := filepath.Join(dir, "corrupt.lock")
	if err := os.WriteFile(corruptPath, []byte("{not json"), 0o644); err != nil {
		t.Fatalf("write corrupt lock: %v", err)
	}
	code, stdout, stderr = runCLI([]string{"verify", "--lock", corruptPath, "--no-live", "--json"}, "")
	if code != 1 {
		t.Fatalf("corrupt verify exit = %d, want 1; stdout=%q stderr=%q", code, stdout, stderr)
	}
	obj = decodeJSONObject(t, stdout)
	if fieldBool(t, obj, "ok") {
		t.Error("corrupt verify ok = true, want false")
	}
	if fieldString(t, obj, "error") == "" || stderr == "" {
		t.Error("corrupt verify lacks an error message")
	}

	// A missing lock file is an operational error.
	code, stdout, stderr = runCLI([]string{"verify", "--lock", filepath.Join(dir, "absent.lock"), "--no-live", "--json"}, "")
	if code != 1 {
		t.Fatalf("absent lock verify exit = %d, want 1; stdout=%q stderr=%q", code, stdout, stderr)
	}
	obj = decodeJSONObject(t, stdout)
	if fieldBool(t, obj, "ok") || fieldString(t, obj, "error") == "" {
		t.Errorf("absent lock verify result = %v, want ok false with error", obj)
	}

	// The valid lock was never modified.
	after, err := os.ReadFile(lockPath)
	if err != nil {
		t.Fatalf("read lock: %v", err)
	}
	if !bytes.Equal(good, after) {
		t.Fatal("verify --no-live modified the lock")
	}
}

func TestVerifyLive(t *testing.T) {
	clock := clockCommand(t)
	lockPath := runStoredNotesLock(t)
	before, err := os.ReadFile(lockPath)
	if err != nil {
		t.Fatalf("read lock: %v", err)
	}

	// Live check with the stored command finds no drift.
	code, stdout, stderr := runCLI([]string{"verify", "--lock", lockPath, "--timeout", testTimeoutFlag, "--json"}, "")
	if code != 0 {
		t.Fatalf("live verify exit = %d, want 0; stdout=%q stderr=%q", code, stdout, stderr)
	}
	if stderr != "" {
		t.Errorf("live verify stderr = %q, want empty", stderr)
	}
	obj := decodeJSONObject(t, stdout)
	if !fieldBool(t, obj, "ok") {
		t.Error("live verify ok = false, want true")
	}
	if !fieldBool(t, obj, "live") {
		t.Error("live verify live = false, want true")
	}
	if got := fieldString(t, obj, "integrity"); got != "ok" {
		t.Errorf("integrity = %q, want ok", got)
	}
	if got := fieldString(t, obj, "server"); got != "notes" {
		t.Errorf("server = %q, want notes", got)
	}
	if drifts := fieldArray(t, obj, "drifts"); len(drifts) != 0 {
		t.Errorf("live verify drifts = %v, want empty", drifts)
	}

	// A different live server is drift and fails the gate.
	driftArgs := []string{"verify", "--lock", lockPath, "--timeout", testTimeoutFlag, "--json", "--"}
	driftArgs = append(driftArgs, clock...)
	code, stdout, stderr = runCLI(driftArgs, "")
	if code != 1 {
		t.Fatalf("drifted verify exit = %d, want 1; stdout=%q stderr=%q", code, stdout, stderr)
	}
	obj = decodeJSONObject(t, stdout)
	if fieldBool(t, obj, "ok") {
		t.Error("drifted verify ok = true, want false")
	}
	if !fieldBool(t, obj, "live") {
		t.Error("drifted verify live = false, want true")
	}
	if got := fieldString(t, obj, "integrity"); got != "ok" {
		t.Errorf("drifted verify integrity = %q, want ok", got)
	}
	if got := fieldString(t, obj, "server"); got != "notes" {
		t.Errorf("drifted verify server = %q, want notes", got)
	}
	drifts := fieldArray(t, obj, "drifts")
	if len(drifts) == 0 {
		t.Fatal("drifted verify has no drifts")
	}
	kinds := driftKinds(t, drifts)
	for _, want := range []string{"server_identity_changed", "tool_added", "tool_removed"} {
		if _, ok := kinds[want]; !ok {
			t.Errorf("drifted verify lacks %s: %v", want, kinds)
		}
	}
	if !strings.Contains(stderr, "drift detected") {
		t.Errorf("drifted verify stderr = %q, want drift detected", stderr)
	}

	after, err := os.ReadFile(lockPath)
	if err != nil {
		t.Fatalf("read lock: %v", err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("verify modified the lock")
	}

	// Human output for both outcomes.
	code, stdout, stderr = runCLI([]string{"verify", "--lock", lockPath, "--server", "notes", "--timeout", testTimeoutFlag}, "")
	if code != 0 {
		t.Fatalf("human live verify exit = %d, want 0; stdout=%q stderr=%q", code, stdout, stderr)
	}
	if stderr != "" {
		t.Errorf("human live verify stderr = %q, want empty", stderr)
	}
	for _, want := range []string{"no drift", "notes", lockPath} {
		if !strings.Contains(stdout, want) {
			t.Errorf("human live verify stdout = %q, want it to contain %q", stdout, want)
		}
	}

	humanDrift := []string{"verify", "--lock", lockPath, "--timeout", testTimeoutFlag, "--"}
	humanDrift = append(humanDrift, clock...)
	code, stdout, stderr = runCLI(humanDrift, "")
	if code != 1 {
		t.Fatalf("human drifted verify exit = %d, want 1; stdout=%q stderr=%q", code, stdout, stderr)
	}
	for _, want := range []string{"critical", "server name changed", "new tool", "(tool ", "drift detected"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("human drifted verify stdout = %q, want it to contain %q", stdout, want)
		}
	}
	if !strings.Contains(stderr, "drift detected") {
		t.Errorf("human drifted verify stderr = %q, want drift detected", stderr)
	}

	after, err = os.ReadFile(lockPath)
	if err != nil {
		t.Fatalf("read lock: %v", err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("human verify modified the lock")
	}
}

func TestVerifyMultipleServers(t *testing.T) {
	notes := notesCommand(t)
	clock := clockCommand(t)
	dir := t.TempDir()
	lockPath := filepath.Join(dir, "mcp.lock")
	runLockOK(t, lockPath, []string{"--id", "notes"}, notes)
	second := runLockOK(t, lockPath, []string{"--id", "clock"}, clock)
	if got := second["action"]; got != "created" {
		t.Fatalf("second server action = %v, want created", got)
	}
	if got := fieldInt(t, second, "tools"); got != 2 {
		t.Errorf("second server tools = %d, want 2", got)
	}

	l, err := lockfile.Load(lockPath)
	if err != nil {
		t.Fatalf("load lock: %v", err)
	}
	if err := l.VerifyIntegrity(); err != nil {
		t.Fatalf("lock integrity: %v", err)
	}
	if ids := l.ServerIDs(); !slices.Equal(ids, []string{"clock", "notes"}) {
		t.Fatalf("server ids = %v, want [clock notes]", ids)
	}

	// Ambiguous live verify is a usage error listing the ids.
	for _, args := range [][]string{
		{"verify", "--lock", lockPath, "--timeout", testTimeoutFlag},
		{"verify", "--lock", lockPath, "--json"},
	} {
		code, stdout, stderr := runCLI(args, "")
		if code != 2 {
			t.Fatalf("%v exit = %d, want 2; stdout=%q stderr=%q", args, code, stdout, stderr)
		}
		if stdout != "" {
			t.Errorf("%v stdout = %q, want empty", args, stdout)
		}
		for _, want := range []string{"--server", "clock", "notes", "usage: mcpproof verify"} {
			if !strings.Contains(stderr, want) {
				t.Errorf("%v stderr = %q, want it to contain %q", args, stderr, want)
			}
		}
	}

	// Selecting a server works.
	code, stdout, stderr := runCLI([]string{"verify", "--lock", lockPath, "--server", "clock", "--timeout", testTimeoutFlag, "--json"}, "")
	if code != 0 {
		t.Fatalf("verify --server clock exit = %d, want 0; stdout=%q stderr=%q", code, stdout, stderr)
	}
	if stderr != "" {
		t.Errorf("verify --server clock stderr = %q, want empty", stderr)
	}
	obj := decodeJSONObject(t, stdout)
	if !fieldBool(t, obj, "ok") || !fieldBool(t, obj, "live") {
		t.Errorf("verify --server clock = %v, want ok and live true", obj)
	}
	if got := fieldString(t, obj, "server"); got != "clock" {
		t.Errorf("verify --server clock server = %q, want clock", got)
	}
	if drifts := fieldArray(t, obj, "drifts"); len(drifts) != 0 {
		t.Errorf("verify --server clock drifts = %v, want empty", drifts)
	}

	// An unknown server id is an operational error.
	code, stdout, stderr = runCLI([]string{"verify", "--lock", lockPath, "--server", "missing", "--json"}, "")
	if code != 1 {
		t.Fatalf("verify missing server exit = %d, want 1; stdout=%q stderr=%q", code, stdout, stderr)
	}
	obj = decodeJSONObject(t, stdout)
	if fieldBool(t, obj, "ok") {
		t.Error("verify missing server ok = true, want false")
	}
	if errText := fieldString(t, obj, "error"); !strings.Contains(errText, "not found") || !strings.Contains(errText, "missing") {
		t.Errorf("verify missing server error = %q, want not found for missing", errText)
	}
	if !strings.Contains(stderr, "not found") {
		t.Errorf("verify missing server stderr = %q, want not found", stderr)
	}

	// Integrity-only checks need no server when several exist.
	code, stdout, stderr = runCLI([]string{"verify", "--lock", lockPath, "--no-live", "--json"}, "")
	if code != 0 {
		t.Fatalf("verify --no-live multiple exit = %d, want 0; stdout=%q stderr=%q", code, stdout, stderr)
	}
	if stderr != "" {
		t.Errorf("verify --no-live multiple stderr = %q, want empty", stderr)
	}
	obj = decodeJSONObject(t, stdout)
	if !fieldBool(t, obj, "ok") || fieldBool(t, obj, "live") {
		t.Errorf("verify --no-live multiple = %v, want ok true and live false", obj)
	}
	if got := fieldString(t, obj, "integrity"); got != "ok" {
		t.Errorf("verify --no-live multiple integrity = %q, want ok", got)
	}
	if _, hasServer := obj["server"]; hasServer {
		t.Errorf("verify --no-live multiple has server: %v", obj)
	}

	code, stdout, stderr = runCLI([]string{"verify", "--lock", lockPath, "--no-live", "--server", "notes", "--json"}, "")
	if code != 0 {
		t.Fatalf("verify --no-live --server notes exit = %d, want 0; stdout=%q stderr=%q", code, stdout, stderr)
	}
	obj = decodeJSONObject(t, stdout)
	if got := fieldString(t, obj, "server"); got != "notes" {
		t.Errorf("verify --no-live --server notes server = %q, want notes", got)
	}

	// diff also requires a server id when several exist.
	code, stdout, stderr = runCLI([]string{"diff", "--lock", lockPath}, "")
	if code != 2 {
		t.Fatalf("diff multiple exit = %d, want 2; stdout=%q stderr=%q", code, stdout, stderr)
	}
	if stdout != "" {
		t.Errorf("diff multiple stdout = %q, want empty", stdout)
	}
	for _, want := range []string{"--server", "clock", "notes", "usage: mcpproof diff"} {
		if !strings.Contains(stderr, want) {
			t.Errorf("diff multiple stderr = %q, want it to contain %q", stderr, want)
		}
	}

	code, stdout, stderr = runCLI([]string{"diff", "--lock", lockPath, "--server", "notes", "--timeout", testTimeoutFlag, "--json"}, "")
	if code != 0 {
		t.Fatalf("diff --server notes exit = %d, want 0; stdout=%q stderr=%q", code, stdout, stderr)
	}
	obj = decodeJSONObject(t, stdout)
	if got := fieldInt(t, obj, "drift_count"); got != 0 {
		t.Errorf("diff --server notes drift_count = %d, want 0", got)
	}
	if got := fieldString(t, obj, "server"); got != "notes" {
		t.Errorf("diff --server notes server = %q, want notes", got)
	}
}

func TestDiff(t *testing.T) {
	clock := clockCommand(t)
	lockPath := runStoredNotesLock(t)
	dir := filepath.Dir(lockPath)
	before, err := os.ReadFile(lockPath)
	if err != nil {
		t.Fatalf("read lock: %v", err)
	}

	// No drift.
	code, stdout, stderr := runCLI([]string{"diff", "--lock", lockPath, "--timeout", testTimeoutFlag, "--json"}, "")
	if code != 0 {
		t.Fatalf("diff no-drift exit = %d, want 0; stdout=%q stderr=%q", code, stdout, stderr)
	}
	if stderr != "" {
		t.Errorf("diff no-drift stderr = %q, want empty", stderr)
	}
	obj := decodeJSONObject(t, stdout)
	if got := fieldString(t, obj, "lock"); got != lockPath {
		t.Errorf("diff lock = %q, want %q", got, lockPath)
	}
	if got := fieldString(t, obj, "server"); got != "notes" {
		t.Errorf("diff server = %q, want notes", got)
	}
	if got := fieldString(t, obj, "integrity"); got != "ok" {
		t.Errorf("diff integrity = %q, want ok", got)
	}
	if got := fieldInt(t, obj, "drift_count"); got != 0 {
		t.Errorf("diff drift_count = %d, want 0", got)
	}
	if drifts := fieldArray(t, obj, "drifts"); len(drifts) != 0 {
		t.Errorf("diff drifts = %v, want empty", drifts)
	}

	// Drift is reported with exit 0.
	driftArgs := []string{"diff", "--lock", lockPath, "--timeout", testTimeoutFlag, "--json", "--"}
	driftArgs = append(driftArgs, clock...)
	code, stdout, stderr = runCLI(driftArgs, "")
	if code != 0 {
		t.Fatalf("diff drift exit = %d, want 0; stdout=%q stderr=%q", code, stdout, stderr)
	}
	if stderr != "" {
		t.Errorf("diff drift stderr = %q, want empty", stderr)
	}
	obj = decodeJSONObject(t, stdout)
	if got := fieldString(t, obj, "lock"); got != lockPath {
		t.Errorf("diff drift lock = %q, want %q", got, lockPath)
	}
	if got := fieldString(t, obj, "server"); got != "notes" {
		t.Errorf("diff drift server = %q, want notes", got)
	}
	if got := fieldString(t, obj, "integrity"); got != "ok" {
		t.Errorf("diff drift integrity = %q, want ok", got)
	}
	drifts := fieldArray(t, obj, "drifts")
	if got := fieldInt(t, obj, "drift_count"); got != len(drifts) || got == 0 {
		t.Fatalf("diff drift_count = %d, want len(drifts) = %d and > 0", got, len(drifts))
	}
	kinds := driftKinds(t, drifts)
	idDrift := kinds["server_identity_changed"]
	if idDrift == nil || idDrift["severity"] != "critical" || !strings.Contains(fieldString(t, idDrift, "summary"), "server name changed") {
		t.Errorf("server_identity_changed drift = %v, want critical with name change summary", idDrift)
	}
	addedSeverity := map[string]string{}
	for _, raw := range drifts {
		d := raw.(map[string]any)
		if fieldString(t, d, "kind") == "tool_added" {
			addedSeverity[fieldString(t, d, "tool")] = fieldString(t, d, "severity")
			if got := fieldString(t, d, "summary"); got != "new tool" {
				t.Errorf("tool_added summary = %q, want new tool", got)
			}
		}
	}
	for _, name := range []string{"sum", "time.now"} {
		if addedSeverity[name] != "high" {
			t.Errorf("tool_added %s severity = %q, want high", name, addedSeverity[name])
		}
	}
	removed := kinds["tool_removed"]
	if removed == nil || removed["severity"] != "medium" || fieldString(t, removed, "summary") != "tool removed" {
		t.Errorf("tool_removed drift = %v, want medium tool removed", removed)
	}

	// Human no-drift report.
	code, stdout, stderr = runCLI([]string{"diff", "--lock", lockPath, "--timeout", testTimeoutFlag}, "")
	if code != 0 {
		t.Fatalf("human diff no-drift exit = %d, want 0; stdout=%q stderr=%q", code, stdout, stderr)
	}
	if stderr != "" {
		t.Errorf("human diff no-drift stderr = %q, want empty", stderr)
	}
	for _, want := range []string{"no drift", "notes", lockPath} {
		if !strings.Contains(stdout, want) {
			t.Errorf("human diff no-drift stdout = %q, want it to contain %q", stdout, want)
		}
	}

	// Human drift report still exits 0.
	humanDrift := []string{"diff", "--lock", lockPath, "--timeout", testTimeoutFlag, "--"}
	humanDrift = append(humanDrift, clock...)
	code, stdout, stderr = runCLI(humanDrift, "")
	if code != 0 {
		t.Fatalf("human diff drift exit = %d, want 0; stdout=%q stderr=%q", code, stdout, stderr)
	}
	if stderr != "" {
		t.Errorf("human diff drift stderr = %q, want empty", stderr)
	}
	for _, want := range []string{"critical", "server_identity_changed", "high", "new tool", "(tool sum)", "drift:"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("human diff drift stdout = %q, want it to contain %q", stdout, want)
		}
	}

	// Operational errors exit 1 with JSON error objects.
	code, stdout, stderr = runCLI([]string{"diff", "--lock", filepath.Join(dir, "absent.lock"), "--json"}, "")
	if code != 1 {
		t.Fatalf("diff missing lock exit = %d, want 1; stdout=%q stderr=%q", code, stdout, stderr)
	}
	obj = decodeJSONObject(t, stdout)
	if fieldBool(t, obj, "ok") || fieldString(t, obj, "error") == "" || stderr == "" {
		t.Errorf("diff missing lock result = %v stderr=%q, want ok false and error", obj, stderr)
	}

	tamperedPath := filepath.Join(dir, "tampered.lock")
	if err := os.WriteFile(tamperedPath, tamperDigest(t, before), 0o644); err != nil {
		t.Fatalf("write tampered lock: %v", err)
	}
	code, stdout, stderr = runCLI([]string{"diff", "--lock", tamperedPath, "--json"}, "")
	if code != 1 {
		t.Fatalf("diff tampered lock exit = %d, want 1; stdout=%q stderr=%q", code, stdout, stderr)
	}
	obj = decodeJSONObject(t, stdout)
	if fieldBool(t, obj, "ok") {
		t.Error("diff tampered ok = true, want false")
	}
	if errText := fieldString(t, obj, "error"); !strings.Contains(errText, "integrity") {
		t.Errorf("diff tampered error = %q, want it to mention integrity", errText)
	}

	code, stdout, stderr = runCLI([]string{"diff", "--lock", lockPath, "--server", "ghost", "--json"}, "")
	if code != 1 {
		t.Fatalf("diff unknown server exit = %d, want 1; stdout=%q stderr=%q", code, stdout, stderr)
	}
	obj = decodeJSONObject(t, stdout)
	if fieldBool(t, obj, "ok") {
		t.Error("diff unknown server ok = true, want false")
	}
	if errText := fieldString(t, obj, "error"); !strings.Contains(errText, "not found") {
		t.Errorf("diff unknown server error = %q, want not found", errText)
	}

	code, stdout, stderr = runCLI([]string{"diff", "--lock", lockPath, "--server", "ghost"}, "")
	if code != 1 {
		t.Fatalf("human diff unknown server exit = %d, want 1", code)
	}
	if stdout != "" {
		t.Errorf("human diff unknown server stdout = %q, want empty", stdout)
	}
	if !strings.Contains(stderr, "not found") {
		t.Errorf("human diff unknown server stderr = %q, want not found", stderr)
	}

	// A command that cannot start fails the live check.
	badCommand := []string{"diff", "--lock", lockPath, "--timeout", testTimeoutFlag, "--json", "--", "mcpproof-no-such-command-xyz"}
	code, stdout, stderr = runCLI(badCommand, "")
	if code != 1 {
		t.Fatalf("diff bad command exit = %d, want 1; stdout=%q stderr=%q", code, stdout, stderr)
	}
	obj = decodeJSONObject(t, stdout)
	if fieldBool(t, obj, "ok") {
		t.Error("diff bad command ok = true, want false")
	}
	if errText := fieldString(t, obj, "error"); !strings.Contains(errText, "live check failed") {
		t.Errorf("diff bad command error = %q, want live check failed", errText)
	}

	after, err := os.ReadFile(lockPath)
	if err != nil {
		t.Fatalf("read lock: %v", err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("diff modified the lock")
	}
}
