package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/auditscan-sh/mcpproof/internal/lockfile"
	"github.com/auditscan-sh/mcpproof/internal/policy"
)

// absNotesCommand returns the fixture notes server command with absolute
// paths so it works unchanged inside JSON configs on every platform.
func absNotesCommand(t *testing.T) []string {
	t.Helper()
	cmd := notesCommand(t)
	out := make([]string, len(cmd))
	for i, part := range cmd {
		abs, err := filepath.Abs(part)
		if err != nil {
			t.Fatalf("abs %q: %v", part, err)
		}
		out[i] = abs
	}
	return out
}

func adoptCLIArgs(client, home, project string, extra ...string) []string {
	args := []string{"adopt", "--client", client, "--home", home, "--project", project, "--timeout", testTimeoutFlag}
	return append(args, extra...)
}

func adoptEntryByName(t *testing.T, report map[string]any, name string) map[string]any {
	t.Helper()
	for _, raw := range fieldArray(t, report, "entries") {
		entry, ok := raw.(map[string]any)
		if !ok {
			t.Fatalf("adopt entry = %#v, want object", raw)
		}
		if fieldString(t, entry, "name") == name {
			return entry
		}
	}
	t.Fatalf("adopt entry %q not found in %v", name, report["entries"])
	return nil
}

func readFileString(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return string(data)
}

func readConfigJSON(t *testing.T, path string) map[string]any {
	t.Helper()
	root, err := decodeConfigJSONObject([]byte(readFileString(t, path)))
	if err != nil {
		t.Fatalf("decode %s: %v", path, err)
	}
	return root
}

func listAdoptBackups(t *testing.T, configPath string) []string {
	t.Helper()
	matches, err := filepath.Glob(configPath + ".mcpproof.*.bak*")
	if err != nil {
		t.Fatalf("glob backups: %v", err)
	}
	sort.Strings(matches)
	return matches
}

func assertAbsent(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Errorf("%s exists (stat err = %v), want absent", path, err)
	}
}

func lockServer(t *testing.T, lockPath, serverID string) lockfile.Server {
	t.Helper()
	l, err := lockfile.Load(lockPath)
	if err != nil {
		t.Fatalf("load lock %s: %v", lockPath, err)
	}
	if err := l.VerifyIntegrity(); err != nil {
		t.Fatalf("lock %s integrity: %v", lockPath, err)
	}
	srv, ok := l.Servers[serverID]
	if !ok {
		t.Fatalf("lock %s has no server %q (have %v)", lockPath, serverID, l.ServerIDs())
	}
	return srv
}

func TestAdoptDryRunAndApply(t *testing.T) {
	withFixedNow(t, time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC))
	notes := absNotesCommand(t)
	home := t.TempDir()
	project := t.TempDir()
	configPath := filepath.Join(home, ".cursor", "mcp.json")
	original := `{
  "theme": "solarized",
  "mcpServers": {
    "notes": {
      "command": ` + strconv.Quote(notes[0]) + `,
      "args": [` + strconv.Quote(notes[1]) + `],
      "env": {"NOTES_FEATURE": "1"},
      "timeout": 30
    },
    "remote": {"url": "https://example.com/mcp"},
    "already": {"command": "mcpproof", "args": ["wrap", "--observe", "--", "python", "x.py"]}
  }
}`
	writeTestFile(t, configPath, original)

	stateDir := filepath.Join(home, ".mcpproof", "servers", "cursor-notes")
	lockPath := filepath.Join(stateDir, "mcp.lock")
	policyPath := filepath.Join(stateDir, "policy.yaml")
	wantWrapArgs := []string{
		"wrap", "--observe",
		"--lock", lockPath, "--server", "notes", "--state-dir", stateDir, "--policy", policyPath,
		"--", notes[0], notes[1],
	}

	// Dry-run: prints the plan, executes nothing, writes nothing.
	code, stdout, stderr := runCLI(adoptCLIArgs("cursor", home, project, "--json"), "")
	if code != 0 {
		t.Fatalf("dry-run exit = %d, want 0; stdout=%q stderr=%q", code, stdout, stderr)
	}
	if stderr != "" {
		t.Errorf("dry-run stderr = %q, want empty", stderr)
	}
	if got := readFileString(t, configPath); got != original {
		t.Fatal("dry-run modified the config")
	}
	assertAbsent(t, filepath.Join(home, ".mcpproof"))
	if backups := listAdoptBackups(t, configPath); len(backups) != 0 {
		t.Errorf("dry-run created backups: %v", backups)
	}
	plan := decodeJSONObject(t, stdout)
	if !fieldBool(t, plan, "ok") || !fieldBool(t, plan, "dry_run") || fieldBool(t, plan, "apply") {
		t.Errorf("dry-run flags wrong: %v", plan)
	}
	if got := fieldString(t, plan, "client"); got != "cursor" {
		t.Errorf("client = %q, want cursor", got)
	}
	if got := fieldString(t, plan, "config"); got != configPath {
		t.Errorf("config = %q, want %q", got, configPath)
	}
	if got := fieldString(t, plan, "mode"); got != "observe" {
		t.Errorf("mode = %q, want observe", got)
	}
	if got := fieldInt(t, plan, "adopted"); got != 1 {
		t.Errorf("dry-run adopted = %d, want 1", got)
	}
	if got := fieldInt(t, plan, "skipped"); got != 2 {
		t.Errorf("dry-run skipped = %d, want 2", got)
	}
	if got := fieldInt(t, plan, "failed"); got != 0 {
		t.Errorf("dry-run failed = %d, want 0", got)
	}
	planned := adoptEntryByName(t, plan, "notes")
	if got := fieldString(t, planned, "action"); got != "adopt" {
		t.Errorf("notes action = %q, want adopt", got)
	}
	if got := fieldString(t, planned, "server_id"); got != "notes" {
		t.Errorf("notes server_id = %q, want notes", got)
	}
	if got := fieldString(t, planned, "state_dir"); got != stateDir || !filepath.IsAbs(got) {
		t.Errorf("notes state_dir = %q, want absolute %q", got, stateDir)
	}
	if got := fieldString(t, planned, "lock_path"); got != lockPath {
		t.Errorf("notes lock_path = %q, want %q", got, lockPath)
	}
	if got := fieldString(t, planned, "policy_path"); got != policyPath {
		t.Errorf("notes policy_path = %q, want %q", got, policyPath)
	}
	if got := fieldString(t, planned, "command"); got != "mcpproof" {
		t.Errorf("notes command = %q, want mcpproof", got)
	}
	if got := stringArrayField(t, planned, "args"); !slices.Equal(got, wantWrapArgs) {
		t.Errorf("notes args = %v, want %v", got, wantWrapArgs)
	}
	if got := fieldString(t, adoptEntryByName(t, plan, "remote"), "action"); got != "skip" {
		t.Errorf("remote action = %q, want skip", got)
	}
	if got := fieldString(t, adoptEntryByName(t, plan, "remote"), "reason"); !strings.Contains(got, "remote") {
		t.Errorf("remote reason = %q, want remote skip reason", got)
	}
	already := adoptEntryByName(t, plan, "already")
	if got := fieldString(t, already, "action"); got != "skip" || fieldString(t, already, "reason") != "already wrapped" {
		t.Errorf("already = %v, want skip/already wrapped", already)
	}

	// Human dry-run prints the plan and still writes nothing.
	code, humanOut, humanErr := runCLI(adoptCLIArgs("cursor", home, project), "")
	if code != 0 {
		t.Fatalf("human dry-run exit = %d, want 0; stderr=%q", code, humanErr)
	}
	if humanErr != "" {
		t.Errorf("human dry-run stderr = %q, want empty", humanErr)
	}
	for _, want := range []string{
		"dry-run: client cursor, config " + configPath + " (mode observe; no changes; pass --apply to write)",
		"adopt notes -> server id notes",
		"state-dir: " + stateDir,
		"lock: " + lockPath,
		"policy: " + policyPath,
		"command: mcpproof wrap --observe --lock " + lockPath + " --server notes --state-dir " + stateDir + " --policy " + policyPath + " -- " + notes[0] + " " + notes[1],
		"skip remote: remote/HTTP entry left unchanged",
		"skip already: already wrapped",
		"dry-run: 1 to adopt, 2 skipped, 0 failed; nothing written",
	} {
		if !strings.Contains(humanOut, want) {
			t.Errorf("human dry-run stdout missing %q:\n%s", want, humanOut)
		}
	}
	if got := readFileString(t, configPath); got != original {
		t.Fatal("human dry-run modified the config")
	}
	assertAbsent(t, filepath.Join(home, ".mcpproof"))

	// Apply: creates backup, state, and the wrapped entry.
	code, stdout, stderr = runCLI(adoptCLIArgs("cursor", home, project, "--apply", "--json"), "")
	if code != 0 {
		t.Fatalf("apply exit = %d, want 0; stdout=%q stderr=%q", code, stdout, stderr)
	}
	if stderr != "" {
		t.Errorf("apply stderr = %q, want empty", stderr)
	}
	applied := decodeJSONObject(t, stdout)
	if !fieldBool(t, applied, "ok") || fieldBool(t, applied, "dry_run") || !fieldBool(t, applied, "apply") {
		t.Errorf("apply flags wrong: %v", applied)
	}
	wantBackup := configPath + ".mcpproof.20260102T030405Z.bak"
	if got := fieldString(t, applied, "backup"); got != wantBackup {
		t.Errorf("backup = %q, want %q", got, wantBackup)
	}
	if got := readFileString(t, wantBackup); got != original {
		t.Error("backup does not contain the original config bytes")
	}
	if backups := listAdoptBackups(t, configPath); len(backups) != 1 || backups[0] != wantBackup {
		t.Errorf("backups = %v, want [%s]", backups, wantBackup)
	}
	if got := fieldInt(t, applied, "adopted"); got != 1 {
		t.Errorf("adopted = %d, want 1", got)
	}
	if got := fieldInt(t, applied, "skipped"); got != 2 {
		t.Errorf("skipped = %d, want 2", got)
	}
	if got := fieldInt(t, applied, "failed"); got != 0 {
		t.Errorf("failed = %d, want 0", got)
	}
	adopted := adoptEntryByName(t, applied, "notes")
	if got := fieldString(t, adopted, "action"); got != "adopted" {
		t.Errorf("notes action = %q, want adopted", got)
	}
	if got := fieldInt(t, adopted, "tools"); got != 4 {
		t.Errorf("notes tools = %d, want 4", got)
	}
	if reused, _ := adopted["reused_state"].(bool); reused {
		t.Error("notes reused_state = true, want false on first run")
	}

	// Config rewrite preserves unrelated fields and the env field.
	rewritten := readConfigJSON(t, configPath)
	if got := rewritten["theme"]; got != "solarized" {
		t.Errorf("theme = %#v, want solarized", got)
	}
	servers := rewritten["mcpServers"].(map[string]any)
	notesEntry := servers["notes"].(map[string]any)
	if got := notesEntry["command"]; got != "mcpproof" {
		t.Errorf("notes command = %#v, want mcpproof", got)
	}
	if got := stringArrayField(t, notesEntry, "args"); !slices.Equal(got, wantWrapArgs) {
		t.Errorf("notes args = %v, want %v", got, wantWrapArgs)
	}
	if got := notesEntry["env"]; !reflect.DeepEqual(got, map[string]any{"NOTES_FEATURE": "1"}) {
		t.Errorf("notes env = %#v, want preserved {NOTES_FEATURE: 1}", got)
	}
	if got, ok := notesEntry["timeout"].(json.Number); !ok || got.String() != "30" {
		t.Errorf("notes timeout = %#v, want preserved 30", notesEntry["timeout"])
	}
	remoteEntry := servers["remote"].(map[string]any)
	if len(remoteEntry) != 1 || remoteEntry["url"] != "https://example.com/mcp" {
		t.Errorf("remote entry = %#v, want unchanged url-only entry", remoteEntry)
	}
	alreadyEntry := servers["already"].(map[string]any)
	if alreadyEntry["command"] != "mcpproof" || !reflect.DeepEqual(alreadyEntry["args"], []any{"wrap", "--observe", "--", "python", "x.py"}) {
		t.Errorf("already-wrapped entry changed: %#v", alreadyEntry)
	}
	// The backup is the exact pre-adopt file; the rewritten file is valid JSON.
	if got := readFileString(t, wantBackup); got != original {
		t.Error("backup changed after apply")
	}

	// Lock and policy files are generated under the state directory.
	for _, p := range []string{stateDir, lockPath, policyPath} {
		if !filepath.IsAbs(p) {
			t.Errorf("generated path %q is not absolute", p)
		}
	}
	srv := lockServer(t, lockPath, "notes")
	if srv.Transport != "stdio" {
		t.Errorf("lock transport = %q, want stdio", srv.Transport)
	}
	if srv.Command != notes[0] || !slices.Equal(srv.Args, notes[1:]) {
		t.Errorf("lock command = %q %q, want %q %q", srv.Command, srv.Args, notes[0], notes[1:])
	}
	if srv.Identity.ServerName != "fixture-notes" || srv.Identity.ServerVersion != "0.1.0" {
		t.Errorf("lock identity = %+v, want fixture-notes 0.1.0", srv.Identity)
	}
	if !slices.Equal(srv.Identity.ProtocolVersions, []string{"2025-06-18"}) {
		t.Errorf("lock protocol_versions = %v, want [2025-06-18]", srv.Identity.ProtocolVersions)
	}
	if srv.Approved.By != "mcpproof adopt" || srv.Approved.Method != "flag:--yes" || srv.Approved.At != "2026-01-02T03:04:05Z" {
		t.Errorf("lock approved = %+v, want mcpproof adopt via flag:--yes at 2026-01-02T03:04:05Z", srv.Approved)
	}
	var toolNames []string
	for _, tool := range srv.Tools {
		toolNames = append(toolNames, tool.Name)
	}
	if !slices.Equal(toolNames, []string{"echo", "notes.list", "notes.read", "notes.write"}) {
		t.Errorf("lock tools = %v, want [echo notes.list notes.read notes.write]", toolNames)
	}

	policyText := readFileString(t, policyPath)
	if _, err := policy.Parse([]byte(policyText)); err != nil {
		t.Errorf("generated policy does not parse: %v", err)
	}
	for _, want := range []string{"schema: mcpproof/policy/v1", "mcpproof-generated-fixture-notes"} {
		if !strings.Contains(policyText, want) {
			t.Errorf("generated policy missing %q:\n%s", want, policyText)
		}
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(policyPath)
		if err != nil {
			t.Fatalf("stat policy: %v", err)
		}
		if perm := info.Mode().Perm(); perm != 0o644 {
			t.Errorf("policy mode = %o, want 644", perm)
		}
	}

	// Inventory now reports the adopted entry as wrapped.
	code, invOut, invErr := runCLI([]string{"inventory", "--client", "cursor", "--home", home, "--project", project, "--json"}, "")
	if code != 0 {
		t.Fatalf("inventory after adopt exit = %d, want 0; stdout=%q stderr=%q", code, invOut, invErr)
	}
	// The explicit --client scan also reports the missing project-level
	// cursor candidate as skipped; that is informational, not a failure.
	if !strings.Contains(invErr, "skipped cursor: ") || !strings.Contains(invErr, "not found") {
		t.Errorf("inventory after adopt stderr = %q, want skipped missing candidate line", invErr)
	}
	inv := decodeJSONObject(t, invOut)
	invNotes := inventoryServerByName(t, inv, "cursor", "notes")
	if !fieldBool(t, invNotes, "wrapped") {
		t.Error("inventory notes wrapped = false, want true after adopt")
	}
	if issues := stringArrayField(t, invNotes, "issues"); len(issues) != 0 {
		t.Errorf("inventory notes issues = %v, want none", issues)
	}
	invTotals := inv["totals"].(map[string]any)
	// notes and the pre-existing "already" entry are wrapped; remote is not.
	for key, want := range map[string]int{"total_servers": 3, "stdio_servers": 2, "remote_servers": 1, "wrapped_servers": 2, "unwrapped_servers": 1} {
		if got := fieldInt(t, invTotals, key); got != want {
			t.Errorf("inventory totals.%s = %d, want %d", key, got, want)
		}
	}

	// Re-running adopt skips the wrapped entry, writes nothing, and exits 1
	// because there are no target entries left.
	afterFirst := readFileString(t, configPath)
	code, stdout, stderr = runCLI(adoptCLIArgs("cursor", home, project, "--apply", "--json"), "")
	if code != 1 {
		t.Fatalf("re-run apply exit = %d, want 1; stdout=%q stderr=%q", code, stdout, stderr)
	}
	if got := readFileString(t, configPath); got != afterFirst {
		t.Error("re-run apply modified the config")
	}
	if backups := listAdoptBackups(t, configPath); len(backups) != 1 {
		t.Errorf("re-run apply created backups: %v", backups)
	}
	rerun := decodeJSONObject(t, stdout)
	if fieldBool(t, rerun, "ok") {
		t.Error("re-run apply ok = true, want false")
	}
	if errText := fieldString(t, rerun, "error"); !strings.Contains(errText, "no stdio server entries") {
		t.Errorf("re-run error = %q, want no stdio server entries", errText)
	}
	if got := adoptEntryByName(t, rerun, "notes"); fieldString(t, got, "action") != "skip" || fieldString(t, got, "reason") != "already wrapped" {
		t.Errorf("re-run notes entry = %v, want skip/already wrapped", got)
	}
	if !strings.Contains(stderr, "no stdio server entries") {
		t.Errorf("re-run stderr = %q, want no stdio server entries", stderr)
	}
	code, stdout, stderr = runCLI(adoptCLIArgs("cursor", home, project, "--json"), "")
	if code != 1 {
		t.Fatalf("re-run dry-run exit = %d, want 1; stdout=%q stderr=%q", code, stdout, stderr)
	}
	if dry := decodeJSONObject(t, stdout); !fieldBool(t, dry, "dry_run") || fieldBool(t, dry, "ok") {
		t.Errorf("re-run dry-run result = %v, want dry_run true and ok false", dry)
	}
}

func TestAdoptEnforceWithExplicitConfig(t *testing.T) {
	withFixedNow(t, time.Date(2026, 2, 3, 4, 5, 6, 0, time.UTC))
	notes := absNotesCommand(t)
	dir := t.TempDir()
	home := filepath.Join(dir, "home")
	configPath := filepath.Join(dir, "custom-mcp.json")
	writeTestFile(t, configPath, `{"mcpServers": {"My Notes!": {"command": `+strconv.Quote(notes[0])+`, "args": [`+strconv.Quote(notes[1])+`]}}}`)
	stateRoot := filepath.Join(dir, "state")
	stateDir := filepath.Join(stateRoot, "claude-code-My-Notes")
	lockPath := filepath.Join(stateDir, "mcp.lock")
	policyPath := filepath.Join(stateDir, "policy.yaml")
	toolsPath := "/opt/mcpproof/bin/mcpproof"

	code, stdout, stderr := runCLI([]string{
		"adopt", "--client", "claude-code", "--config", configPath, "--home", home, "--project", dir,
		"--state-root", stateRoot, "--apply", "--enforce", "--mcpproof", toolsPath, "--timeout", testTimeoutFlag, "--json",
	}, "")
	if code != 0 {
		t.Fatalf("enforce adopt exit = %d, want 0; stdout=%q stderr=%q", code, stdout, stderr)
	}
	if stderr != "" {
		t.Errorf("enforce adopt stderr = %q, want empty", stderr)
	}
	result := decodeJSONObject(t, stdout)
	if got := fieldString(t, result, "mode"); got != "enforce" {
		t.Errorf("mode = %q, want enforce", got)
	}
	entry := adoptEntryByName(t, result, "My Notes!")
	if got := fieldString(t, entry, "server_id"); got != "My-Notes" {
		t.Errorf("server_id = %q, want My-Notes", got)
	}
	if got := fieldString(t, entry, "state_dir"); got != stateDir {
		t.Errorf("state_dir = %q, want %q", got, stateDir)
	}
	if got := fieldString(t, entry, "command"); got != toolsPath {
		t.Errorf("command = %q, want %q", got, toolsPath)
	}
	wantArgs := []string{
		"wrap",
		"--lock", lockPath, "--server", "My-Notes", "--state-dir", stateDir, "--policy", policyPath,
		"--", notes[0], notes[1],
	}
	if got := stringArrayField(t, entry, "args"); !slices.Equal(got, wantArgs) {
		t.Errorf("args = %v, want %v", got, wantArgs)
	}
	if slices.Contains(stringArrayField(t, entry, "args"), "--observe") {
		t.Error("enforce args include --observe")
	}
	rewritten := readConfigJSON(t, configPath)
	serverEntry := rewritten["mcpServers"].(map[string]any)["My Notes!"].(map[string]any)
	if got := serverEntry["command"]; got != toolsPath {
		t.Errorf("config command = %#v, want %q", got, toolsPath)
	}
	if got := stringArrayField(t, serverEntry, "args"); !slices.Equal(got, wantArgs) {
		t.Errorf("config args = %v, want %v", got, wantArgs)
	}
	lockServer(t, lockPath, "My-Notes")
	if _, err := policy.Parse([]byte(readFileString(t, policyPath))); err != nil {
		t.Errorf("generated policy does not parse: %v", err)
	}
	if backups := listAdoptBackups(t, configPath); len(backups) != 1 {
		t.Errorf("backups = %v, want one", backups)
	}

	// --observe and --enforce together are a usage error.
	code, stdout, stderr = runCLI([]string{"adopt", "--client", "claude-code", "--config", configPath, "--observe", "--enforce"}, "")
	if code != exitUsage {
		t.Fatalf("observe+enforce exit = %d, want 2; stdout=%q stderr=%q", code, stdout, stderr)
	}
	if stdout != "" {
		t.Errorf("observe+enforce stdout = %q, want empty", stdout)
	}
	if !strings.Contains(stderr, "use either --observe or --enforce") || !strings.Contains(stderr, "usage: mcpproof adopt") {
		t.Errorf("observe+enforce stderr = %q", stderr)
	}
}

func TestAdoptOpenCodeConfig(t *testing.T) {
	withFixedNow(t, time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC))
	notes := absNotesCommand(t)
	home := t.TempDir()
	project := t.TempDir()
	configPath := filepath.Join(project, "opencode.json")
	original := `{
  "$schema": "https://opencode.ai/config.json",
  "theme": "dark",
  "mcp": {
    "servers": {
      "notes": {
        "type": "local",
        "command": [` + strconv.Quote(notes[0]) + `, ` + strconv.Quote(notes[1]) + `],
        "environment": {"NOTE_SETTING": "keep"}
      },
      "remote": {"type": "remote", "url": "https://example.com/mcp", "headers": {"Authorization": "Bearer keep-me"}}
    }
  }
}`
	writeTestFile(t, configPath, original)

	stateDir := filepath.Join(home, ".mcpproof", "servers", "opencode-notes")
	lockPath := filepath.Join(stateDir, "mcp.lock")
	policyPath := filepath.Join(stateDir, "policy.yaml")
	wantCommand := []string{
		"mcpproof", "wrap", "--observe",
		"--lock", lockPath, "--server", "notes", "--state-dir", stateDir, "--policy", policyPath,
		"--", notes[0], notes[1],
	}

	code, stdout, stderr := runCLI(adoptCLIArgs("opencode", home, project, "--apply", "--json"), "")
	if code != 0 {
		t.Fatalf("opencode adopt exit = %d, want 0; stdout=%q stderr=%q", code, stdout, stderr)
	}
	if stderr != "" {
		t.Errorf("opencode adopt stderr = %q, want empty", stderr)
	}
	result := decodeJSONObject(t, stdout)
	entry := adoptEntryByName(t, result, "notes")
	if got := fieldString(t, entry, "action"); got != "adopted" {
		t.Errorf("notes action = %q, want adopted", got)
	}
	if got := fieldInt(t, entry, "tools"); got != 4 {
		t.Errorf("notes tools = %d, want 4", got)
	}
	if got := fieldString(t, entry, "state_dir"); got != stateDir {
		t.Errorf("state_dir = %q, want %q", got, stateDir)
	}
	remote := adoptEntryByName(t, result, "remote")
	if got := fieldString(t, remote, "action"); got != "skip" {
		t.Errorf("remote action = %q, want skip", got)
	}

	rewritten := readConfigJSON(t, configPath)
	if rewritten["$schema"] != "https://opencode.ai/config.json" || rewritten["theme"] != "dark" {
		t.Errorf("root fields not preserved: %#v", rewritten)
	}
	servers := rewritten["mcp"].(map[string]any)["servers"].(map[string]any)
	notesEntry := servers["notes"].(map[string]any)
	if notesEntry["type"] != "local" {
		t.Errorf("type = %#v, want local", notesEntry["type"])
	}
	if got := stringArrayField(t, notesEntry, "command"); !slices.Equal(got, wantCommand) {
		t.Errorf("command = %v, want %v", got, wantCommand)
	}
	if got := notesEntry["environment"]; !reflect.DeepEqual(got, map[string]any{"NOTE_SETTING": "keep"}) {
		t.Errorf("environment = %#v, want preserved", got)
	}
	remoteEntry := servers["remote"].(map[string]any)
	if remoteEntry["type"] != "remote" || remoteEntry["url"] != "https://example.com/mcp" {
		t.Errorf("remote entry changed: %#v", remoteEntry)
	}
	if got := remoteEntry["headers"]; !reflect.DeepEqual(got, map[string]any{"Authorization": "Bearer keep-me"}) {
		t.Errorf("remote headers changed: %#v", got)
	}
	lockServer(t, lockPath, "notes")

	code, invOut, invErr := runCLI([]string{"inventory", "--client", "opencode", "--home", home, "--project", project, "--json"}, "")
	if code != 0 {
		t.Fatalf("inventory opencode exit = %d, want 0; stdout=%q stderr=%q", code, invOut, invErr)
	}
	inv := decodeJSONObject(t, invOut)
	invNotes := inventoryServerByName(t, inv, "opencode", "notes")
	if !fieldBool(t, invNotes, "wrapped") {
		t.Error("inventory opencode notes wrapped = false, want true")
	}
	if got := stringArrayField(t, invNotes, "args"); !slices.Equal(got, wantCommand[1:]) {
		t.Errorf("inventory opencode notes args = %v, want %v", got, wantCommand[1:])
	}

	// A second run skips the wrapped entry (command array starts with
	// mcpproof and includes wrap) and leaves the file unchanged.
	after := readFileString(t, configPath)
	code, stdout, stderr = runCLI(adoptCLIArgs("opencode", home, project, "--apply", "--json"), "")
	if code != 1 {
		t.Fatalf("opencode re-run exit = %d, want 1; stdout=%q stderr=%q", code, stdout, stderr)
	}
	if got := readFileString(t, configPath); got != after {
		t.Error("opencode re-run modified the config")
	}
	rerun := decodeJSONObject(t, stdout)
	if got := adoptEntryByName(t, rerun, "notes"); fieldString(t, got, "reason") != "already wrapped" {
		t.Errorf("re-run notes = %v, want already wrapped", got)
	}
}

func TestAdoptPartialFailureLeavesFailedEntryUnchanged(t *testing.T) {
	notes := absNotesCommand(t)
	home := t.TempDir()
	project := t.TempDir()
	configPath := filepath.Join(home, ".cursor", "mcp.json")
	original := `{"mcpServers": {
  "good": {"command": ` + strconv.Quote(notes[0]) + `, "args": [` + strconv.Quote(notes[1]) + `]},
  "bad": {"command": "mcpproof-no-such-command-adopt-xyz", "args": []},
  "remote": {"url": "https://example.com/mcp"}
}}`
	writeTestFile(t, configPath, original)

	// Dry-run plans both stdio entries without executing either.
	code, stdout, stderr := runCLI(adoptCLIArgs("cursor", home, project, "--json"), "")
	if code != 0 {
		t.Fatalf("dry-run exit = %d, want 0; stdout=%q stderr=%q", code, stdout, stderr)
	}
	plan := decodeJSONObject(t, stdout)
	if got := fieldInt(t, plan, "adopted"); got != 2 {
		t.Errorf("dry-run planned = %d, want 2", got)
	}
	if got := fieldInt(t, plan, "failed"); got != 0 {
		t.Errorf("dry-run failed = %d, want 0", got)
	}
	if got := fieldString(t, adoptEntryByName(t, plan, "bad"), "action"); got != "adopt" {
		t.Errorf("dry-run bad action = %q, want adopt", got)
	}

	// Apply adopts good, fails bad, leaves bad untouched, and exits 1.
	code, stdout, stderr = runCLI(adoptCLIArgs("cursor", home, project, "--apply", "--json"), "")
	if code != 1 {
		t.Fatalf("partial apply exit = %d, want 1; stdout=%q stderr=%q", code, stdout, stderr)
	}
	if !strings.Contains(stderr, `server "bad"`) || !strings.Contains(stderr, "left unchanged") {
		t.Errorf("partial apply stderr = %q, want bad entry warning", stderr)
	}
	if !strings.Contains(stderr, "adopted 1 server(s), 1 failed") {
		t.Errorf("partial apply stderr = %q, want partial summary", stderr)
	}
	result := decodeJSONObject(t, stdout)
	if fieldBool(t, result, "ok") {
		t.Error("partial apply ok = true, want false")
	}
	if got := fieldString(t, result, "error"); !strings.Contains(got, "config updated") {
		t.Errorf("partial apply error = %q, want summary mentioning config updated", got)
	}
	backup := fieldString(t, result, "backup")
	if backup == "" {
		t.Error("partial apply backup is empty")
	} else if got := readFileString(t, backup); got != original {
		t.Error("partial apply backup does not match original bytes")
	}
	if got := fieldInt(t, result, "adopted"); got != 1 {
		t.Errorf("adopted = %d, want 1", got)
	}
	if got := fieldInt(t, result, "failed"); got != 1 {
		t.Errorf("failed = %d, want 1", got)
	}
	if got := fieldInt(t, result, "skipped"); got != 1 {
		t.Errorf("skipped = %d, want 1", got)
	}
	good := adoptEntryByName(t, result, "good")
	if got := fieldString(t, good, "action"); got != "adopted" {
		t.Errorf("good action = %q, want adopted", got)
	}
	bad := adoptEntryByName(t, result, "bad")
	if got := fieldString(t, bad, "action"); got != "failed" {
		t.Errorf("bad action = %q, want failed", got)
	}
	if errText := fieldString(t, bad, "error"); !strings.Contains(errText, "fetch manifest") {
		t.Errorf("bad error = %q, want fetch manifest failure", errText)
	}
	if got := fieldString(t, adoptEntryByName(t, result, "remote"), "action"); got != "skip" {
		t.Errorf("remote action = %q, want skip", got)
	}

	rewritten := readConfigJSON(t, configPath)
	servers := rewritten["mcpServers"].(map[string]any)
	goodEntry := servers["good"].(map[string]any)
	if goodEntry["command"] != "mcpproof" {
		t.Errorf("good command = %#v, want mcpproof", goodEntry["command"])
	}
	badEntry := servers["bad"].(map[string]any)
	if badEntry["command"] != "mcpproof-no-such-command-adopt-xyz" {
		t.Errorf("bad entry was modified: %#v", badEntry)
	}
	if _, hasArgs := badEntry["args"]; hasArgs {
		if args, ok := badEntry["args"].([]any); !ok || len(args) != 0 {
			t.Errorf("bad args changed: %#v", badEntry["args"])
		}
	}
	homeState := filepath.Join(home, ".mcpproof", "servers")
	lockServer(t, filepath.Join(homeState, "cursor-good", "mcp.lock"), "good")
	if _, err := os.Stat(filepath.Join(homeState, "cursor-good", "policy.yaml")); err != nil {
		t.Errorf("good policy missing: %v", err)
	}
	assertAbsent(t, filepath.Join(homeState, "cursor-bad"))
}

func TestAdoptAllFailLeavesConfigUntouched(t *testing.T) {
	home := t.TempDir()
	project := t.TempDir()
	configPath := filepath.Join(home, ".cursor", "mcp.json")
	original := `{"mcpServers": {"bad": {"command": "mcpproof-no-such-command-adopt-xyz"}}}`
	writeTestFile(t, configPath, original)

	code, stdout, stderr := runCLI(adoptCLIArgs("cursor", home, project, "--apply", "--json"), "")
	if code != 1 {
		t.Fatalf("all-fail apply exit = %d, want 1; stdout=%q stderr=%q", code, stdout, stderr)
	}
	if got := readFileString(t, configPath); got != original {
		t.Error("all-fail apply modified the config")
	}
	if backups := listAdoptBackups(t, configPath); len(backups) != 0 {
		t.Errorf("all-fail apply created backups: %v", backups)
	}
	assertAbsent(t, filepath.Join(home, ".mcpproof"))
	result := decodeJSONObject(t, stdout)
	if fieldBool(t, result, "ok") {
		t.Error("all-fail apply ok = true, want false")
	}
	if got := fieldString(t, result, "error"); !strings.Contains(got, "config left unchanged") {
		t.Errorf("error = %q, want config left unchanged", got)
	}
	if _, hasBackup := result["backup"]; hasBackup {
		t.Errorf("all-fail result has backup: %v", result)
	}
	if got := fieldInt(t, result, "adopted"); got != 0 {
		t.Errorf("adopted = %d, want 0", got)
	}
	if got := fieldInt(t, result, "failed"); got != 1 {
		t.Errorf("failed = %d, want 1", got)
	}

	// Human all-fail prints diagnostics but no success summary.
	code, stdout, stderr = runCLI(adoptCLIArgs("cursor", home, project, "--apply"), "")
	if code != 1 {
		t.Fatalf("human all-fail exit = %d, want 1; stdout=%q stderr=%q", code, stdout, stderr)
	}
	if stdout != "" {
		t.Errorf("human all-fail stdout = %q, want empty", stdout)
	}
	if !strings.Contains(stderr, "no server entries adopted") || !strings.Contains(stderr, "config left unchanged") {
		t.Errorf("human all-fail stderr = %q", stderr)
	}
	if got := readFileString(t, configPath); got != original {
		t.Error("human all-fail modified the config")
	}
}

func TestAdoptDryRunDoesNotExecuteServers(t *testing.T) {
	python := findProgram(t, "python", "python3")
	home := t.TempDir()
	project := t.TempDir()
	marker := filepath.Join(home, "sentinel-ran.txt")
	configPath := filepath.Join(home, ".cursor", "mcp.json")
	code := "open(" + strconv.Quote(marker) + ", 'w').write('ran')"
	original := `{"mcpServers": {"sentinel": {"command": ` + strconv.Quote(python) + `, "args": ["-c", ` + strconv.Quote(code) + `]}}}`
	writeTestFile(t, configPath, original)

	codeExit, stdout, stderr := runCLI(adoptCLIArgs("cursor", home, project, "--json"), "")
	if codeExit != 0 {
		t.Fatalf("dry-run exit = %d, want 0; stdout=%q stderr=%q", codeExit, stdout, stderr)
	}
	assertAbsent(t, marker)
	assertAbsent(t, filepath.Join(home, ".mcpproof"))
	if got := readFileString(t, configPath); got != original {
		t.Error("dry-run modified the config")
	}
}

func TestAdoptPassesConfigEnvToFetch(t *testing.T) {
	notes := absNotesCommand(t)
	python := findProgram(t, "python", "python3")
	home := t.TempDir()
	project := t.TempDir()
	configPath := filepath.Join(home, ".cursor", "mcp.json")
	checker := `import os, runpy, sys
if os.environ.get("ADOPT_TEST_FLAG") != "ok_env":
    sys.stderr.write("missing ADOPT_TEST_FLAG\n")
    sys.exit(7)
path = sys.argv[1]
sys.argv = ["server.py"]
runpy.run_path(path, run_name="__main__")
`
	original := `{"mcpServers": {"envcheck": {
  "command": ` + strconv.Quote(python) + `,
  "args": ["-c", ` + strconv.Quote(checker) + `, ` + strconv.Quote(notes[1]) + `],
  "env": {"ADOPT_TEST_FLAG": "ok_env", "PLAIN_VALUE": "kept"}
}}}`
	writeTestFile(t, configPath, original)

	stateDir := filepath.Join(home, ".mcpproof", "servers", "cursor-envcheck")
	code, stdout, stderr := runCLI(adoptCLIArgs("cursor", home, project, "--apply", "--json"), "")
	if code != 0 {
		t.Fatalf("env adopt exit = %d, want 0; stdout=%q stderr=%q", code, stdout, stderr)
	}
	if stderr != "" {
		t.Errorf("env adopt stderr = %q, want empty", stderr)
	}
	entry := adoptEntryByName(t, decodeJSONObject(t, stdout), "envcheck")
	if got := fieldString(t, entry, "action"); got != "adopted" {
		t.Errorf("envcheck action = %q, want adopted", got)
	}
	if got := fieldInt(t, entry, "tools"); got != 4 {
		t.Errorf("envcheck tools = %d, want 4", got)
	}
	srv := lockServer(t, filepath.Join(stateDir, "mcp.lock"), "envcheck")
	if srv.Identity.ServerName != "fixture-notes" {
		t.Errorf("identity = %+v, want fixture-notes", srv.Identity)
	}
	rewritten := readConfigJSON(t, configPath)
	entryMap := rewritten["mcpServers"].(map[string]any)["envcheck"].(map[string]any)
	if got := entryMap["env"]; !reflect.DeepEqual(got, map[string]any{"ADOPT_TEST_FLAG": "ok_env", "PLAIN_VALUE": "kept"}) {
		t.Errorf("env not preserved in config: %#v", got)
	}
}

func TestAdoptBackupCollisionAndStateReuse(t *testing.T) {
	withFixedNow(t, time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC))
	notes := absNotesCommand(t)
	home := t.TempDir()
	project := t.TempDir()
	configPath := filepath.Join(home, ".cursor", "mcp.json")
	original := `{"mcpServers": {"notes": {"command": ` + strconv.Quote(notes[0]) + `, "args": [` + strconv.Quote(notes[1]) + `]}}}`
	writeTestFile(t, configPath, original)

	code, stdout, stderr := runCLI(adoptCLIArgs("cursor", home, project, "--apply", "--json"), "")
	if code != 0 {
		t.Fatalf("first apply exit = %d, want 0; stdout=%q stderr=%q", code, stdout, stderr)
	}
	first := decodeJSONObject(t, stdout)
	firstBackup := fieldString(t, first, "backup")
	if want := configPath + ".mcpproof.20260102T030405Z.bak"; firstBackup != want {
		t.Fatalf("first backup = %q, want %q", firstBackup, want)
	}

	// Restore the original config and apply again in the same second. The
	// existing backup must not be overwritten, and existing lock/policy state
	// is reused without fetching the server again.
	writeTestFile(t, configPath, original)
	code, stdout, stderr = runCLI(adoptCLIArgs("cursor", home, project, "--apply", "--json"), "")
	if code != 0 {
		t.Fatalf("second apply exit = %d, want 0; stdout=%q stderr=%q", code, stdout, stderr)
	}
	second := decodeJSONObject(t, stdout)
	secondBackup := fieldString(t, second, "backup")
	if want := firstBackup + ".2"; secondBackup != want {
		t.Errorf("second backup = %q, want %q", secondBackup, want)
	}
	if got := readFileString(t, firstBackup); got != original {
		t.Error("first backup was overwritten")
	}
	if got := readFileString(t, secondBackup); got != original {
		t.Error("second backup does not hold the original bytes")
	}
	secondEntry := adoptEntryByName(t, second, "notes")
	if !fieldBool(t, secondEntry, "reused_state") {
		t.Error("second apply reused_state = false, want true")
	}
	if got := fieldInt(t, secondEntry, "tools"); got != 4 {
		t.Errorf("second apply tools = %d, want 4", got)
	}

	// With lock and policy present, a server under the same id is adopted
	// without starting its configured command (state reuse).
	writeTestFile(t, configPath, `{"mcpServers": {"notes": {"command": "mcpproof-no-such-command-adopt-xyz"}}}`)
	code, stdout, stderr = runCLI(adoptCLIArgs("cursor", home, project, "--apply", "--json"), "")
	if code != 0 {
		t.Fatalf("reuse apply exit = %d, want 0; stdout=%q stderr=%q", code, stdout, stderr)
	}
	reuse := decodeJSONObject(t, stdout)
	reuseEntry := adoptEntryByName(t, reuse, "notes")
	if got := fieldString(t, reuseEntry, "action"); got != "adopted" {
		t.Errorf("reuse action = %q, want adopted", got)
	}
	if !fieldBool(t, reuseEntry, "reused_state") {
		t.Error("reuse reused_state = false, want true")
	}
	if backups := listAdoptBackups(t, configPath); len(backups) != 3 {
		t.Errorf("backups = %v, want three distinct backups", backups)
	}
	// The reused lock still describes the original notes server.
	stateDir := filepath.Join(home, ".mcpproof", "servers", "cursor-notes")
	if srv := lockServer(t, filepath.Join(stateDir, "mcp.lock"), "notes"); srv.Identity.ServerName != "fixture-notes" {
		t.Errorf("reused lock identity = %+v, want fixture-notes", srv.Identity)
	}
}

func TestAdoptVSCodeServersShape(t *testing.T) {
	withFixedNow(t, time.Date(2026, 4, 5, 6, 7, 8, 0, time.UTC))
	notes := absNotesCommand(t)
	home := t.TempDir()
	project := t.TempDir()
	configPath := filepath.Join(project, ".vscode", "mcp.json")
	original := `{
  "inputs": [{"type": "promptString", "id": "apiKey", "description": "API key"}],
  "other": {"keep": true},
  "servers": {
    "notes": {
      "type": "stdio",
      "command": ` + strconv.Quote(notes[0]) + `,
      "args": [` + strconv.Quote(notes[1]) + `],
      "env": {"VSCODE_SETTING": "1"}
    },
    "remote": {"type": "http", "url": "https://example.com/mcp"}
  }
}`
	writeTestFile(t, configPath, original)
	stateDir := filepath.Join(home, ".mcpproof", "servers", "vscode-notes")
	lockPath := filepath.Join(stateDir, "mcp.lock")
	policyPath := filepath.Join(stateDir, "policy.yaml")
	wantArgs := []string{
		"wrap", "--observe",
		"--lock", lockPath, "--server", "notes", "--state-dir", stateDir, "--policy", policyPath,
		"--", notes[0], notes[1],
	}

	// Human apply output reports the plan, backup path, and summary.
	code, stdout, stderr := runCLI(adoptCLIArgs("vscode", home, project, "--apply"), "")
	if code != 0 {
		t.Fatalf("vscode adopt exit = %d, want 0; stdout=%q stderr=%q", code, stdout, stderr)
	}
	if stderr != "" {
		t.Errorf("vscode adopt stderr = %q, want empty", stderr)
	}
	wantBackup := configPath + ".mcpproof.20260405T060708Z.bak"
	for _, want := range []string{
		"adopt: client vscode, config " + configPath + " (mode observe)",
		"adopted notes -> server id notes (4 tools)",
		"skip remote: remote/HTTP entry left unchanged",
		"backup: " + wantBackup,
		"adopted 1, skipped 1, failed 0; updated " + configPath,
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("vscode adopt stdout missing %q:\n%s", want, stdout)
		}
	}
	if got := readFileString(t, wantBackup); got != original {
		t.Error("vscode backup does not hold the original bytes")
	}

	rewritten := readConfigJSON(t, configPath)
	if !reflect.DeepEqual(rewritten["inputs"], []any{map[string]any{"type": "promptString", "id": "apiKey", "description": "API key"}}) {
		t.Errorf("inputs not preserved: %#v", rewritten["inputs"])
	}
	if !reflect.DeepEqual(rewritten["other"], map[string]any{"keep": true}) {
		t.Errorf("other root field not preserved: %#v", rewritten["other"])
	}
	servers := rewritten["servers"].(map[string]any)
	notesEntry := servers["notes"].(map[string]any)
	if notesEntry["type"] != "stdio" {
		t.Errorf("type = %#v, want stdio preserved", notesEntry["type"])
	}
	if notesEntry["command"] != "mcpproof" || !slices.Equal(stringArrayField(t, notesEntry, "args"), wantArgs) {
		t.Errorf("notes entry = %#v, want wrapped with %v", notesEntry, wantArgs)
	}
	if got := notesEntry["env"]; !reflect.DeepEqual(got, map[string]any{"VSCODE_SETTING": "1"}) {
		t.Errorf("env not preserved: %#v", got)
	}
	remoteEntry := servers["remote"].(map[string]any)
	if remoteEntry["type"] != "http" || remoteEntry["url"] != "https://example.com/mcp" {
		t.Errorf("remote entry changed: %#v", remoteEntry)
	}
	lockServer(t, lockPath, "notes")
	if _, err := policy.Parse([]byte(readFileString(t, policyPath))); err != nil {
		t.Errorf("generated policy does not parse: %v", err)
	}

	code, invOut, invErr := runCLI([]string{"inventory", "--client", "vscode", "--home", home, "--project", project, "--json"}, "")
	if code != 0 {
		t.Fatalf("inventory vscode exit = %d, want 0; stdout=%q stderr=%q", code, invOut, invErr)
	}
	invNotes := inventoryServerByName(t, decodeJSONObject(t, invOut), "vscode", "notes")
	if !fieldBool(t, invNotes, "wrapped") {
		t.Error("inventory vscode notes wrapped = false, want true")
	}

	// vscode also accepts the legacy mcpServers key; dry-run against an
	// explicit config plans the entry and writes nothing.
	legacyPath := filepath.Join(project, "legacy-vscode-mcp.json")
	legacy := `{"mcpServers": {"legacy-notes": {"command": ` + strconv.Quote(notes[0]) + `, "args": [` + strconv.Quote(notes[1]) + `]}}}`
	writeTestFile(t, legacyPath, legacy)
	code, stdout, stderr = runCLI([]string{
		"adopt", "--client", "vscode", "--config", legacyPath, "--home", home, "--project", project, "--json",
	}, "")
	if code != 0 {
		t.Fatalf("vscode legacy dry-run exit = %d, want 0; stdout=%q stderr=%q", code, stdout, stderr)
	}
	plan := decodeJSONObject(t, stdout)
	if got := fieldString(t, adoptEntryByName(t, plan, "legacy-notes"), "action"); got != "adopt" {
		t.Errorf("legacy-notes action = %q, want adopt", got)
	}
	if got := readFileString(t, legacyPath); got != legacy {
		t.Error("vscode legacy dry-run modified the config")
	}
}

func TestSanitizeAndUniqueServerID(t *testing.T) {
	cases := []struct {
		name string
		want string
	}{
		{"notes", "notes"},
		{"My Notes!", "My-Notes"},
		{"...", "server"},
		{"", "server"},
		{"a/b\\c:d", "a-b-c-d"},
		{"under_score-1", "under_score-1"},
	}
	for _, tc := range cases {
		if got := sanitizeServerID(tc.name); got != tc.want {
			t.Errorf("sanitizeServerID(%q) = %q, want %q", tc.name, got, tc.want)
		}
	}
	used := map[string]bool{}
	got := []string{
		uniqueServerID("Notes", used),
		uniqueServerID("notes", used),
		uniqueServerID("my server", used),
		uniqueServerID("my-server", used),
		uniqueServerID("my_server", used),
		uniqueServerID("my server", used),
	}
	want := []string{"Notes", "notes-2", "my-server", "my-server-2", "my_server", "my-server-3"}
	if !slices.Equal(got, want) {
		t.Errorf("unique ids = %v, want %v", got, want)
	}
}

func TestAdoptErrorsAndUsage(t *testing.T) {
	home := t.TempDir()
	project := t.TempDir()

	// Codex TOML is inventory-only; adopt must refuse and leave it untouched.
	codexPath := filepath.Join(home, ".codex", "config.toml")
	codexOriginal := "[mcp_servers.notes]\ncommand = \"python\"\n"
	writeTestFile(t, codexPath, codexOriginal)
	code, stdout, stderr := runCLI(adoptCLIArgs("codex", home, project, "--apply", "--json"), "")
	if code != 1 {
		t.Fatalf("codex adopt exit = %d, want 1; stdout=%q stderr=%q", code, stdout, stderr)
	}
	if !strings.Contains(stderr, "TOML") || !strings.Contains(stderr, "no changes") {
		t.Errorf("codex adopt stderr = %q, want TOML unsupported message", stderr)
	}
	if got := readFileString(t, codexPath); got != codexOriginal {
		t.Error("codex adopt modified config.toml")
	}
	codexResult := decodeJSONObject(t, stdout)
	if fieldBool(t, codexResult, "ok") || !strings.Contains(fieldString(t, codexResult, "error"), "TOML") {
		t.Errorf("codex adopt JSON = %v, want ok false with TOML error", codexResult)
	}

	// Missing config for the selected client.
	code, stdout, stderr = runCLI(adoptCLIArgs("cursor", home, project, "--json"), "")
	if code != 1 {
		t.Fatalf("missing config adopt exit = %d, want 1; stdout=%q stderr=%q", code, stdout, stderr)
	}
	if !strings.Contains(stderr, "no config found for client \"cursor\"") {
		t.Errorf("stderr = %q, want no config found", stderr)
	}
	if res := decodeJSONObject(t, stdout); fieldBool(t, res, "ok") || !strings.Contains(fieldString(t, res, "error"), "no config found") {
		t.Errorf("missing config JSON = %v", res)
	}

	// Explicit missing and malformed config files.
	missing := filepath.Join(home, "nope.json")
	code, _, stderr = runCLI(adoptCLIArgs("cursor", home, project, "--config", missing, "--apply"), "")
	if code != 1 || !strings.Contains(stderr, "read config") {
		t.Fatalf("missing --config exit=%d stderr=%q, want 1 and read config error", code, stderr)
	}
	malformedPath := filepath.Join(home, "malformed.json")
	writeTestFile(t, malformedPath, `{"mcpServers": {"notes": `)
	code, _, stderr = runCLI(adoptCLIArgs("cursor", home, project, "--config", malformedPath, "--apply"), "")
	if code != 1 || !strings.Contains(stderr, "invalid JSON") {
		t.Fatalf("malformed config exit=%d stderr=%q, want 1 and invalid JSON error", code, stderr)
	}
	if got := readFileString(t, malformedPath); got != `{"mcpServers": {"notes": ` {
		t.Error("malformed config was modified")
	}
	if backups := listAdoptBackups(t, malformedPath); len(backups) != 0 {
		t.Errorf("malformed config got backups: %v", backups)
	}

	// Config without the expected server container.
	noServersPath := filepath.Join(home, "empty.json")
	writeTestFile(t, noServersPath, `{"theme": "dark"}`)
	code, _, stderr = runCLI(adoptCLIArgs("cursor", home, project, "--config", noServersPath, "--apply"), "")
	if code != 1 || !strings.Contains(stderr, "no mcpServers object found") {
		t.Fatalf("no-container config exit=%d stderr=%q, want 1 and no mcpServers error", code, stderr)
	}
	// Empty servers map has no target entries.
	emptyServersPath := filepath.Join(home, "empty-servers.json")
	writeTestFile(t, emptyServersPath, `{"mcpServers": {}}`)
	code, stdout, stderr = runCLI(adoptCLIArgs("cursor", home, project, "--config", emptyServersPath, "--apply", "--json"), "")
	if code != 1 || !strings.Contains(stderr, "no stdio server entries to adopt") {
		t.Fatalf("empty servers exit=%d stderr=%q, want 1 and no entries error", code, stderr)
	}
	if res := decodeJSONObject(t, stdout); fieldBool(t, res, "ok") {
		t.Error("empty servers ok = true, want false")
	}
	// vscode without servers/mcpServers.
	vscodePath := filepath.Join(home, "vscode.json")
	writeTestFile(t, vscodePath, `{"inputs": []}`)
	code, _, stderr = runCLI(adoptCLIArgs("vscode", home, project, "--config", vscodePath), "")
	if code != 1 || !strings.Contains(stderr, "no servers or mcpServers object found") {
		t.Fatalf("vscode no container exit=%d stderr=%q", code, stderr)
	}
	// opencode without mcp.servers.
	opencodePath := filepath.Join(home, "opencode.json")
	writeTestFile(t, opencodePath, `{"mcp": {}}`)
	code, _, stderr = runCLI(adoptCLIArgs("opencode", home, project, "--config", opencodePath), "")
	if code != 1 || !strings.Contains(stderr, "no mcp.servers object found") {
		t.Fatalf("opencode no container exit=%d stderr=%q", code, stderr)
	}

	// Usage errors exit 2 with adopt usage.
	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"missing client", []string{"adopt"}, "--client is required"},
		{"empty client", []string{"adopt", "--client="}, "--client is required"},
		{"unknown client", []string{"adopt", "--client", "bogus"}, `unknown client "bogus"`},
		{"unexpected argument", []string{"adopt", "--client", "cursor", "extra"}, `unexpected argument "extra"`},
		{"unknown flag", []string{"adopt", "--client", "cursor", "--bogus"}, `unknown flag "--bogus"`},
		{"empty config", []string{"adopt", "--client", "cursor", "--config="}, "invalid --config"},
		{"empty mcpproof", []string{"adopt", "--client", "cursor", "--mcpproof="}, "invalid --mcpproof"},
		{"bad timeout", []string{"adopt", "--client", "cursor", "--timeout", "0s"}, "invalid --timeout"},
		{"missing client value", []string{"adopt", "--client"}, "requires a value"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, stdout, stderr := runCLI(tc.args, "")
			if code != 2 {
				t.Fatalf("exit = %d, want 2; stdout=%q stderr=%q", code, stdout, stderr)
			}
			if stdout != "" {
				t.Errorf("stdout = %q, want empty", stdout)
			}
			if !strings.Contains(stderr, tc.want) || !strings.Contains(stderr, "usage: mcpproof adopt") {
				t.Errorf("stderr = %q, want %q and adopt usage", stderr, tc.want)
			}
		})
	}
}
