package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

func writeTestFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(path), err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func testClaudeDesktopConfigPath(home string) string {
	switch runtime.GOOS {
	case "windows":
		return filepath.Join(home, "AppData", "Roaming", "Claude", "claude_desktop_config.json")
	case "darwin":
		return filepath.Join(home, "Library", "Application Support", "Claude", "claude_desktop_config.json")
	default:
		return filepath.Join(home, ".config", "Claude", "claude_desktop_config.json")
	}
}

func inventoryServerByName(t *testing.T, report map[string]any, client, name string) map[string]any {
	t.Helper()
	for _, raw := range fieldArray(t, report, "servers") {
		entry, ok := raw.(map[string]any)
		if !ok {
			t.Fatalf("server entry = %#v, want object", raw)
		}
		if fieldString(t, entry, "client") == client && fieldString(t, entry, "name") == name {
			return entry
		}
	}
	t.Fatalf("server %s/%s not found in inventory report", client, name)
	return nil
}

func stringArrayField(t *testing.T, obj map[string]any, key string) []string {
	t.Helper()
	raw, ok := obj[key]
	if !ok {
		return nil
	}
	arr, ok := raw.([]any)
	if !ok {
		t.Fatalf("JSON %q = %#v, want array", key, raw)
	}
	out := make([]string, 0, len(arr))
	for _, v := range arr {
		s, ok := v.(string)
		if !ok {
			t.Fatalf("JSON %q element = %#v, want string", key, v)
		}
		out = append(out, s)
	}
	return out
}

func hasIssue(t *testing.T, entry map[string]any, want string) bool {
	t.Helper()
	return slices.Contains(stringArrayField(t, entry, "issues"), want)
}

func TestInventoryAllClientsWithTempConfigs(t *testing.T) {
	home := t.TempDir()
	project := t.TempDir()
	claudeDesktopPath := testClaudeDesktopConfigPath(home)
	sharedProjectMCP := filepath.Join(project, ".mcp.json")
	cursorHomePath := filepath.Join(home, ".cursor", "mcp.json")
	cursorProjectPath := filepath.Join(project, ".cursor", "mcp.json")
	opencodePath := filepath.Join(project, "opencode.json")
	codexPath := filepath.Join(home, ".codex", "config.toml")

	writeTestFile(t, claudeDesktopPath, `{
  "theme": "dark",
  "mcpServers": {
    "wrapped-notes": {
      "command": "mcpproof",
      "args": ["wrap", "--observe", "--lock", "mcp.lock", "--server", "notes", "--state-dir", ".mcpproof", "--policy", "policy.yaml", "--", "python", "server.py"]
    },
    "npx-unpinned": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-filesystem", "/tmp"],
      "env": {"GITHUB_TOKEN": "ghp_inventory_secret_value", "PLAIN_SETTING": "plain-env-value"}
    },
    "npx-pinned": {"command": "npx", "args": ["--yes", "@scope/pkg@1.2.3"]},
    "npx-latest": {"command": "npx", "args": ["-y", "some-pkg@latest"]},
    "npx-no-yes": {"command": "npx", "args": ["some-pkg"]},
    "remote-api": {
      "url": "https://mcp.example.com/mcp",
      "headers": {"Authorization": "Bearer header-secret-value", "X-Api-Key": "api-key-secret-value", "X-Trace": "trace-plain"}
    }
  }
}`)
	writeTestFile(t, filepath.Join(home, ".claude.json"), `{"mcpServers": {"claude-notes": {"command": "uvx", "args": ["mcp-server-fetch==1.0.0"]}}}`)
	writeTestFile(t, sharedProjectMCP, `{"mcpServers": {"project-shared": {"command": "uvx", "args": ["--from", "mcp-server-git", "mcp-server-git"]}}}`)
	writeTestFile(t, filepath.Join(home, ".copilot", "mcp-config.json"), `{"mcpServers": {"copilot-local": {"command": "node", "args": ["server.js"]}}}`)
	writeTestFile(t, cursorHomePath, `{"mcpServers": {"wrapped-exe": {"command": "/usr/local/bin/mcpproof", "args": ["wrap", "--", "node", "x.js"]}}}`)
	writeTestFile(t, cursorProjectPath, `{"mcpServers": {"cursor-project": {"command": "npx", "args": ["-y", "@scope/thing@2.0.0"]}}}`)
	writeTestFile(t, filepath.Join(project, ".vscode", "mcp.json"), `{"inputs": [], "servers": {"vscode-uvx": {"type": "stdio", "command": "uvx", "args": ["mcp-server-time"]}}}`)
	writeTestFile(t, opencodePath, `{
  "$schema": "https://opencode.ai/config.json",
  "mcp": {
    "servers": {
      "opencode-local": {
        "type": "local",
        "command": ["npx", "-y", "opencode-tool@1.0.0"],
        "environment": {"OPENCODE_API_KEY": "opencode-secret-env"}
      },
      "opencode-remote": {"type": "remote", "url": "https://opencode.example.com/mcp"}
    }
  }
}`)
	writeTestFile(t, filepath.Join(home, ".gemini", "settings.json"), `{"mcpServers": {"gemini-http": {"httpUrl": "https://gemini.example.com/mcp", "headers": {"X-Goog-Api-Key": "gemini-secret-header"}}}}`)
	writeTestFile(t, codexPath, `model = "gpt-5"

[mcp_servers.notes]
command = "uvx"
args = [
  "mcp-server-notes", # unpinned
]
env = { NOTES_TOKEN = "codex-secret-env", PLAIN = "codex-plain" }

[mcp_servers.remote]
url = "https://codex.example.com/mcp"
http_headers = { Authorization = "Bearer codex-secret-header" }

[mcp_servers."quoted name"]
command = "npx"
args = ["-y", "@scope/thing"]
`)

	secrets := []string{
		"ghp_inventory_secret_value", "plain-env-value", "header-secret-value", "api-key-secret-value",
		"trace-plain", "opencode-secret-env", "gemini-secret-header", "codex-secret-env", "codex-plain",
		"codex-secret-header",
	}

	args := []string{"inventory", "--home", home, "--project", project, "--json"}
	code, stdout, stderr := runCLI(args, "")
	if code != 0 {
		t.Fatalf("inventory exit = %d, want 0; stdout=%q stderr=%q", code, stdout, stderr)
	}
	if stderr != "" {
		t.Errorf("inventory stderr = %q, want empty", stderr)
	}
	for _, secret := range secrets {
		if strings.Contains(stdout, secret) || strings.Contains(stderr, secret) {
			t.Errorf("inventory output leaked config value %q", secret)
		}
	}
	report := decodeJSONObject(t, stdout)
	if !fieldBool(t, report, "ok") {
		t.Errorf("inventory ok = false: %v", report)
	}
	if got := fieldString(t, report, "home"); got != home {
		t.Errorf("home = %q, want %q", got, home)
	}
	if got := fieldString(t, report, "project"); got != project {
		t.Errorf("project = %q, want %q", got, project)
	}
	totals := report["totals"].(map[string]any)
	for key, want := range map[string]int{
		"total_servers": 18, "stdio_servers": 14, "remote_servers": 4, "wrapped_servers": 2, "unwrapped_servers": 16,
	} {
		if got := fieldInt(t, totals, key); got != want {
			t.Errorf("totals.%s = %d, want %d", key, got, want)
		}
	}
	// The only missing candidate is the user-level opencode config; it is
	// reported as skipped in JSON without making the inventory fail.
	skipped := fieldArray(t, report, "skipped")
	if len(skipped) != 1 {
		t.Fatalf("skipped = %v, want one missing opencode path", skipped)
	}
	skipEntry := skipped[0].(map[string]any)
	if got, want := fieldString(t, skipEntry, "path"), filepath.Join(home, ".config", "opencode", "opencode.json"); got != want {
		t.Errorf("skipped path = %q, want %q", got, want)
	}
	if got := fieldString(t, skipEntry, "reason"); got != "not found" {
		t.Errorf("skipped reason = %q, want not found", got)
	}

	// claude-desktop entries and issue detection.
	wrapped := inventoryServerByName(t, report, "claude-desktop", "wrapped-notes")
	if got := fieldString(t, wrapped, "source"); got != claudeDesktopPath {
		t.Errorf("wrapped-notes source = %q, want %q", got, claudeDesktopPath)
	}
	if got := fieldString(t, wrapped, "transport"); got != "stdio" {
		t.Errorf("wrapped-notes transport = %q, want stdio", got)
	}
	if !fieldBool(t, wrapped, "wrapped") {
		t.Error("wrapped-notes wrapped = false, want true")
	}
	if issues := stringArrayField(t, wrapped, "issues"); len(issues) != 0 {
		t.Errorf("wrapped-notes issues = %v, want none", issues)
	}

	unpinned := inventoryServerByName(t, report, "claude-desktop", "npx-unpinned")
	if fieldBool(t, unpinned, "wrapped") {
		t.Error("npx-unpinned wrapped = true, want false")
	}
	for _, want := range []string{"unwrapped", "unpinned_package", "plaintext_secret_env"} {
		if !hasIssue(t, unpinned, want) {
			t.Errorf("npx-unpinned issues = %v, want %q", unpinned["issues"], want)
		}
	}
	if got := stringArrayField(t, unpinned, "env_keys"); !slices.Equal(got, []string{"GITHUB_TOKEN", "PLAIN_SETTING"}) {
		t.Errorf("npx-unpinned env_keys = %v, want [GITHUB_TOKEN PLAIN_SETTING]", got)
	}
	if _, hasEnv := unpinned["env"]; hasEnv {
		t.Errorf("npx-unpinned JSON must not include env values: %v", unpinned)
	}

	pinned := inventoryServerByName(t, report, "claude-desktop", "npx-pinned")
	if got := stringArrayField(t, pinned, "issues"); !slices.Equal(got, []string{"unwrapped"}) {
		t.Errorf("npx-pinned issues = %v, want [unwrapped]", got)
	}
	latest := inventoryServerByName(t, report, "claude-desktop", "npx-latest")
	if !hasIssue(t, latest, "unpinned_package") {
		t.Errorf("npx-latest issues = %v, want unpinned_package", latest["issues"])
	}
	noYes := inventoryServerByName(t, report, "claude-desktop", "npx-no-yes")
	if hasIssue(t, noYes, "unpinned_package") {
		t.Errorf("npx-no-yes issues = %v, want no unpinned_package without -y/--yes", noYes["issues"])
	}

	remote := inventoryServerByName(t, report, "claude-desktop", "remote-api")
	if got := fieldString(t, remote, "transport"); got != "http" {
		t.Errorf("remote-api transport = %q, want http", got)
	}
	if got := fieldString(t, remote, "url"); got != "https://mcp.example.com/mcp" {
		t.Errorf("remote-api url = %q", got)
	}
	if fieldBool(t, remote, "wrapped") {
		t.Error("remote-api wrapped = true, want false")
	}
	for _, want := range []string{"unwrapped", "plaintext_secret_header"} {
		if !hasIssue(t, remote, want) {
			t.Errorf("remote-api issues = %v, want %q", remote["issues"], want)
		}
	}
	if got := stringArrayField(t, remote, "header_names"); !slices.Equal(got, []string{"Authorization", "X-Api-Key", "X-Trace"}) {
		t.Errorf("remote-api header_names = %v, want [Authorization X-Api-Key X-Trace]", got)
	}

	// Shared project .mcp.json is reported once, under claude-code, in an
	// all-client inventory.
	shared := inventoryServerByName(t, report, "claude-code", "project-shared")
	if got := fieldString(t, shared, "source"); got != sharedProjectMCP {
		t.Errorf("project-shared source = %q, want %q", got, sharedProjectMCP)
	}
	if !hasIssue(t, shared, "unpinned_package") {
		t.Errorf("project-shared issues = %v, want unpinned_package", shared["issues"])
	}
	for _, raw := range fieldArray(t, report, "servers") {
		entry := raw.(map[string]any)
		if fieldString(t, entry, "name") == "project-shared" && fieldString(t, entry, "client") != "claude-code" {
			t.Errorf("project-shared duplicated under client %q", fieldString(t, entry, "client"))
		}
	}
	claudeNotes := inventoryServerByName(t, report, "claude-code", "claude-notes")
	if got := stringArrayField(t, claudeNotes, "issues"); !slices.Equal(got, []string{"unwrapped"}) {
		t.Errorf("claude-notes issues = %v, want [unwrapped]", got)
	}

	// cursor: wrapped executable command and project entry.
	cursorWrapped := inventoryServerByName(t, report, "cursor", "wrapped-exe")
	if !fieldBool(t, cursorWrapped, "wrapped") {
		t.Error("wrapped-exe wrapped = false, want true")
	}
	if got := fieldString(t, cursorWrapped, "source"); got != cursorHomePath {
		t.Errorf("wrapped-exe source = %q, want %q", got, cursorHomePath)
	}
	cursorProject := inventoryServerByName(t, report, "cursor", "cursor-project")
	if got := fieldString(t, cursorProject, "source"); got != cursorProjectPath {
		t.Errorf("cursor-project source = %q, want %q", got, cursorProjectPath)
	}
	if got := stringArrayField(t, cursorProject, "issues"); !slices.Equal(got, []string{"unwrapped"}) {
		t.Errorf("cursor-project issues = %v, want [unwrapped]", got)
	}

	// vscode uses the "servers" shape.
	vscode := inventoryServerByName(t, report, "vscode", "vscode-uvx")
	if !hasIssue(t, vscode, "unpinned_package") {
		t.Errorf("vscode-uvx issues = %v, want unpinned_package", vscode["issues"])
	}

	// copilot home config still appears in all-client mode.
	inventoryServerByName(t, report, "copilot", "copilot-local")

	// opencode mcp.servers shape.
	ocLocal := inventoryServerByName(t, report, "opencode", "opencode-local")
	if got := fieldString(t, ocLocal, "command"); got != "npx" {
		t.Errorf("opencode-local command = %q, want npx", got)
	}
	if got := stringArrayField(t, ocLocal, "args"); !slices.Equal(got, []string{"-y", "opencode-tool@1.0.0"}) {
		t.Errorf("opencode-local args = %v", got)
	}
	for _, want := range []string{"unwrapped", "plaintext_secret_env"} {
		if !hasIssue(t, ocLocal, want) {
			t.Errorf("opencode-local issues = %v, want %q", ocLocal["issues"], want)
		}
	}
	if got := stringArrayField(t, ocLocal, "env_keys"); !slices.Equal(got, []string{"OPENCODE_API_KEY"}) {
		t.Errorf("opencode-local env_keys = %v, want [OPENCODE_API_KEY]", got)
	}
	if hasIssue(t, ocLocal, "unpinned_package") {
		t.Errorf("opencode-local pinned package flagged: %v", ocLocal["issues"])
	}
	ocRemote := inventoryServerByName(t, report, "opencode", "opencode-remote")
	if got := fieldString(t, ocRemote, "transport"); got != "http" {
		t.Errorf("opencode-remote transport = %q, want http", got)
	}
	if got := fieldString(t, ocRemote, "url"); got != "https://opencode.example.com/mcp" {
		t.Errorf("opencode-remote url = %q", got)
	}

	// gemini httpUrl with secret header.
	gemini := inventoryServerByName(t, report, "gemini", "gemini-http")
	if got := fieldString(t, gemini, "transport"); got != "http" {
		t.Errorf("gemini-http transport = %q, want http", got)
	}
	if got := fieldString(t, gemini, "url"); got != "https://gemini.example.com/mcp" {
		t.Errorf("gemini-http url = %q", got)
	}
	if !hasIssue(t, gemini, "plaintext_secret_header") {
		t.Errorf("gemini-http issues = %v, want plaintext_secret_header", gemini["issues"])
	}

	// codex TOML.
	codexNotes := inventoryServerByName(t, report, "codex", "notes")
	if got := fieldString(t, codexNotes, "source"); got != codexPath {
		t.Errorf("codex notes source = %q, want %q", got, codexPath)
	}
	for _, want := range []string{"unwrapped", "unpinned_package", "plaintext_secret_env"} {
		if !hasIssue(t, codexNotes, want) {
			t.Errorf("codex notes issues = %v, want %q", codexNotes["issues"], want)
		}
	}
	if got := stringArrayField(t, codexNotes, "env_keys"); !slices.Equal(got, []string{"NOTES_TOKEN", "PLAIN"}) {
		t.Errorf("codex notes env_keys = %v, want [NOTES_TOKEN PLAIN]", got)
	}
	codexRemote := inventoryServerByName(t, report, "codex", "remote")
	if got := fieldString(t, codexRemote, "transport"); got != "http" {
		t.Errorf("codex remote transport = %q, want http", got)
	}
	if got := fieldString(t, codexRemote, "url"); got != "https://codex.example.com/mcp" {
		t.Errorf("codex remote url = %q", got)
	}
	if !hasIssue(t, codexRemote, "plaintext_secret_header") {
		t.Errorf("codex remote issues = %v, want plaintext_secret_header", codexRemote["issues"])
	}
	codexQuoted := inventoryServerByName(t, report, "codex", "quoted name")
	for _, want := range []string{"unwrapped", "unpinned_package"} {
		if !hasIssue(t, codexQuoted, want) {
			t.Errorf("codex quoted name issues = %v, want %q", codexQuoted["issues"], want)
		}
	}

	// Human output summarizes the same data without leaking values.
	code, humanOut, humanErr := runCLI([]string{"inventory", "--home", home, "--project", project}, "")
	if code != 0 {
		t.Fatalf("human inventory exit = %d, want 0; stderr=%q", code, humanErr)
	}
	if humanErr != "" {
		t.Errorf("human inventory stderr = %q, want empty", humanErr)
	}
	for _, want := range []string{
		"home: " + home,
		"claude-desktop/wrapped-notes  stdio  wrapped",
		"issues: unwrapped, unpinned_package, plaintext_secret_env",
		"env keys (values redacted): GITHUB_TOKEN, PLAIN_SETTING",
		"remote-api  http  unwrapped",
		"totals: 18 servers (14 stdio, 4 http), 2 wrapped, 16 unwrapped",
	} {
		if !strings.Contains(humanOut, want) {
			t.Errorf("human inventory stdout missing %q:\n%s", want, humanOut)
		}
	}
	for _, secret := range secrets {
		if strings.Contains(humanOut, secret) || strings.Contains(humanErr, secret) {
			t.Errorf("human inventory leaked config value %q", secret)
		}
	}

	// With --client copilot, the shared project .mcp.json is reported under
	// copilot instead of being de-duplicated away.
	code, copilotOut, copilotErr := runCLI([]string{"inventory", "--client", "copilot", "--home", home, "--project", project, "--json"}, "")
	if code != 0 {
		t.Fatalf("copilot inventory exit = %d, want 0; stdout=%q stderr=%q", code, copilotOut, copilotErr)
	}
	if copilotErr != "" {
		t.Errorf("copilot inventory stderr = %q, want empty", copilotErr)
	}
	copilotReport := decodeJSONObject(t, copilotOut)
	copilotShared := inventoryServerByName(t, copilotReport, "copilot", "project-shared")
	if got := fieldString(t, copilotShared, "source"); got != sharedProjectMCP {
		t.Errorf("copilot project-shared source = %q, want %q", got, sharedProjectMCP)
	}
	inventoryServerByName(t, copilotReport, "copilot", "copilot-local")
	if got := fieldInt(t, copilotReport["totals"].(map[string]any), "total_servers"); got != 2 {
		t.Errorf("copilot total_servers = %d, want 2", got)
	}
	for _, raw := range fieldArray(t, copilotReport, "servers") {
		if client := fieldString(t, raw.(map[string]any), "client"); client != "copilot" {
			t.Errorf("copilot-only inventory included client %q", client)
		}
	}
}

func TestInventoryMalformedConfigsAndClientErrors(t *testing.T) {
	home := t.TempDir()
	project := t.TempDir()
	geminiPath := filepath.Join(home, ".gemini", "settings.json")
	codexPath := filepath.Join(home, ".codex", "config.toml")
	vscodePath := filepath.Join(project, ".vscode", "mcp.json")
	cursorPath := filepath.Join(home, ".cursor", "mcp.json")
	writeTestFile(t, geminiPath, `{"mcpServers": {not json`)
	writeTestFile(t, codexPath, "[mcp_servers.notes\ncommand = \"python\"\n")
	writeTestFile(t, vscodePath, `{"servers": {`)
	writeTestFile(t, cursorPath, `{"mcpServers": {"cursor-ok": {"command": "node", "args": ["server.js"]}}}`)

	code, stdout, stderr := runCLI([]string{"inventory", "--home", home, "--project", project, "--json"}, "")
	if code != 0 {
		t.Fatalf("inventory with malformed files exit = %d, want 0; stdout=%q stderr=%q", code, stdout, stderr)
	}
	for _, want := range []string{
		"mcpproof: inventory: warning: gemini: " + geminiPath + ": skipped:",
		"mcpproof: inventory: warning: codex: " + codexPath + ": skipped:",
		"mcpproof: inventory: warning: vscode: " + vscodePath + ": skipped:",
	} {
		if !strings.Contains(stderr, want) {
			t.Errorf("stderr missing %q:\n%s", want, stderr)
		}
	}
	report := decodeJSONObject(t, stdout)
	if !fieldBool(t, report, "ok") {
		t.Errorf("ok = false, want true: %v", report)
	}
	inventoryServerByName(t, report, "cursor", "cursor-ok")
	if got := fieldInt(t, report["totals"].(map[string]any), "total_servers"); got != 1 {
		t.Errorf("total_servers = %d, want 1", got)
	}
	skipped := fieldArray(t, report, "skipped")
	skippedPaths := map[string]string{}
	for _, raw := range skipped {
		entry := raw.(map[string]any)
		skippedPaths[fieldString(t, entry, "path")] = fieldString(t, entry, "reason")
	}
	for _, p := range []string{geminiPath, codexPath, vscodePath} {
		if reason := skippedPaths[p]; reason == "" {
			t.Errorf("skipped missing %s with a reason: %v", p, skipped)
		}
	}

	// Explicit --client with only a malformed config exits 1 with a clear
	// "no config found" error and a JSON failure object.
	code, stdout, stderr = runCLI([]string{"inventory", "--client", "gemini", "--home", home, "--project", project, "--json"}, "")
	if code != 1 {
		t.Fatalf("gemini inventory exit = %d, want 1; stdout=%q stderr=%q", code, stdout, stderr)
	}
	if !strings.Contains(stderr, "no config found for client \"gemini\"") {
		t.Errorf("stderr = %q, want no config found message", stderr)
	}
	if !strings.Contains(stderr, "warning: gemini:") {
		t.Errorf("stderr = %q, want malformed-file warning", stderr)
	}
	failed := decodeJSONObject(t, stdout)
	if fieldBool(t, failed, "ok") {
		t.Error("failed inventory ok = true, want false")
	}
	if errText := fieldString(t, failed, "error"); !strings.Contains(errText, "no config found") {
		t.Errorf("JSON error = %q, want no config found", errText)
	}
	if servers := fieldArray(t, failed, "servers"); len(servers) != 0 {
		t.Errorf("failed inventory servers = %v, want empty", servers)
	}

	// Explicit --client with no files at all exits 1.
	code, stdout, stderr = runCLI([]string{"inventory", "--client", "claude-desktop", "--home", home, "--project", project}, "")
	if code != 1 {
		t.Fatalf("claude-desktop inventory exit = %d, want 1; stderr=%q", code, stderr)
	}
	if stdout != "" {
		t.Errorf("human failure stdout = %q, want empty", stdout)
	}
	if !strings.Contains(stderr, "skipped claude-desktop:") || !strings.Contains(stderr, "not found") {
		t.Errorf("stderr = %q, want skipped/not found line", stderr)
	}
	if !strings.Contains(stderr, "no config found for client \"claude-desktop\"") {
		t.Errorf("stderr = %q, want no config found", stderr)
	}

	// Readable config with zero servers is a successful empty report.
	emptyHome := t.TempDir()
	emptyProject := t.TempDir()
	writeTestFile(t, filepath.Join(emptyProject, ".vscode", "mcp.json"), `{"servers": {}}`)
	code, stdout, stderr = runCLI([]string{"inventory", "--client", "vscode", "--home", emptyHome, "--project", emptyProject, "--json"}, "")
	if code != 0 {
		t.Fatalf("empty vscode inventory exit = %d, want 0; stdout=%q stderr=%q", code, stdout, stderr)
	}
	if stderr != "" {
		t.Errorf("empty vscode stderr = %q, want empty", stderr)
	}
	emptyReport := decodeJSONObject(t, stdout)
	if !fieldBool(t, emptyReport, "ok") {
		t.Error("empty inventory ok = false, want true")
	}
	if servers := fieldArray(t, emptyReport, "servers"); len(servers) != 0 {
		t.Errorf("empty inventory servers = %v, want empty", servers)
	}
	if got := fieldInt(t, emptyReport["totals"].(map[string]any), "total_servers"); got != 0 {
		t.Errorf("empty total_servers = %d, want 0", got)
	}

	// Malformed individual entries are skipped with a warning while valid
	// entries from the same file are still reported.
	entryHome := t.TempDir()
	writeTestFile(t, filepath.Join(entryHome, ".gemini", "settings.json"), `{"mcpServers": {"bad": {"args": ["x"]}, "good": {"command": "node", "args": ["s.js"]}}}`)
	code, stdout, stderr = runCLI([]string{"inventory", "--client", "gemini", "--home", entryHome, "--project", emptyProject, "--json"}, "")
	if code != 0 {
		t.Fatalf("entry-skip inventory exit = %d, want 0; stdout=%q stderr=%q", code, stdout, stderr)
	}
	if !strings.Contains(stderr, `server "bad" skipped`) {
		t.Errorf("stderr = %q, want skipped entry warning", stderr)
	}
	entryReport := decodeJSONObject(t, stdout)
	inventoryServerByName(t, entryReport, "gemini", "good")
	entrySkipped := fieldArray(t, entryReport, "skipped")
	if len(entrySkipped) != 1 || fieldString(t, entrySkipped[0].(map[string]any), "name") != "bad" {
		t.Errorf("skipped = %v, want one bad entry", entrySkipped)
	}

	// Usage errors.
	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"unknown client", []string{"inventory", "--client", "bogus"}, `unknown client "bogus"`},
		{"unexpected argument", []string{"inventory", "extra"}, `unexpected argument "extra"`},
		{"missing client value", []string{"inventory", "--client"}, "requires a value"},
		{"empty home", []string{"inventory", "--home="}, "invalid --home"},
		{"unknown flag", []string{"inventory", "--bogus"}, `unknown flag "--bogus"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, stdout, stderr := runCLI(tc.args, "")
			if code != 2 {
				t.Fatalf("exit = %d, want 2; stdout=%q stderr=%q", code, stdout, stderr)
			}
			if stdout != "" {
				t.Errorf("stdout = %q, want empty", stdout)
			}
			if !strings.Contains(stderr, tc.want) || !strings.Contains(stderr, "usage: mcpproof inventory") {
				t.Errorf("stderr = %q, want %q and inventory usage", stderr, tc.want)
			}
		})
	}
}

func TestClaudeDesktopConfigPath(t *testing.T) {
	home := filepath.Join("home", "user")
	appData := filepath.Join("appdata", "roaming")
	cases := []struct {
		name         string
		goos         string
		homeExplicit bool
		appData      string
		want         string
	}{
		{"windows explicit home uses AppData under home", "windows", true, appData, filepath.Join(home, "AppData", "Roaming", "Claude", "claude_desktop_config.json")},
		{"windows implicit uses APPDATA", "windows", false, appData, filepath.Join(appData, "Claude", "claude_desktop_config.json")},
		{"windows implicit without APPDATA", "windows", false, "", filepath.Join(home, "AppData", "Roaming", "Claude", "claude_desktop_config.json")},
		{"macOS", "darwin", true, appData, filepath.Join(home, "Library", "Application Support", "Claude", "claude_desktop_config.json")},
		{"linux", "linux", true, appData, filepath.Join(home, ".config", "Claude", "claude_desktop_config.json")},
		{"linux implicit", "linux", false, appData, filepath.Join(home, ".config", "Claude", "claude_desktop_config.json")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := claudeDesktopConfigPath(tc.goos, home, tc.homeExplicit, tc.appData); got != tc.want {
				t.Errorf("claudeDesktopConfigPath(%q, explicit=%v) = %q, want %q", tc.goos, tc.homeExplicit, got, tc.want)
			}
		})
	}
}

func TestPackagePinningAndLauncherArgs(t *testing.T) {
	pinnedCases := []struct {
		spec string
		want bool
	}{
		{"pkg", false},
		{"pkg@latest", false},
		{"pkg@next", false},
		{"pkg@", false},
		{"pkg@1.2.3", true},
		{"pkg@v1.2.3", true},
		{"pkg@2.0.0-beta.1", true},
		{"@scope/name", false},
		{"@scope/name@latest", false},
		{"@scope/name@1.2.3", true},
		{"@scope/name@2.0.0-beta.1", true},
		{"pkg[extra]", false},
		{"pkg[extra]@1.0.0", true},
		{"@scope/pkg[extra]@1.0.0", true},
		{"pkg==1.2.3", true},
		{"pkg==latest", false},
		{"", true},
	}
	for _, tc := range pinnedCases {
		if got := packagePinned(tc.spec); got != tc.want {
			t.Errorf("packagePinned(%q) = %v, want %v", tc.spec, got, tc.want)
		}
	}

	npxCases := []struct {
		args    []string
		wantPkg string
		wantYes bool
	}{
		{[]string{"-y", "@scope/pkg", "--flag"}, "@scope/pkg", true},
		{[]string{"--yes", "pkg@1.0.0"}, "pkg@1.0.0", true},
		{[]string{"pkg"}, "pkg", false},
		{[]string{"-y", "--", "pkg@latest"}, "pkg@latest", true},
		{[]string{"--yes", "--package", "pkg@2.0.0", "cmd"}, "pkg@2.0.0", true},
		{[]string{"--yes", "-p=pkg@3.0.0", "cmd"}, "pkg@3.0.0", true},
		{[]string{"--yes", "--registry", "https://registry.example", "pkg"}, "pkg", true},
		{[]string{}, "", false},
	}
	for _, tc := range npxCases {
		pkg, yes := parseNPXArgs(tc.args)
		if pkg != tc.wantPkg || yes != tc.wantYes {
			t.Errorf("parseNPXArgs(%v) = (%q, %v), want (%q, %v)", tc.args, pkg, yes, tc.wantPkg, tc.wantYes)
		}
	}

	uvxCases := []struct {
		args    []string
		wantPkg string
	}{
		{[]string{"mcp-server-fetch"}, "mcp-server-fetch"},
		{[]string{"mcp-server-fetch@1.0.0", "--flag"}, "mcp-server-fetch@1.0.0"},
		{[]string{"--from", "mcp-server-git", "mcp-server-git"}, "mcp-server-git"},
		{[]string{"--from=tool@1.2.3", "tool"}, "tool@1.2.3"},
		{[]string{"--python", "3.12", "tool@1.0"}, "tool@1.0"},
		{[]string{"--with", "extra", "tool"}, "tool"},
		{[]string{"--", "tool@latest"}, "tool@latest"},
		{[]string{}, ""},
	}
	for _, tc := range uvxCases {
		if got := parseUVXArgs(tc.args); got != tc.wantPkg {
			t.Errorf("parseUVXArgs(%v) = %q, want %q", tc.args, got, tc.wantPkg)
		}
	}

	// Wrapped entries are not flagged for unpinned inner packages; Windows
	// command suffixes and backslash paths are recognized.
	if issues := detectServerIssues("stdio", `C:\Tools\mcpproof.exe`, []string{"wrap", "--", "npx", "-y", "pkg"}, nil, nil); len(issues) != 0 {
		t.Errorf("wrapped Windows command issues = %v, want none", issues)
	}
	if issues := detectServerIssues("stdio", `C:\Program Files\nodejs\npx.cmd`, []string{"-y", "pkg@latest"}, map[string]string{"API_TOKEN": " "}, nil); !slices.Equal(issues, []string{"unwrapped", "unpinned_package"}) {
		t.Errorf("npx.cmd issues = %v, want [unwrapped unpinned_package]", issues)
	}
	if issues := detectServerIssues("stdio", "uvx", []string{"--from", "tool", "tool"}, nil, nil); !slices.Equal(issues, []string{"unwrapped", "unpinned_package"}) {
		t.Errorf("uvx --from issues = %v, want [unwrapped unpinned_package]", issues)
	}
}

func TestParseCodexConfig(t *testing.T) {
	doc := `# Codex config sample
model = "gpt-5"

[features]
some_flag = true

[mcp_servers.notes]
command = "uvx"
args = [
  "mcp-server-notes", # trailing comment
  "--flag",
]
env = { NOTES_TOKEN = "a", PLAIN = 'literal # not comment' }

[mcp_servers.notes.env]
EXTRA = "b"

[mcp_servers.remote]
url = "https://example.com/mcp"

[mcp_servers.remote.http_headers]
Authorization = "Bearer x"

[mcp_servers."quoted.name"]
command = "npx"
args = ["-y", "@scope/pkg"]

[mcp_servers.inline]
command = "python"
args = ['-c', "print(\"hi\")"]
env = { A = "1" }
`
	servers, err := parseCodexConfig([]byte(doc))
	if err != nil {
		t.Fatalf("parseCodexConfig: %v", err)
	}
	if len(servers) != 4 {
		t.Fatalf("servers = %d, want 4: %#v", len(servers), servers)
	}
	notes := servers["notes"]
	if notes == nil || notes.Command != "uvx" || !slices.Equal(notes.Args, []string{"mcp-server-notes", "--flag"}) {
		t.Fatalf("notes = %#v, want command uvx with args [mcp-server-notes --flag]", notes)
	}
	if notes.Env["NOTES_TOKEN"] != "a" || notes.Env["PLAIN"] != "literal # not comment" || notes.Env["EXTRA"] != "b" {
		t.Errorf("notes env = %v", notes.Env)
	}
	remote := servers["remote"]
	if remote == nil || remote.URL != "https://example.com/mcp" || remote.Headers["Authorization"] != "Bearer x" {
		t.Errorf("remote = %#v, want url and Authorization header", remote)
	}
	quoted := servers["quoted.name"]
	if quoted == nil || quoted.Command != "npx" || !slices.Equal(quoted.Args, []string{"-y", "@scope/pkg"}) {
		t.Errorf("quoted.name = %#v", quoted)
	}
	inline := servers["inline"]
	if inline == nil || inline.Command != "python" || !slices.Equal(inline.Args, []string{"-c", `print("hi")`}) || inline.Env["A"] != "1" {
		t.Errorf("inline = %#v", inline)
	}

	// Inline top-level entries under [mcp_servers] are also understood.
	inlineTop, err := parseCodexConfig([]byte("[mcp_servers]\nnotes = { command = \"node\", args = [\"s.js\"] }\n"))
	if err != nil {
		t.Fatalf("parse inline mcp_servers: %v", err)
	}
	if s := inlineTop["notes"]; s == nil || s.Command != "node" || !slices.Equal(s.Args, []string{"s.js"}) {
		t.Errorf("inline top-level notes = %#v", s)
	}

	badDocs := []string{
		"[mcp_servers.notes\ncommand = \"python\"\n",
		"[mcp_servers.notes]\ncommand = \"python\n",
		"[mcp_servers.notes]\nargs = [\"a\", \"b\"\n",
		"[mcp_servers.notes]\ncommand = \"python\"\nargs = [\"unterminated]\n",
		"[mcp_servers.notes]\ncommand = { bad = }\n",
		"[mcp_servers.notes]\ncommand = \"python\"\nargs = \"not-an-array\"\n",
	}
	for _, bad := range badDocs {
		if _, err := parseCodexConfig([]byte(bad)); err == nil {
			t.Errorf("parseCodexConfig(%q) succeeded, want error", bad)
		}
	}
}

func TestInventoryVSCodeShapes(t *testing.T) {
	// vscode prefers a non-empty "servers" map and falls back to "mcpServers".
	home := t.TempDir()
	project := t.TempDir()
	configPath := filepath.Join(project, ".vscode", "mcp.json")
	writeTestFile(t, configPath, `{"servers": {"modern": {"type": "stdio", "command": "node", "args": ["m.js"]}}, "mcpServers": {"legacy": {"command": "node", "args": ["l.js"]}}}`)
	code, stdout, stderr := runCLI([]string{"inventory", "--client", "vscode", "--home", home, "--project", project, "--json"}, "")
	if code != 0 {
		t.Fatalf("vscode inventory exit = %d, want 0; stdout=%q stderr=%q", code, stdout, stderr)
	}
	report := decodeJSONObject(t, stdout)
	inventoryServerByName(t, report, "vscode", "modern")
	if servers := fieldArray(t, report, "servers"); len(servers) != 1 {
		t.Errorf("servers = %v, want only the preferred servers entry", servers)
	}

	writeTestFile(t, configPath, `{"mcpServers": {"legacy": {"command": "node", "args": ["l.js"]}}}`)
	code, stdout, stderr = runCLI([]string{"inventory", "--client", "vscode", "--home", home, "--project", project, "--json"}, "")
	if code != 0 {
		t.Fatalf("vscode legacy inventory exit = %d, want 0; stdout=%q stderr=%q", code, stdout, stderr)
	}
	report = decodeJSONObject(t, stdout)
	inventoryServerByName(t, report, "vscode", "legacy")

	// A non-object servers member is malformed and skipped with a warning.
	writeTestFile(t, configPath, `{"servers": ["not-an-object"]}`)
	code, stdout, stderr = runCLI([]string{"inventory", "--client", "vscode", "--home", home, "--project", project, "--json"}, "")
	if code != 1 {
		t.Fatalf("vscode malformed inventory exit = %d, want 1; stdout=%q stderr=%q", code, stdout, stderr)
	}
	if !strings.Contains(stderr, `"servers" must be an object`) || !strings.Contains(stderr, "no config found for client \"vscode\"") {
		t.Errorf("stderr = %q, want servers-type warning and no config found", stderr)
	}
}

func TestInventoryJSONKeys(t *testing.T) {
	// Guard the documented JSON shape for the report and each server entry.
	home := t.TempDir()
	project := t.TempDir()
	writeTestFile(t, filepath.Join(home, ".cursor", "mcp.json"), `{"mcpServers": {"notes": {"command": "npx", "args": ["-y", "pkg"]}}}`)
	code, stdout, stderr := runCLI([]string{"inventory", "--client", "cursor", "--home", home, "--project", project, "--json"}, "")
	if code != 0 {
		t.Fatalf("inventory exit = %d, want 0; stderr=%q", code, stderr)
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal([]byte(stdout), &raw); err != nil {
		t.Fatalf("stdout is not JSON: %v", err)
	}
	for _, key := range []string{"ok", "servers", "skipped", "totals"} {
		if _, ok := raw[key]; !ok {
			t.Errorf("report missing top-level key %q: %s", key, stdout)
		}
	}
	var servers []map[string]json.RawMessage
	if err := json.Unmarshal(raw["servers"], &servers); err != nil || len(servers) != 1 {
		t.Fatalf("servers = %s (err %v), want one entry", raw["servers"], err)
	}
	for _, key := range []string{"client", "name", "source", "transport", "command", "args", "wrapped", "issues"} {
		if _, ok := servers[0][key]; !ok {
			t.Errorf("server entry missing key %q: %v", key, servers[0])
		}
	}
	var totals map[string]json.RawMessage
	if err := json.Unmarshal(raw["totals"], &totals); err != nil {
		t.Fatalf("totals = %s (err %v)", raw["totals"], err)
	}
	for _, key := range []string{"total_servers", "stdio_servers", "remote_servers", "wrapped_servers", "unwrapped_servers"} {
		if _, ok := totals[key]; !ok {
			t.Errorf("totals missing key %q: %v", key, totals)
		}
	}
}
