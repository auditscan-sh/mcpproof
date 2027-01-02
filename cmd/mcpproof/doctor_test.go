package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestDoctorEmptyMachine(t *testing.T) {
	home := t.TempDir()
	project := t.TempDir()
	code, stdout, stderr := runCLI([]string{"doctor", "--home", home, "--project", project}, "")
	if code != 0 {
		t.Fatalf("doctor exit = %d, want 0; stderr=%q stdout=%q", code, stderr, stdout)
	}
	if stderr != "" {
		t.Errorf("doctor stderr = %q, want empty", stderr)
	}
	for _, want := range []string{
		"mcpproof doctor",
		"version: ",
		"home: " + home,
		"project: " + project,
		"client configs: 0 found / ",
		"servers: 0 (0 stdio, 0 http; 0 wrapped, 0 unwrapped)",
		"result: no local MCP client configs found yet",
		"next steps:",
		"mcpproof adopt --client NAME --config PATH",
		"mcpproof lock",
		"claude-desktop",
		"not found",
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("doctor stdout missing %q:\n%s", want, stdout)
		}
	}
}

func TestDoctorWithConfigAndJSON(t *testing.T) {
	home := t.TempDir()
	project := t.TempDir()
	cfgPath := claudeDesktopConfigPath(runtime.GOOS, home, true, "")
	if err := os.MkdirAll(filepath.Dir(cfgPath), 0o755); err != nil {
		t.Fatal(err)
	}
	cfg := `{"mcpServers":{"notes":{"command":"npx","args":["-y","@example/notes-mcp"]}}}`
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr := runCLI([]string{"doctor", "--home", home, "--project", project, "--json"}, "")
	if code != 0 {
		t.Fatalf("doctor --json exit = %d, want 0; stderr=%q stdout=%q", code, stderr, stdout)
	}
	if stderr != "" {
		t.Errorf("doctor --json stderr = %q, want empty", stderr)
	}
	var report doctorReport
	if err := json.Unmarshal([]byte(stdout), &report); err != nil {
		t.Fatalf("parse doctor JSON: %v\n%s", err, stdout)
	}
	if !report.OK || report.ConfigsFound != 1 || report.Servers != 1 || report.Totals.UnwrappedServers != 1 {
		t.Errorf("doctor JSON = %+v, want ok, 1 config, 1 unwrapped server", report)
	}
	foundSteps := strings.Join(report.NextSteps, "\n")
	for _, want := range []string{"mcpproof adopt --client claude-desktop", "--apply"} {
		if !strings.Contains(foundSteps, want) {
			t.Errorf("doctor next steps missing %q:\n%s", want, foundSteps)
		}
	}

	code, human, stderr := runCLI([]string{"doctor", "--home", home, "--project", project}, "")
	if code != 0 || stderr != "" {
		t.Fatalf("doctor human exit=%d stderr=%q", code, stderr)
	}
	for _, want := range []string{
		"client configs: 1 found / ",
		"claude-desktop",
		"(1 server(s))",
		"1 MCP server(s) found, 1 not wrapped yet",
		"mcpproof adopt --client claude-desktop --apply",
	} {
		if !strings.Contains(human, want) {
			t.Errorf("doctor human missing %q:\n%s", want, human)
		}
	}
}

func TestDoctorHelpAndUsage(t *testing.T) {
	code, stdout, stderr := runCLI([]string{"doctor", "--help"}, "")
	if code != 0 || stderr != "" {
		t.Fatalf("doctor --help exit=%d stderr=%q", code, stderr)
	}
	for _, want := range []string{"usage: mcpproof doctor", "--home", "--project", "--json"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("doctor help missing %q", want)
		}
	}
	code, _, stderr = runCLI([]string{"doctor", "--bogus"}, "")
	if code != 2 || !strings.Contains(stderr, "usage: mcpproof doctor") {
		t.Fatalf("doctor bad flag exit=%d stderr=%q, want usage error", code, stderr)
	}
}

func TestRootHelpAndVersionAliases(t *testing.T) {
	code, stdout, stderr := runCLI([]string{"--help"}, "")
	if code != 0 || stderr != "" {
		t.Fatalf("--help exit=%d stderr=%q", code, stderr)
	}
	for _, want := range []string{"doctor", "Common flows", "mcpproof adopt --client claude-desktop", "mcpproof lock --id my-server", "Run \"mcpproof help <command>\""} {
		if !strings.Contains(stdout, want) {
			t.Errorf("root help missing %q:\n%s", want, stdout)
		}
	}
	code, stdout, stderr = runCLI([]string{"--version"}, "")
	if code != 0 || stderr != "" || !strings.Contains(stdout, "mcpproof ") {
		t.Fatalf("--version exit=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	code, stdout, stderr = runCLI([]string{"-v"}, "")
	if code != 0 || stderr != "" || !strings.Contains(stdout, "mcpproof ") {
		t.Fatalf("-v exit=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	code, stdout, stderr = runCLI([]string{"help", "--help"}, "")
	if code != 0 || stderr != "" || !strings.Contains(stdout, "usage: mcpproof <command>") {
		t.Fatalf("help --help exit=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
}

func TestUnknownCommandSuggestion(t *testing.T) {
	code, stdout, stderr := runCLI([]string{"adpopt"}, "")
	if code != 2 || stdout != "" || !strings.Contains(stderr, `Did you mean "adopt"?`) {
		t.Fatalf("typo suggestion exit=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	code, _, stderr = runCLI([]string{"zzzzzz"}, "")
	if code != 2 || strings.Contains(stderr, "Did you mean") {
		t.Fatalf("nonsense suggestion exit=%d stderr=%q", code, stderr)
	}
}

func TestInventoryShowsReadableEmptyConfig(t *testing.T) {
	home := t.TempDir()
	project := t.TempDir()
	if err := os.WriteFile(filepath.Join(home, ".claude.json"), []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr := runCLI([]string{"inventory", "--home", home, "--project", project}, "")
	if code != 0 || stderr != "" {
		t.Fatalf("inventory exit=%d stderr=%q", code, stderr)
	}
	for _, want := range []string{"no MCP servers found", "configs found: 1", ".claude.json", "(0 server(s))"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("inventory output missing %q:\n%s", want, stdout)
		}
	}
	code, stdout, stderr = runCLI([]string{"inventory", "--home", home, "--project", project, "--json"}, "")
	if code != 0 || stderr != "" {
		t.Fatalf("inventory --json exit=%d stderr=%q", code, stderr)
	}
	var report inventoryReport
	if err := json.Unmarshal([]byte(stdout), &report); err != nil {
		t.Fatalf("parse inventory JSON: %v", err)
	}
	if len(report.Configs) != 1 || report.Configs[0].Client != "claude-code" || report.Configs[0].Servers != 0 {
		t.Errorf("inventory configs = %+v, want one claude-code config with 0 servers", report.Configs)
	}
}

func TestInventoryEmptyHumanOutputAndClientGuidance(t *testing.T) {
	home := t.TempDir()
	project := t.TempDir()

	code, stdout, stderr := runCLI([]string{"inventory", "--home", home, "--project", project}, "")
	if code != 0 || stderr != "" {
		t.Fatalf("inventory empty exit=%d stderr=%q", code, stderr)
	}
	for _, want := range []string{
		"no MCP servers found",
		"checked ",
		"not found",
		"next steps:",
		"mcpproof adopt --client NAME --config PATH",
		"mcpproof lock",
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("empty inventory output missing %q:\n%s", want, stdout)
		}
	}

	code, _, stderr = runCLI([]string{"inventory", "--client", "claude-desktop", "--home", home, "--project", project}, "")
	if code != 1 {
		t.Fatalf("inventory --client missing exit=%d, want 1", code)
	}
	for _, want := range []string{
		`no config found for client "claude-desktop"`,
		"checked:",
		"claude_desktop_config.json",
		"next steps:",
		"mcpproof adopt --client claude-desktop --config PATH",
	} {
		if !strings.Contains(stderr, want) {
			t.Errorf("missing-client inventory stderr missing %q:\n%s", want, stderr)
		}
	}
}
