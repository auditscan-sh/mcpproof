package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/auditscan-sh/mcpproof/internal/version"
	"github.com/auditscan-sh/mcpproof/internal/wire"
)

// lockedBuffer is a goroutine-safe buffer for injected CLI streams. It exposes
// only Write and String so os/exec copies child stderr through Write instead of
// calling a promoted, unsynchronized ReadFrom.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func runCLI(args []string, stdin string) (code int, stdout, stderr string) {
	var out, errOut lockedBuffer
	code = run(args, strings.NewReader(stdin), &out, &errOut)
	return code, out.String(), errOut.String()
}

func TestRunVersionText(t *testing.T) {
	code, stdout, stderr := runCLI([]string{"version"}, "")
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr=%q)", code, stderr)
	}
	if stderr != "" {
		t.Errorf("stderr = %q, want empty", stderr)
	}
	for _, want := range []string{
		fmt.Sprintf("%s %s\n", version.Name, version.Version),
		"Created by AuditScan.sh",
		"Website: https://auditscan.sh",
		"License: Apache-2.0",
		"Source:  https://github.com/auditscan-sh/mcpproof",
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout = %q, want it to contain %q", stdout, want)
		}
	}
	if version.Name != "mcpproof" || version.Version != "dev" {
		t.Errorf("version package = (%q, %q), want defaults (\"mcpproof\", \"dev\") in an unstamped test build", version.Name, version.Version)
	}
}

func TestRunVersionJSON(t *testing.T) {
	code, stdout, stderr := runCLI([]string{"version", "--json"}, "")
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr=%q)", code, stderr)
	}
	if stderr != "" {
		t.Errorf("stderr = %q, want empty", stderr)
	}

	if strings.Count(stdout, "\n") != 1 {
		t.Errorf("stdout has %d newlines, want exactly one JSON line", strings.Count(stdout, "\n"))
	}

	var got map[string]string
	if err := json.Unmarshal([]byte(stdout), &got); err != nil {
		t.Fatalf("stdout is not a JSON object of strings: %v (%q)", err, stdout)
	}
	wantFields := map[string]string{
		"name":        "mcpproof",
		"version":     version.Version,
		"go":          runtime.Version(),
		"os":          runtime.GOOS,
		"arch":        runtime.GOARCH,
		"product":     version.Product,
		"description": version.Description,
		"author":      version.Author,
		"url":         version.URL,
		"source":      version.SourceURL,
		"license":     version.License,
		"license_url": version.LicenseURL,
		"copyright":   version.Copyright,
	}
	if len(got) != len(wantFields) {
		t.Errorf("JSON fields = %d, want exactly %d: %v", len(got), len(wantFields), got)
	}
	for key, value := range wantFields {
		if got[key] != value {
			t.Errorf("JSON %q = %q, want %q", key, got[key], value)
		}
	}
	if !strings.Contains(stdout, `"author":"AuditScan.sh"`) || !strings.Contains(stdout, `"url":"https://auditscan.sh"`) || !strings.Contains(stdout, `"license":"Apache-2.0"`) {
		t.Errorf("version JSON missing attribution metadata: %q", stdout)
	}
}

func TestRunVersionHelpAndErrors(t *testing.T) {
	for _, arg := range []string{"-h", "--help"} {
		t.Run(arg, func(t *testing.T) {
			code, stdout, stderr := runCLI([]string{"version", arg}, "")
			if code != 0 || stderr != "" {
				t.Fatalf("exit=%d stderr=%q, want 0 and empty stderr", code, stderr)
			}
			if !strings.Contains(stdout, "usage: mcpproof version") || !strings.Contains(stdout, "--json") {
				t.Errorf("stdout = %q, want version usage mentioning --json", stdout)
			}
		})
	}

	badArgs := [][]string{
		{"version", "--nope"},
		{"version", "--json=1"},
		{"version", "extra"},
		{"version", "--json", "extra"},
	}
	for _, args := range badArgs {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			code, stdout, stderr := runCLI(args, "")
			if code != 2 {
				t.Fatalf("exit code = %d, want 2", code)
			}
			if stdout != "" {
				t.Errorf("stdout = %q, want empty on usage error", stdout)
			}
			if !strings.Contains(stderr, "mcpproof: version:") || !strings.Contains(stderr, "usage: mcpproof version") {
				t.Errorf("stderr = %q, want an error and version usage", stderr)
			}
		})
	}
}

func TestRunHelp(t *testing.T) {
	tests := []struct {
		name       string
		args       []string
		wantSubstr []string
	}{
		{"help", []string{"help"}, []string{"usage: mcpproof <command>", "wrap", "version", "help"}},
		{"--help", []string{"--help"}, []string{"usage: mcpproof <command>", "wrap", "version", "help"}},
		{"-h", []string{"-h"}, []string{"usage: mcpproof <command>", "wrap", "version", "help"}},
		{"help wrap", []string{"help", "wrap"}, []string{"usage: mcpproof wrap", "--max-message-bytes", "4194304"}},
		{"help version", []string{"help", "version"}, []string{"usage: mcpproof version", "--json"}},
		{"help help", []string{"help", "help"}, []string{"usage: mcpproof <command>"}},
		{"wrap --help", []string{"wrap", "--help"}, []string{"usage: mcpproof wrap", "--max-message-bytes", "4194304"}},
		{"wrap -h", []string{"wrap", "-h"}, []string{"usage: mcpproof wrap"}},
		{"wrap flags then help", []string{"wrap", "--max-message-bytes", "1024", "--help"}, []string{"usage: mcpproof wrap"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			code, stdout, stderr := runCLI(tc.args, "")
			if code != 0 {
				t.Fatalf("exit code = %d, want 0 (stderr=%q)", code, stderr)
			}
			if stderr != "" {
				t.Errorf("stderr = %q, want empty for help", stderr)
			}
			for _, want := range tc.wantSubstr {
				if !strings.Contains(stdout, want) {
					t.Errorf("stdout = %q, want it to contain %q", stdout, want)
				}
			}
		})
	}
}

func TestRunTopLevelUsageErrors(t *testing.T) {
	tests := []struct {
		name      string
		args      []string
		wantError string
	}{
		{"no arguments", nil, "usage: mcpproof <command>"},
		{"unknown command", []string{"bogus"}, `unknown command "bogus"`},
		{"empty command", []string{""}, `unknown command ""`},
		{"unknown option", []string{"--bogus"}, `unknown option "--bogus"`},
		{"unknown help topic", []string{"help", "bogus"}, `unknown help topic "bogus"`},
		{"help with extra argument", []string{"help", "wrap", "extra"}, `unexpected argument "extra"`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			code, stdout, stderr := runCLI(tc.args, "")
			if code != 2 {
				t.Fatalf("exit code = %d, want 2", code)
			}
			if stdout != "" {
				t.Errorf("stdout = %q, want empty on usage error", stdout)
			}
			if !strings.Contains(stderr, tc.wantError) {
				t.Errorf("stderr = %q, want it to contain %q", stderr, tc.wantError)
			}
			if tc.name != "no arguments" && !strings.Contains(stderr, "usage: mcpproof <command>") {
				t.Errorf("stderr = %q, want the general usage text", stderr)
			}
		})
	}
}

func TestRunWrapUsageErrors(t *testing.T) {
	tests := []struct {
		name      string
		args      []string
		wantError string
	}{
		{"missing command", []string{"wrap"}, "missing server command"},
		{"only separator", []string{"wrap", "--"}, "missing server command"},
		{"separator then empty command", []string{"wrap", "--", ""}, "missing server command"},
		{"zero max bytes separate", []string{"wrap", "--max-message-bytes", "0", "--", "echo", "hi"}, "invalid --max-message-bytes \"0\""},
		{"zero max bytes equals", []string{"wrap", "--max-message-bytes=0", "echo"}, "invalid --max-message-bytes \"0\""},
		{"negative max bytes separate", []string{"wrap", "--max-message-bytes", "-5", "echo"}, "invalid --max-message-bytes \"-5\""},
		{"negative max bytes equals", []string{"wrap", "--max-message-bytes=-5", "echo"}, "invalid --max-message-bytes \"-5\""},
		{"non-numeric max bytes", []string{"wrap", "--max-message-bytes", "abc", "echo"}, "invalid --max-message-bytes \"abc\""},
		{"fractional max bytes", []string{"wrap", "--max-message-bytes=1.5", "echo"}, "invalid --max-message-bytes \"1.5\""},
		{"overflowing max bytes", []string{"wrap", "--max-message-bytes=999999999999999999999999"}, "invalid --max-message-bytes"},
		{"empty equals value", []string{"wrap", "--max-message-bytes="}, "invalid --max-message-bytes \"\""},
		{"missing flag value", []string{"wrap", "--max-message-bytes"}, "requires a value"},
		{"flag value looks like separator", []string{"wrap", "--max-message-bytes", "--", "echo"}, "invalid --max-message-bytes \"--\""},
		{"flag value looks like flag", []string{"wrap", "--max-message-bytes", "--max-message-bytes=8", "echo"}, "invalid --max-message-bytes"},
		{"unknown long flag", []string{"wrap", "--bogus", "--", "echo"}, `unknown flag "--bogus"`},
		{"unknown short flag", []string{"wrap", "-x", "echo"}, `unknown flag "-x"`},
		{"dash is not a command", []string{"wrap", "-"}, `unknown flag "-"`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			code, stdout, stderr := runCLI(tc.args, "")
			if code != 2 {
				t.Fatalf("exit code = %d, want 2 (stderr=%q)", code, stderr)
			}
			if stdout != "" {
				t.Errorf("stdout = %q, want empty on usage error", stdout)
			}
			if !strings.Contains(stderr, tc.wantError) {
				t.Errorf("stderr = %q, want it to contain %q", stderr, tc.wantError)
			}
			if !strings.Contains(stderr, "usage: mcpproof wrap") {
				t.Errorf("stderr = %q, want the wrap usage text", stderr)
			}
		})
	}
}

func TestRunWrapStartFailure(t *testing.T) {
	code, stdout, stderr := runCLI([]string{"wrap", "--", "mcpproof-no-such-command-xyz"}, "")
	if code != 1 {
		t.Fatalf("exit code = %d, want 1 (stderr=%q)", code, stderr)
	}
	if stdout != "" {
		t.Errorf("stdout = %q, want empty", stdout)
	}
	if !strings.HasPrefix(stderr, "mcpproof: ") || !strings.Contains(stderr, "mcpproof-no-such-command-xyz") {
		t.Errorf("stderr = %q, want a mcpproof error naming the missing command", stderr)
	}
	if strings.Contains(stderr, "exit=") {
		t.Errorf("stderr = %q, should not report an exit status when the child never started", stderr)
	}
}

func findProgram(t *testing.T, names ...string) string {
	t.Helper()
	for _, name := range names {
		if path, err := exec.LookPath(name); err == nil {
			return path
		}
	}
	t.Skipf("none of %s found on PATH", strings.Join(names, ", "))
	return ""
}

func parseStdoutResponses(t *testing.T, stdout string) map[string]*wire.Message {
	t.Helper()
	if stdout == "" {
		t.Fatal("stdout is empty, want JSON-RPC responses")
	}
	if !strings.HasSuffix(stdout, "\n") {
		t.Fatalf("stdout is not newline terminated: %q", stdout)
	}
	lines := strings.Split(strings.TrimSuffix(stdout, "\n"), "\n")
	byID := make(map[string]*wire.Message, len(lines))
	for i, line := range lines {
		m, err := wire.Parse([]byte(line + "\n"))
		if err != nil {
			t.Fatalf("stdout line %d is not JSON-RPC: %v (%q)", i+1, err, line)
		}
		if !m.IsResponse() {
			t.Fatalf("stdout line %d is %q, want a response: %q", i+1, m.Kind(), line)
		}
		if _, dup := byID[m.IDKey()]; dup {
			t.Fatalf("duplicate response id %s in stdout %q", m.IDKey(), stdout)
		}
		byID[m.IDKey()] = m
	}
	return byID
}

func TestRunWrapFixturePython(t *testing.T) {
	python := findProgram(t, "python", "python3")
	script := filepath.Join("..", "..", "fixtures", "servers", "notes", "server.py")
	if _, err := os.Stat(script); err != nil {
		t.Fatalf("fixture script missing: %v", err)
	}

	input := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"mcpproof-cli-test","version":"0"}}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"ping"}`,
	}, "\n") + "\n"

	forms := []struct {
		name string
		args []string
	}{
		{"separate value after separator", []string{"wrap", "--max-message-bytes", "1048576", "--", python, script}},
		{"equals value before command", []string{"wrap", "--max-message-bytes=1048576", python, script}},
	}
	for _, form := range forms {
		t.Run(form.name, func(t *testing.T) {
			code, stdout, stderr := runCLI(form.args, input)
			if code != 0 {
				t.Fatalf("exit code = %d, want 0; stdout=%q stderr=%q", code, stdout, stderr)
			}
			if want := "mcpproof: exit=0\n"; stderr != want {
				t.Fatalf("stderr = %q, want %q", stderr, want)
			}

			byID := parseStdoutResponses(t, stdout)
			if len(byID) != 2 {
				t.Fatalf("got responses for ids %v, want exactly ids 1 and 2 (stdout=%q)", byID, stdout)
			}

			initResp, ok := byID["1"]
			if !ok {
				t.Fatalf("missing initialize response; stdout=%q", stdout)
			}
			if initResp.Error != nil {
				t.Fatalf("initialize returned error %s", initResp.Error)
			}
			var init struct {
				ProtocolVersion string `json:"protocolVersion"`
				ServerInfo      struct {
					Name string `json:"name"`
				} `json:"serverInfo"`
			}
			if err := json.Unmarshal(initResp.Result, &init); err != nil {
				t.Fatalf("decode initialize result: %v (raw %q)", err, initResp.Result)
			}
			if init.ProtocolVersion != "2025-06-18" {
				t.Errorf("protocolVersion = %q, want 2025-06-18", init.ProtocolVersion)
			}
			if init.ServerInfo.Name != "fixture-notes" {
				t.Errorf("serverInfo.name = %q, want fixture-notes", init.ServerInfo.Name)
			}

			pingResp, ok := byID["2"]
			if !ok {
				t.Fatalf("missing ping response; stdout=%q", stdout)
			}
			if pingResp.Error != nil || string(pingResp.Result) != "{}" {
				t.Errorf("ping response = (result %q, error %q), want result {}", pingResp.Result, pingResp.Error)
			}
		})
	}
}

func TestRunWrapNonZeroChildExit(t *testing.T) {
	python := findProgram(t, "python", "python3")

	t.Run("child exit code becomes CLI failure", func(t *testing.T) {
		code, stdout, stderr := runCLI([]string{"wrap", "--", python, "-c", "import sys; sys.exit(3)"}, "")
		if code != 1 {
			t.Fatalf("exit code = %d, want 1 (stderr=%q)", code, stderr)
		}
		if stdout != "" {
			t.Errorf("stdout = %q, want empty", stdout)
		}
		if stderr != "mcpproof: exit=3\n" {
			t.Errorf("stderr = %q, want %q", stderr, "mcpproof: exit=3\n")
		}
	})

	t.Run("flags after the command belong to the child", func(t *testing.T) {
		args := []string{"wrap", python, "-c", "import sys; sys.exit(4)", "--max-message-bytes", "0"}
		code, stdout, stderr := runCLI(args, "")
		if code != 1 {
			t.Fatalf("exit code = %d, want 1 (stderr=%q)", code, stderr)
		}
		if stdout != "" {
			t.Errorf("stdout = %q, want empty", stdout)
		}
		if stderr != "mcpproof: exit=4\n" {
			t.Errorf("stderr = %q, want %q", stderr, "mcpproof: exit=4\n")
		}
	})
}

func TestRunWrapEnforcesMaxMessageBytes(t *testing.T) {
	python := findProgram(t, "python", "python3")
	script := filepath.Join("..", "..", "fixtures", "servers", "notes", "server.py")
	if _, err := os.Stat(script); err != nil {
		t.Fatalf("fixture script missing: %v", err)
	}

	oversize := `{"jsonrpc":"2.0","id":1,"method":"ping","x-pad":"` + strings.Repeat("x", 128) + `"}`
	ping := `{"jsonrpc":"2.0","id":2,"method":"ping"}`
	input := oversize + "\n" + ping + "\n"

	code, stdout, stderr := runCLI([]string{"wrap", "--max-message-bytes", "128", "--", python, script}, input)
	if code != 0 {
		t.Fatalf("exit code = %d, want 0; stdout=%q stderr=%q", code, stdout, stderr)
	}
	if strings.Contains(stdout, "xxxx") {
		t.Errorf("oversized payload leaked to stdout: %q", stdout)
	}

	byID := parseStdoutResponses(t, stdout)
	if len(byID) != 2 {
		t.Fatalf("got responses for ids %v, want exactly the error and id 2 (stdout=%q)", byID, stdout)
	}
	if _, forwarded := byID["1"]; forwarded {
		t.Error("the oversized request reached the fixture and was answered")
	}
	tooLarge := byID["null"]
	if tooLarge == nil || tooLarge.Error == nil {
		t.Fatalf("missing synthesized error response for the oversized frame; stdout=%q", stdout)
	}
	var rpcErr struct {
		Code int `json:"code"`
	}
	if err := json.Unmarshal(tooLarge.Error, &rpcErr); err != nil {
		t.Fatalf("decode synthesized error: %v (%q)", err, tooLarge.Error)
	}
	if rpcErr.Code != wire.CodeMessageTooLarge {
		t.Errorf("synthesized error code = %d, want %d", rpcErr.Code, wire.CodeMessageTooLarge)
	}
	if pingResp := byID["2"]; pingResp == nil || pingResp.Error != nil || string(pingResp.Result) != "{}" {
		t.Errorf("ping after dropped frame = %+v, want result {}", pingResp)
	}

	// One proxy diagnostic for the dropped frame, then the wrap status line.
	stderrLines := strings.Split(strings.TrimSuffix(stderr, "\n"), "\n")
	if len(stderrLines) != 2 {
		t.Fatalf("stderr lines = %q, want a drop diagnostic and an exit status", stderrLines)
	}
	if !strings.Contains(stderrLines[0], "dropped oversized message from client") {
		t.Errorf("first stderr line = %q, want a dropped-frame diagnostic", stderrLines[0])
	}
	if stderrLines[1] != "mcpproof: exit=0" {
		t.Errorf("last stderr line = %q, want %q", stderrLines[1], "mcpproof: exit=0")
	}
}
