package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/auditscan-sh/mcpproof/internal/gate"
	"github.com/auditscan-sh/mcpproof/internal/transcript"
)

func TestCLITranscriptStoreAndRecomputeReplay(t *testing.T) {
	python := findProgram(t, "python", "python3")
	notes := filepath.Join("..", "..", "fixtures", "servers", "notes", "server.py")
	dir, lockPath, policyPath, registryPath, stateDir, _ := setupGateCLI(t)
	storePath := filepath.Join(dir, "transcripts.enc")

	lines := []string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"cli","version":"1"}}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"echo","arguments":{"text":"leak CANARY-CLI-4242 https://api.example.com/x"}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"echo","arguments":{"text":"hello"}}}`,
	}
	input := strings.Join(lines, "\n") + "\n"
	old := makeApprover
	makeApprover = func(io.Writer) gate.Approver { return nil }
	defer func() { makeApprover = old }()
	var stdout, stderr bytes.Buffer
	code := run([]string{"wrap", "--policy", policyPath, "--registry", registryPath, "--lock", lockPath, "--server", "notes", "--state-dir", stateDir, "--transcript-store", storePath, "--", python, notes}, strings.NewReader(input), &stdout, &stderr)
	if code != 0 {
		t.Fatalf("wrap with transcript store exit=%d stderr=%s", code, stderr.String())
	}
	if _, err := os.Stat(filepath.Join(stateDir, transcript.KeyFile)); err != nil {
		t.Fatalf("default transcript key not created: %v", err)
	}
	raw, err := os.ReadFile(storePath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "CANARY-CLI-4242") {
		t.Fatal("transcript store contains raw canary in plaintext")
	}
	if !strings.Contains(string(raw), `"alg":"AES-256-GCM"`) {
		t.Fatalf("unexpected transcript store format: %s", raw)
	}

	replayArgs := func(extra ...string) []string {
		args := []string{"replay", "--state-dir", stateDir, "--policy", policyPath, "--registry", registryPath,
			"--lock", lockPath, "--server", "notes", "--recompute-facts", "--transcript-store", storePath, "--json"}
		return append(args, extra...)
	}
	stdout.Reset()
	stderr.Reset()
	code = run(replayArgs(), strings.NewReader(""), &stdout, &stderr)
	if code != 0 {
		t.Fatalf("replay --recompute-facts exit=%d stdout=%s stderr=%s", code, stdout.String(), stderr.String())
	}
	var out struct {
		OK         bool `json:"ok"`
		Entries    int  `json:"entries"`
		Matched    int  `json:"matched"`
		Mismatched int  `json:"mismatched"`
		Recompute  struct {
			OK         bool `json:"ok"`
			Entries    int  `json:"entries"`
			Matched    int  `json:"matched"`
			Mismatched int  `json:"mismatched"`
			Missing    int  `json:"missing"`
		} `json:"recompute"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &out); err != nil {
		t.Fatalf("replay JSON: %v (%s)", err, stdout.String())
	}
	if !out.OK || out.Entries != 2 || out.Matched != 2 || out.Mismatched != 0 {
		t.Fatalf("unexpected replay result: %s", stdout.String())
	}
	if !out.Recompute.OK || out.Recompute.Entries != 2 || out.Recompute.Matched != 2 || out.Recompute.Mismatched != 0 || out.Recompute.Missing != 0 {
		t.Fatalf("unexpected recompute result: %s", stdout.String())
	}

	// Human output includes recompute summary.
	stdout.Reset()
	stderr.Reset()
	code = run([]string{"replay", "--state-dir", stateDir, "--policy", policyPath, "--registry", registryPath,
		"--lock", lockPath, "--server", "notes", "--recompute-facts", "--transcript-store", storePath}, strings.NewReader(""), &stdout, &stderr)
	if code != 0 || !strings.Contains(stdout.String(), "recompute: 2 entries, 2 matched") {
		t.Fatalf("human recompute output exit=%d out=%s err=%s", code, stdout.String(), stderr.String())
	}

	// Default transcript store/key paths under state dir work.
	defaultStore := filepath.Join(stateDir, "transcripts.enc")
	if err := os.WriteFile(defaultStore, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	stderr.Reset()
	code = run([]string{"replay", "--state-dir", stateDir, "--policy", policyPath, "--registry", registryPath,
		"--lock", lockPath, "--server", "notes", "--recompute-facts", "--json"}, strings.NewReader(""), &stdout, &stderr)
	if code != 0 || !strings.Contains(stdout.String(), `"ok":true`) {
		t.Fatalf("default transcript path replay exit=%d out=%s err=%s", code, stdout.String(), stderr.String())
	}

	// Wrong key fails closed.
	otherKeyPath := filepath.Join(dir, "other.key")
	if _, err := transcript.LoadOrCreateKey(otherKeyPath); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	stderr.Reset()
	code = run(replayArgs("--transcript-key", otherKeyPath), strings.NewReader(""), &stdout, &stderr)
	if code != exitFailure {
		t.Fatalf("wrong transcript key should fail, exit=%d out=%s err=%s", code, stdout.String(), stderr.String())
	}
	if !strings.Contains(stderr.String(), "decryption failed") {
		t.Fatalf("unexpected wrong-key error: %s", stderr.String())
	}

	// Tampered ciphertext fails closed.
	tamperedPath := filepath.Join(dir, "tampered.enc")
	tampered := strings.Replace(string(raw), `"ciphertext":"`, `"ciphertext":"AAAA`, 1)
	if err := os.WriteFile(tamperedPath, []byte(tampered), 0o600); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	stderr.Reset()
	code = run([]string{"replay", "--state-dir", stateDir, "--policy", policyPath, "--registry", registryPath,
		"--lock", lockPath, "--server", "notes", "--recompute-facts", "--transcript-store", tamperedPath, "--json"}, strings.NewReader(""), &stdout, &stderr)
	if code != exitFailure {
		t.Fatalf("tampered transcript should fail, exit=%d out=%s err=%s", code, stdout.String(), stderr.String())
	}

	// Dropped transcript record is reported as missing and fails the run.
	parts := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(parts) != 2 {
		t.Fatalf("expected 2 transcript records, got %d", len(parts))
	}
	shortPath := filepath.Join(dir, "short.enc")
	if err := os.WriteFile(shortPath, []byte(parts[0]+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	stderr.Reset()
	code = run([]string{"replay", "--state-dir", stateDir, "--policy", policyPath, "--registry", registryPath,
		"--lock", lockPath, "--server", "notes", "--recompute-facts", "--transcript-store", shortPath, "--json"}, strings.NewReader(""), &stdout, &stderr)
	if code != exitFailure {
		t.Fatalf("missing transcript record should fail, exit=%d out=%s err=%s", code, stdout.String(), stderr.String())
	}
	if !strings.Contains(stdout.String(), `"missing":1`) || !strings.Contains(stdout.String(), `"ok":false`) {
		t.Fatalf("expected missing recompute summary: %s", stdout.String())
	}
}

func TestCLIHTTPWrapFlagErrors(t *testing.T) {
	var out, errb bytes.Buffer
	cases := []struct {
		name string
		args []string
		want int
	}{
		{"missing upstream", []string{"wrap", "--policy", "p.yaml", "--http-listen", "127.0.0.1:0"}, exitUsage},
		{"missing listen", []string{"wrap", "--policy", "p.yaml", "--upstream", "http://127.0.0.1:1/mcp"}, exitUsage},
		{"invalid upstream", []string{"wrap", "--policy", "p.yaml", "--http-listen", "127.0.0.1:0", "--upstream", "ftp://example.com/mcp"}, exitUsage},
		{"http without policy", []string{"wrap", "--http-listen", "127.0.0.1:0", "--upstream", "http://127.0.0.1:1/mcp"}, exitUsage},
		{"http with command", []string{"wrap", "--policy", "p.yaml", "--http-listen", "127.0.0.1:0", "--upstream", "http://127.0.0.1:1/mcp", "--", "true"}, exitUsage},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out.Reset()
			errb.Reset()
			if code := run(tc.args, strings.NewReader(""), &out, &errb); code != tc.want {
				t.Fatalf("exit=%d want %d stderr=%s", code, tc.want, errb.String())
			}
		})
	}
	// Non-loopback bind is refused even with otherwise valid gate inputs.
	_, lockPath, policyPath, registryPath, stateDir, _ := setupGateCLI(t)
	out.Reset()
	errb.Reset()
	code := run([]string{"wrap", "--policy", policyPath, "--registry", registryPath, "--lock", lockPath, "--server", "notes", "--state-dir", stateDir,
		"--http-listen", "0.0.0.0:0", "--upstream", "http://127.0.0.1:1/mcp"}, strings.NewReader(""), &out, &errb)
	if code != exitFailure || (!strings.Contains(errb.String(), "not loopback") && !strings.Contains(errb.String(), "not allowed in HTTP proxy mode")) {
		t.Fatalf("non-loopback bind: exit=%d stderr=%s", code, errb.String())
	}
}

func TestCLITranscriptFlagErrors(t *testing.T) {
	var out, errb bytes.Buffer
	// --transcript-key without a store is a usage error.
	code := run([]string{"wrap", "--policy", "p.yaml", "--transcript-key", "k.key", "--", "true"}, strings.NewReader(""), &out, &errb)
	if code != exitUsage {
		t.Fatalf("--transcript-key without store exit=%d", code)
	}
	// --transcript-store without policy is a usage error because it is a gate flag.
	out.Reset()
	errb.Reset()
	code = run([]string{"wrap", "--transcript-store", "t.enc", "--", "true"}, strings.NewReader(""), &out, &errb)
	if code != exitUsage {
		t.Fatalf("--transcript-store without policy exit=%d", code)
	}
	// Empty store value is rejected.
	out.Reset()
	errb.Reset()
	code = run([]string{"wrap", "--policy", "p.yaml", "--transcript-store=", "--", "true"}, strings.NewReader(""), &out, &errb)
	if code != exitUsage {
		t.Fatalf("empty --transcript-store exit=%d", code)
	}
	// Replay transcript flags without --recompute-facts are refused.
	out.Reset()
	errb.Reset()
	code = run([]string{"replay", "--policy", "p.yaml", "--transcript-store", "t.enc"}, strings.NewReader(""), &out, &errb)
	if code != exitUsage {
		t.Fatalf("replay --transcript-store without --recompute-facts exit=%d", code)
	}
	// Recompute with missing lock fails cleanly.
	out.Reset()
	errb.Reset()
	code = run([]string{"replay", "--policy", "p.yaml", "--recompute-facts", "--lock", filepath.Join(t.TempDir(), "nope.lock")}, strings.NewReader(""), &out, &errb)
	if code != exitFailure {
		t.Fatalf("replay recompute missing lock exit=%d", code)
	}
}
