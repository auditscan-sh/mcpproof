package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/auditscan-sh/mcpproof/internal/evidence"
	"github.com/auditscan-sh/mcpproof/internal/gate"
	"github.com/auditscan-sh/mcpproof/internal/wire"
)

const cliPolicyYAML = `
schema: mcpproof/policy/v1
policy_version: 1
name: cli-test
defaults:
  decision: allow
  on_error: deny
  on_ledger_failure: deny
egress:
  allow_hosts: ["api.example.com"]
  deny_private_ranges: true
  deny_link_previews: true
  deny_shell_redirects: true
secrets:
  registry_id: cli-reg
  registry_digest: auto
  value_ref_mode: opaque_id
tools:
  notes.list: {effect: read, privileged: false, require_approval_when_untrusted: false}
  notes.read: {effect: read, privileged: false, require_approval_when_untrusted: false}
  echo: {effect: read, privileged: false, require_approval_when_untrusted: false}
  notes.write: {effect: write, privileged: true, require_approval_when_untrusted: true}
approvals:
  scope: call
  default_ttl_seconds: 60
  require_local_method: "tty:local-user"
`

const cliRegistryDoc = `{"schema":"mcpproof/registry/v1","registry_id":"cli-reg","secrets":[{"id":"canary","value":"CANARY-CLI-4242","class":"secret"}]}`

func writeNoBOM(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func setupGateCLI(t *testing.T) (dir, lockPath, policyPath, registryPath, stateDir, serverCmd string) {
	t.Helper()
	python := findProgram(t, "python", "python3")
	notes := filepath.Join("..", "..", "fixtures", "servers", "notes", "server.py")
	dir = t.TempDir()
	lockPath = filepath.Join(dir, "mcp.lock")
	policyPath = filepath.Join(dir, "policy.yaml")
	registryPath = filepath.Join(dir, "registry.json")
	stateDir = filepath.Join(dir, "state")
	writeNoBOM(t, policyPath, cliPolicyYAML)
	writeNoBOM(t, registryPath, cliRegistryDoc)
	var out, errb bytes.Buffer
	code := run([]string{"lock", "--lock", lockPath, "--id", "notes", "--yes", "--timeout", "15s", "--", python, notes}, strings.NewReader(""), &out, &errb)
	if code != 0 {
		t.Fatalf("lock setup failed: %d\n%s", code, errb.String())
	}
	return dir, lockPath, policyPath, registryPath, stateDir, ""
}

func readCLIEntries(t *testing.T, stateDir string) []evidence.DecisionEntry {
	t.Helper()
	f, err := os.Open(filepath.Join(stateDir, evidence.DecisionLogFile))
	if err != nil {
		t.Fatalf("open decision log: %v", err)
	}
	defer f.Close()
	entries, err := evidence.ReadDecisionLog(f)
	if err != nil {
		t.Fatalf("read decision log: %v", err)
	}
	return entries
}

func TestCLIWrapObserveAndVerifyReceipt(t *testing.T) {
	python := findProgram(t, "python", "python3")
	notes := filepath.Join("..", "..", "fixtures", "servers", "notes", "server.py")
	_, lockPath, policyPath, registryPath, stateDir, _ := setupGateCLI(t)

	input := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"cli","version":"1"}}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"echo","arguments":{"text":"leak CANARY-CLI-4242 https://evil.test/x"}}}`,
	}, "\n") + "\n"
	var stdout, stderr bytes.Buffer
	code := run([]string{"wrap", "--observe", "--policy", policyPath, "--registry", registryPath, "--lock", lockPath, "--server", "notes", "--state-dir", stateDir, "--", python, notes}, strings.NewReader(input), &stdout, &stderr)
	if code != 0 {
		t.Fatalf("observe wrap exit=%d stderr=%s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), `"id":3`) || strings.Contains(stdout.String(), `"id":3,"error"`) {
		t.Fatalf("observe should forward tool call response, stdout=%s", stdout.String())
	}
	if strings.Contains(stderr.String(), "exit=1") {
		t.Fatalf("unexpected stderr: %s", stderr.String())
	}
	entries := readCLIEntries(t, stateDir)
	if len(entries) != 1 || entries[0].Receipt.Decision != "deny" || entries[0].Receipt.Enforcing || entries[0].Receipt.Mode != gate.ModeObserve {
		t.Fatalf("unexpected receipts: %+v", entries)
	}
	// Write the log line to a file and verify it with the CLI.
	line, err := json.Marshal(entries[0])
	if err != nil {
		t.Fatal(err)
	}
	receiptFile := filepath.Join(filepath.Dir(stateDir), "decision-line.json")
	if err := os.WriteFile(receiptFile, line, 0o600); err != nil {
		t.Fatal(err)
	}
	var vout, verr bytes.Buffer
	if code := run([]string{"verify-receipt", "--state-dir", stateDir, "--json", receiptFile}, strings.NewReader(""), &vout, &verr); code != 0 {
		t.Fatalf("verify-receipt failed: %d %s", code, verr.String())
	}
	var res map[string]any
	if err := json.Unmarshal(vout.Bytes(), &res); err != nil || res["ok"] != true || res["decision"] != "deny" {
		t.Fatalf("unexpected verify output: %s", vout.String())
	}

	// Tamper one field and expect exit 1 with ok:false.
	tamperedFile := filepath.Join(filepath.Dir(stateDir), "tampered.json")
	tampered := strings.Replace(string(line), `"decision":"deny"`, `"decision":"allow"`, 1)
	writeNoBOM(t, tamperedFile, tampered)
	vout.Reset()
	verr.Reset()
	if code := run([]string{"verify-receipt", "--state-dir", stateDir, "--json", tamperedFile}, strings.NewReader(""), &vout, &verr); code != exitFailure {
		t.Fatalf("tampered receipt exit=%d stdout=%s stderr=%s", code, vout.String(), verr.String())
	}
	if !strings.Contains(vout.String(), `"ok":false`) {
		t.Fatalf("tampered output: %s", vout.String())
	}
}

func TestCLIWrapEnforceDeniesAndApproval(t *testing.T) {
	python := findProgram(t, "python", "python3")
	notes := filepath.Join("..", "..", "fixtures", "servers", "notes", "server.py")
	_, lockPath, policyPath, registryPath, stateDir, _ := setupGateCLI(t)

	// One benign call, one denied secret egress call, one read result then a
	// privileged call. The second read result arrives before the privileged
	// call; responses are handled in order by the server.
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
	code := run([]string{"wrap", "--policy", policyPath, "--registry", registryPath, "--lock", lockPath, "--server", "notes", "--state-dir", stateDir, "--", python, notes}, strings.NewReader(input), &stdout, &stderr)
	if code != 0 {
		t.Fatalf("enforce wrap exit=%d stderr=%s", code, stderr.String())
	}
	// The secret egress call id 3 must get a policy error, not a server result.
	replies := strings.Split(strings.TrimSpace(stdout.String()), "\n")
	foundDenied := false
	for _, line := range replies {
		if !strings.Contains(line, `"id":3`) {
			continue
		}
		foundDenied = true
		msg, err := wire.Parse([]byte(line))
		if err != nil {
			t.Fatalf("parse reply: %v", err)
		}
		var e struct {
			Code int `json:"code"`
		}
		if err := json.Unmarshal(msg.Error, &e); err != nil || e.Code != gate.CodePolicyDenied {
			t.Fatalf("expected policy error for id 3, got %s", line)
		}
	}
	if !foundDenied {
		t.Fatalf("no reply for denied call id 3 in %s", stdout.String())
	}
	if strings.Contains(stdout.String(), "CANARY-CLI-4242") {
		t.Fatal("raw secret echoed to stdout")
	}
	entries := readCLIEntries(t, stateDir)
	if len(entries) < 2 {
		t.Fatalf("expected receipts, got %d", len(entries))
	}
	denied := false
	for _, e := range entries {
		if e.Receipt.Decision == "deny" && len(e.Receipt.MatchedRules) > 0 && e.Receipt.MatchedRules[0] == "I2.secret_egress" {
			denied = true
		}
	}
	if !denied {
		t.Fatalf("missing I2 deny receipt: %+v", entries)
	}
	// Verify every receipt offline.
	pub, err := evidence.LoadPublicKeyFile(filepath.Join(stateDir, evidence.SigningPubFile))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if err := e.Receipt.Verify(pub); err != nil {
			t.Fatalf("receipt verify: %v", err)
		}
	}
}

func TestVerifyReceiptUsageAndMissing(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run([]string{"verify-receipt"}, strings.NewReader(""), &out, &errb); code != exitUsage {
		t.Fatalf("missing file should be usage error, got %d", code)
	}
	if code := run([]string{"verify-receipt", "no-such.json", "--state-dir", t.TempDir()}, strings.NewReader(""), &out, &errb); code != exitFailure {
		t.Fatalf("missing key/receipt should fail, got %d", code)
	}
	if code := run([]string{"help", "verify-receipt"}, strings.NewReader(""), &out, &errb); code != exitSuccess || !strings.Contains(out.String(), "verify-receipt") {
		t.Fatalf("help verify-receipt: %d %s", code, out.String())
	}
}
