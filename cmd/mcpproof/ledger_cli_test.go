package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func runObserveOnce(t *testing.T, policyPath, registryPath, lockPath, stateDir string) string {
	t.Helper()
	python := findProgram(t, "python", "python3")
	notes := filepath.Join("..", "..", "fixtures", "servers", "notes", "server.py")
	lines := []string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"cli","version":"1"}}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"echo","arguments":{"text":"leak CANARY-CLI-4242 https://api.example.com/x"}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"echo","arguments":{"text":"hello"}}}`,
	}
	var stdout, stderr bytes.Buffer
	code := run([]string{"wrap", "--observe", "--policy", policyPath, "--registry", registryPath, "--lock", lockPath, "--server", "notes", "--state-dir", stateDir, "--", python, notes}, strings.NewReader(strings.Join(lines, "\n")+"\n"), &stdout, &stderr)
	if code != 0 {
		t.Fatalf("observe wrap exit=%d stderr=%s", code, stderr.String())
	}
	return stdout.String()
}

func TestCLIVerifyLedgerCheckpointAndTamper(t *testing.T) {
	_, lockPath, policyPath, registryPath, stateDir, _ := setupGateCLI(t)
	runObserveOnce(t, policyPath, registryPath, lockPath, stateDir)

	var out, errb bytes.Buffer
	code := run([]string{"verify-ledger", "--state-dir", stateDir, "--json"}, strings.NewReader(""), &out, &errb)
	if code != 0 {
		t.Fatalf("verify-ledger exit=%d stderr=%s", code, errb.String())
	}
	var res map[string]any
	if err := json.Unmarshal(out.Bytes(), &res); err != nil {
		t.Fatalf("verify-ledger json: %v (%s)", err, out.String())
	}
	if res["ok"] != true || res["entries"] != float64(2) || res["pinned"] != false {
		t.Fatalf("unexpected verify-ledger: %s", out.String())
	}
	lim, _ := res["limitations"].([]any)
	if len(lim) != 1 || lim[0] != "no_anti_truncation_without_pinned_checkpoint" {
		t.Fatalf("missing limitation: %s", out.String())
	}
	root, _ := res["root_hash"].(string)
	if len(root) != 64 {
		t.Fatalf("bad root: %s", out.String())
	}

	// Pin a checkpoint outside the state directory.
	dir := t.TempDir()
	pinPath := filepath.Join(dir, "checkpoint.pin.json")
	out.Reset()
	errb.Reset()
	code = run([]string{"checkpoint", "pin", "--state-dir", stateDir, "--out", pinPath, "--json"}, strings.NewReader(""), &out, &errb)
	if code != 0 {
		t.Fatalf("checkpoint pin exit=%d stderr=%s", code, errb.String())
	}
	var pinRes map[string]any
	if err := json.Unmarshal(out.Bytes(), &pinRes); err != nil || pinRes["ok"] != true || pinRes["size"] != float64(2) || pinRes["root_hash"] != root {
		t.Fatalf("unexpected checkpoint pin: %s %v", out.String(), err)
	}

	out.Reset()
	code = run([]string{"verify-ledger", "--state-dir", stateDir, "--pinned-checkpoint", pinPath, "--json"}, strings.NewReader(""), &out, &errb)
	if code != 0 {
		t.Fatalf("pinned verify-ledger exit=%d stderr=%s stdout=%s", code, errb.String(), out.String())
	}
	if err := json.Unmarshal(out.Bytes(), &res); err != nil || res["ok"] != true || res["pinned"] != true || res["pinned_size"] != float64(2) {
		t.Fatalf("unexpected pinned verify: %s", out.String())
	}

	// Append more receipts; old pin must still verify as a prefix.
	runObserveOnce(t, policyPath, registryPath, lockPath, stateDir)
	out.Reset()
	code = run([]string{"verify-ledger", "--state-dir", stateDir, "--pinned-checkpoint", pinPath, "--json"}, strings.NewReader(""), &out, &errb)
	if code != 0 {
		t.Fatalf("prefix pin verify failed: %s", errb.String())
	}

	// Truncate the ledger below pinned size and expect truncation.
	logPath := filepath.Join(stateDir, "decisions.jsonl")
	orig, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimRight(string(orig), "\n"), "\n")
	if len(lines) != 4 {
		t.Fatalf("expected 4 log lines, got %d", len(lines))
	}
	if err := os.WriteFile(logPath, []byte(strings.Join(lines[:1], "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errb.Reset()
	code = run([]string{"verify-ledger", "--state-dir", stateDir, "--pinned-checkpoint", pinPath, "--json"}, strings.NewReader(""), &out, &errb)
	if code != exitFailure {
		t.Fatalf("truncated ledger should fail, got exit=%d out=%s", code, out.String())
	}
	if err := json.Unmarshal(out.Bytes(), &res); err != nil || res["ok"] != false || res["truncated"] != true {
		t.Fatalf("expected truncated result: %s", out.String())
	}

	// Tamper with a receipt field -> chain verification failure.
	restored := strings.Replace(string(orig), `"decision":"allow"`, `"decision":"deny"`, 1)
	if err := os.WriteFile(logPath, []byte(restored), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errb.Reset()
	code = run([]string{"verify-ledger", "--state-dir", stateDir, "--json"}, strings.NewReader(""), &out, &errb)
	if code != exitFailure {
		t.Fatalf("tampered ledger should fail, exit=%d out=%s", code, out.String())
	}
}

func TestCLIReplay(t *testing.T) {
	_, lockPath, policyPath, registryPath, stateDir, _ := setupGateCLI(t)
	runObserveOnce(t, policyPath, registryPath, lockPath, stateDir)

	var out, errb bytes.Buffer
	code := run([]string{"replay", "--state-dir", stateDir, "--policy", policyPath, "--registry", registryPath, "--json"}, strings.NewReader(""), &out, &errb)
	if code != 0 {
		t.Fatalf("replay exit=%d stderr=%s stdout=%s", code, errb.String(), out.String())
	}
	var sum map[string]any
	if err := json.Unmarshal(out.Bytes(), &sum); err != nil {
		t.Fatal(err)
	}
	if sum["ok"] != true || sum["entries"] != float64(2) || sum["matched"] != float64(2) || sum["mismatched"] != float64(0) {
		t.Fatalf("unexpected replay summary: %s", out.String())
	}

	// Replay with a policy that no longer matches the recorded digest fails.
	otherPolicy := strings.Replace(cliPolicyYAML, "name: cli-test", "name: cli-test-v2", 1)
	otherPath := filepath.Join(t.TempDir(), "other.yaml")
	writeNoBOM(t, otherPath, otherPolicy)
	out.Reset()
	errb.Reset()
	code = run([]string{"replay", "--state-dir", stateDir, "--policy", otherPath, "--registry", registryPath, "--json"}, strings.NewReader(""), &out, &errb)
	if code != exitFailure {
		t.Fatalf("replay with different policy should fail, exit=%d out=%s", code, out.String())
	}
	if err := json.Unmarshal(out.Bytes(), &sum); err != nil || sum["ok"] != false || sum["unverifiable"] == float64(0) {
		t.Fatalf("expected unverifiable summary: %s", out.String())
	}

	// Human output path.
	out.Reset()
	code = run([]string{"replay", "--state-dir", stateDir, "--policy", policyPath, "--registry", registryPath}, strings.NewReader(""), &out, &errb)
	if code != 0 || !strings.Contains(out.String(), "matched") || !strings.Contains(out.String(), "replay:") {
		t.Fatalf("human replay output: exit=%d out=%s err=%s", code, out.String(), errb.String())
	}

	// Missing required policy is usage error.
	out.Reset()
	code = run([]string{"replay", "--state-dir", stateDir}, strings.NewReader(""), &out, &errb)
	if code != exitUsage {
		t.Fatalf("missing policy exit=%d", code)
	}
}

func TestNewLedgerCommandHelpAndErrors(t *testing.T) {
	var out, errb bytes.Buffer
	for _, topic := range []string{"verify-ledger", "checkpoint", "replay"} {
		out.Reset()
		if code := run([]string{"help", topic}, strings.NewReader(""), &out, &errb); code != exitSuccess || !strings.Contains(out.String(), topic) {
			t.Fatalf("help %s exit=%d out=%s", topic, code, out.String())
		}
	}
	if code := run([]string{"verify-ledger", "--state-dir", t.TempDir()}, strings.NewReader(""), &out, &errb); code != exitFailure {
		t.Fatalf("missing ledger should fail, got %d", code)
	}
	if code := run([]string{"checkpoint"}, strings.NewReader(""), &out, &errb); code != exitUsage {
		t.Fatalf("checkpoint without subcommand should be usage error, got %d", code)
	}
	if code := run([]string{"checkpoint", "pin", "--state-dir", t.TempDir()}, strings.NewReader(""), &out, &errb); code != exitUsage {
		t.Fatalf("checkpoint pin without --out should be usage error, got %d", code)
	}
}
