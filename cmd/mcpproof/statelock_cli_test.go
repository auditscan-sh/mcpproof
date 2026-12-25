package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/auditscan-sh/mcpproof/internal/statelock"
)

func TestCLIWrapRefusesLockedStateDirAndReleasesOnExit(t *testing.T) {
	python := findProgram(t, "python", "python3")
	notes := filepath.Join("..", "..", "fixtures", "servers", "notes", "server.py")
	_, lockPath, policyPath, registryPath, stateDir, _ := setupGateCLI(t)

	input := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"cli","version":"1"}}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"notes.read","arguments":{"id":"n1"}}}`,
	}, "\n") + "\n"
	args := []string{"wrap", "--observe", "--policy", policyPath, "--registry", registryPath, "--lock", lockPath, "--server", "notes", "--state-dir", stateDir, "--", python, notes}

	held, err := statelock.Acquire(stateDir)
	if err != nil {
		t.Fatalf("acquire test lock: %v", err)
	}
	var stdout, stderr bytes.Buffer
	if code := run(args, strings.NewReader(input), &stdout, &stderr); code != exitFailure {
		t.Fatalf("wrap with locked state dir exit=%d stdout=%s stderr=%s", code, stdout.String(), stderr.String())
	}
	if !strings.Contains(stderr.String(), "locked") {
		t.Fatalf("wrap error did not explain lock contention: %s", stderr.String())
	}
	if _, err := os.Stat(filepath.Join(stateDir, "commit.key")); !os.IsNotExist(err) {
		t.Fatalf("locked wrap created key material: %v", err)
	}
	if err := held.Release(); err != nil {
		t.Fatalf("release test lock: %v", err)
	}

	stdout.Reset()
	stderr.Reset()
	if code := run(args, strings.NewReader(input), &stdout, &stderr); code != exitSuccess {
		t.Fatalf("wrap after release exit=%d stderr=%s", code, stderr.String())
	}
	if _, err := os.Stat(filepath.Join(stateDir, statelock.LockFileName)); !os.IsNotExist(err) {
		t.Fatalf("state lock left behind after wrap exit: %v", err)
	}
	// A fresh wrap process can acquire the same state dir afterwards.
	stdout.Reset()
	stderr.Reset()
	if code := run(args, strings.NewReader(input), &stdout, &stderr); code != exitSuccess {
		t.Fatalf("second wrap after release exit=%d stderr=%s", code, stderr.String())
	}
}
