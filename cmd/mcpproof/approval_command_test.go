package main

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestSplitCommandLineForApprover(t *testing.T) {
	cases := []struct {
		in   string
		want []string
	}{
		{`C:\tools\mcpproof.exe approve-helper`, []string{`C:\tools\mcpproof.exe`, "approve-helper"}},
		{`"C:\Program Files\MCPProof\mcpproof.exe" approve-helper --no-dialog`, []string{`C:\Program Files\MCPProof\mcpproof.exe`, "approve-helper", "--no-dialog"}},
		{`helper 'arg with spaces' "another arg"`, []string{"helper", "arg with spaces", "another arg"}},
		{"  spaced\tout  ", []string{"spaced", "out"}},
	}
	for _, tc := range cases {
		got, err := splitCommandLine(tc.in)
		if err != nil {
			t.Fatalf("split %q: %v", tc.in, err)
		}
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("split %q = %#v, want %#v", tc.in, got, tc.want)
		}
	}
	if _, err := splitCommandLine(`"unterminated`); err == nil {
		t.Fatal("unterminated quote accepted")
	}
}

func TestApproverArgvAcceptsExistingPathWithSpaces(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "dir with spaces")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	helper := filepath.Join(dir, "approver helper.exe")
	if err := os.WriteFile(helper, []byte("placeholder"), 0o755); err != nil {
		t.Fatal(err)
	}

	// An unquoted existing executable path is kept as one argument even when
	// it contains spaces, so Windows profile paths do not break approvals.
	got, err := approverArgv(helper)
	if err != nil || !reflect.DeepEqual(got, []string{helper}) {
		t.Fatalf("approverArgv(unquoted path) = %#v, %v", got, err)
	}
	// Quoted paths still support arguments.
	got, err = approverArgv(`"` + helper + `" approve-helper --no-dialog`)
	if err != nil || !reflect.DeepEqual(got, []string{helper, "approve-helper", "--no-dialog"}) {
		t.Fatalf("approverArgv(quoted path with args) = %#v, %v", got, err)
	}
	// Commands without an existing single-file match are split as before.
	got, err = approverArgv(`mcpproof-helper-not-on-disk approve-helper`)
	if err != nil || !reflect.DeepEqual(got, []string{"mcpproof-helper-not-on-disk", "approve-helper"}) {
		t.Fatalf("approverArgv(command) = %#v, %v", got, err)
	}
	if _, err := approverArgv("  "); err == nil {
		t.Fatal("empty approver command accepted")
	}
}
