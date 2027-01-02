package main

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/auditscan-sh/mcpproof/internal/version"
)

func TestAboutText(t *testing.T) {
	code, stdout, stderr := runCLI([]string{"about"}, "")
	if code != 0 || stderr != "" {
		t.Fatalf("about exit=%d stderr=%q", code, stderr)
	}
	for _, want := range []string{
		"MCPProof",
		"Local policy gateway for MCP clients with offline-verifiable receipts.",
		"Version:   " + version.Version,
		"Created by AuditScan.sh",
		"Website:   https://auditscan.sh",
		"Source:    https://github.com/auditscan-sh/mcpproof",
		"License:   Apache-2.0",
		"Copyright: Copyright 2026 AuditScan.sh",
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("about stdout missing %q:\n%s", want, stdout)
		}
	}
}

func TestAboutJSON(t *testing.T) {
	code, stdout, stderr := runCLI([]string{"about", "--json"}, "")
	if code != 0 || stderr != "" {
		t.Fatalf("about --json exit=%d stderr=%q", code, stderr)
	}
	var got aboutInfo
	if err := json.Unmarshal([]byte(stdout), &got); err != nil {
		t.Fatalf("parse about JSON: %v\n%s", err, stdout)
	}
	if got.Name != version.Name || got.Product != version.Product || got.Author != "AuditScan.sh" || got.URL != "https://auditscan.sh" || got.License != "Apache-2.0" {
		t.Errorf("about JSON = %+v", got)
	}
	if got.LicenseURL == "" || got.Source == "" || got.Copyright == "" || got.Description == "" {
		t.Errorf("about JSON missing metadata: %+v", got)
	}
}

func TestAboutHelpAndErrors(t *testing.T) {
	code, stdout, stderr := runCLI([]string{"about", "--help"}, "")
	if code != 0 || stderr != "" {
		t.Fatalf("about --help exit=%d stderr=%q", code, stderr)
	}
	for _, want := range []string{"usage: mcpproof about", "--json"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("about help missing %q: %s", want, stdout)
		}
	}
	code, stdout, stderr = runCLI([]string{"about", "--bogus"}, "")
	if code != 2 || stdout != "" || !strings.Contains(stderr, "usage: mcpproof about") {
		t.Fatalf("about bad arg exit=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
}
