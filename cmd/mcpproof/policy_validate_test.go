package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPolicyValidateAndTestCommands(t *testing.T) {
	dir := t.TempDir()
	policyPath := filepath.Join(dir, "policy.yaml")
	policyYAML := `schema: mcpproof/policy/v1
policy_version: 1
name: arg-test
defaults:
  decision: deny
  on_error: deny
  on_ledger_failure: deny
egress:
  allow_hosts: []
  deny_private_ranges: true
  deny_link_previews: true
  deny_shell_redirects: true
secrets:
  registry_id: reg
  registry_digest: auto
  value_ref_mode: opaque_id
tools: {}
approvals:
  scope: call
  default_ttl_seconds: 60
  require_local_method: tty:local-user
argument_facts:
  path: file.path
rules:
  - id: allow-workspace
    when: 'facts.argument_facts.path.startsWith("/workspace/")'
    decision: allow
    reason: workspace only
`
	if err := os.WriteFile(policyPath, []byte(policyYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr := runCLI([]string{"policy", "validate", policyPath, "--json"}, "")
	if code != 0 || stderr != "" || !strings.Contains(stdout, `"valid":true`) || !strings.Contains(stdout, `"argument_facts":1`) {
		t.Fatalf("validate: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	code, stdout, stderr = runCLI([]string{"policy", "validate", policyPath}, "")
	if code != 0 || stderr != "" || !strings.Contains(stdout, "policy valid: name=arg-test") {
		t.Fatalf("validate text: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}

	casesPath := filepath.Join(dir, "cases.yaml")
	casesYAML := `cases:
  - name: workspace read allowed
    facts:
      tool_name: read_file
      argument_facts:
        path: /workspace/README.md
    expect:
      decision: allow
      matched_rules: ["allow-workspace"]
  - name: outside workspace denied
    facts:
      tool_name: read_file
      argument_facts:
        path: /etc/passwd
    expect:
      decision: deny
`
	if err := os.WriteFile(casesPath, []byte(casesYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr = runCLI([]string{"policy", "test", "--policy", policyPath, "--cases", casesPath}, "")
	if code != 0 || stderr != "" || !strings.Contains(stdout, "2/2 policy cases passed") {
		t.Fatalf("test pass: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}

	badCasesPath := filepath.Join(dir, "bad-cases.yaml")
	badCases := `cases:
  - name: wrong expectation
    facts:
      tool_name: read_file
      argument_facts:
        path: /etc/passwd
    expect:
      decision: allow
`
	if err := os.WriteFile(badCasesPath, []byte(badCases), 0o600); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr = runCLI([]string{"policy", "test", "--policy", policyPath, "--cases", badCasesPath, "--json"}, "")
	if code != exitFailure || stderr != "" || !strings.Contains(stdout, `"passed":0`) || !strings.Contains(stdout, `"failed":1`) {
		t.Fatalf("test fail: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
}
