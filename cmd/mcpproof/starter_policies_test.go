package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestStarterPoliciesValidateAndPassTests(t *testing.T) {
	dir := filepath.Join("..", "..", "policies")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read starter policies: %v", err)
	}
	found := 0
	for _, e := range entries {
		if e.IsDir() || filepath.Ext(e.Name()) != ".yaml" || strings.HasSuffix(e.Name(), ".tests.yaml") {
			continue
		}
		policyPath := filepath.Join(dir, e.Name())
		code, stdout, stderr := runCLI([]string{"policy", "validate", policyPath}, "")
		if code != 0 || stderr != "" || stdout == "" {
			t.Errorf("validate %s: code=%d stdout=%q stderr=%q", e.Name(), code, stdout, stderr)
		}
		testsPath := filepath.Join(dir, e.Name()[:len(e.Name())-len(".yaml")]+".tests.yaml")
		if _, err := os.Stat(testsPath); err == nil {
			code, stdout, stderr = runCLI([]string{"policy", "test", "--policy", policyPath, "--cases", testsPath}, "")
			if code != 0 || stderr != "" || stdout == "" {
				t.Errorf("test %s: code=%d stdout=%q stderr=%q", e.Name(), code, stdout, stderr)
			}
		}
		found++
	}
	if found < 3 {
		t.Fatalf("found only %d starter policies", found)
	}
}
