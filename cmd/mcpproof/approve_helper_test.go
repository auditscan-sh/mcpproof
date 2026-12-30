package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestApproveHelperHelpAndFailClosed(t *testing.T) {
	code, stdout, stderr := runCLI([]string{"approve-helper", "--help"}, "")
	if code != exitSuccess || stderr != "" || !strings.Contains(stdout, "approve-helper") || !strings.Contains(stdout, "--no-dialog") {
		t.Fatalf("help: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	req := map[string]any{
		"tool": "write_note", "rule": "approval-test", "reason": "test approval",
		"summary": "tool write_note; test approval", "required_method": "tty:local-user",
		"arguments": map[string]any{"key": "k1"},
	}
	raw, _ := json.Marshal(req)
	var out, errb bytes.Buffer
	code = run([]string{"approve-helper", "--no-tty", "--no-dialog"}, bytes.NewReader(raw), &out, &errb)
	if code != exitFailure || out.Len() != 0 || !strings.Contains(errb.String(), "no approval UI available") {
		t.Fatalf("no UI: code=%d stdout=%q stderr=%q", code, out.String(), errb.String())
	}
	out.Reset()
	errb.Reset()
	code = run([]string{"approve-helper", "--no-tty", "--no-dialog"}, strings.NewReader("{bad"), &out, &errb)
	if code != exitFailure || !strings.Contains(errb.String(), "invalid request JSON") {
		t.Fatalf("bad JSON: code=%d stdout=%q stderr=%q", code, out.String(), errb.String())
	}
}
