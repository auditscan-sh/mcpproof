package gate

import (
	"encoding/json"
	"strings"
	"testing"
)

const approvalUXPolicy = `
rules:
  - id: approval-test
    when: 'facts.tool_name == "write_note"'
    decision: require_approval
    reason: test approval
`

func TestApprovalRequestCarriesRedactedArgumentsAndDestinations(t *testing.T) {
	var got ApprovalRequest
	approver := func(req ApprovalRequest) (ApprovalResponse, error) {
		got = req
		return ApprovalResponse{Approved: true, Method: "tty:local-user"}, nil
	}
	f := newFixtureWithPolicy(t, ModeEnforce, approver, testPolicyYAML+approvalUXPolicy)
	act := f.doClient(t, callFrame(1, "write_note", map[string]any{
		"key":  "k1",
		"body": "see https://api.example.com/x and " + testSecret,
	}))
	if act.Forward == nil {
		t.Fatalf("approved call should forward: %+v", act)
	}
	if got.Tool != "write_note" || got.Rule != "approval-test" || got.RequiredMethod != "tty:local-user" || got.ApprovalScope != "call" || got.TTLSeconds != 60 {
		t.Fatalf("approval request metadata = %+v", got)
	}
	if got.EffectClass != "write" || !got.Privileged {
		t.Fatalf("approval effect metadata = %+v", got)
	}
	if got.CallDigest == "" || !strings.HasPrefix(got.CallDigest, "sha256:") {
		t.Fatalf("call digest = %q", got.CallDigest)
	}
	if len(got.Destinations) != 1 || got.Destinations[0].Host != "api.example.com" {
		t.Fatalf("destinations = %+v", got.Destinations)
	}
	args := string(got.Arguments)
	if !strings.Contains(args, `"key":"k1"`) || !strings.Contains(args, "api.example.com") {
		t.Fatalf("arguments preview missing expected values: %s", args)
	}
	if strings.Contains(args, testSecret) || !strings.Contains(args, "<vref_") {
		t.Fatalf("arguments preview leaked registered value: %s", args)
	}
	// The full request JSON sent to MCPPROOF_APPROVER_CMD must contain the
	// redacted preview and required method, and must not contain the raw canary.
	payload, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(payload), testSecret) || !strings.Contains(string(payload), `"required_method":"tty:local-user"`) {
		t.Fatalf("approval request JSON = %s", payload)
	}
}

func TestApprovalRequestTruncatesLargeArguments(t *testing.T) {
	var got ApprovalRequest
	approver := func(req ApprovalRequest) (ApprovalResponse, error) {
		got = req
		return ApprovalResponse{Approved: false}, nil
	}
	f := newFixtureWithPolicy(t, ModeEnforce, approver, testPolicyYAML+approvalUXPolicy)
	big := strings.Repeat("a", maxApprovalArgumentsBytes+100)
	act := f.doClient(t, callFrame(1, "write_note", map[string]any{"key": "k1", "body": big}))
	if act.Forward != nil {
		t.Fatalf("denied call should not forward: %+v", act)
	}
	if got.ArgumentsNote == "" {
		t.Fatalf("expected truncation note, got %+v", got)
	}
	var truncated struct {
		Truncated bool   `json:"_truncated"`
		Bytes     int    `json:"bytes"`
		Preview   string `json:"preview"`
	}
	if err := json.Unmarshal(got.Arguments, &truncated); err != nil {
		t.Fatalf("truncated preview is not JSON: %v (%s)", err, got.Arguments)
	}
	if !truncated.Truncated || truncated.Bytes <= maxApprovalArgumentsBytes || len(truncated.Preview) == 0 {
		t.Fatalf("bad truncated preview: %+v", truncated)
	}
}
