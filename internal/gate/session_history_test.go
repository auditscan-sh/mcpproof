package gate

import (
	"encoding/json"
	"strings"
	"testing"
)

const gateSessionHistoryPolicy = `
session_history:
  max_events: 2
rules:
  - id: approval-gated-after-read
    when: 'facts.tool_name == "gated_read" && facts.session_history.exists(e, e.operation == "tools/call" && e.tool_name == "read_note")'
    decision: require_approval
    reason: gated read after private read
`

func TestSessionHistorySequenceRuleAndReplayFacts(t *testing.T) {
	f := newFixtureWithPolicy(t, ModeEnforce, nil, testPolicyYAML+gateSessionHistoryPolicy)
	if act := f.doClient(t, callFrame(1, "gated_read", nil)); act.Forward == nil {
		t.Fatalf("first gated_read should forward: %+v", act)
	}
	if act := f.doClient(t, callFrame(2, "read_note", map[string]any{"key": "k"})); act.Forward == nil {
		t.Fatalf("read_note should forward: %+v", act)
	}
	third := f.doClient(t, callFrame(3, "gated_read", nil))
	if third.Forward != nil || len(third.ClientReplies) != 1 {
		t.Fatalf("gated_read after read_note should require approval: %+v", third)
	}
	_, code, msg := errorFromReply(t, third.ClientReplies[0])
	if code != CodeApprovalRequired || !strings.Contains(msg, "gated read after private read") {
		t.Fatalf("sequence denial code=%d msg=%q", code, msg)
	}
	entries := f.receipts(t)
	if len(entries) != 3 {
		t.Fatalf("entries = %d, want 3", len(entries))
	}
	// First receipt has no history; third receipt has the two bounded prior events.
	var firstFacts, thirdFacts struct {
		SessionHistory []struct {
			ToolName string `json:"tool_name"`
			Decision string `json:"decision"`
		} `json:"session_history"`
	}
	if err := json.Unmarshal(entries[0].Facts, &firstFacts); err != nil {
		t.Fatal(err)
	}
	if len(firstFacts.SessionHistory) != 0 {
		t.Fatalf("first call history = %+v, want empty", firstFacts.SessionHistory)
	}
	if err := json.Unmarshal(entries[2].Facts, &thirdFacts); err != nil {
		t.Fatal(err)
	}
	if len(thirdFacts.SessionHistory) != 2 || thirdFacts.SessionHistory[0].ToolName != "gated_read" || thirdFacts.SessionHistory[1].ToolName != "read_note" {
		t.Fatalf("third call history = %+v", thirdFacts.SessionHistory)
	}
	if entries[2].Receipt.Decision != "require_approval" || entries[2].Receipt.MatchedRules[0] != "approval-gated-after-read" {
		t.Fatalf("third receipt = %+v", entries[2].Receipt)
	}
}

func TestSessionHistoryDisabledByDefault(t *testing.T) {
	f := newFixture(t, ModeEnforce, nil)
	if act := f.doClient(t, callFrame(1, "read_note", map[string]any{"key": "k"})); act.Forward == nil {
		t.Fatalf("read_note should forward: %+v", act)
	}
	if act := f.doClient(t, callFrame(2, "read_note", map[string]any{"key": "k2"})); act.Forward == nil {
		t.Fatalf("second read_note should forward: %+v", act)
	}
	entries := f.receipts(t)
	for i, e := range entries {
		if strings.Contains(string(e.Facts), "session_history") {
			t.Fatalf("receipt %d has session_history despite not opting in", i)
		}
	}
}
