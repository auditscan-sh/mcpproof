package gate

import (
	"encoding/json"
	"strings"
	"testing"
)

const gateLimitsYAML = `
limits:
  - id: refund-budget
    tool: write_note
    metric: sum
    argument: amount
    group_by: ["key"]
    max: 50
    decision: require_approval
    reason: cumulative refund budget exceeded
  - id: write-circuit
    tool: write_note
    metric: calls
    group_by: ["key"]
    max: 3
    decision: deny
    reason: per-key call circuit tripped
`

func writeCall(id int, key string, amount float64) []byte {
	return frame(map[string]any{
		"jsonrpc": "2.0", "id": id, "method": "tools/call",
		"params": map[string]any{"name": "write_note", "arguments": map[string]any{"key": key, "body": "v", "amount": amount}},
	})
}

func TestCumulativeLimitRequiresApprovalAndTracksApprovedCalls(t *testing.T) {
	prompts := 0
	approver := func(ApprovalRequest) (ApprovalResponse, error) {
		prompts++
		return ApprovalResponse{Approved: true, Method: "tty:local-user"}, nil
	}
	f := newFixtureWithPolicy(t, ModeEnforce, approver, testPolicyYAML+gateLimitsYAML)

	// First $48 refund for key K1 is allowed (projected total 48 <= 50).
	if act := f.doClient(t, writeCall(1, "K1", 48)); act.Forward == nil || len(act.ClientReplies) != 0 {
		t.Fatalf("first call = %+v", act)
	}
	if prompts != 0 {
		t.Fatalf("first call prompted: %d", prompts)
	}
	// Second $48 for K1 projects 96 > 50 and requires approval; approval commits
	// the call so a third call cannot slip under the threshold.
	act := f.doClient(t, writeCall(2, "K1", 48))
	if act.Forward == nil || prompts != 1 {
		t.Fatalf("second call: prompts=%d act=%+v", prompts, act)
	}
	act = f.doClient(t, writeCall(3, "K1", 1))
	if act.Forward == nil || prompts != 2 {
		t.Fatalf("third call should still require approval after approved second call: prompts=%d act=%+v", prompts, act)
	}
	// A different key has an independent cumulative budget.
	if act := f.doClient(t, writeCall(4, "K2", 48)); act.Forward == nil || prompts != 2 {
		t.Fatalf("independent key call: prompts=%d act=%+v", prompts, act)
	}
	// Four calls on K3 exceed calls max=3 -> deny circuit.
	for i := 0; i < 3; i++ {
		if act := f.doClient(t, writeCall(10+i, "K3", 0)); act.Forward == nil {
			t.Fatalf("circuit call %d = %+v", i, act)
		}
	}
	circuit := f.doClient(t, writeCall(20, "K3", 0))
	if circuit.Forward != nil || len(circuit.ClientReplies) != 1 {
		t.Fatalf("expected circuit deny: %+v", circuit)
	}
	_, code, msg := errorFromReply(t, circuit.ClientReplies[0])
	if code != CodePolicyDenied || !strings.Contains(msg, "per-key call circuit") {
		t.Fatalf("circuit reply code=%d msg=%q", code, msg)
	}
	entries := f.readLog(t)
	// Receipts: allow, approve+allow, approve+allow, K2 allow, K3 x3 allow,
	// circuit deny = 10.
	if len(entries) != 10 {
		t.Fatalf("entries = %d, want 10", len(entries))
	}
	circuitEntry := entries[len(entries)-1]
	if circuitEntry.Receipt.Decision != "deny" || circuitEntry.Receipt.MatchedRules[0] != "write-circuit" {
		t.Fatalf("circuit receipt = %+v", circuitEntry.Receipt)
	}
	// Facts carry projected usage for replay; the circuit receipt shows 4 calls.
	var lastFacts struct {
		LimitUsage []struct {
			LimitID string `json:"limit_id"`
			Calls   int64  `json:"calls"`
		} `json:"limit_usage"`
	}
	if err := json.Unmarshal(circuitEntry.Facts, &lastFacts); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, u := range lastFacts.LimitUsage {
		if u.LimitID == "write-circuit" && u.Calls == 4 {
			found = true
		}
	}
	if !found {
		t.Fatalf("circuit facts missing projected calls=4: %+v", lastFacts.LimitUsage)
	}
}

func TestLimitDeniedCallDoesNotConsumeBudget(t *testing.T) {
	f := newFixtureWithPolicy(t, ModeEnforce, nil, testPolicyYAML+gateLimitsYAML)
	// No approver: second K1 call hits require_approval and is not forwarded.
	if act := f.doClient(t, writeCall(1, "K1", 48)); act.Forward == nil {
		t.Fatalf("first call = %+v", act)
	}
	denied := f.doClient(t, writeCall(2, "K1", 48))
	if denied.Forward != nil || len(denied.ClientReplies) != 1 {
		t.Fatalf("second call should require approval: %+v", denied)
	}
	_, code, _ := errorFromReply(t, denied.ClientReplies[0])
	if code != CodeApprovalRequired {
		t.Fatalf("code = %d, want approval required", code)
	}
	// Third call with small amount projects 49 <= 50 because the held second
	// call did not commit, so it is allowed.
	if act := f.doClient(t, writeCall(3, "K1", 1)); act.Forward == nil {
		t.Fatalf("third call should be allowed after uncommitted require_approval: %+v", act)
	}
}

func TestLimitDenyObserveModeForwardsAndCommits(t *testing.T) {
	f := newFixtureWithPolicy(t, ModeObserve, nil, testPolicyYAML+gateLimitsYAML)
	for i := 0; i < 4; i++ {
		act := f.doClient(t, writeCall(i+1, "KO", 0))
		if act.Forward == nil {
			t.Fatalf("observe call %d should forward: %+v", i, act)
		}
	}
	entries := f.readLog(t)
	if len(entries) != 4 {
		t.Fatalf("observe entries = %d", len(entries))
	}
	if entries[3].Receipt.Decision != "deny" || entries[3].Receipt.MatchedRules[0] != "write-circuit" {
		t.Fatalf("fourth observe receipt = %+v", entries[3].Receipt)
	}
}
