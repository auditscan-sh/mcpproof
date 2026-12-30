package policy

import (
	"testing"

	"github.com/auditscan-sh/mcpproof/internal/facts"
)

const limitsYAML = `
limits:
  - id: refund-budget
    tool: read_note
    metric: sum
    argument: amount
    group_by: ["order_id"]
    max: 50
    decision: require_approval
    reason: cumulative refund budget exceeded
  - id: call-circuit
    tool: read_note
    metric: calls
    group_by: ["order_id"]
    max: 3
    decision: deny
    reason: per-order call circuit tripped
  - id: all-tools-calls
    tool: "*"
    metric: calls
    max: 10
    decision: deny
    reason: global call cap
`

func TestLimitPolicyValidation(t *testing.T) {
	if p := policyWith(t, limitsYAML); len(p.Limits) != 3 {
		t.Fatalf("limits = %d", len(p.Limits))
	}
	bad := []string{
		"\nlimits:\n  - {id: x, tool: read_note, metric: calls, max: 1, decision: deny, reason: r}\n  - {id: x, tool: read_note, metric: calls, max: 2, decision: deny, reason: r}",
		"\nlimits:\n  - {id: x, tool: read_note, metric: nope, max: 1, decision: deny, reason: r}",
		"\nlimits:\n  - {id: x, tool: read_note, metric: sum, max: 1, decision: deny, reason: r}",
		"\nlimits:\n  - {id: x, tool: read_note, metric: calls, argument: amount, max: 1, decision: deny, reason: r}",
		"\nlimits:\n  - {id: x, tool: read_note, metric: calls, max: 1.5, decision: deny, reason: r}",
		"\nlimits:\n  - {id: x, tool: read_note, metric: calls, max: -1, decision: deny, reason: r}",
		"\nlimits:\n  - {id: x, tool: read_note, metric: calls, max: 1, decision: allow, reason: r}",
		"\nlimits:\n  - {id: x, tool: read_note, metric: calls, max: 1, decision: deny, reason: ''}",
		"\nlimits:\n  - {id: x, tool: '', metric: calls, max: 1, decision: deny, reason: r}",
	}
	for i, extra := range bad {
		if _, err := Parse([]byte(validPolicyYAML + extra)); err == nil {
			t.Errorf("bad limits case %d accepted", i)
		}
	}
}

func TestProjectAndEvaluateLimits(t *testing.T) {
	p := policyWith(t, limitsYAML)
	state := map[string]map[string]LimitCounter{}
	f := baseFacts(t, p)
	f.ToolName = strPtr("read_note")

	// First $48 refund for order O1 is within the $50 cumulative budget.
	u1 := ProjectLimitUsage(p, "read_note", map[string]any{"order_id": "O1", "amount": float64(48)}, state)
	if len(u1) != 3 {
		t.Fatalf("usage entries = %+v", u1)
	}
	f.LimitUsage = u1
	if out := Evaluate(p, f); out.Decision != "allow" {
		t.Fatalf("first refund = %+v", out)
	}
	commit := func(usage []facts.LimitUsage) {
		for _, u := range usage {
			if state[u.LimitID] == nil {
				state[u.LimitID] = map[string]LimitCounter{}
			}
			state[u.LimitID][u.Subject] = LimitCounter{Calls: u.Calls, Total: u.Total}
		}
	}
	commit(u1)

	// Second $48 refund for the same order projects $96 -> require_approval.
	u2 := ProjectLimitUsage(p, "read_note", map[string]any{"order_id": "O1", "amount": float64(48)}, state)
	f.LimitUsage = u2
	out := Evaluate(p, f)
	if out.Decision != "require_approval" || len(out.MatchedRules) != 1 || out.MatchedRules[0] != "refund-budget" {
		t.Fatalf("second refund = %+v", out)
	}
	// A different order has an independent budget.
	uOther := ProjectLimitUsage(p, "read_note", map[string]any{"order_id": "O2", "amount": float64(48)}, state)
	f.LimitUsage = uOther
	if out := Evaluate(p, f); out.Decision != "allow" {
		t.Fatalf("other order refund = %+v", out)
	}

	// Calls metric trips a deny after max calls for one subject; deny wins over
	// a require_approval limit violation in the same call.
	state = map[string]map[string]LimitCounter{
		"call-circuit": {`[["v","O3"]]`: {Calls: 3}},
	}
	u3 := ProjectLimitUsage(p, "read_note", map[string]any{"order_id": "O3", "amount": float64(48)}, state)
	f.LimitUsage = u3
	out = Evaluate(p, f)
	if out.Decision != "deny" {
		t.Fatalf("call circuit = %+v", out)
	}
}

func TestLimitsOnlyApplyToMatchingToolAndUsageFact(t *testing.T) {
	p := policyWith(t, limitsYAML)
	f := baseFacts(t, p)
	f.ToolName = strPtr("echo")
	// No limit_usage recorded for echo: limits are not silently re-applied.
	if out := Evaluate(p, f); out.Decision != "deny" {
		// echo is not in validPolicyYAML tools, so default deny still applies.
		t.Fatalf("echo default = %+v", out)
	}
	if got := ProjectLimitUsage(p, "echo", map[string]any{}, nil); len(got) != 1 || got[0].LimitID != "all-tools-calls" {
		t.Fatalf("wildcard usage = %+v", got)
	}
}
