package policy

import (
	"testing"

	"github.com/auditscan-sh/mcpproof/internal/facts"
)

func benchFacts(b *testing.B, p *Policy, withRules bool) facts.Facts {
	b.Helper()
	tool := "read_note"
	f := facts.Facts{
		Schema: facts.SchemaV1, Mode: "enforce", Operation: "tools/call", ToolName: &tool,
		Drift: facts.Drift{Status: "none", Kinds: []string{}}, EffectClass: "read",
		Trust: facts.TrustUser, TrustInputs: facts.TrustInputs{Arguments: facts.TrustUser, SessionWatermark: facts.TrustSystem},
		SensitivityRefs: []string{}, SensitivityClasses: []string{}, EgressExtractions: []facts.EgressExtraction{},
		ArgumentFacts: map[string]any{"path": "/workspace/README.md"},
		Annotations:   []byte(`{"readOnlyHint":true}`),
		ClockTS:       "2026-12-29T00:00:00Z", ApprovalState: facts.ApprovalState{PriorApprovals: []facts.Approval{}},
	}
	if !withRules {
		p.Rules = nil
		p.compiledRules = nil
	}
	return f
}

func BenchmarkEvaluateAllow(b *testing.B) {
	p := policyWith(&testing.T{}, "\nargument_facts:\n  path: path\n")
	f := benchFacts(b, p, false)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_ = Evaluate(p, f)
	}
}

func BenchmarkEvaluateCEL(b *testing.B) {
	p := policyWith(&testing.T{}, `
argument_facts:
  path: path
rules:
  - id: allow-workspace
    when: 'facts.argument_facts.path.startsWith("/workspace/")'
    decision: allow
    reason: workspace only
`)
	f := benchFacts(b, p, true)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_ = Evaluate(p, f)
	}
}
