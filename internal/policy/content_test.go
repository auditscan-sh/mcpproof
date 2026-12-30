package policy

import (
	"strings"
	"testing"

	"github.com/auditscan-sh/mcpproof/internal/facts"
)

func contentFacts(t *testing.T, p *Policy) facts.Facts {
	t.Helper()
	f := baseFacts(t, p)
	f.Operation = "resources/read"
	f.ToolName = nil
	f.EffectClass = "unclassified"
	f.Privileged = false
	f.Trust = facts.TrustExternalContent
	return f
}

func TestEvaluateContentOperations(t *testing.T) {
	p := testPolicy(t)
	f := contentFacts(t, p)
	// The tool default is deny, but content operations are not governed by
	// tools/defaults: without a matching rule or egress issue they are allowed.
	if out := Evaluate(p, f); out.Decision != "allow" || len(out.MatchedRules) == 0 || out.MatchedRules[0] != "policy.content" {
		t.Fatalf("content default = %+v", out)
	}
	if !IsContentOperation("prompts/get") || !IsContentOperation("sampling/createMessage") || !IsContentOperation("elicitation/create") || IsContentOperation("tools/call") {
		t.Fatal("IsContentOperation classification wrong")
	}

	// I4 still applies to content egress.
	badEgress := f
	badEgress.EgressExtractions = []facts.EgressExtraction{{Host: "evil.test", Scheme: "https", SourceField: "contents[0].text", Kind: "url"}}
	if out := Evaluate(p, badEgress); out.Decision != "deny" || out.MatchedRules[0] != "I4.egress_allowlist" {
		t.Fatalf("content I4 = %+v", out)
	}

	// I2 always denies content (redaction is not implemented for non-tool
	// messages) even when redaction is enabled on the policy.
	pRedact := policyWith(t, "\nredaction:\n  enabled: true\n")
	secretEgress := contentFacts(t, pRedact)
	secretEgress.SensitivityRefs = []string{"vref_0123456789ab"}
	secretEgress.EgressExtractions = []facts.EgressExtraction{{Host: "api.example.com", Scheme: "https", SourceField: "contents[0].text", Kind: "url"}}
	if out := Evaluate(pRedact, secretEgress); out.Decision != "deny" || out.MatchedRules[0] != "I2.secret_egress" {
		t.Fatalf("content I2 = %+v", out)
	}

	// A matching CEL rule can deny content.
	pDeny := policyWith(t, "\nrules:\n  - id: deny.resources\n    when: 'facts.operation == \"resources/read\"'\n    decision: deny\n    reason: resources disabled\n")
	if out := Evaluate(pDeny, contentFacts(t, pDeny)); out.Decision != "deny" || out.MatchedRules[0] != "deny.resources" {
		t.Fatalf("content rule deny = %+v", out)
	}
	// Require_approval and redact rules fail closed as deny for content.
	for _, decision := range []string{"require_approval", "redact"} {
		pr := policyWith(t, "\nrules:\n  - id: r1\n    when: 'facts.operation == \"prompts/get\"'\n    decision: "+decision+"\n    reason: unsupported\n")
		f := contentFacts(t, pr)
		f.Operation = "prompts/get"
		if out := Evaluate(pr, f); out.Decision != "deny" || out.MatchedRules[0] != "r1" || !strings.Contains(out.Reason, "do not support") {
			t.Fatalf("content rule %s = %+v", decision, out)
		}
	}
}
