package policy

import (
	"testing"
)

const argumentFactsYAML = `
argument_facts:
  path: file.path
  repo: repo
rules:
  - id: allow-workspace
    when: 'facts.argument_facts.path.startsWith("/workspace/")'
    decision: allow
    reason: workspace only
  - id: deny-outside-workspace
    when: '!facts.argument_facts.path.startsWith("/workspace/")'
    decision: deny
    reason: outside workspace
`

func TestArgumentFactsValidationAndEvaluation(t *testing.T) {
	p := policyWith(t, argumentFactsYAML)
	if len(p.ArgumentFacts) != 2 || p.ArgumentFacts["path"] != "file.path" {
		t.Fatalf("argument_facts = %+v", p.ArgumentFacts)
	}
	f := baseFacts(t, p)
	f.ToolName = strPtr("read_note")
	f.ArgumentFacts = map[string]any{"path": "/workspace/README.md", "repo": "acme/app"}
	out := Evaluate(p, f)
	if out.Decision != "allow" || len(out.MatchedRules) != 1 || out.MatchedRules[0] != "allow-workspace" {
		t.Fatalf("workspace rule = %+v", out)
	}
	f.ArgumentFacts["path"] = "/etc/passwd"
	out = Evaluate(p, f)
	if out.Decision != "deny" || len(out.MatchedRules) != 1 || out.MatchedRules[0] != "deny-outside-workspace" {
		t.Fatalf("outside workspace should be denied: %+v", out)
	}
}

func TestArgumentFactsRejectsBadNamesAndPaths(t *testing.T) {
	bad := []string{
		"\nargument_facts:\n  bad-key: path\n",
		"\nargument_facts:\n  1path: path\n",
		"\nargument_facts:\n  path: ''\n",
		"\nargument_facts:\n  path: 'file..path'\n",
		"\nargument_facts:\n  path: '.path'\n",
	}
	for i, extra := range bad {
		if _, err := Parse([]byte(validPolicyYAML + extra)); err == nil {
			t.Errorf("bad argument_facts case %d accepted", i)
		}
	}
}

func TestArgumentFactsFactsOmittedWhenNil(t *testing.T) {
	f := baseFacts(t, testPolicy(t))
	if f.ArgumentFacts != nil {
		t.Fatalf("unexpected argument facts: %+v", f.ArgumentFacts)
	}
}
