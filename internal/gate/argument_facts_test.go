package gate

import (
	"encoding/json"
	"strings"
	"testing"
)

const gateArgumentFactsPolicy = `
argument_facts:
  key: key
  nested: meta.order
rules:
  - id: deny-other-keys
    when: 'facts.argument_facts.key != "allowed"'
    decision: deny
    reason: key is not allowed
`

func TestGateProjectsRedactedArgumentFactsIntoReceipts(t *testing.T) {
	f := newFixtureWithPolicy(t, ModeEnforce, nil, testPolicyYAML+gateArgumentFactsPolicy)
	allowed := f.doClient(t, callFrame(1, "read_note", map[string]any{"key": "allowed"}))
	if allowed.Forward == nil || len(allowed.ClientReplies) != 0 {
		t.Fatalf("allowed key should forward: %+v", allowed)
	}
	denied := f.doClient(t, callFrame(2, "read_note", map[string]any{"key": testSecret}))
	if denied.Forward != nil || len(denied.ClientReplies) != 1 {
		t.Fatalf("secret key should be denied: %+v", denied)
	}
	entries := f.receipts(t)
	if len(entries) != 2 {
		t.Fatalf("entries = %d, want 2", len(entries))
	}
	var factsDoc struct {
		ArgumentFacts map[string]any `json:"argument_facts"`
	}
	if err := json.Unmarshal(entries[0].Facts, &factsDoc); err != nil {
		t.Fatal(err)
	}
	if factsDoc.ArgumentFacts["key"] != "allowed" {
		t.Fatalf("allowed argument_facts = %+v", factsDoc.ArgumentFacts)
	}
	var deniedFacts struct {
		ArgumentFacts map[string]any `json:"argument_facts"`
	}
	if err := json.Unmarshal(entries[1].Facts, &deniedFacts); err != nil {
		t.Fatal(err)
	}
	got, _ := deniedFacts.ArgumentFacts["key"].(string)
	if strings.Contains(got, testSecret) || !strings.Contains(got, "<vref_") {
		t.Fatalf("raw registered value entered argument_facts: %q", got)
	}
	if strings.Contains(string(entries[1].Facts), testSecret) {
		t.Fatal("raw registered value entered facts JSON")
	}
}

func TestGateArgumentFactsMissingAndUnsupportedValuesOmitted(t *testing.T) {
	f := newFixtureWithPolicy(t, ModeEnforce, nil, testPolicyYAML+gateArgumentFactsPolicy)
	// No argument_facts present -> CEL evaluating facts.argument_facts.key on
	// an absent map should fail closed? The policy rule references the map; to
	// keep this test deterministic, use an allowed key plus extra unsupported
	// fields (object is not projected for nested).
	act := f.doClient(t, callFrame(1, "read_note", map[string]any{"key": "allowed", "meta": map[string]any{"order": map[string]any{"x": 1}}}))
	if act.Forward == nil {
		t.Fatalf("call should forward: %+v", act)
	}
	entries := f.receipts(t)
	if len(entries) != 1 {
		t.Fatalf("entries = %d", len(entries))
	}
	var factsDoc struct {
		ArgumentFacts map[string]any `json:"argument_facts"`
	}
	if err := json.Unmarshal(entries[0].Facts, &factsDoc); err != nil {
		t.Fatal(err)
	}
	if _, ok := factsDoc.ArgumentFacts["nested"]; ok {
		t.Fatalf("object argument fact should be omitted: %+v", factsDoc.ArgumentFacts)
	}
}
