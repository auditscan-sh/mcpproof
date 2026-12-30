package gate

import (
	"strings"
	"testing"
)

func TestRegisteredValueInJSONObjectKeyIsInspected(t *testing.T) {
	f := newFixture(t, ModeEnforce, nil)
	act := f.doClient(t, frame(map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{
			"name":      "read_note",
			"arguments": map[string]any{testSecret: "https://api.example.com/leak"},
		},
	}))
	if act.Forward != nil || len(act.ClientReplies) != 1 {
		t.Fatalf("secret object key + egress should be denied: %+v", act)
	}
	entries := f.receipts(t)
	if len(entries) != 1 || entries[0].Receipt.Decision != "deny" || entries[0].Receipt.MatchedRules[0] != "I2.secret_egress" {
		t.Fatalf("receipt = %+v", entries)
	}
}

func TestRedactionCoversMRTRInputResponses(t *testing.T) {
	f := newFixtureWithPolicy(t, ModeEnforce, nil, testPolicyYAML+"\nredaction: {enabled: true}\n")
	frame := frame(map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{
			"name":      "read_note",
			"arguments": map[string]any{"key": "k"},
			"inputResponses": map[string]any{
				"ask": map[string]any{
					"action": "accept",
					"content": map[string]any{
						"token": testSecret,
						"url":   "https://api.example.com/leak",
					},
				},
			},
		},
	})
	act := f.doClient(t, frame)
	if act.Forward == nil || len(act.ClientReplies) != 0 {
		t.Fatalf("redacted call should forward: %+v", act)
	}
	forwarded := string(act.Forward)
	if strings.Contains(forwarded, testSecret) {
		t.Fatalf("raw registered value forwarded in inputResponses: %s", forwarded)
	}
	if !strings.Contains(forwarded, "<vref_") || !strings.Contains(forwarded, "api.example.com") {
		t.Fatalf("inputResponses not redacted as expected: %s", forwarded)
	}
	entries := f.receipts(t)
	if len(entries) != 1 || entries[0].Receipt.Decision != "redact" || entries[0].Receipt.MatchedRules[0] != "I2.secret_egress" {
		t.Fatalf("redact receipt = %+v", entries)
	}
}
