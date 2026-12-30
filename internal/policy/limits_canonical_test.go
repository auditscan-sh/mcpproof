package policy

import (
	"encoding/json"
	"testing"
)

func TestLimitSubjectCanonicalNumericAliases(t *testing.T) {
	l := Limit{ID: "l", Tool: "t", Metric: "sum", Argument: "amount", GroupBy: []string{"order_id"}, Max: 10}
	subject := func(v any) string {
		return limitSubject(l, map[string]any{"order_id": v})
	}
	if a, b := subject(json.Number("1")), subject(json.Number("1.0")); a != b {
		t.Fatalf("1 vs 1.0 subjects differ: %q vs %q", a, b)
	}
	if a, b := subject(json.Number("1")), subject(json.Number("1e0")); a != b {
		t.Fatalf("1 vs 1e0 subjects differ: %q vs %q", a, b)
	}
	if a, b := subject(json.Number("-0")), subject(json.Number("0")); a != b {
		t.Fatalf("-0 vs 0 subjects differ: %q vs %q", a, b)
	}
	if a, b := subject(json.Number("1e400")), subject(json.Number("10e399")); a != b {
		t.Fatalf("huge numeric aliases differ: %q vs %q", a, b)
	}
	if a, b := subject(json.Number("9007199254740992")), subject(json.Number("9007199254740993")); a == b {
		t.Fatalf("distinct integers above 2^53 share subject %q", a)
	}
	missing := limitSubject(l, map[string]any{})
	object := limitSubject(l, map[string]any{"order_id": map[string]any{"missing": "order_id"}})
	if missing == object {
		t.Fatalf("missing sentinel collided with user object subject %q", missing)
	}
}
