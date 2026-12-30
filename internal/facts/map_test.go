package facts

import (
	"encoding/json"
	"reflect"
	"testing"
)

func TestFactsMapMatchesJSONShape(t *testing.T) {
	tool := "read_note"
	history := []SessionEvent{{Operation: "tools/call", ToolName: "read_note", EffectClass: "read", Decision: "allow", Trust: TrustUser, EgressHosts: []string{"api.example.com"}}}
	f := Facts{
		Schema: SchemaV1, Mode: "enforce", Operation: "tools/call", ToolName: &tool,
		Drift: Drift{Status: "none", Kinds: []string{}}, EffectClass: "read", Privileged: false,
		Trust: TrustUser, TrustInputs: TrustInputs{Arguments: TrustUser, SessionWatermark: TrustSystem},
		SensitivityRefs: []string{"vref_a"}, SensitivityClasses: []string{"secret"},
		EgressExtractions: []EgressExtraction{{Host: "api.example.com", Scheme: "https", SourceField: "arguments.url", Kind: "url"}},
		LimitUsage:        []LimitUsage{{LimitID: "l1", Subject: "[\"O1\"]", Calls: 2, Total: 48}},
		ArgumentFacts:     map[string]any{"path": "/workspace/a"},
		SessionHistory:    &history, Annotations: json.RawMessage(`{"readOnlyHint":true}`),
		ClockTS: "2026-12-29T00:00:00Z", ApprovalState: ApprovalState{PriorApprovals: []Approval{{ApprovalID: "apr_1", Scope: "call", Method: "tty:local-user", ApprovedAt: "2026-12-29T00:00:00Z", ExpiresAt: "2026-12-29T00:01:00Z", DeclassifiedRule: "I2.secret_egress"}}},
		CallDigest: "sha256:" + "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SessionID: "sess_1",
		PolicyDigest: "p", RegistryDigest: "r", LockDigest: "l", ManifestDigest: "m",
	}
	raw, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	var want any
	if err := json.Unmarshal(raw, &want); err != nil {
		t.Fatal(err)
	}
	gotRaw, err := json.Marshal(f.Map())
	if err != nil {
		t.Fatal(err)
	}
	var got any
	if err := json.Unmarshal(gotRaw, &got); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Map JSON mismatch:\n got=%s\nwant=%s", gotRaw, raw)
	}
}
