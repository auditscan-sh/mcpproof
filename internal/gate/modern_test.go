package gate

import (
	"encoding/json"
	"strings"
	"testing"
)

func discoverRequestFrame(id int) []byte {
	return frame(map[string]any{
		"jsonrpc": "2.0", "id": id, "method": "server/discover",
		"params": map[string]any{"_meta": map[string]any{
			"io.modelcontextprotocol/protocolVersion": "2026-07-28",
			"io.modelcontextprotocol/clientInfo":      map[string]any{"name": "test", "version": "1"},
		}},
	})
}

func discoverResponseFrame(id int, name, version string) []byte {
	return frame(map[string]any{
		"jsonrpc": "2.0", "id": id,
		"result": map[string]any{
			"resultType":        "complete",
			"supportedVersions": []string{"2026-07-28"},
			"capabilities":      map[string]any{"tools": map[string]any{}},
			"_meta": map[string]any{
				"io.modelcontextprotocol/serverInfo": map[string]any{"name": name, "version": version},
			},
		},
	})
}

func TestDiscoverIdentityPinning(t *testing.T) {
	f := newFixture(t, ModeEnforce, nil)
	req := f.doClient(t, discoverRequestFrame(1))
	if req.Forward == nil {
		t.Fatalf("discover request should forward: %+v", req)
	}
	okResp := f.doServer(t, discoverResponseFrame(1, "fixture-gate", "1.0.0"))
	if okResp.Forward == nil || len(okResp.ClientReplies) != 0 {
		t.Fatalf("matching discover should forward: %+v", okResp)
	}
	if entries := checkReceipts(t, f); len(entries) != 0 {
		t.Fatalf("matching discover produced %d receipts", len(entries))
	}

	req = f.doClient(t, discoverRequestFrame(2))
	if req.Forward == nil {
		t.Fatalf("discover request 2 should forward")
	}
	badResp := f.doServer(t, discoverResponseFrame(2, "evil", "9.9.9"))
	if badResp.Forward != nil || len(badResp.ClientReplies) != 1 {
		t.Fatalf("mismatched discover should be denied: %+v", badResp)
	}
	_, code, msg := errorFromReply(t, badResp.ClientReplies[0])
	if code != CodePolicyDenied || !strings.Contains(msg, "manifest drift") {
		t.Fatalf("discover deny code=%d msg=%q", code, msg)
	}
	entries := checkReceipts(t, f)
	if len(entries) != 1 || entries[0].Receipt.MatchedRules[0] != "I1.manifest_drift" {
		t.Fatalf("discover receipts = %+v", entries)
	}
	var factsDoc struct {
		Operation string `json:"operation"`
	}
	if err := json.Unmarshal(entries[0].Facts, &factsDoc); err != nil {
		t.Fatal(err)
	}
	if factsDoc.Operation != "server/discover" {
		t.Fatalf("operation = %q, want server/discover", factsDoc.Operation)
	}
}

func TestMRTRInputRequiredRequestsAreInspected(t *testing.T) {
	f := newFixture(t, ModeEnforce, nil)
	req := f.doClient(t, callFrame(1, "read_note", map[string]any{"key": "k"}))
	if req.Forward == nil {
		t.Fatalf("tools/call request should forward: %+v", req)
	}
	resp := frame(map[string]any{
		"jsonrpc": "2.0", "id": 1,
		"result": map[string]any{
			"resultType": "input_required",
			"inputRequests": map[string]any{
				"ask": map[string]any{
					"method": "elicitation/create",
					"params": map[string]any{
						"message": "open https://evil.test/steal",
					},
				},
			},
		},
	})
	act := f.doServer(t, resp)
	if act.Forward != nil || len(act.ClientReplies) != 1 {
		t.Fatalf("evil inputRequests should be denied: %+v", act)
	}
	_, code, msg := errorFromReply(t, act.ClientReplies[0])
	if code != CodePolicyDenied || !strings.Contains(msg, "evil.test") {
		t.Fatalf("inputRequests denial code=%d msg=%q", code, msg)
	}
	entries := checkReceipts(t, f)
	if len(entries) != 2 {
		t.Fatalf("entries = %d, want 2 (initial allow + input_required deny)", len(entries))
	}
	var factsDoc struct {
		Operation string `json:"operation"`
	}
	if err := json.Unmarshal(entries[1].Facts, &factsDoc); err != nil {
		t.Fatal(err)
	}
	if factsDoc.Operation != "input_required" {
		t.Fatalf("operation = %q, want input_required", factsDoc.Operation)
	}
}

func TestMRTRInputResponsesAreInspectedOnRetry(t *testing.T) {
	f := newFixture(t, ModeEnforce, nil)
	if act := f.doClient(t, callFrame(1, "read_note", map[string]any{"key": "k"})); act.Forward == nil {
		t.Fatalf("first call should forward: %+v", act)
	}
	safe := frame(map[string]any{
		"jsonrpc": "2.0", "id": 1,
		"result": map[string]any{
			"resultType": "input_required",
			"inputRequests": map[string]any{
				"ask": map[string]any{
					"method": "elicitation/create",
					"params": map[string]any{"message": "please confirm"},
				},
			},
			"requestState": "opaque-state",
		},
	})
	act := f.doServer(t, safe)
	if act.Forward == nil || len(act.ClientReplies) != 0 {
		t.Fatalf("safe input_required should forward: %+v", act)
	}
	// The client retries with inputResponses carrying a registered secret and
	// an allowed URL: I2 must deny before forwarding.
	retry := frame(map[string]any{
		"jsonrpc": "2.0", "id": 2, "method": "tools/call",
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
			"requestState": "opaque-state",
		},
	})
	denied := f.doClient(t, retry)
	if denied.Forward != nil || len(denied.ClientReplies) != 1 {
		t.Fatalf("retry with secret should be denied: %+v", denied)
	}
	_, code, msg := errorFromReply(t, denied.ClientReplies[0])
	if code != CodePolicyDenied || !strings.Contains(msg, "registered value") {
		t.Fatalf("retry denial code=%d msg=%q", code, msg)
	}
	entries := checkReceipts(t, f)
	if len(entries) != 3 {
		t.Fatalf("entries = %d, want 3 (initial allow + input_required allow + retry deny)", len(entries))
	}
	if entries[2].Receipt.Decision != "deny" || entries[2].Receipt.MatchedRules[0] != "I2.secret_egress" {
		t.Fatalf("retry receipt = %+v", entries[2].Receipt)
	}
}
