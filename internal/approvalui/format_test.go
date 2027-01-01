package approvalui

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/auditscan-sh/mcpproof/internal/facts"
	"github.com/auditscan-sh/mcpproof/internal/gate"
)

func TestFormatApprovalDetails(t *testing.T) {
	req := gate.ApprovalRequest{
		Tool:          "write_note",
		EffectClass:   "write",
		Privileged:    true,
		Rule:          "review-writes",
		Reason:        "external\nrequest",
		ApprovalScope: "call",
		TTLSeconds:    60,
		CallDigest:    "sha256:abc",
		Destinations: []facts.EgressExtraction{
			{Kind: "url", Host: "example.org", SourceField: "url"},
			{Kind: "path", SourceField: "file"},
		},
		Arguments:     json.RawMessage(`{"body":"[redacted]"}`),
		ArgumentsNote: "preview only",
	}
	want := `MCPProof approval required
  tool:     write_note
  effect:   write (privileged)
  rule:     review-writes
  reason:   external request
  scope:    call (ttl 60s)
  call:     sha256:abc
  destinations:
    - url example.org from url
    - path (none) from file
  arguments (redacted):
    {
      "body": "[redacted]"
    }
  note:     preview only
`
	if got := Format(req); got != want {
		t.Errorf("Format() = %q, want %q", got, want)
	}
}

func TestFormatEmptyRequest(t *testing.T) {
	const want = "MCPProof approval required\n  tool:     \n"
	if got := Format(gate.ApprovalRequest{}); got != want {
		t.Errorf("Format() = %q, want %q", got, want)
	}
}

func TestFormatLongToolAndInvalidArguments(t *testing.T) {
	tool := strings.Repeat("x", 300)
	got := Format(gate.ApprovalRequest{
		Tool:          tool + "extra",
		ApprovalScope: "call",
		Arguments:     json.RawMessage(`{"partial":`),
	})
	want := "MCPProof approval required\n  tool:     " + tool + "...\n" +
		"  scope:    call\n  arguments (redacted):\n    {\"partial\":\n"
	if got != want {
		t.Errorf("Format() = %q, want %q", got, want)
	}
}
