// Package approvalui contains display and local-dialog helpers shared by the
// CLI terminal approver and the mcpproof approve-helper command.
package approvalui

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/auditscan-sh/mcpproof/internal/gate"
)

// Format renders an approval request for a human reviewer. It intentionally
// shows the redacted arguments, destinations and call digest rather than only
// a summary so the reviewer can verify what will actually execute.
func Format(req gate.ApprovalRequest) string {
	var b strings.Builder
	fmt.Fprintf(&b, "MCPProof approval required\n")
	fmt.Fprintf(&b, "  tool:     %s\n", oneLine(req.Tool))
	if req.EffectClass != "" {
		fmt.Fprintf(&b, "  effect:   %s", oneLine(req.EffectClass))
		if req.Privileged {
			b.WriteString(" (privileged)")
		}
		b.WriteString("\n")
	}
	if req.Rule != "" {
		fmt.Fprintf(&b, "  rule:     %s\n", oneLine(req.Rule))
	}
	if req.Reason != "" {
		fmt.Fprintf(&b, "  reason:   %s\n", oneLine(req.Reason))
	}
	if req.ApprovalScope != "" {
		if req.TTLSeconds > 0 {
			fmt.Fprintf(&b, "  scope:    %s (ttl %ds)\n", oneLine(req.ApprovalScope), req.TTLSeconds)
		} else {
			fmt.Fprintf(&b, "  scope:    %s\n", oneLine(req.ApprovalScope))
		}
	}
	if req.CallDigest != "" {
		fmt.Fprintf(&b, "  call:     %s\n", req.CallDigest)
	}
	if len(req.Destinations) > 0 {
		b.WriteString("  destinations:\n")
		for _, d := range req.Destinations {
			host := d.Host
			if host == "" {
				host = "(none)"
			}
			fmt.Fprintf(&b, "    - %s %s from %s\n", oneLine(d.Kind), oneLine(host), oneLine(d.SourceField))
		}
	}
	if len(req.Arguments) > 0 {
		b.WriteString("  arguments (redacted):\n")
		var pretty bytes.Buffer
		if err := json.Indent(&pretty, req.Arguments, "", "  "); err == nil {
			for _, line := range strings.Split(pretty.String(), "\n") {
				fmt.Fprintf(&b, "    %s\n", line)
			}
		} else {
			fmt.Fprintf(&b, "    %s\n", string(req.Arguments))
		}
	}
	if req.ArgumentsNote != "" {
		fmt.Fprintf(&b, "  note:     %s\n", req.ArgumentsNote)
	}
	return b.String()
}

func oneLine(s string) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	if len(s) > 300 {
		s = s[:300] + "..."
	}
	return s
}
