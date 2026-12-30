package gate

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/auditscan-sh/mcpproof/internal/approvals"
	"github.com/auditscan-sh/mcpproof/internal/evidence"
	"github.com/auditscan-sh/mcpproof/internal/facts"
	"github.com/auditscan-sh/mcpproof/internal/wire"
)

const (
	// maxApprovalArgumentsBytes bounds the redacted tools/call arguments
	// preview surfaced to a local approver. Larger payloads become a truncated
	// preview object instead of flooding the terminal or helper UI.
	maxApprovalArgumentsBytes = 8 << 10
	maxApprovalPreviewBytes   = 4 << 10
)

func (g *Gate) storedApproval(rule string, f facts.Facts, tool string, now time.Time) (approvals.Record, *evidence.ApprovalRef, bool) {
	if g.approvals == nil {
		return approvals.Record{}, nil, false
	}
	rec, ok := g.approvals.Find(rule, f.CallDigest, g.sessionID, f.SensitivityRefs, tool, g.policy.Approvals.RequireLocalMethod, now)
	if !ok {
		return approvals.Record{}, nil, false
	}
	if rule == "I2.secret_egress" {
		if rec.Decision != "declassify" || rec.DeclassifiedRule != rule {
			return approvals.Record{}, nil, false
		}
	} else if rec.Decision != "approve" {
		return approvals.Record{}, nil, false
	}
	ref := &evidence.ApprovalRef{
		ApprovalID: rec.ApprovalID, Scope: rec.Scope, Method: rec.Method,
		ApprovedAt: rec.ApprovedAt, ExpiresAt: rec.ExpiresAt,
	}
	if rec.DeclassifiedRule != "" {
		ref.DeclassifiedRule = rec.DeclassifiedRule
	}
	return rec, ref, true
}

func (g *Gate) persistApproval(decision, rule, subject, method, approvedAt, expiresAt, approvalID, declassifiedRule, receiptID string) error {
	if g.approvals == nil || expiresAt == "" || approvalID == "" {
		return nil
	}
	return g.approvals.Append(approvals.Record{
		ApprovalID: approvalID, Decision: decision, Rule: rule, Scope: g.policy.Approvals.Scope,
		Subject: subject, Method: method, ApprovedAt: approvedAt, ExpiresAt: expiresAt,
		DeclassifiedRule: declassifiedRule, ReceiptID: receiptID,
	})
}

func (g *Gate) approvalSubject(f facts.Facts, tool string) string {
	switch g.policy.Approvals.Scope {
	case "session":
		return g.sessionID
	case "value":
		if len(f.SensitivityRefs) > 0 {
			return f.SensitivityRefs[0]
		}
		return tool
	default:
		return f.CallDigest
	}
}

func (g *Gate) redactFrame(frame []byte) ([]byte, error) {
	var msg map[string]any
	dec := json.NewDecoder(bytes.NewReader(frame))
	dec.UseNumber()
	if err := dec.Decode(&msg); err != nil {
		return nil, err
	}
	params, ok := msg["params"].(map[string]any)
	if !ok {
		return nil, errors.New("gate: cannot redact call without params object")
	}
	if name, ok := params["name"].(string); ok {
		params["name"] = g.registry.RedactString(name)
	}
	if args, ok := params["arguments"]; ok {
		params["arguments"] = g.redactAny(args)
	}
	if responses, ok := params["inputResponses"]; ok {
		params["inputResponses"] = g.redactAny(responses)
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(msg); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func (g *Gate) redactAny(v any) any {
	switch x := v.(type) {
	case string:
		return g.registry.RedactString(x)
	case []any:
		out := make([]any, len(x))
		for i := range x {
			out[i] = g.redactAny(x[i])
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			out[k] = g.redactAny(val)
		}
		return out
	default:
		return v
	}
}

// buildApprovalRequest assembles the operator-facing approval request. The
// arguments preview is transient and redacted with the local registry; it is
// never persisted in receipts, facts or approvals.jsonl.
func (g *Gate) buildApprovalRequest(msg *wire.Message, f facts.Facts, tool, rule, reason, summary, effectClass string) ApprovalRequest {
	req := ApprovalRequest{
		Tool: tool, Rule: rule, Reason: reason, Summary: summary,
		EffectClass: effectClass, Privileged: f.Privileged,
		RequiredMethod: g.policy.Approvals.RequireLocalMethod,
		ApprovalScope:  g.policy.Approvals.Scope,
		TTLSeconds:     g.policy.Approvals.DefaultTTLSeconds,
		Destinations:   append([]facts.EgressExtraction(nil), f.EgressExtractions...),
		CallDigest:     f.CallDigest,
	}
	if msg == nil || len(msg.Params) == 0 {
		return req
	}
	var params map[string]json.RawMessage
	if err := json.Unmarshal(msg.Params, &params); err != nil {
		return req
	}
	rawArgs, ok := params["arguments"]
	if !ok || len(bytes.TrimSpace(rawArgs)) == 0 {
		return req
	}
	dec := json.NewDecoder(bytes.NewReader(rawArgs))
	dec.UseNumber()
	var decoded any
	if err := dec.Decode(&decoded); err != nil {
		return req
	}
	redacted := g.redactAny(decoded)
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(redacted); err != nil {
		return req
	}
	raw := bytes.TrimSpace(buf.Bytes())
	if len(raw) <= maxApprovalArgumentsBytes {
		req.Arguments = json.RawMessage(append([]byte(nil), raw...))
		return req
	}
	preview := string(raw)
	if len(preview) > maxApprovalPreviewBytes {
		preview = preview[:maxApprovalPreviewBytes]
	}
	preview = strings.ToValidUTF8(preview, "")
	truncated, _ := json.Marshal(map[string]any{
		"_truncated": true, "bytes": len(raw), "preview": preview,
	})
	req.Arguments = json.RawMessage(truncated)
	req.ArgumentsNote = "arguments exceeded the preview limit; showing redacted prefix"
	return req
}

func (g *Gate) expiresAt(now time.Time) string {
	if g.policy.Approvals.DefaultTTLSeconds <= 0 {
		return ""
	}
	return now.Add(time.Duration(g.policy.Approvals.DefaultTTLSeconds) * time.Second).UTC().Format(time.RFC3339)
}
