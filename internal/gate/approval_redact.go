package gate

import (
	"bytes"
	"encoding/json"
	"errors"
	"time"

	"github.com/auditscan-sh/mcpproof/internal/approvals"
	"github.com/auditscan-sh/mcpproof/internal/evidence"
	"github.com/auditscan-sh/mcpproof/internal/facts"
)

func (g *Gate) storedApproval(rule string, f facts.Facts, tool string, now time.Time) (approvals.Record, *evidence.ApprovalRef, bool) {
	if g.approvals == nil {
		return approvals.Record{}, nil, false
	}
	rec, ok := g.approvals.Find(rule, f.CallDigest, g.sessionID, f.SensitivityRefs, tool, g.policy.Approvals.RequireLocalMethod, now)
	if !ok {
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

func (g *Gate) expiresAt(now time.Time) string {
	if g.policy.Approvals.DefaultTTLSeconds <= 0 {
		return ""
	}
	return now.Add(time.Duration(g.policy.Approvals.DefaultTTLSeconds) * time.Second).UTC().Format(time.RFC3339)
}

func (g *Gate) approvalExpiry(now time.Time) string {
	return g.expiresAt(now)
}
