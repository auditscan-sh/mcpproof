package facts

import "encoding/json"

// Map returns the JSON-shaped representation of Facts used as the CEL
// activation. It mirrors the JSON tags (including omitempty) without the
// marshal/unmarshal round trip on every policy evaluation.
func (f Facts) Map() map[string]any {
	m := map[string]any{
		"schema":              f.Schema,
		"mode":                f.Mode,
		"operation":           f.Operation,
		"tool_name":           nil,
		"drift":               map[string]any{"status": f.Drift.Status, "kinds": stringSlice(f.Drift.Kinds)},
		"effect_class":        f.EffectClass,
		"privileged":          f.Privileged,
		"trust":               f.Trust,
		"trust_inputs":        trustInputsMap(f.TrustInputs),
		"sensitivity_refs":    stringSlice(f.SensitivityRefs),
		"sensitivity_classes": stringSlice(f.SensitivityClasses),
		"egress_extractions":  egressMaps(f.EgressExtractions),
		"annotation_flip":     f.AnnotationFlip,
		"clock_ts":            f.ClockTS,
		"approval_state":      map[string]any{"prior_approvals": approvalMaps(f.ApprovalState.PriorApprovals)},
		"policy_digest":       f.PolicyDigest,
		"registry_digest":     f.RegistryDigest,
		"lock_digest":         f.LockDigest,
		"manifest_digest":     f.ManifestDigest,
	}
	if f.ToolName != nil {
		m["tool_name"] = *f.ToolName
	}
	if f.CommitmentKeyID != "" {
		m["commitment_keyid"] = f.CommitmentKeyID
	}
	if len(f.LimitUsage) > 0 {
		items := make([]any, len(f.LimitUsage))
		for i, u := range f.LimitUsage {
			item := map[string]any{"limit_id": u.LimitID, "calls": u.Calls}
			if u.Subject != "" {
				item["subject"] = u.Subject
			}
			if u.Total != 0 {
				item["total"] = u.Total
			}
			items[i] = item
		}
		m["limit_usage"] = items
	}
	if len(f.ArgumentFacts) > 0 {
		m["argument_facts"] = f.ArgumentFacts
	}
	if f.SessionHistory != nil {
		items := make([]any, len(*f.SessionHistory))
		for i, e := range *f.SessionHistory {
			item := map[string]any{"operation": e.Operation, "decision": e.Decision}
			if e.ToolName != "" {
				item["tool_name"] = e.ToolName
			}
			if e.EffectClass != "" {
				item["effect_class"] = e.EffectClass
			}
			if e.Privileged {
				item["privileged"] = true
			}
			if e.Trust != "" {
				item["trust"] = e.Trust
			}
			if len(e.EgressHosts) > 0 {
				item["egress_hosts"] = stringSlice(e.EgressHosts)
			}
			items[i] = item
		}
		m["session_history"] = items
	}
	if len(f.Annotations) > 0 {
		var decoded any
		if err := json.Unmarshal(f.Annotations, &decoded); err == nil {
			m["annotations"] = decoded
		} else {
			m["annotations"] = string(f.Annotations)
		}
	}
	if f.CallDigest != "" {
		m["call_digest"] = f.CallDigest
	}
	if f.SessionID != "" {
		m["session_id"] = f.SessionID
	}
	return m
}

func stringSlice(in []string) []any {
	out := make([]any, len(in))
	for i, v := range in {
		out[i] = v
	}
	return out
}

func trustInputsMap(in TrustInputs) map[string]any {
	m := map[string]any{}
	if in.Arguments != "" {
		m["arguments"] = in.Arguments
	}
	if in.SessionWatermark != "" {
		m["session_watermark"] = in.SessionWatermark
	}
	if in.Content != "" {
		m["content"] = in.Content
	}
	return m
}

func egressMaps(in []EgressExtraction) []any {
	out := make([]any, len(in))
	for i, e := range in {
		out[i] = map[string]any{"host": e.Host, "scheme": e.Scheme, "source_field": e.SourceField, "kind": e.Kind}
	}
	return out
}

func approvalMaps(in []Approval) []any {
	out := make([]any, len(in))
	for i, a := range in {
		item := map[string]any{
			"approval_id": a.ApprovalID, "scope": a.Scope, "method": a.Method, "approved_at": a.ApprovedAt,
		}
		if a.Subject != "" {
			item["subject"] = a.Subject
		}
		if a.ExpiresAt != "" {
			item["expires_at"] = a.ExpiresAt
		}
		if a.DeclassifiedRule != "" {
			item["declassified_rule"] = a.DeclassifiedRule
		}
		out[i] = item
	}
	return out
}
