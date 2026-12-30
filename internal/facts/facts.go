// Package facts defines normalized decision facts and protocol-visible
// extraction used by the deterministic policy evaluator.
package facts

import "encoding/json"

// SchemaV1 is the proposed facts schema identifier (see docs/FACTS.md).
const SchemaV1 = "mcpproof/facts/v1"

// Trust is the trust label of protocol-visible data. Order matters:
// system < user < tool_output < external_content.
type Trust string

const (
	TrustSystem          Trust = "system"
	TrustUser            Trust = "user"
	TrustToolOutput      Trust = "tool_output"
	TrustExternalContent Trust = "external_content"
)

func trustRank(t Trust) int {
	switch t {
	case TrustSystem:
		return 0
	case TrustUser:
		return 1
	case TrustToolOutput:
		return 2
	case TrustExternalContent:
		return 3
	default:
		// An unknown or missing label is treated as the most untrusted class.
		return 3
	}
}

// NormalizeTrust maps empty or unknown labels to external_content.
func NormalizeTrust(t Trust) Trust {
	switch t {
	case TrustSystem, TrustUser, TrustToolOutput, TrustExternalContent:
		return t
	default:
		return TrustExternalContent
	}
}

// JoinTrust returns the more untrusted of two labels.
func JoinTrust(a, b Trust) Trust {
	a, b = NormalizeTrust(a), NormalizeTrust(b)
	if trustRank(a) >= trustRank(b) {
		return a
	}
	return b
}

// IsUntrusted reports whether a label is tool_output or external_content.
func IsUntrusted(t Trust) bool {
	t = NormalizeTrust(t)
	return t == TrustToolOutput || t == TrustExternalContent
}

// EgressExtraction is a destination or sink found in an inspected string.
// Field order follows the receipt schema example.
type EgressExtraction struct {
	Host        string `json:"host"`
	Scheme      string `json:"scheme"`
	SourceField string `json:"source_field"`
	Kind        string `json:"kind"`
}

// TrustInputs records the labels joined into Facts.Trust.
type TrustInputs struct {
	Arguments        Trust `json:"arguments,omitempty"`
	SessionWatermark Trust `json:"session_watermark,omitempty"`
	Content          Trust `json:"content,omitempty"`
}

// Drift describes manifest pin status for the operation.
type Drift struct {
	Status string   `json:"status"`
	Kinds  []string `json:"kinds"`
}

// Approval is a prior approval fact visible to a decision.
type Approval struct {
	ApprovalID       string `json:"approval_id"`
	Scope            string `json:"scope"`
	Subject          string `json:"subject,omitempty"`
	Method           string `json:"method"`
	ApprovedAt       string `json:"approved_at"`
	ExpiresAt        string `json:"expires_at,omitempty"`
	DeclassifiedRule string `json:"declassified_rule,omitempty"`
}

// LabelsSummary is the coarse label summary carried in a receipt.
type LabelsSummary struct {
	Trust              Trust    `json:"trust"`
	SensitivityClasses []string `json:"sensitivity_classes"`
}

// ApprovalState lists prior approvals available at decision time.
type ApprovalState struct {
	PriorApprovals []Approval `json:"prior_approvals"`
}

// LimitUsage is the projected session-scoped usage for one policy limit
// including the current call (calls counts this call; total includes its
// numeric argument when the metric is sum). It is recorded in facts so replay
// reproduces limit decisions without live gate state.
type LimitUsage struct {
	LimitID string  `json:"limit_id"`
	Subject string  `json:"subject,omitempty"`
	Calls   int64   `json:"calls"`
	Total   float64 `json:"total,omitempty"`
}

// SessionEvent is one compact, redacted summary of a previously forwarded
// MCP operation in the current gate session. It is recorded in facts only when
// the policy opts in with session_history, so CEL rules can express simple
// sequence policies (for example "require approval for send after read").
type SessionEvent struct {
	Operation   string   `json:"operation"`
	ToolName    string   `json:"tool_name,omitempty"`
	EffectClass string   `json:"effect_class,omitempty"`
	Privileged  bool     `json:"privileged,omitempty"`
	Decision    string   `json:"decision"`
	Trust       Trust    `json:"trust,omitempty"`
	EgressHosts []string `json:"egress_hosts,omitempty"`
}

// Facts is the normalized, replayable input to one policy decision.
type Facts struct {
	Schema             string             `json:"schema"`
	Mode               string             `json:"mode"`
	Operation          string             `json:"operation"`
	ToolName           *string            `json:"tool_name"`
	Drift              Drift              `json:"drift"`
	EffectClass        string             `json:"effect_class"`
	Privileged         bool               `json:"privileged"`
	Trust              Trust              `json:"trust"`
	TrustInputs        TrustInputs        `json:"trust_inputs"`
	SensitivityRefs    []string           `json:"sensitivity_refs"`
	SensitivityClasses []string           `json:"sensitivity_classes"`
	CommitmentKeyID    string             `json:"commitment_keyid,omitempty"`
	EgressExtractions  []EgressExtraction `json:"egress_extractions"`
	LimitUsage         []LimitUsage       `json:"limit_usage,omitempty"`
	ArgumentFacts      map[string]any     `json:"argument_facts,omitempty"`
	SessionHistory     *[]SessionEvent    `json:"session_history,omitempty"`
	Annotations        json.RawMessage    `json:"annotations,omitempty"`
	AnnotationFlip     bool               `json:"annotation_flip"`
	ClockTS            string             `json:"clock_ts"`
	ApprovalState      ApprovalState      `json:"approval_state"`
	CallDigest         string             `json:"call_digest,omitempty"`
	SessionID          string             `json:"session_id,omitempty"`
	PolicyDigest       string             `json:"policy_digest"`
	RegistryDigest     string             `json:"registry_digest"`
	LockDigest         string             `json:"lock_digest"`
	ManifestDigest     string             `json:"manifest_digest"`
}
