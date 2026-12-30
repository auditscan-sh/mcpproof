package policygen

import (
	"bytes"
	"encoding/json"
	"fmt"

	"github.com/auditscan-sh/mcpproof/internal/policypack"
)

// SuggestSkillPolicy derives a conservative mcpproof/skill-policy/v1
// capability policy from a static skill report. The default decision is deny.
// Every capability observed in the report gets an explicit rule:
//
//   - credential_file_access, hidden_instructions, obfuscated_content: deny
//   - env_read, shell_exec, network_egress, filesystem_write,
//     package_install, process_spawn, other: require_approval
//
// Capabilities not observed are left out and are therefore denied by the
// default. No capability is suggested as "allow"; loosening is a human
// review decision. The report is validated first and the resulting policy is
// validated with policypack.ValidateSkillPolicy.
func SuggestSkillPolicy(report policypack.Report) (policypack.SkillPolicy, error) {
	if err := report.Validate(); err != nil {
		return policypack.SkillPolicy{}, fmt.Errorf("policygen: invalid skill report: %w", err)
	}
	sp := policypack.SkillPolicy{
		Schema:       policypack.SkillPolicySchemaV1,
		Defaults:     policypack.SkillPolicyDefaults{Decision: "deny"},
		Capabilities: map[string]policypack.SkillPolicyRule{},
	}
	for _, c := range report.Capabilities {
		if !c.Present {
			continue
		}
		if !policypack.ValidCapability(c.ID) {
			return policypack.SkillPolicy{}, fmt.Errorf("policygen: report capability %q is not in the capability enum", c.ID)
		}
		decision := "require_approval"
		reason := "observed in static scan; review before allowing"
		switch c.ID {
		case "credential_file_access", "hidden_instructions", "obfuscated_content":
			decision = "deny"
			reason = "sensitive or deceptive capability observed in static scan; deny until removed or reviewed"
		case "shell_exec", "network_egress", "filesystem_write", "package_install", "process_spawn":
			decision = "require_approval"
			reason = "powerful capability observed in static scan; require explicit approval"
		case "env_read", "other":
			decision = "require_approval"
			reason = "capability observed in static scan; require explicit approval"
		}
		sp.Capabilities[c.ID] = policypack.SkillPolicyRule{Decision: decision, Reason: reason}
	}
	if err := policypack.ValidateSkillPolicy(&sp); err != nil {
		return policypack.SkillPolicy{}, fmt.Errorf("policygen: generated skill policy failed validation: %w", err)
	}
	return sp, nil
}

// MarshalSkillPolicyJSON encodes a skill policy as indented JSON with a
// trailing newline.
func MarshalSkillPolicyJSON(sp policypack.SkillPolicy) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(sp); err != nil {
		return nil, fmt.Errorf("policygen: encode skill policy: %w", err)
	}
	return buf.Bytes(), nil
}

// SuggestSkillPolicyJSON combines SuggestSkillPolicy and
// MarshalSkillPolicyJSON.
func SuggestSkillPolicyJSON(report policypack.Report) ([]byte, error) {
	sp, err := SuggestSkillPolicy(report)
	if err != nil {
		return nil, err
	}
	return MarshalSkillPolicyJSON(sp)
}
