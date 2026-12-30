// Package policy loads and evaluates mcpproof/policy/v1 policies against
// normalized decision facts. The built-in evaluator reads only facts and the
// policy; it never reads a clock, network, randomness, or environment.
package policy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"regexp"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/auditscan-sh/mcpproof/internal/facts"
	"github.com/auditscan-sh/mcpproof/internal/jcs"
	"github.com/auditscan-sh/mcpproof/internal/lock"
)

const SchemaV1 = "mcpproof/policy/v1"

var (
	digestPattern     = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	identifierPattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	reservedRuleIDs   = map[string]bool{
		"I1.manifest_drift": true, "I2.secret_egress": true, "I3.untrusted_privileged": true,
		"I3.untrusted_tool": true, "I4.egress_allowlist": true, "policy.default": true,
		"policy.tool": true, "policy.content": true, "policy.rule_error": true, "policy.error": true,
	}
)

func isReservedRuleID(id string) bool { return reservedRuleIDs[id] }

// Defaults applies when no tool entry matches.
type Defaults struct {
	Decision        string `yaml:"decision" json:"decision"`
	OnError         string `yaml:"on_error" json:"on_error"`
	OnLedgerFailure string `yaml:"on_ledger_failure" json:"on_ledger_failure"`
}

// Egress controls destination extraction policy.
type Egress struct {
	AllowHosts         []string `yaml:"allow_hosts" json:"allow_hosts"`
	DenyPrivateRanges  bool     `yaml:"deny_private_ranges" json:"deny_private_ranges"`
	DenyLinkPreviews   bool     `yaml:"deny_link_previews" json:"deny_link_previews"`
	DenyShellRedirects bool     `yaml:"deny_shell_redirects" json:"deny_shell_redirects"`
}

// Secrets names the registry binding.
type Secrets struct {
	RegistryID     string `yaml:"registry_id" json:"registry_id"`
	RegistryDigest string `yaml:"registry_digest" json:"registry_digest"`
	ValueRefMode   string `yaml:"value_ref_mode" json:"value_ref_mode"`
}

// ToolPolicy is the per-tool classification.
type ToolPolicy struct {
	Effect                       string `yaml:"effect" json:"effect"`
	Privileged                   bool   `yaml:"privileged" json:"privileged"`
	AllowWithoutApproval         *bool  `yaml:"allow_without_approval,omitempty" json:"allow_without_approval,omitempty"`
	RequireApprovalWhenUntrusted bool   `yaml:"require_approval_when_untrusted" json:"require_approval_when_untrusted"`
}

// Approvals configures approval records.
type Approvals struct {
	Scope              string `yaml:"scope" json:"scope"`
	DefaultTTLSeconds  int    `yaml:"default_ttl_seconds" json:"default_ttl_seconds"`
	RequireLocalMethod string `yaml:"require_local_method" json:"require_local_method"`
}

// Rule is a CEL expression evaluated against the normalized facts map.
type Rule struct {
	ID       string `yaml:"id" json:"id"`
	When     string `yaml:"when" json:"when"`
	Decision string `yaml:"decision" json:"decision"`
	Reason   string `yaml:"reason" json:"reason"`
}

// Limit is a session-scoped cumulative calls/sum budget for a tool or group
// of tool-call arguments. Usage is projected into facts before evaluation so
// replay is deterministic; allowed/forwarded calls update the live counter.
type Limit struct {
	ID       string   `yaml:"id" json:"id"`
	Tool     string   `yaml:"tool" json:"tool"`
	Metric   string   `yaml:"metric" json:"metric"`
	Argument string   `yaml:"argument,omitempty" json:"argument,omitempty"`
	GroupBy  []string `yaml:"group_by,omitempty" json:"group_by,omitempty"`
	Max      float64  `yaml:"max" json:"max"`
	Decision string   `yaml:"decision" json:"decision"`
	Reason   string   `yaml:"reason" json:"reason"`
}

// SessionHistoryPolicy enables compact prior-operation history in facts for
// sequence-aware CEL rules. MaxEvents zero uses the default (20); larger
// values are bounded.
type SessionHistoryPolicy struct {
	MaxEvents int `yaml:"max_events,omitempty" json:"max_events,omitempty"`
}

// Policy is the loaded policy document.
type Policy struct {
	Schema        string                `yaml:"schema" json:"schema"`
	PolicyVersion int                   `yaml:"policy_version" json:"policy_version"`
	Name          string                `yaml:"name" json:"name"`
	Defaults      Defaults              `yaml:"defaults" json:"defaults"`
	Egress        Egress                `yaml:"egress" json:"egress"`
	Secrets       Secrets               `yaml:"secrets" json:"secrets"`
	Tools         map[string]ToolPolicy `yaml:"tools" json:"tools"`
	Approvals     Approvals             `yaml:"approvals" json:"approvals"`
	Redaction     *Redaction            `yaml:"redaction,omitempty" json:"redaction,omitempty"`
	Rules         []Rule                `yaml:"rules,omitempty" json:"rules,omitempty"`
	Limits        []Limit               `yaml:"limits,omitempty" json:"limits,omitempty"`
	// ArgumentFacts maps safe fact names to dotted paths inside tools/call
	// params.arguments. Selected scalar values are projected into facts
	// (argument_facts) for CEL rules and replay; registered values are redacted
	// before projection. Objects and nested arrays are not projected.
	ArgumentFacts map[string]string `yaml:"argument_facts,omitempty" json:"argument_facts,omitempty"`
	// SessionHistory opts in to recording compact summaries of previously
	// forwarded operations in facts.session_history for sequence CEL rules.
	SessionHistory *SessionHistoryPolicy `yaml:"session_history,omitempty" json:"session_history,omitempty"`

	compiledRules []compiledRule
}

// Redaction enables placeholder redaction of registered values on I2 paths.
type Redaction struct {
	Enabled bool `yaml:"enabled" json:"enabled"`
}

// Load reads a YAML or JSON policy file.
func Load(path string) (*Policy, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("policy: read %s: %w", path, err)
	}
	return Parse(data)
}

// Parse decodes and validates policy bytes. Unknown fields are rejected so a
// typo cannot silently weaken a policy. YAML and JSON inputs are both accepted.
func Parse(data []byte) (*Policy, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	var p Policy
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("policy: parse: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return nil, errors.New("policy: parse: multiple documents are not supported")
		}
		return nil, fmt.Errorf("policy: parse: %w", err)
	}
	if p.Tools == nil {
		p.Tools = map[string]ToolPolicy{}
	}
	if err := p.Validate(); err != nil {
		return nil, err
	}
	compiled, err := compileRules(&p)
	if err != nil {
		return nil, err
	}
	p.compiledRules = compiled
	return &p, nil
}

// Validate checks the structural and enum constraints of policy/v1.
func (p *Policy) Validate() error {
	if p == nil {
		return errors.New("policy: nil policy")
	}
	if p.Schema != SchemaV1 {
		return fmt.Errorf("policy: schema must be %q, got %q", SchemaV1, p.Schema)
	}
	if p.PolicyVersion != 1 {
		return fmt.Errorf("policy: policy_version must be 1, got %d", p.PolicyVersion)
	}
	if strings.TrimSpace(p.Name) == "" {
		return errors.New("policy: name must not be empty")
	}
	switch p.Defaults.Decision {
	case "allow", "deny", "require_approval":
	default:
		return fmt.Errorf("policy: defaults.decision invalid: %q", p.Defaults.Decision)
	}
	switch p.Defaults.OnError {
	case "deny", "allow_degraded":
	default:
		return fmt.Errorf("policy: defaults.on_error invalid: %q", p.Defaults.OnError)
	}
	if p.Defaults.OnLedgerFailure != "deny" {
		return fmt.Errorf("policy: defaults.on_ledger_failure must be \"deny\"")
	}
	seenHosts := map[string]struct{}{}
	for i, h := range p.Egress.AllowHosts {
		if strings.TrimSpace(h) == "" {
			return fmt.Errorf("policy: egress.allow_hosts[%d] must not be empty", i)
		}
		if _, dup := seenHosts[h]; dup {
			return fmt.Errorf("policy: duplicate allow_host %q", h)
		}
		seenHosts[h] = struct{}{}
	}
	if strings.TrimSpace(p.Secrets.RegistryID) == "" {
		return errors.New("policy: secrets.registry_id must not be empty")
	}
	if p.Secrets.RegistryDigest != "" && p.Secrets.RegistryDigest != "auto" && !digestPattern.MatchString(p.Secrets.RegistryDigest) {
		return errors.New("policy: secrets.registry_digest must be a sha256 digest or empty/auto")
	}
	switch p.Secrets.ValueRefMode {
	case "hmac_sha256", "opaque_id":
	default:
		return fmt.Errorf("policy: secrets.value_ref_mode invalid: %q", p.Secrets.ValueRefMode)
	}
	for name, tool := range p.Tools {
		if strings.TrimSpace(name) == "" {
			return errors.New("policy: tools contains an empty tool name")
		}
		switch tool.Effect {
		case "read", "write", "exec", "net", "delete":
		default:
			return fmt.Errorf("policy: tool %q effect invalid: %q", name, tool.Effect)
		}
	}
	switch p.Approvals.Scope {
	case "call", "session", "value":
	default:
		return fmt.Errorf("policy: approvals.scope invalid: %q", p.Approvals.Scope)
	}
	if p.Approvals.DefaultTTLSeconds < 0 {
		return errors.New("policy: approvals.default_ttl_seconds must be >= 0")
	}
	if strings.TrimSpace(p.Approvals.RequireLocalMethod) == "" {
		return errors.New("policy: approvals.require_local_method must not be empty")
	}
	seenRule := map[string]struct{}{}
	for i, r := range p.Rules {
		if strings.TrimSpace(r.ID) == "" || strings.TrimSpace(r.When) == "" || strings.TrimSpace(r.Reason) == "" {
			return fmt.Errorf("policy: rules[%d] needs id, when, and reason", i)
		}
		if isReservedRuleID(r.ID) {
			return fmt.Errorf("policy: rule id %q is reserved", r.ID)
		}
		if _, dup := seenRule[r.ID]; dup {
			return fmt.Errorf("policy: duplicate rule id %q", r.ID)
		}
		seenRule[r.ID] = struct{}{}
		switch r.Decision {
		case "allow", "deny", "redact", "require_approval":
		default:
			return fmt.Errorf("policy: rule %q decision invalid: %q", r.ID, r.Decision)
		}
	}
	for name, path := range p.ArgumentFacts {
		if !identifierPattern.MatchString(name) {
			return fmt.Errorf("policy: argument_facts %q is not a valid identifier", name)
		}
		path = strings.TrimSpace(path)
		if path == "" {
			return fmt.Errorf("policy: argument_facts %q path must not be empty", name)
		}
		for _, part := range strings.Split(path, ".") {
			if strings.TrimSpace(part) == "" {
				return fmt.Errorf("policy: argument_facts %q path %q contains an empty segment", name, path)
			}
		}
		p.ArgumentFacts[name] = path
	}
	if p.SessionHistory != nil {
		if p.SessionHistory.MaxEvents < 0 || p.SessionHistory.MaxEvents > 1000 {
			return fmt.Errorf("policy: session_history.max_events must be between 0 and 1000")
		}
	}
	seenLimit := map[string]struct{}{}
	for i, l := range p.Limits {
		if strings.TrimSpace(l.ID) == "" {
			return fmt.Errorf("policy: limits[%d].id must not be empty", i)
		}
		if isReservedRuleID(l.ID) {
			return fmt.Errorf("policy: limit id %q is reserved", l.ID)
		}
		if _, dup := seenLimit[l.ID]; dup {
			return fmt.Errorf("policy: duplicate limit id %q", l.ID)
		}
		if _, dup := seenRule[l.ID]; dup {
			return fmt.Errorf("policy: limit id %q collides with a rule id", l.ID)
		}
		seenLimit[l.ID] = struct{}{}
		if strings.TrimSpace(l.Tool) == "" {
			return fmt.Errorf("policy: limit %q tool must not be empty (use \"*\" for all tools)", l.ID)
		}
		switch l.Metric {
		case "calls", "sum":
		default:
			return fmt.Errorf("policy: limit %q metric invalid: %q (want calls or sum)", l.ID, l.Metric)
		}
		if l.Metric == "sum" && strings.TrimSpace(l.Argument) == "" {
			return fmt.Errorf("policy: limit %q with metric sum requires argument", l.ID)
		}
		if l.Metric == "calls" && l.Argument != "" {
			return fmt.Errorf("policy: limit %q with metric calls must not set argument", l.ID)
		}
		seenGroup := map[string]struct{}{}
		for _, key := range l.GroupBy {
			if strings.TrimSpace(key) == "" {
				return fmt.Errorf("policy: limit %q group_by contains an empty key", l.ID)
			}
			if _, dup := seenGroup[key]; dup {
				return fmt.Errorf("policy: limit %q group_by duplicates %q", l.ID, key)
			}
			seenGroup[key] = struct{}{}
		}
		if math.IsNaN(l.Max) || math.IsInf(l.Max, 0) || l.Max < 0 {
			return fmt.Errorf("policy: limit %q max must be a finite non-negative number", l.ID)
		}
		if l.Metric == "calls" && math.Trunc(l.Max) != l.Max {
			return fmt.Errorf("policy: limit %q with metric calls requires an integer max", l.ID)
		}
		switch l.Decision {
		case "deny", "require_approval":
		default:
			return fmt.Errorf("policy: limit %q decision invalid: %q (want deny or require_approval)", l.ID, l.Decision)
		}
		if strings.TrimSpace(l.Reason) == "" {
			return fmt.Errorf("policy: limit %q requires a reason", l.ID)
		}
	}
	return nil
}

// ConservativeBaseline returns a valid deny-by-default policy with an empty
// egress allowlist and no allowed tools. It is the fallback when a requested
// policy pack is missing, expired, revoked, mismatched, or fails verification.
func ConservativeBaseline(name string) *Policy {
	if strings.TrimSpace(name) == "" {
		name = "mcpproof-conservative-baseline"
	}
	return &Policy{
		Schema:        SchemaV1,
		PolicyVersion: 1,
		Name:          name,
		Defaults: Defaults{
			Decision:        "deny",
			OnError:         "deny",
			OnLedgerFailure: "deny",
		},
		Egress: Egress{
			AllowHosts:         []string{},
			DenyPrivateRanges:  true,
			DenyLinkPreviews:   true,
			DenyShellRedirects: true,
		},
		Secrets: Secrets{
			RegistryID:     "local",
			RegistryDigest: "auto",
			ValueRefMode:   "opaque_id",
		},
		Tools: map[string]ToolPolicy{},
		Approvals: Approvals{
			Scope:              "call",
			DefaultTTLSeconds:  300,
			RequireLocalMethod: "tty:local-user",
		},
	}
}

// BindRegistry checks registryID against the policy and pins digest.
func (p *Policy) BindRegistry(registryID, digest string) error {
	if p == nil {
		return errors.New("policy: nil policy")
	}
	if registryID != p.Secrets.RegistryID {
		return fmt.Errorf("policy: registry_id %q does not match policy registry_id %q", registryID, p.Secrets.RegistryID)
	}
	if p.Secrets.RegistryDigest != "" && p.Secrets.RegistryDigest != "auto" && p.Secrets.RegistryDigest != digest {
		return fmt.Errorf("policy: registry_digest %q does not match loaded registry digest %q", p.Secrets.RegistryDigest, digest)
	}
	p.Secrets.RegistryDigest = digest
	return p.Validate()
}

// Digest returns the sha256 digest of the canonical policy document.
func (p *Policy) Digest() (string, error) {
	raw, err := json.Marshal(p)
	if err != nil {
		return "", err
	}
	canonical, err := jcs.CanonicalizeJSON(raw)
	if err != nil {
		return "", err
	}
	return lock.DigestBytes(canonical), nil
}

// Outcome is the deterministic policy result for one facts document.
// Declassifiable is true only for an I2 secret-egress denial whose base
// decision would otherwise allow the call, so the gate may request a
// declassification approval; it is false when I2 fails closed over I3.
type Outcome struct {
	Decision       string
	MatchedRules   []string
	Reason         string
	Declassifiable bool
}

// Evaluate applies the four built-in invariants, optional redaction, any
// policy CEL rules, and the tool table. Redaction only replaces an I2 denial
// when the rest of the policy would otherwise allow the call.
func Evaluate(p *Policy, f facts.Facts) Outcome {
	if p == nil {
		return Outcome{Decision: "deny", MatchedRules: []string{"policy.error"}, Reason: "nil policy"}
	}
	// I1. Manifest drift = deny.
	if f.Drift.Status != "none" {
		return Outcome{Decision: "deny", MatchedRules: []string{"I1.manifest_drift"}, Reason: "manifest drift: " + strings.Join(f.Drift.Kinds, ", ")}
	}

	// I4. Egress outside allowlist = deny; plus configured link/shell/private rules.
	if out, denied := checkEgress(p, f); denied {
		return out
	}

	if IsContentOperation(f.Operation) {
		return evaluateContent(p, f)
	}

	// I2. Registered secret to egress is denied unless a prior valid approval
	// declassifies it, or redaction is enabled and the rest of the policy would
	// otherwise allow the call. Evaluate the rest of the policy first so a hard
	// deny, default deny, or I3 requirement is never bypassed by declassification
	// or redaction.
	base := evaluateAfterEgress(p, f)
	secretEgress := len(f.SensitivityRefs) > 0 && len(f.EgressExtractions) > 0 && !hasValidApproval(p, f, "I2.secret_egress", f.SensitivityRefs)
	if !secretEgress {
		return base
	}
	switch base.Decision {
	case "allow":
		if p.Redaction != nil && p.Redaction.Enabled {
			return Outcome{Decision: "redact", MatchedRules: []string{"I2.secret_egress"}, Reason: "registered value redacted before egress"}
		}
		return Outcome{Decision: "deny", MatchedRules: []string{"I2.secret_egress"}, Reason: "registered value paired with egress", Declassifiable: true}
	case "require_approval":
		if len(base.MatchedRules) > 0 && strings.HasPrefix(base.MatchedRules[0], "I3.") {
			// Approval of I3 would forward the raw value, so fail closed.
			return Outcome{Decision: "deny", MatchedRules: []string{"I2.secret_egress"}, Reason: "registered value paired with egress; I3 approval would forward the raw value"}
		}
		return base
	default:
		// Rule deny and default deny win over I2 declassification/redaction.
		return base
	}
}

// IsContentOperation reports whether operation is a non-tool protocol message
// whose inspected strings produce content facts (resource/prompt content and
// sampling/elicitation requests or responses).
func IsContentOperation(operation string) bool {
	switch operation {
	case "resources/read", "prompts/get", "sampling/createMessage", "elicitation/create", "input_required":
		return true
	default:
		return false
	}
}

// evaluateContent applies policy CEL rules and the I2 secret-egress heuristic
// to non-tool content messages. The tool table and defaults.decision do not
// govern content operations; without a matching rule the message is allowed
// (after I4/I2 checks) so normal resource, prompt, sampling and elicitation
// flows keep working under a default-deny tool policy. Content messages do not
// support approval or redaction actions: a rule asking for either fails closed
// as a deny, and I2 always denies because non-tools/call payloads are never
// rewritten.
func evaluateContent(p *Policy, f facts.Facts) Outcome {
	ruleOut, matched := ruleDecision(p, f)
	if matched && ruleOut.Decision != "allow" {
		if ruleOut.Decision == "deny" {
			return ruleOut
		}
		return Outcome{
			Decision:     "deny",
			MatchedRules: append([]string(nil), ruleOut.MatchedRules...),
			Reason:       ruleOut.Reason + " (content operations do not support approval or redaction)",
		}
	}
	if len(f.SensitivityRefs) > 0 && len(f.EgressExtractions) > 0 {
		return Outcome{
			Decision:     "deny",
			MatchedRules: []string{"I2.secret_egress"},
			Reason:       "registered value paired with egress in content",
		}
	}
	if matched {
		return ruleOut
	}
	return Outcome{Decision: "allow", MatchedRules: []string{"policy.content"}, Reason: "protocol content permitted by policy"}
}

func evaluateAfterEgress(p *Policy, f facts.Facts) Outcome {
	if out, matched := evaluateLimits(p, f); matched {
		return out
	}
	if out, matched := ruleDecision(p, f); matched {
		return out
	}
	tp, found := p.Tools[derefTool(f.ToolName)]
	if !found {
		switch p.Defaults.Decision {
		case "allow":
			return Outcome{Decision: "allow", MatchedRules: []string{"policy.default"}, Reason: "no tool policy entry; default allow"}
		case "deny":
			return Outcome{Decision: "deny", MatchedRules: []string{"policy.default"}, Reason: "no tool policy entry; default deny"}
		default:
			return Outcome{Decision: "require_approval", MatchedRules: []string{"policy.default"}, Reason: "no tool policy entry; default require_approval"}
		}
	}

	// I3. Untrusted output into a privileged/tool-gated call requires approval.
	if facts.IsUntrusted(f.Trust) {
		if tp.Privileged {
			return Outcome{Decision: "require_approval", MatchedRules: []string{"I3.untrusted_privileged"}, Reason: "untrusted content reaching privileged tool"}
		}
		if tp.RequireApprovalWhenUntrusted {
			return Outcome{Decision: "require_approval", MatchedRules: []string{"I3.untrusted_tool"}, Reason: "tool requires approval for untrusted content"}
		}
	}
	return Outcome{Decision: "allow", MatchedRules: []string{"policy.tool"}, Reason: "tool permitted by policy"}
}

func checkEgress(p *Policy, f facts.Facts) (Outcome, bool) {
	for _, e := range f.EgressExtractions {
		if e.Kind == "shell" {
			if p.Egress.DenyShellRedirects {
				return Outcome{Decision: "deny", MatchedRules: []string{"I4.egress_allowlist"}, Reason: "shell redirection denied"}, true
			}
			continue
		}
		if (e.Kind == "markdown_link" || e.Kind == "markdown_image") && p.Egress.DenyLinkPreviews {
			return Outcome{Decision: "deny", MatchedRules: []string{"I4.egress_allowlist"}, Reason: "markdown destination denied by deny_link_previews"}, true
		}
		if p.Egress.DenyPrivateRanges && IsPrivateHost(e.Host) {
			return Outcome{Decision: "deny", MatchedRules: []string{"I4.egress_allowlist"}, Reason: "private-range destination denied"}, true
		}
		if !facts.HostAllowed(e.Host, p.Egress.AllowHosts) {
			return Outcome{Decision: "deny", MatchedRules: []string{"I4.egress_allowlist"}, Reason: "destination host not in allowlist: " + e.Host}, true
		}
	}
	return Outcome{}, false
}

func derefTool(name *string) string {
	if name == nil {
		return ""
	}
	return *name
}

func hasValidApproval(p *Policy, f facts.Facts, rule string, refs []string) bool {
	clock, err := time.Parse(time.RFC3339, f.ClockTS)
	if err != nil {
		return false
	}
	for _, a := range f.ApprovalState.PriorApprovals {
		if a.Method != p.Approvals.RequireLocalMethod {
			continue
		}
		if a.DeclassifiedRule != "" && a.DeclassifiedRule != rule {
			continue
		}
		if a.DeclassifiedRule == "" {
			continue
		}
		switch a.Scope {
		case "call":
			if f.CallDigest == "" || a.Subject == "" || a.Subject != f.CallDigest {
				continue
			}
		case "session":
			if f.SessionID == "" || a.Subject == "" || a.Subject != f.SessionID {
				continue
			}
		case "value":
			expected := derefTool(f.ToolName)
			if len(refs) > 0 {
				expected = refs[0]
			}
			if expected == "" || a.Subject == "" || a.Subject != expected {
				continue
			}
		default:
			// Unknown scopes never match.
			continue
		}
		approved, err1 := time.Parse(time.RFC3339, a.ApprovedAt)
		expires, err2 := time.Parse(time.RFC3339, a.ExpiresAt)
		if err1 != nil || err2 != nil || clock.Before(approved) || !clock.Before(expires) {
			continue
		}
		return true
	}
	return false
}

// IsPrivateHost reports whether host is an IP literal in a private, loopback,
// link-local, unspecified, or multicast range. Host names are not resolved.
func IsPrivateHost(host string) bool {
	ip := net.ParseIP(strings.Trim(host, "[]"))
	if ip == nil {
		return false
	}
	return ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast()
}
