// Package policypack implements signed, target-bound policy packs for
// MCPProof ("mcpproof/policy-pack/v1"), the AuditScan skill report contract
// ("auditscan/skill-report/v1"), a local pack store, and an HTTP client for
// the AuditScan API with an on-disk cache.
//
// # Signing format
//
// A pack is signed with Ed25519 over a DSSE Pre-Authentication Encoding
// (PAE) whose payload is the RFC 8785 canonical JSON of the pack with the
// "signature" member removed. The DSSE payload type is the explicit domain
// separator "application/vnd.mcpproof.policy-pack.v1+json", so a signature
// made for another MCPProof document type (for example a receipt) can never
// be replayed as a pack signature. The "key_id" member is the short Ed25519
// key identifier from evidence.KeyID. The "signature" member is standard
// base64 of the 64-byte Ed25519 signature.
//
// Reports use the same construction with the domain separator
// "application/vnd.auditscan.skill-report.v1+json" and the "signature"
// member removed. A local, unsigned report carries an empty "signature".
package policypack

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/auditscan-sh/mcpproof/internal/evidence"
	"github.com/auditscan-sh/mcpproof/internal/jcs"
	"github.com/auditscan-sh/mcpproof/internal/policy"
)

const (
	// SchemaV1 is the only policy pack schema this package accepts.
	SchemaV1 = "mcpproof/policy-pack/v1"

	// KindMCPPolicy marks a pack carrying an mcpproof/policy/v1 document.
	KindMCPPolicy = "mcp-policy"
	// KindSkillPolicy marks a pack carrying an mcpproof/skill-policy/v1
	// capability policy document.
	KindSkillPolicy = "skill-policy"

	// PackPayloadType is the DSSE payload type (domain separator) for packs.
	PackPayloadType = "application/vnd.mcpproof.policy-pack.v1+json"

	// MaxPackBytes bounds a single serialized pack read from disk or network.
	MaxPackBytes = 4 << 20

	// SkillPolicySchemaV1 is the schema of the policy document carried by a
	// skill-policy pack.
	SkillPolicySchemaV1 = "mcpproof/skill-policy/v1"
)

var (
	// ErrExpired means the pack's expires_at is at or before the evaluation time.
	ErrExpired = errors.New("policypack: pack expired")
	// ErrNoMatchingPack means the local store holds no usable pack for a target.
	ErrNoMatchingPack = errors.New("policypack: no matching pack")
	// ErrSignature means Ed25519 verification failed.
	ErrSignature = errors.New("policypack: signature verification failed")
	// ErrPolicyNotConservative means an mcp-policy pack would allow by default
	// or otherwise is not a conservative policy.
	ErrPolicyNotConservative = errors.New("policypack: policy is not conservative")

	digestPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	// Production AuditScan packs use plain positive integer versions such as
	// "1"; legacy MCPProof packs use MAJOR.MINOR.PATCH. Both are accepted.
	versionRE = regexp.MustCompile(`^(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*))?$`)
)

// Target binds a pack to the artifact it may govern. Kind uses the same enum
// as Pack.Kind and must equal it. IdentityDigest is the "sha256:<hex>" digest
// of the target identity. ToolManifestDigest optionally pins the exact tool
// manifest of an MCP server. ServerName is required for mcp-policy targets;
// Name is required for skill-policy targets (and may also name an MCP server).
type Target struct {
	Kind               string   `json:"kind"`
	IdentityDigest     string   `json:"identity_digest"`
	ServerName         string   `json:"server_name,omitempty"`
	ToolManifestDigest string   `json:"tool_manifest_digest,omitempty"`
	ToolNames          []string `json:"tool_names,omitempty"`
	Name               string   `json:"name,omitempty"`
}

// Pack is a signed, target-bound policy document (mcpproof/policy-pack/v1).
// Version is a strict MAJOR.MINOR.PATCH string. See the package comment and
// README.md for the signing format and conservative policy rules.
type Pack struct {
	Schema       string          `json:"schema"`
	PackID       string          `json:"pack_id"`
	Version      string          `json:"version"`
	Kind         string          `json:"kind"`
	Target       Target          `json:"target"`
	Policy       json.RawMessage `json:"policy"`
	IssuedAt     string          `json:"issued_at"`
	ExpiresAt    string          `json:"expires_at,omitempty"`
	Issuer       string          `json:"issuer"`
	KeyID        string          `json:"key_id,omitempty"`
	KeyIDLegacy  string          `json:"keyid,omitempty"`
	Alg          string          `json:"alg,omitempty"`
	AdvisoryNote string          `json:"advisory_note,omitempty"`
	Signature    string          `json:"signature"`
	Limitations  []string        `json:"limitations"`
}

// liveSigned reports whether p uses the production AuditScan pack format
// (alg present, Ed25519 over json-sorted-utf8-v1 canonical JSON) rather than
// the legacy DSSE form.
func (p *Pack) liveSigned() bool {
	return p != nil && strings.TrimSpace(p.Alg) != ""
}

// EffectiveKeyID returns the signing key id using either the canonical
// `key_id` field or the legacy/reserved `keyid` spelling.
func (p *Pack) EffectiveKeyID() string {
	if p == nil {
		return ""
	}
	if strings.TrimSpace(p.KeyID) != "" {
		return p.KeyID
	}
	return p.KeyIDLegacy
}

// SkillPolicyDefaults controls capabilities not listed in the map (legacy
// skill-policy shape). Production AuditScan packs use default_decision.
type SkillPolicyDefaults struct {
	Decision string `json:"decision"`
}

// SkillPolicyApprovals is the approvals block of a production skill policy.
type SkillPolicyApprovals struct {
	Scope              string `json:"scope,omitempty"`
	DefaultTTLSeconds  *int   `json:"default_ttl_seconds,omitempty"`
	RequireLocalMethod string `json:"require_local_method,omitempty"`
}

// SkillPolicyEgress is the egress block of a production skill policy.
type SkillPolicyEgress struct {
	AllowedHosts       []string `json:"allowed_hosts"`
	DenyLinkPreviews   bool     `json:"deny_link_previews"`
	DenyPrivateRanges  bool     `json:"deny_private_ranges"`
	DenyShellRedirects bool     `json:"deny_shell_redirects"`
}

// SkillPolicyRule is the decision for one capability identifier. Observed,
// RequiresApproval and Severity are production AuditScan advisory metadata.
type SkillPolicyRule struct {
	Decision         string `json:"decision"`
	Reason           string `json:"reason,omitempty"`
	Observed         *bool  `json:"observed,omitempty"`
	RequiresApproval *bool  `json:"requires_approval,omitempty"`
	Severity         string `json:"severity,omitempty"`
}

// SkillPolicy is the document carried by a skill-policy pack. It is a pure
// capability map: decisions are deny or require_approval (never allow in a
// pack). It deliberately has no binary "malicious"/"safe" verdict.
// DefaultDecision, Approvals, Egress, Name and PolicyVersion are production
// AuditScan fields; Defaults is the legacy default-decision block.
type SkillPolicy struct {
	Schema          string                     `json:"schema"`
	Defaults        SkillPolicyDefaults        `json:"defaults"`
	DefaultDecision string                     `json:"default_decision,omitempty"`
	Approvals       *SkillPolicyApprovals      `json:"approvals,omitempty"`
	Egress          *SkillPolicyEgress         `json:"egress,omitempty"`
	Capabilities    map[string]SkillPolicyRule `json:"capabilities"`
	Name            string                     `json:"name,omitempty"`
	PolicyVersion   int                        `json:"policy_version,omitempty"`
}

// ValidTargetKind reports whether kind is a supported pack/target kind.
func ValidTargetKind(kind string) bool {
	return kind == KindMCPPolicy || kind == KindSkillPolicy
}

// ValidateDigest checks the "sha256:<64 lowercase hex>" form.
func ValidateDigest(digest string) error {
	if !digestPattern.MatchString(digest) {
		return fmt.Errorf("policypack: digest must be sha256:<64 lowercase hex>, got %q", digest)
	}
	return nil
}

// ParseVersion parses a production plain integer version ("1") or a strict
// legacy MAJOR.MINOR.PATCH version into comparable numeric components.
func ParseVersion(v string) ([3]int, error) {
	var out [3]int
	if !versionRE.MatchString(v) {
		return out, fmt.Errorf("policypack: version must be MAJOR.MINOR.PATCH or a non-negative integer, got %q", v)
	}
	parts := strings.Split(v, ".")
	for i, part := range parts {
		n, err := strconv.Atoi(part)
		if err != nil {
			return out, fmt.Errorf("policypack: version component out of range: %q", v)
		}
		out[i] = n
	}
	return out, nil
}

// CompareVersions compares two versions parsed by ParseVersion. A plain
// integer N is compared like N.0.0.
func CompareVersions(a, b string) (int, error) {
	av, err := ParseVersion(a)
	if err != nil {
		return 0, err
	}
	bv, err := ParseVersion(b)
	if err != nil {
		return 0, err
	}
	for i := 0; i < 3; i++ {
		if av[i] < bv[i] {
			return -1, nil
		}
		if av[i] > bv[i] {
			return 1, nil
		}
	}
	return 0, nil
}

// Validate checks the target fields for the given pack kind.
func (t Target) Validate(kind string) error {
	if !ValidTargetKind(kind) {
		return fmt.Errorf("policypack: invalid kind %q", kind)
	}
	altKind := ""
	switch kind {
	case KindMCPPolicy:
		altKind = "mcp-server"
	case KindSkillPolicy:
		altKind = "skill"
	}
	if t.Kind != kind && t.Kind != altKind {
		return fmt.Errorf("policypack: target.kind %q must be %q or %q", t.Kind, kind, altKind)
	}
	if err := ValidateDigest(t.IdentityDigest); err != nil {
		return fmt.Errorf("policypack: target.identity_digest: %w", err)
	}
	if t.ToolManifestDigest != "" {
		if err := ValidateDigest(t.ToolManifestDigest); err != nil {
			return fmt.Errorf("policypack: target.tool_manifest_digest: %w", err)
		}
	}
	seen := make(map[string]struct{}, len(t.ToolNames))
	for _, name := range t.ToolNames {
		if strings.TrimSpace(name) == "" {
			return errors.New("policypack: target.tool_names contains an empty name")
		}
		if _, dup := seen[name]; dup {
			return fmt.Errorf("policypack: target.tool_names contains duplicate %q", name)
		}
		seen[name] = struct{}{}
	}
	switch kind {
	case KindMCPPolicy:
		if strings.TrimSpace(t.ServerName) == "" {
			return errors.New("policypack: mcp-policy target requires server_name")
		}
	case KindSkillPolicy:
		if strings.TrimSpace(t.Name) == "" {
			return errors.New("policypack: skill-policy target requires name")
		}
	}
	return nil
}

// DecodePack strictly decodes a pack: size cap, valid UTF-8, no unknown
// fields, and no trailing data. It validates structure and policy
// conservativeness but does not check expiry or the signature.
func DecodePack(data []byte) (*Pack, error) {
	if len(data) > MaxPackBytes {
		return nil, fmt.Errorf("policypack: pack exceeds %d bytes", MaxPackBytes)
	}
	if !utf8.Valid(data) {
		return nil, errors.New("policypack: pack is not valid UTF-8")
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, errors.New("policypack: pack is empty")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var p Pack
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("policypack: decode pack: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		if err == nil {
			return nil, errors.New("policypack: trailing data after pack object")
		}
		return nil, fmt.Errorf("policypack: trailing data: %w", err)
	}
	if err := p.ValidateAt(time.Time{}); err != nil {
		return nil, err
	}
	if err := ValidateConservativePolicy(&p); err != nil {
		return nil, err
	}
	return &p, nil
}

// ValidateAt checks the structural, target, field, and expiry rules of a
// pack. A zero now skips the expiry check. Signature bytes are shape-checked
// but not verified here; use VerifyPack for that.
func (p *Pack) ValidateAt(now time.Time) error {
	if p == nil {
		return errors.New("policypack: nil pack")
	}
	if p.Schema != SchemaV1 {
		return fmt.Errorf("policypack: schema must be %q, got %q", SchemaV1, p.Schema)
	}
	if strings.TrimSpace(p.PackID) == "" {
		return errors.New("policypack: pack_id must not be empty")
	}
	if _, err := ParseVersion(p.Version); err != nil {
		return err
	}
	if p.Alg != "" && !strings.EqualFold(p.Alg, "ed25519") {
		return fmt.Errorf("policypack: alg %q is not supported", p.Alg)
	}
	if !ValidTargetKind(p.Kind) {
		return fmt.Errorf("policypack: kind must be %q or %q, got %q", KindMCPPolicy, KindSkillPolicy, p.Kind)
	}
	if err := p.Target.Validate(p.Kind); err != nil {
		return err
	}
	if err := validatePolicyShape(p.Kind, p.Policy); err != nil {
		return err
	}
	issued, err := parseTimeField("issued_at", p.IssuedAt)
	if err != nil {
		return err
	}
	if p.ExpiresAt != "" {
		expires, err := parseTimeField("expires_at", p.ExpiresAt)
		if err != nil {
			return err
		}
		if !expires.After(issued) {
			return errors.New("policypack: expires_at must be after issued_at")
		}
		if !now.IsZero() && !now.Before(expires) {
			return fmt.Errorf("%w: %s expired at %s", ErrExpired, p.PackID, p.ExpiresAt)
		}
	}
	if strings.TrimSpace(p.Issuer) == "" {
		return errors.New("policypack: issuer must not be empty")
	}
	effectiveKeyID := p.EffectiveKeyID()
	if strings.TrimSpace(effectiveKeyID) == "" {
		return errors.New("policypack: key_id must not be empty")
	}
	if p.KeyID != "" && p.KeyIDLegacy != "" && p.KeyID != p.KeyIDLegacy {
		return errors.New("policypack: key_id and keyid disagree")
	}
	if err := validateSignatureString(p.Signature); err != nil {
		return err
	}
	if len(p.Limitations) == 0 {
		return errors.New("policypack: limitations must not be empty")
	}
	for i, l := range p.Limitations {
		if strings.TrimSpace(l) == "" {
			return fmt.Errorf("policypack: limitations[%d] must not be empty", i)
		}
	}
	return nil
}

func parseTimeField(name, value string) (time.Time, error) {
	if strings.TrimSpace(value) == "" {
		return time.Time{}, fmt.Errorf("policypack: %s must not be empty", name)
	}
	t, err := time.Parse(time.RFC3339, value)
	if err != nil {
		return time.Time{}, fmt.Errorf("policypack: %s must be RFC 3339: %w", name, err)
	}
	return t, nil
}

func validateSignatureString(sig string) error {
	if sig == "" {
		return errors.New("policypack: signature must not be empty")
	}
	raw, err := base64.StdEncoding.DecodeString(sig)
	if err != nil {
		return fmt.Errorf("policypack: signature must be standard base64: %w", err)
	}
	if len(raw) != ed25519.SignatureSize {
		return fmt.Errorf("policypack: signature must decode to %d bytes, got %d", ed25519.SignatureSize, len(raw))
	}
	return nil
}

func validatePolicyShape(kind string, raw json.RawMessage) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return errors.New("policypack: policy must not be empty")
	}
	if len(trimmed) > 0 && trimmed[0] != '{' {
		return errors.New("policypack: policy must be a JSON object")
	}
	if !json.Valid(trimmed) {
		return errors.New("policypack: policy is not valid JSON")
	}
	return nil
}

// ValidateConservativePolicy rejects policy documents that allow by default
// or carry a binary verdict.
//
//   - mcp-policy: the policy must parse as mcpproof/policy/v1 and
//     defaults.decision must not be "allow".
//   - skill-policy: the policy must strictly decode as mcpproof/skill-policy/v1
//     with defaults.decision deny or require_approval, only known capability
//     identifiers, and per-capability decisions deny/require_approval/allow.
func ValidateConservativePolicy(p *Pack) error {
	if p == nil {
		return errors.New("policypack: nil pack")
	}
	switch p.Kind {
	case KindMCPPolicy:
		pol, err := policy.Parse(p.Policy)
		if err != nil {
			return fmt.Errorf("%w: %v", ErrPolicyNotConservative, err)
		}
		if pol.Defaults.Decision == "allow" {
			return fmt.Errorf("%w: defaults.decision must not be \"allow\"", ErrPolicyNotConservative)
		}
		if len(pol.Egress.AllowHosts) != 0 {
			return fmt.Errorf("%w: egress.allow_hosts must be empty in a pack", ErrPolicyNotConservative)
		}
		for _, rule := range pol.Rules {
			if rule.Decision == "allow" {
				return fmt.Errorf("%w: rule %q must not allow", ErrPolicyNotConservative, rule.ID)
			}
		}
		return nil
	case KindSkillPolicy:
		sp, err := DecodeSkillPolicy(p.Policy)
		if err != nil {
			return fmt.Errorf("%w: %v", ErrPolicyNotConservative, err)
		}
		if err := ValidateSkillPolicy(sp); err != nil {
			return fmt.Errorf("%w: %v", ErrPolicyNotConservative, err)
		}
		return nil
	default:
		return fmt.Errorf("policypack: invalid kind %q", p.Kind)
	}
}

// DecodeSkillPolicy strictly decodes a skill policy document.
func DecodeSkillPolicy(data []byte) (*SkillPolicy, error) {
	if len(data) > MaxPackBytes {
		return nil, fmt.Errorf("policypack: skill policy exceeds %d bytes", MaxPackBytes)
	}
	if !utf8.Valid(data) {
		return nil, errors.New("policypack: skill policy is not valid UTF-8")
	}
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, errors.New("policypack: skill policy must be a JSON object")
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	var sp SkillPolicy
	if err := dec.Decode(&sp); err != nil {
		return nil, fmt.Errorf("policypack: decode skill policy: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return nil, errors.New("policypack: trailing data after skill policy")
	}
	if sp.Capabilities == nil {
		return nil, errors.New("policypack: skill policy capabilities must be an object")
	}
	return &sp, nil
}

// ValidateSkillPolicy checks the skill policy schema, capability enum, and
// decisions. The default decision may not be "allow" and capability rules
// may only be "deny" or "require_approval": a downloaded pack never allows by
// default or per capability. Production defaults come from default_decision
// (or the legacy defaults.decision); production egress must allow no hosts
// and keep the deny_* protections enabled.
func ValidateSkillPolicy(sp *SkillPolicy) error {
	if sp == nil {
		return errors.New("policypack: nil skill policy")
	}
	if sp.Schema != SkillPolicySchemaV1 {
		return fmt.Errorf("policypack: skill policy schema must be %q, got %q", SkillPolicySchemaV1, sp.Schema)
	}
	defaultDecision := sp.Defaults.Decision
	if sp.DefaultDecision != "" {
		if defaultDecision != "" && defaultDecision != sp.DefaultDecision {
			return fmt.Errorf("policypack: skill policy defaults.decision %q disagrees with default_decision %q", defaultDecision, sp.DefaultDecision)
		}
		defaultDecision = sp.DefaultDecision
	}
	switch defaultDecision {
	case "deny", "require_approval":
	default:
		return fmt.Errorf("policypack: skill policy default decision must be deny or require_approval, got %q", defaultDecision)
	}
	if sp.Capabilities == nil {
		return errors.New("policypack: skill policy capabilities must be an object")
	}
	for id, rule := range sp.Capabilities {
		if !ValidCapability(id) {
			return fmt.Errorf("policypack: skill policy capability %q is not a known capability", id)
		}
		switch rule.Decision {
		case "deny", "require_approval":
		default:
			return fmt.Errorf("policypack: skill policy capability %q decision %q is not conservative (want deny or require_approval)", id, rule.Decision)
		}
		if rule.Severity != "" && !ValidSeverity(rule.Severity) {
			return fmt.Errorf("policypack: skill policy capability %q severity invalid: %q", id, rule.Severity)
		}
	}
	if sp.Egress != nil {
		if len(sp.Egress.AllowedHosts) != 0 {
			return errors.New("policypack: skill policy egress.allowed_hosts must be empty in a pack")
		}
		if !sp.Egress.DenyLinkPreviews || !sp.Egress.DenyPrivateRanges || !sp.Egress.DenyShellRedirects {
			return errors.New("policypack: skill policy egress deny_* protections must stay enabled")
		}
	}
	return nil
}

// CanonicalPayload returns the RFC 8785 canonical JSON of the pack with the
// signature member removed. The signature covers DSSEPAE(PackPayloadType,
// payload).
func (p *Pack) CanonicalPayload() ([]byte, error) {
	if p == nil {
		return nil, errors.New("policypack: nil pack")
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return nil, err
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, err
	}
	delete(m, "signature")
	return jcs.Canonicalize(m)
}

// SortedUTF8Payload returns the production AuditScan json-sorted-utf8-v1
// canonical JSON of the pack with the top-level signature member removed.
func (p *Pack) SortedUTF8Payload() ([]byte, error) {
	if p == nil {
		return nil, errors.New("policypack: nil pack")
	}
	return canonicalJSONSortedUTF8NoSignature(p)
}

// PackSigningInput returns the exact bytes signed for a pack: plain
// json-sorted-utf8-v1 canonical JSON for production AuditScan packs (alg
// present), or legacy DSSEPAE(PackPayloadType, RFC 8785 canonical payload).
func (p *Pack) PackSigningInput() ([]byte, error) {
	if p.liveSigned() {
		return p.SortedUTF8Payload()
	}
	payload, err := p.CanonicalPayload()
	if err != nil {
		return nil, err
	}
	return dssePAE(PackPayloadType, payload), nil
}

// dssePAE is the DSSE v1 Pre-Authentication Encoding. It mirrors
// evidence.DSSEPAE without importing that package's receipt surface.
func dssePAE(payloadType string, payload []byte) []byte {
	prefix := fmt.Sprintf("DSSEv1 %d %s %d ", len(payloadType), payloadType, len(payload))
	out := make([]byte, 0, len(prefix)+len(payload))
	out = append(out, prefix...)
	out = append(out, payload...)
	return out
}

// SignPack validates the pack structure and conservative policy, derives
// key_id from priv, and writes the base64 Ed25519 signature.
func SignPack(p *Pack, priv ed25519.PrivateKey) error {
	if len(priv) != ed25519.PrivateKeySize {
		return errors.New("policypack: invalid Ed25519 private key")
	}
	pub, ok := priv.Public().(ed25519.PublicKey)
	if !ok {
		return errors.New("policypack: cannot derive public key")
	}
	keyID := evidence.KeyID(pub)
	if p.liveSigned() {
		keyID = AuditScanKeyID(pub)
	}
	return signPackWithKeyID(p, keyID, priv)
}

// SignPackWithSigner signs with an evidence-style signer. The signer's KeyID,
// when set, must match its public key.
func SignPackWithSigner(p *Pack, s *evidence.Signer) error {
	if s == nil {
		return errors.New("policypack: nil signer")
	}
	if len(s.Private) != ed25519.PrivateKeySize {
		return errors.New("policypack: invalid Ed25519 private key")
	}
	pub, ok := s.Private.Public().(ed25519.PublicKey)
	if !ok {
		return errors.New("policypack: cannot derive public key")
	}
	keyID := evidence.KeyID(pub)
	if p.liveSigned() {
		keyID = AuditScanKeyID(pub)
	}
	if s.KeyID != "" && s.KeyID != keyID && s.KeyID != evidence.KeyID(pub) && s.KeyID != AuditScanKeyID(pub) {
		return fmt.Errorf("policypack: signer key_id %q does not match public key %q", s.KeyID, keyID)
	}
	return signPackWithKeyID(p, keyID, s.Private)
}

func signPackWithKeyID(p *Pack, keyID string, priv ed25519.PrivateKey) error {
	if p == nil {
		return errors.New("policypack: nil pack")
	}
	if p.liveSigned() {
		p.KeyIDLegacy = keyID
		p.KeyID = ""
	} else {
		p.KeyID = keyID
		p.KeyIDLegacy = ""
	}
	p.Signature = base64.StdEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))
	if err := p.ValidateAt(time.Time{}); err != nil {
		return err
	}
	if err := ValidateConservativePolicy(p); err != nil {
		return err
	}
	input, err := p.PackSigningInput()
	if err != nil {
		return err
	}
	p.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, input))
	return nil
}

// VerifySignature checks only the Ed25519 signature against pub. It does not
// validate policy, expiry, or fields.
func (p *Pack) VerifySignature(pub ed25519.PublicKey) error {
	if p == nil {
		return errors.New("policypack: nil pack")
	}
	if len(pub) != ed25519.PublicKeySize {
		return errors.New("policypack: invalid Ed25519 public key")
	}
	if p.liveSigned() && !strings.EqualFold(p.Alg, "ed25519") {
		return fmt.Errorf("%w: unsupported alg %q", ErrSignature, p.Alg)
	}
	effectiveKeyID := p.EffectiveKeyID()
	if effectiveKeyID != AuditScanKeyID(pub) && effectiveKeyID != evidence.KeyID(pub) {
		return fmt.Errorf("%w: key_id %q does not match public key", ErrSignature, effectiveKeyID)
	}
	rawSig, err := base64.StdEncoding.DecodeString(p.Signature)
	if err != nil {
		return fmt.Errorf("%w: decode signature: %v", ErrSignature, err)
	}
	if len(rawSig) != ed25519.SignatureSize {
		return fmt.Errorf("%w: wrong signature length", ErrSignature)
	}
	input, err := p.PackSigningInput()
	if err != nil {
		return fmt.Errorf("policypack: canonical payload: %w", err)
	}
	if !ed25519.Verify(pub, input, rawSig) {
		return ErrSignature
	}
	return nil
}

// VerifyPack validates the pack at now, enforces the conservative policy
// rule, and verifies the Ed25519 signature with pub.
func VerifyPack(p *Pack, pub ed25519.PublicKey, now time.Time) error {
	if p == nil {
		return errors.New("policypack: nil pack")
	}
	if err := p.ValidateAt(now); err != nil {
		return err
	}
	if err := ValidateConservativePolicy(p); err != nil {
		return err
	}
	if len(pub) != ed25519.PublicKeySize {
		return errors.New("policypack: invalid Ed25519 public key")
	}
	if err := p.VerifySignature(pub); err != nil {
		return err
	}
	return nil
}

// MatchesMCPServer checks that p is an mcp-policy pack bound to the locked
// server name and, when the pack lists tool_names, to exactly the locked tool
// set (order-insensitive). Pack.target.server_name is required. This binds an
// explicitly supplied offline pack to the lock entry without claiming to know
// the pack's external artifact identity digest.
func (p *Pack) MatchesMCPServer(serverName string, toolNames []string) error {
	if p == nil {
		return errors.New("policypack: nil pack")
	}
	if p.Kind != KindMCPPolicy {
		return fmt.Errorf("policypack: pack kind %q is not %q", p.Kind, KindMCPPolicy)
	}
	if !targetKindMatches(p.Target.Kind, KindMCPPolicy) {
		return fmt.Errorf("policypack: target kind %q is not an MCP policy target", p.Target.Kind)
	}
	serverName = strings.TrimSpace(serverName)
	if strings.TrimSpace(p.Target.ServerName) == "" {
		return errors.New("policypack: mcp-policy target requires server_name")
	}
	if serverName != "" && p.Target.ServerName != serverName {
		return fmt.Errorf("policypack: pack server_name %q does not match locked server %q", p.Target.ServerName, serverName)
	}
	if len(p.Target.ToolNames) > 0 {
		want := make(map[string]struct{}, len(toolNames))
		for _, name := range toolNames {
			want[name] = struct{}{}
		}
		got := make(map[string]struct{}, len(p.Target.ToolNames))
		for _, name := range p.Target.ToolNames {
			got[name] = struct{}{}
		}
		if len(want) != len(got) {
			return fmt.Errorf("policypack: pack tool_names has %d tools but lock has %d", len(got), len(want))
		}
		for name := range got {
			if _, ok := want[name]; !ok {
				return fmt.Errorf("policypack: pack tool_names includes %q which is not locked", name)
			}
		}
	}
	return nil
}

// SortPacksNewestFirst orders packs by version descending, then issued_at
// descending, then pack_id ascending for deterministic ties.
func SortPacksNewestFirst(packs []*Pack) {
	sort.SliceStable(packs, func(i, j int) bool {
		a, b := packs[i], packs[j]
		if c, err := CompareVersions(a.Version, b.Version); err == nil && c != 0 {
			return c > 0
		}
		if a.IssuedAt != b.IssuedAt {
			return a.IssuedAt > b.IssuedAt
		}
		return a.PackID < b.PackID
	})
}
