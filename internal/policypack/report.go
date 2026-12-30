package policypack

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/auditscan-sh/mcpproof/internal/evidence"
	"github.com/auditscan-sh/mcpproof/internal/jcs"
)

const (
	// ReportSchemaV1 is the AuditScan skill report schema.
	ReportSchemaV1 = "auditscan/skill-report/v1"
	// ReportPayloadType is the DSSE payload type (domain separator) for reports.
	ReportPayloadType = "application/vnd.auditscan.skill-report.v1+json"
	// MaxReportBytes bounds a serialized report read from disk or network.
	MaxReportBytes = 8 << 20
)

// CapabilityIDs is the closed capability enum shared by skill reports and
// skill policies, in report order.
var CapabilityIDs = []string{
	"env_read",
	"credential_file_access",
	"shell_exec",
	"network_egress",
	"filesystem_write",
	"package_install",
	"process_spawn",
	"hidden_instructions",
	"obfuscated_content",
	"other",
}

var capabilitySet = func() map[string]struct{} {
	m := make(map[string]struct{}, len(CapabilityIDs))
	for _, id := range CapabilityIDs {
		m[id] = struct{}{}
	}
	return m
}()

// ValidCapability reports whether id is in the capability enum.
func ValidCapability(id string) bool {
	_, ok := capabilitySet[id]
	return ok
}

// ValidRisk reports whether risk is low, medium, high, or unknown.
func ValidRisk(risk string) bool {
	switch risk {
	case "low", "medium", "high", "unknown":
		return true
	}
	return false
}

// ValidSeverity reports whether severity is low, medium, or high.
func ValidSeverity(sev string) bool {
	switch sev {
	case "low", "medium", "high":
		return true
	}
	return false
}

// ReportTarget describes what was scanned. It may be encoded as a JSON object
// or, for compatibility with string-only producers, as a JSON string (which
// becomes Name). Path is optional and should be omitted or relative for
// privacy. Digest, when present, is "sha256:<hex>" over the scanned content.
type ReportTarget struct {
	Kind           string `json:"kind,omitempty"`
	Name           string `json:"name,omitempty"`
	Path           string `json:"path,omitempty"`
	Digest         string `json:"digest,omitempty"`
	IdentityDigest string `json:"identity_digest,omitempty"`
	Version        string `json:"version,omitempty"`
	SourceURL      string `json:"source_url,omitempty"`
}

// EffectiveDigest returns the content digest using either the canonical
// `digest` field or the AuditScan contract's `identity_digest` field.
func (t ReportTarget) EffectiveDigest() string {
	if strings.TrimSpace(t.IdentityDigest) != "" {
		return t.IdentityDigest
	}
	return t.Digest
}

// UnmarshalJSON accepts either an object or a plain string.
func (t *ReportTarget) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) > 0 && trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(trimmed, &s); err != nil {
			return err
		}
		*t = ReportTarget{Name: s}
		return nil
	}
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return errors.New("policypack: report target must be an object or string")
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	type plain ReportTarget
	var p plain
	if err := dec.Decode(&p); err != nil {
		return err
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return errors.New("policypack: trailing data in report target")
	}
	*t = ReportTarget(p)
	return nil
}

// Validate checks the target fields. A target must carry at least one of
// kind, name, or digest; a present digest must be a sha256 digest.
func (t ReportTarget) Validate() error {
	if strings.TrimSpace(t.Kind) == "" && strings.TrimSpace(t.Name) == "" && strings.TrimSpace(t.EffectiveDigest()) == "" {
		return errors.New("policypack: report target is empty")
	}
	if d := strings.TrimSpace(t.IdentityDigest); d != "" {
		if err := ValidateDigest(d); err != nil {
			return fmt.Errorf("policypack: report target identity_digest: %w", err)
		}
	}
	if d := strings.TrimSpace(t.Digest); d != "" {
		if err := ValidateDigest(d); err != nil {
			return fmt.Errorf("policypack: report target digest: %w", err)
		}
	}
	if t.IdentityDigest != "" && t.Digest != "" && t.IdentityDigest != t.Digest {
		return errors.New("policypack: report target digest and identity_digest disagree")
	}
	return nil
}

// Capability is one capability observation in a report.
type Capability struct {
	ID       string `json:"id"`
	Present  bool   `json:"present"`
	Severity string `json:"severity"`
	Summary  string `json:"summary"`
}

// Finding is one static-scan finding with file:line evidence.
type Finding struct {
	ID              string `json:"id"`
	Capability      string `json:"capability"`
	Severity        string `json:"severity"`
	File            string `json:"file"`
	Line            int    `json:"line"`
	Column          int    `json:"column"`
	RuleID          string `json:"rule_id"`
	Message         string `json:"message"`
	EvidenceExcerpt string `json:"evidence_excerpt"`
}

// ReportMeta is the production AuditScan report metadata. Canonicalization is
// the signing canonicalization, content_digest identifies the inspected
// artifact, files_scanned is a count, and verdict is the advisory label
// "capability-evidence-only" (never malicious/safe).
type ReportMeta struct {
	Canonicalization string `json:"canonicalization,omitempty"`
	ContentDigest    string `json:"content_digest,omitempty"`
	FilesScanned     *int   `json:"files_scanned,omitempty"`
	Verdict          string `json:"verdict,omitempty"`
}

// Report is an AuditScan skill report (auditscan/skill-report/v1). It carries
// observed capabilities and static findings, never a binary malicious/safe
// verdict; strict decoding rejects unknown members such as "verdict".
// Meta and RulesVersion are production AuditScan fields. SignatureKeyID,
// SignatureAlg and SignatureCanonicalization retain signature-object
// metadata for verification and are never re-serialized.
type Report struct {
	Schema                    string       `json:"schema"`
	ReportID                  string       `json:"report_id"`
	GeneratedAt               string       `json:"generated_at"`
	ScannerVersion            string       `json:"scanner_version"`
	Target                    ReportTarget `json:"target"`
	Risk                      string       `json:"risk"`
	Summary                   string       `json:"summary"`
	Capabilities              []Capability `json:"capabilities"`
	Findings                  []Finding    `json:"findings"`
	Limitations               []string     `json:"limitations"`
	Meta                      *ReportMeta  `json:"meta,omitempty"`
	RulesVersion              string       `json:"rules_version,omitempty"`
	Signature                 string       `json:"signature"`
	SignatureKeyID            string       `json:"-"`
	SignatureAlg              string       `json:"-"`
	SignatureCanonicalization string       `json:"-"`
}

type ReportSignatureObject struct {
	KeyID            string `json:"keyid,omitempty"`
	KeyIDLegacy      string `json:"key_id,omitempty"`
	Alg              string `json:"alg,omitempty"`
	Canonicalization string `json:"canonicalization,omitempty"`
	Signature        string `json:"signature"`
}

// liveSigned reports whether the report uses the production AuditScan
// signature object/canonicalization rather than the legacy DSSE form.
func (r *Report) liveSigned() bool {
	return r != nil && strings.TrimSpace(r.SignatureCanonicalization) == CanonicalizationSortedUTF8
}

// MarshalJSON renders the report in wire shape. Production signed reports
// keep their signature object ({keyid, alg, canonicalization, signature});
// legacy and unsigned local reports keep the plain string signature form.
func (r Report) MarshalJSON() ([]byte, error) {
	type reportAlias Report
	aux := struct {
		*reportAlias
		Signature any `json:"signature"`
	}{reportAlias: (*reportAlias)(&r)}
	if r.Signature != "" && (r.SignatureCanonicalization != "" || r.SignatureKeyID != "" || r.SignatureAlg != "") {
		sig := map[string]any{"signature": r.Signature}
		if r.SignatureKeyID != "" {
			sig["keyid"] = r.SignatureKeyID
		}
		if r.SignatureAlg != "" {
			sig["alg"] = r.SignatureAlg
		}
		if r.SignatureCanonicalization != "" {
			sig["canonicalization"] = r.SignatureCanonicalization
		}
		aux.Signature = sig
	} else {
		aux.Signature = r.Signature
	}
	return json.Marshal(aux)
}

// UnmarshalJSON strictly decodes a report. The signature member may be a
// base64 string (legacy/local form) or an object carrying signature metadata.
func (r *Report) UnmarshalJSON(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var aux struct {
		Schema         string          `json:"schema"`
		ReportID       string          `json:"report_id"`
		GeneratedAt    string          `json:"generated_at"`
		ScannerVersion string          `json:"scanner_version"`
		Target         ReportTarget    `json:"target"`
		Risk           string          `json:"risk"`
		Summary        string          `json:"summary"`
		Capabilities   []Capability    `json:"capabilities"`
		Findings       []Finding       `json:"findings"`
		Limitations    []string        `json:"limitations"`
		Meta           *ReportMeta     `json:"meta"`
		RulesVersion   string          `json:"rules_version"`
		Signature      json.RawMessage `json:"signature"`
	}
	if err := dec.Decode(&aux); err != nil {
		return err
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return errors.New("policypack: trailing data in report")
	}
	sig := ""
	var sigKeyID, sigAlg, sigCanon string
	if raw := bytes.TrimSpace(aux.Signature); len(raw) > 0 {
		switch raw[0] {
		case '"':
			if err := json.Unmarshal(raw, &sig); err != nil {
				return err
			}
		case '{':
			var obj ReportSignatureObject
			od := json.NewDecoder(bytes.NewReader(raw))
			od.DisallowUnknownFields()
			if err := od.Decode(&obj); err != nil {
				return err
			}
			var extra any
			if err := od.Decode(&extra); err != io.EOF {
				return errors.New("policypack: trailing data in report signature")
			}
			if obj.Signature == "" {
				return errors.New("policypack: report signature object has empty signature")
			}
			if obj.KeyID != "" && obj.KeyIDLegacy != "" && obj.KeyID != obj.KeyIDLegacy {
				return errors.New("policypack: report signature keyid and key_id disagree")
			}
			sig = obj.Signature
			sigKeyID = obj.KeyID
			if sigKeyID == "" {
				sigKeyID = obj.KeyIDLegacy
			}
			sigAlg = obj.Alg
			sigCanon = obj.Canonicalization
		default:
			return errors.New("policypack: report signature must be a string or object")
		}
	}
	*r = Report{
		Schema: aux.Schema, ReportID: aux.ReportID, GeneratedAt: aux.GeneratedAt,
		ScannerVersion: aux.ScannerVersion, Target: aux.Target, Risk: aux.Risk,
		Summary: aux.Summary, Capabilities: aux.Capabilities, Findings: aux.Findings,
		Limitations: aux.Limitations, Meta: aux.Meta, RulesVersion: aux.RulesVersion,
		Signature: sig, SignatureKeyID: sigKeyID, SignatureAlg: sigAlg,
		SignatureCanonicalization: sigCanon,
	}
	return nil
}

// DecodeReport strictly decodes and validates a report: size cap, valid
// UTF-8, no unknown fields, no trailing data.
func DecodeReport(data []byte) (*Report, error) {
	if len(data) > MaxReportBytes {
		return nil, fmt.Errorf("policypack: report exceeds %d bytes", MaxReportBytes)
	}
	if !utf8.Valid(data) {
		return nil, errors.New("policypack: report is not valid UTF-8")
	}
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, errors.New("policypack: report must be a JSON object")
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	var r Report
	if err := dec.Decode(&r); err != nil {
		return nil, fmt.Errorf("policypack: decode report: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		if err == nil {
			return nil, errors.New("policypack: trailing data after report")
		}
		return nil, fmt.Errorf("policypack: trailing data: %w", err)
	}
	if err := r.Validate(); err != nil {
		return nil, err
	}
	return &r, nil
}

// Validate checks the report contract: schema, required fields, enums,
// capability and finding shape, non-empty limitations, and signature shape.
// An empty signature is accepted for local unsigned reports.
func (r *Report) Validate() error {
	if r == nil {
		return errors.New("policypack: nil report")
	}
	if r.Schema != ReportSchemaV1 {
		return fmt.Errorf("policypack: report schema must be %q, got %q", ReportSchemaV1, r.Schema)
	}
	if strings.TrimSpace(r.ReportID) == "" {
		return errors.New("policypack: report_id must not be empty")
	}
	if _, err := time.Parse(time.RFC3339, r.GeneratedAt); err != nil {
		return fmt.Errorf("policypack: generated_at must be RFC 3339: %w", err)
	}
	if strings.TrimSpace(r.ScannerVersion) == "" {
		return errors.New("policypack: scanner_version must not be empty")
	}
	if err := r.Target.Validate(); err != nil {
		return err
	}
	if !ValidRisk(r.Risk) {
		return fmt.Errorf("policypack: risk must be low, medium, high, or unknown, got %q", r.Risk)
	}
	if strings.TrimSpace(r.Summary) == "" {
		return errors.New("policypack: summary must not be empty")
	}
	if r.Capabilities == nil {
		return errors.New("policypack: capabilities must be an array")
	}
	seenCap := make(map[string]struct{}, len(r.Capabilities))
	for i, c := range r.Capabilities {
		if !ValidCapability(c.ID) {
			return fmt.Errorf("policypack: capabilities[%d].id %q is not a known capability", i, c.ID)
		}
		if _, dup := seenCap[c.ID]; dup {
			return fmt.Errorf("policypack: duplicate capability %q", c.ID)
		}
		seenCap[c.ID] = struct{}{}
		if !ValidSeverity(c.Severity) {
			return fmt.Errorf("policypack: capabilities[%d].severity invalid: %q", i, c.Severity)
		}
		if strings.TrimSpace(c.Summary) == "" {
			return fmt.Errorf("policypack: capabilities[%d].summary must not be empty", i)
		}
	}
	if r.Findings == nil {
		return errors.New("policypack: findings must be an array")
	}
	seenFinding := make(map[string]struct{}, len(r.Findings))
	for i, f := range r.Findings {
		if strings.TrimSpace(f.ID) == "" {
			return fmt.Errorf("policypack: findings[%d].id must not be empty", i)
		}
		if _, dup := seenFinding[f.ID]; dup {
			return fmt.Errorf("policypack: duplicate finding id %q", f.ID)
		}
		seenFinding[f.ID] = struct{}{}
		if !ValidCapability(f.Capability) {
			return fmt.Errorf("policypack: findings[%d].capability %q is not a known capability", i, f.Capability)
		}
		if !ValidSeverity(f.Severity) {
			return fmt.Errorf("policypack: findings[%d].severity invalid: %q", i, f.Severity)
		}
		if strings.TrimSpace(f.File) == "" {
			return fmt.Errorf("policypack: findings[%d].file must not be empty", i)
		}
		if f.Line < 1 {
			return fmt.Errorf("policypack: findings[%d].line must be >= 1", i)
		}
		if f.Column < 0 {
			return fmt.Errorf("policypack: findings[%d].column must be >= 0", i)
		}
		if strings.TrimSpace(f.RuleID) == "" {
			return fmt.Errorf("policypack: findings[%d].rule_id must not be empty", i)
		}
		if strings.TrimSpace(f.Message) == "" {
			return fmt.Errorf("policypack: findings[%d].message must not be empty", i)
		}
	}
	if len(r.Limitations) == 0 {
		return errors.New("policypack: limitations must not be empty")
	}
	for i, l := range r.Limitations {
		if strings.TrimSpace(l) == "" {
			return fmt.Errorf("policypack: limitations[%d] must not be empty", i)
		}
	}
	if r.Meta != nil {
		if r.Meta.Canonicalization != "" && r.Meta.Canonicalization != CanonicalizationSortedUTF8 {
			return fmt.Errorf("policypack: meta.canonicalization %q is not supported", r.Meta.Canonicalization)
		}
		if r.Meta.ContentDigest != "" {
			if err := ValidateDigest(r.Meta.ContentDigest); err != nil {
				return fmt.Errorf("policypack: meta.content_digest: %w", err)
			}
		}
		if r.Meta.FilesScanned != nil && *r.Meta.FilesScanned < 0 {
			return errors.New("policypack: meta.files_scanned must not be negative")
		}
		if r.Meta.Verdict != "" && r.Meta.Verdict != "capability-evidence-only" {
			return fmt.Errorf("policypack: meta.verdict %q is not an advisory capability-evidence label", r.Meta.Verdict)
		}
	}
	if r.SignatureAlg != "" && !strings.EqualFold(r.SignatureAlg, "ed25519") {
		return fmt.Errorf("policypack: signature.alg %q is not supported", r.SignatureAlg)
	}
	if r.SignatureCanonicalization != "" && r.SignatureCanonicalization != CanonicalizationSortedUTF8 {
		return fmt.Errorf("policypack: signature.canonicalization %q is not supported", r.SignatureCanonicalization)
	}
	if r.SignatureCanonicalization != "" && !strings.EqualFold(r.SignatureAlg, "ed25519") {
		return errors.New("policypack: production report signature requires alg ed25519")
	}
	if r.Signature == "" {
		if r.SignatureCanonicalization != "" || r.SignatureKeyID != "" || r.SignatureAlg != "" {
			return errors.New("policypack: unsigned report carries signature metadata")
		}
	} else {
		if err := validateSignatureString(r.Signature); err != nil {
			return fmt.Errorf("policypack: report %w", err)
		}
		if r.SignatureCanonicalization != "" && strings.TrimSpace(r.SignatureKeyID) == "" {
			return errors.New("policypack: signed report requires signature.keyid")
		}
	}
	return nil
}

// CanonicalPayload returns the legacy RFC 8785 canonical JSON of the report
// with the signature member removed (the payload inside DSSE PAE).
func (r *Report) CanonicalPayload() ([]byte, error) {
	if r == nil {
		return nil, errors.New("policypack: nil report")
	}
	raw, err := json.Marshal(r)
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

// LiveCanonicalPayload returns the production AuditScan
// json-sorted-utf8-v1 canonical JSON of the report with the top-level
// signature member removed.
func (r *Report) LiveCanonicalPayload() ([]byte, error) {
	if r == nil {
		return nil, errors.New("policypack: nil report")
	}
	return canonicalJSONSortedUTF8NoSignature(r)
}

// SigningInput returns the bytes signed for the report: plain canonical JSON
// for production AuditScan reports (json-sorted-utf8-v1), or legacy
// DSSEPAE(ReportPayloadType, RFC 8785 canonical payload) otherwise.
func (r *Report) SigningInput() ([]byte, error) {
	if r.liveSigned() {
		return r.LiveCanonicalPayload()
	}
	payload, err := r.CanonicalPayload()
	if err != nil {
		return nil, err
	}
	return dssePAE(ReportPayloadType, payload), nil
}

// SignReport validates the report and signs it with Ed25519. The report has
// no key identifier member, so verifiers try their trusted keys.
func SignReport(r *Report, priv ed25519.PrivateKey) error {
	if len(priv) != ed25519.PrivateKeySize {
		return errors.New("policypack: invalid Ed25519 private key")
	}
	if r == nil {
		return errors.New("policypack: nil report")
	}
	r.Signature = ""
	if err := r.Validate(); err != nil {
		return err
	}
	input, err := r.SigningInput()
	if err != nil {
		return err
	}
	r.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, input))
	return nil
}

// VerifyReportSignature checks only the report signature against pub.
func (r *Report) VerifyReportSignature(pub ed25519.PublicKey) error {
	if r == nil {
		return errors.New("policypack: nil report")
	}
	if len(pub) != ed25519.PublicKeySize {
		return errors.New("policypack: invalid Ed25519 public key")
	}
	if r.Signature == "" {
		return fmt.Errorf("%w: report is unsigned", ErrSignature)
	}
	if keyID := strings.TrimSpace(r.SignatureKeyID); keyID != "" {
		if keyID != AuditScanKeyID(pub) && keyID != evidence.KeyID(pub) {
			return fmt.Errorf("%w: report keyid %q does not match public key", ErrSignature, keyID)
		}
	}
	rawSig, err := base64.StdEncoding.DecodeString(r.Signature)
	if err != nil {
		return fmt.Errorf("%w: decode signature: %v", ErrSignature, err)
	}
	if len(rawSig) != ed25519.SignatureSize {
		return fmt.Errorf("%w: wrong signature length", ErrSignature)
	}
	input, err := r.SigningInput()
	if err != nil {
		return fmt.Errorf("policypack: canonical payload: %w", err)
	}
	if !ed25519.Verify(pub, input, rawSig) {
		return ErrSignature
	}
	return nil
}

// VerifyReport validates the report and verifies its signature with pub.
func VerifyReport(r *Report, pub ed25519.PublicKey) error {
	if err := r.Validate(); err != nil {
		return err
	}
	return r.VerifyReportSignature(pub)
}

// ContentDigest returns the sha256 digest of the canonical report payload
// (signature excluded).
func (r *Report) ContentDigest() (string, error) {
	payload, err := r.CanonicalPayload()
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(payload)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}
