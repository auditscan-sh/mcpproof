package evidence

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/auditscan-sh/mcpproof/internal/facts"
	"github.com/auditscan-sh/mcpproof/internal/jcs"
	"github.com/auditscan-sh/mcpproof/internal/lock"
)

const (
	ReceiptSchema   = "mcpproof/receipt/v1"
	DSSEPayloadType = "application/vnd.mcpproof.receipt.v1+json"
)

// Harness limitation identifiers attached to every receipt.
var BaseLimitations = []string{
	"registered_values_only",
	"protocol_visible_fields_only",
	"mediation_only_mcp_traffic",
	"local_approval_not_identity",
	"no_anti_truncation_without_pinned_checkpoint",
}

// Signature is one receipt signature entry (schema: mcpproof/receipt/v1).
type Signature struct {
	KeyID   string `json:"keyid"`
	Sig     string `json:"sig"`
	Alg     string `json:"alg"`
	DSSEPAE bool   `json:"dsse_pae"`
}

// ApprovalRef records an approval-backed decision.
type ApprovalRef struct {
	ApprovalID       string `json:"approval_id"`
	Scope            string `json:"scope"`
	Method           string `json:"method"`
	ApprovedAt       string `json:"approved_at"`
	ExpiresAt        string `json:"expires_at,omitempty"`
	DeclassifiedRule string `json:"declassified_rule,omitempty"`
}

// Receipt is the signed decision record.
type Receipt struct {
	Schema            string                   `json:"schema"`
	ReceiptID         string                   `json:"receipt_id"`
	SessionID         string                   `json:"session_id"`
	Seq               int64                    `json:"seq"`
	Timestamp         string                   `json:"timestamp"`
	EventHash         string                   `json:"event_hash"`
	Decision          string                   `json:"decision"`
	MatchedRules      []string                 `json:"matched_rules"`
	PolicyDigest      string                   `json:"policy_digest"`
	RegistryDigest    string                   `json:"registry_digest"`
	LockDigest        string                   `json:"lock_digest"`
	ManifestDigest    string                   `json:"manifest_digest"`
	LabelsSummary     facts.LabelsSummary      `json:"labels_summary"`
	ValueRefs         []string                 `json:"value_refs"`
	EgressExtractions []facts.EgressExtraction `json:"egress_extractions"`
	Enforcing         bool                     `json:"enforcing"`
	Degraded          bool                     `json:"degraded"`
	PrevHash          *string                  `json:"prev_hash"`
	Hash              string                   `json:"hash"`
	Limitations       []string                 `json:"limitations"`
	Signatures        []Signature              `json:"signatures"`
	ApprovalRef       *ApprovalRef             `json:"approval_ref,omitempty"`
	DegradedReason    string                   `json:"degraded_reason,omitempty"`
	Mode              string                   `json:"mode,omitempty"`
}

// CanonicalPayload returns RFC 8785 canonical JSON of the receipt with hash and
// signatures omitted. The hash and signature cover exactly these bytes.
//
// Numbers are decoded as json.Number and integer fields are canonicalized
// without a float64 round trip so that sequences above 2^53 keep distinct
// payloads and hashes.
func (r *Receipt) CanonicalPayload() ([]byte, error) {
	raw, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil {
		return nil, err
	}
	delete(m, "hash")
	delete(m, "signatures")
	return jcs.CanonicalizeExactIntegers(m)
}

// HashPayload returns the "sha256:<hex>" digest of canonical payload bytes.
func HashPayload(payload []byte) string {
	sum := sha256.Sum256(payload)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// DSSEPAE computes the DSSE Pre-Authentication Encoding for payloadType and
// payload per the DSSE specification.
func DSSEPAE(payloadType string, payload []byte) []byte {
	prefix := fmt.Sprintf("DSSEv1 %d %s %d ", len(payloadType), payloadType, len(payload))
	out := make([]byte, 0, len(prefix)+len(payload))
	out = append(out, prefix...)
	out = append(out, payload...)
	return out
}

// Sign computes the receipt hash and Ed25519 signature over the canonical
// payload using DSSE PAE. Signatures from earlier calls are replaced.
func (r *Receipt) Sign(s *Signer) error {
	if s == nil {
		return errors.New("evidence: nil signer")
	}
	if r.Schema == "" {
		r.Schema = ReceiptSchema
	}
	if len(r.MatchedRules) == 0 {
		r.MatchedRules = []string{}
	}
	if r.ValueRefs == nil {
		r.ValueRefs = []string{}
	}
	if r.EgressExtractions == nil {
		r.EgressExtractions = []facts.EgressExtraction{}
	}
	if len(r.Limitations) == 0 {
		r.Limitations = append([]string(nil), BaseLimitations...)
	}
	payload, err := r.CanonicalPayload()
	if err != nil {
		return err
	}
	r.Hash = HashPayload(payload)
	sig := ed25519.Sign(s.Private, DSSEPAE(DSSEPayloadType, payload))
	r.Signatures = []Signature{{
		KeyID:   s.KeyID,
		Sig:     base64.StdEncoding.EncodeToString(sig),
		Alg:     "Ed25519",
		DSSEPAE: true,
	}}
	return nil
}

// Verify checks the receipt schema, hash, key id, and Ed25519 signature.
func (r *Receipt) Verify(pub ed25519.PublicKey) error {
	if r == nil {
		return errors.New("evidence: nil receipt")
	}
	if len(pub) != ed25519.PublicKeySize {
		return errors.New("evidence: invalid public key")
	}
	if r.Schema != ReceiptSchema {
		return fmt.Errorf("evidence: unsupported receipt schema %q", r.Schema)
	}
	if r.ReceiptID == "" || r.SessionID == "" || r.Decision == "" {
		return errors.New("evidence: missing required receipt fields")
	}
	if r.Seq < 0 || r.Timestamp == "" || r.EventHash == "" {
		return errors.New("evidence: invalid receipt sequence or timestamp")
	}
	if _, err := time.Parse(time.RFC3339, r.Timestamp); err != nil {
		return errors.New("evidence: invalid receipt timestamp (want RFC 3339)")
	}
	if len(r.Limitations) == 0 {
		return errors.New("evidence: receipt has no limitations")
	}
	if len(r.Signatures) != 1 {
		return fmt.Errorf("evidence: expected 1 signature, got %d", len(r.Signatures))
	}
	sig := r.Signatures[0]
	if sig.Alg != "Ed25519" || !sig.DSSEPAE {
		return errors.New("evidence: unsupported signature algorithm")
	}
	wantKeyID := KeyID(pub)
	if sig.KeyID != wantKeyID {
		return fmt.Errorf("evidence: signature keyid %q does not match public key %q", sig.KeyID, wantKeyID)
	}
	payload, err := r.CanonicalPayload()
	if err != nil {
		return fmt.Errorf("evidence: canonical payload: %w", err)
	}
	wantHash := HashPayload(payload)
	if subtle.ConstantTimeCompare([]byte(r.Hash), []byte(wantHash)) != 1 {
		return errors.New("evidence: receipt hash mismatch")
	}
	rawSig, err := base64.StdEncoding.DecodeString(sig.Sig)
	if err != nil {
		if hexSig, hexErr := hex.DecodeString(sig.Sig); hexErr == nil {
			rawSig = hexSig
		} else {
			return fmt.Errorf("evidence: decode signature: %w", err)
		}
	}
	if len(rawSig) != ed25519.SignatureSize {
		return errors.New("evidence: wrong signature length")
	}
	if !ed25519.Verify(pub, DSSEPAE(DSSEPayloadType, payload), rawSig) {
		return errors.New("evidence: signature verification failed")
	}
	return nil
}

func decodeStrict(data []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		if err == nil {
			return errors.New("unexpected trailing JSON value")
		}
		return fmt.Errorf("trailing data: %w", err)
	}
	return nil
}

// ParseReceipt accepts either a standalone receipt JSON object or a decision
// log line of the form {"receipt": {...}, "facts": {...}}. Unknown top-level
// fields (and unknown fields in nested receipt objects) are rejected, as is
// trailing data after the JSON value.
func ParseReceipt(data []byte) (*Receipt, error) {
	var wrapper struct {
		Receipt *Receipt        `json:"receipt"`
		Schema  string          `json:"schema"`
		Facts   json.RawMessage `json:"facts"`
	}
	wrapperErr := decodeStrict(data, &wrapper)
	if wrapperErr == nil && wrapper.Receipt != nil && strings.HasPrefix(wrapper.Receipt.Schema, "mcpproof/receipt/") {
		return wrapper.Receipt, nil
	}
	var r Receipt
	if err := decodeStrict(data, &r); err != nil {
		return nil, fmt.Errorf("evidence: decode receipt: %w", err)
	}
	if r.Schema == "" {
		return nil, errors.New("evidence: not a receipt")
	}
	return &r, nil
}

// FactsEventHash returns the 64-char hex SHA-256 digest of RFC 8785 canonical
// JSON for a recorded facts document. Receipts carry it as event_hash so the
// facts log entry is bound to the signed receipt.
func FactsEventHash(rawFacts []byte) (string, error) {
	canonical, err := jcs.CanonicalizeJSON(rawFacts)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(canonical)
	return hex.EncodeToString(sum[:]), nil
}

// VerifyReceiptData parses and verifies a receipt document.
func VerifyReceiptData(data []byte, pub ed25519.PublicKey) (*Receipt, error) {
	r, err := ParseReceipt(data)
	if err != nil {
		return nil, err
	}
	if err := r.Verify(pub); err != nil {
		return nil, err
	}
	return r, nil
}

// ManifestDigest returns the sha256 digest of an arbitrary JSON value.
func ManifestDigest(v any) (string, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	canonical, err := jcs.CanonicalizeJSON(raw)
	if err != nil {
		return "", err
	}
	return lock.DigestBytes(canonical), nil
}
