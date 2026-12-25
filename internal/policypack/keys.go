package policypack

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/auditscan-sh/mcpproof/internal/evidence"
)

// MaxKeyFileBytes bounds a trusted-key file.
const MaxKeyFileBytes = 1 << 20

// TrustedKeySet is a set of trusted Ed25519 public keys indexed by both the
// production AuditScan key id (sha256(raw pub)[:16] hex) and the legacy
// evidence key id ("k_" + sha256(raw pub)[:8] hex). Each trusted public key
// is accepted under either derived id; arbitrary claimed key ids never match.
type TrustedKeySet struct {
	Keys    []ed25519.PublicKey
	byKeyID map[string]ed25519.PublicKey
	seen    map[string]struct{}
}

// NewTrustedKeySet builds a key set, rejecting malformed keys and duplicate
// keys.
func NewTrustedKeySet(keys ...ed25519.PublicKey) (*TrustedKeySet, error) {
	set := &TrustedKeySet{}
	for _, k := range keys {
		if len(k) != ed25519.PublicKeySize {
			return nil, errors.New("policypack: invalid Ed25519 public key")
		}
		set.add(k)
	}
	if len(set.Keys) == 0 {
		return nil, errors.New("policypack: at least one trusted public key is required")
	}
	return set, nil
}

// Len returns the number of trusted keys.
func (s *TrustedKeySet) Len() int {
	if s == nil {
		return 0
	}
	return len(s.Keys)
}

// Lookup returns the trusted key with the given key id (production or
// legacy derived id).
func (s *TrustedKeySet) Lookup(keyID string) (ed25519.PublicKey, bool) {
	if s == nil {
		return nil, false
	}
	k, ok := s.byKeyID[keyID]
	return k, ok
}

// add inserts pub once and indexes it under both derived key id forms.
func (s *TrustedKeySet) add(pub ed25519.PublicKey) bool {
	if s == nil || len(pub) != ed25519.PublicKeySize {
		return false
	}
	if s.byKeyID == nil {
		s.byKeyID = make(map[string]ed25519.PublicKey)
	}
	if s.seen == nil {
		s.seen = make(map[string]struct{})
	}
	raw := string(pub)
	if _, dup := s.seen[raw]; dup {
		return false
	}
	s.seen[raw] = struct{}{}
	s.Keys = append(s.Keys, pub)
	s.byKeyID[AuditScanKeyID(pub)] = pub
	s.byKeyID[evidence.KeyID(pub)] = pub
	return true
}

// Add appends keys not already present and returns how many were added.
func (s *TrustedKeySet) Add(keys ...ed25519.PublicKey) int {
	added := 0
	for _, k := range keys {
		if s.add(k) {
			added++
		}
	}
	return added
}

// VerifyPack tries to verify p with the trusted key matching p.KeyID.
func (s *TrustedKeySet) VerifyPack(p *Pack, now time.Time) error {
	if s == nil || len(s.Keys) == 0 {
		return errors.New("policypack: no trusted keys")
	}
	if p == nil {
		return errors.New("policypack: nil pack")
	}
	pub, ok := s.Lookup(p.EffectiveKeyID())
	if !ok {
		return fmt.Errorf("%w: untrusted key_id %q", ErrSignature, p.EffectiveKeyID())
	}
	return VerifyPack(p, pub, now)
}

// HasKeyID reports whether keyID is trusted.
func (s *TrustedKeySet) HasKeyID(keyID string) bool {
	_, ok := s.Lookup(keyID)
	return ok
}

// VerifyReport verifies r's signature. Production AuditScan reports carry a
// signature object with a keyid and json-sorted-utf8-v1 canonicalization; the
// keyid must match a trusted key and no other key is tried. Legacy reports
// (string signature or signature object without canonicalization) use DSSE
// PAE and try trusted keys (or the keyid-matching key when one is present).
func (s *TrustedKeySet) VerifyReport(r *Report) error {
	if err := r.Validate(); err != nil {
		return err
	}
	if s == nil || len(s.Keys) == 0 {
		return errors.New("policypack: no trusted keys")
	}
	if r.Signature == "" {
		return fmt.Errorf("%w: report is unsigned", ErrSignature)
	}
	if r.liveSigned() {
		if strings.TrimSpace(r.SignatureKeyID) == "" {
			return fmt.Errorf("%w: signed report has no signature.keyid", ErrSignature)
		}
		pub, ok := s.Lookup(r.SignatureKeyID)
		if !ok {
			return fmt.Errorf("%w: untrusted report keyid %q", ErrSignature, r.SignatureKeyID)
		}
		return r.VerifyReportSignature(pub)
	}
	if keyID := strings.TrimSpace(r.SignatureKeyID); keyID != "" {
		pub, ok := s.Lookup(keyID)
		if !ok {
			return fmt.Errorf("%w: untrusted report keyid %q", ErrSignature, keyID)
		}
		return r.VerifyReportSignature(pub)
	}
	for _, k := range s.Keys {
		if err := r.VerifyReportSignature(k); err == nil {
			return nil
		}
	}
	return fmt.Errorf("%w: no trusted key verifies the report", ErrSignature)
}

// ParsePublicKeys parses one or more Ed25519 public keys from data. Accepted
// forms are one or more PKIX "PUBLIC KEY" PEM blocks, or whitespace/newline
// separated raw keys encoded as standard base64 (32 bytes), base64 raw
// standard, or hex (64 characters). A PEM block containing an Ed25519
// certificate is also accepted.
func ParsePublicKeys(data []byte) ([]ed25519.PublicKey, error) {
	if len(data) > MaxKeyFileBytes {
		return nil, fmt.Errorf("policypack: key data exceeds %d bytes", MaxKeyFileBytes)
	}
	var keys []ed25519.PublicKey
	rest := data
	sawPEM := false
	for {
		block, r := pem.Decode(rest)
		if block == nil {
			break
		}
		sawPEM = true
		rest = r
		switch block.Type {
		case "PUBLIC KEY":
			parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
			if err != nil {
				return nil, fmt.Errorf("policypack: parse public key: %w", err)
			}
			pub, ok := parsed.(ed25519.PublicKey)
			if !ok {
				return nil, errors.New("policypack: PEM key is not Ed25519")
			}
			keys = append(keys, pub)
		case "CERTIFICATE":
			cert, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				return nil, fmt.Errorf("policypack: parse certificate: %w", err)
			}
			pub, ok := cert.PublicKey.(ed25519.PublicKey)
			if !ok {
				return nil, errors.New("policypack: certificate key is not Ed25519")
			}
			keys = append(keys, pub)
		default:
			return nil, fmt.Errorf("policypack: unsupported PEM block %q", block.Type)
		}
	}
	if sawPEM {
		if len(bytes.TrimSpace(rest)) != 0 {
			return nil, errors.New("policypack: unexpected data after PEM block")
		}
		if len(keys) == 0 {
			return nil, errors.New("policypack: no public keys found")
		}
		return keys, nil
	}
	for _, tok := range strings.Fields(string(data)) {
		pub, err := parseRawKeyToken(tok)
		if err != nil {
			return nil, err
		}
		keys = append(keys, pub)
	}
	if len(keys) == 0 {
		return nil, errors.New("policypack: no public keys found")
	}
	return keys, nil
}

func parseRawKeyToken(tok string) (ed25519.PublicKey, error) {
	if len(tok) == 2*ed25519.PublicKeySize {
		if raw, err := hex.DecodeString(tok); err == nil {
			return ed25519.PublicKey(raw), nil
		}
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if raw, err := enc.DecodeString(tok); err == nil && len(raw) == ed25519.PublicKeySize {
			return ed25519.PublicKey(raw), nil
		}
	}
	return nil, errors.New("policypack: key is not a valid base64 or hex Ed25519 public key")
}

// LoadPublicKeysFile reads and parses a trusted-key file.
func LoadPublicKeysFile(path string) ([]ed25519.PublicKey, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("policypack: read key file: %w", err)
	}
	if info.IsDir() {
		return nil, fmt.Errorf("policypack: key path %s is a directory", path)
	}
	if info.Size() > MaxKeyFileBytes {
		return nil, fmt.Errorf("policypack: key file %s exceeds %d bytes", path, MaxKeyFileBytes)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("policypack: read key file: %w", err)
	}
	keys, err := ParsePublicKeys(data)
	if err != nil {
		return nil, fmt.Errorf("policypack: %s: %w", path, err)
	}
	return keys, nil
}

// LoadTrustedKeySet reads one or more key files into a TrustedKeySet.
func LoadTrustedKeySet(paths ...string) (*TrustedKeySet, error) {
	var all []ed25519.PublicKey
	for _, path := range paths {
		keys, err := LoadPublicKeysFile(path)
		if err != nil {
			return nil, err
		}
		all = append(all, keys...)
	}
	return NewTrustedKeySet(all...)
}
