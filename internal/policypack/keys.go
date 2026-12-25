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

// TrustedKeySet is a set of trusted Ed25519 public keys indexed by key id and
// in file order (used when verifying key-id-less documents such as reports).
type TrustedKeySet struct {
	Keys    []ed25519.PublicKey
	byKeyID map[string]ed25519.PublicKey
}

// NewTrustedKeySet builds a key set, rejecting malformed keys and duplicate
// key ids.
func NewTrustedKeySet(keys ...ed25519.PublicKey) (*TrustedKeySet, error) {
	set := &TrustedKeySet{byKeyID: make(map[string]ed25519.PublicKey, len(keys))}
	for _, k := range keys {
		if len(k) != ed25519.PublicKeySize {
			return nil, errors.New("policypack: invalid Ed25519 public key")
		}
		id := evidence.KeyID(k)
		if _, dup := set.byKeyID[id]; dup {
			continue
		}
		set.Keys = append(set.Keys, k)
		set.byKeyID[id] = k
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

// Lookup returns the trusted key with the given key id.
func (s *TrustedKeySet) Lookup(keyID string) (ed25519.PublicKey, bool) {
	if s == nil {
		return nil, false
	}
	k, ok := s.byKeyID[keyID]
	return k, ok
}

// Add appends keys not already present and returns how many were added.
func (s *TrustedKeySet) Add(keys ...ed25519.PublicKey) int {
	if s.byKeyID == nil {
		s.byKeyID = make(map[string]ed25519.PublicKey)
	}
	added := 0
	for _, k := range keys {
		if len(k) != ed25519.PublicKeySize {
			continue
		}
		id := evidence.KeyID(k)
		if _, dup := s.byKeyID[id]; dup {
			continue
		}
		s.Keys = append(s.Keys, k)
		s.byKeyID[id] = k
		added++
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

// VerifyReport tries each trusted key against r's signature.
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
