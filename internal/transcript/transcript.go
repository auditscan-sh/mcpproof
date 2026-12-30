// Package transcript implements an opt-in encrypted store of raw MCP frames
// bound to recorded decisions. Records are encrypted with AES-256-GCM using a
// local key kept outside the decision log; the store is optional and separate
// from receipts and facts.
package transcript

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/auditscan-sh/mcpproof/internal/facts"
)

const (
	// SchemaV1 is the plaintext transcript record schema.
	SchemaV1 = "mcpproof/transcript/v1"
	// KeyFile is the default encryption key filename inside a state directory.
	KeyFile = "transcript.key"
	// EnvelopeAlg identifies the cipher used for each stored record.
	EnvelopeAlg = "AES-256-GCM"
	aad         = "mcpproof/transcript/v1"
)

// Record is the plaintext contents of one encrypted record. It binds a raw
// frame, direction, operation, and the ambient context needed to recompute
// facts for one receipt.
type Record struct {
	Schema          string               `json:"schema"`
	ReceiptID       string               `json:"receipt_id"`
	Seq             int64                `json:"seq"`
	SessionID       string               `json:"session_id"`
	Direction       string               `json:"direction"`
	Operation       string               `json:"operation"`
	Frame           []byte               `json:"frame"`
	ClockTS         string               `json:"clock_ts"`
	Mode            string               `json:"mode"`
	WatermarkBefore facts.Trust          `json:"watermark_before"`
	PendingMethod   string               `json:"pending_method,omitempty"`
	PriorApprovals  []facts.Approval     `json:"prior_approvals,omitempty"`
	LimitUsage      []facts.LimitUsage   `json:"limit_usage,omitempty"`
	SessionHistory  []facts.SessionEvent `json:"session_history,omitempty"`
}

// envelope is the on-disk wrapper for one encrypted record. V and Alg are
// fixed protocol identifiers rather than authenticated fields: ReadAll rejects
// any envelope whose V != 1 or Alg != EnvelopeAlg before attempting
// decryption, and the AEAD additional data ("mcpproof/transcript/v1") binds
// the ciphertext to this record domain. Nonce and Ciphertext are authenticated
// by AES-256-GCM.
type envelope struct {
	V          int    `json:"v"`
	Alg        string `json:"alg"`
	Nonce      string `json:"nonce"`
	Ciphertext string `json:"ciphertext"`
}

// Store appends encrypted transcript records to one file.
type Store struct {
	mu   sync.Mutex
	path string
	aead cipher.AEAD
}

// ParseKey decodes a 64-character hex key into 32 raw bytes.
func ParseKey(text string) ([]byte, error) {
	key, err := hex.DecodeString(strings.TrimSpace(text))
	if err != nil || len(key) != 32 {
		return nil, errors.New("transcript: key must be 64 hex characters (32 bytes)")
	}
	return key, nil
}

// LoadKey reads an existing transcript key file.
func LoadKey(path string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("transcript: read key: %w", err)
	}
	return ParseKey(string(data))
}

// LoadOrCreateKey reads path, generating a random 32-byte key if absent.
//
// Key creation writes a uniquely named temp file in the same directory and
// installs it at path without overwriting an existing file. If concurrent
// callers race, exactly one key is installed and every caller returns that key.
func LoadOrCreateKey(path string) ([]byte, error) {
	if data, err := os.ReadFile(path); err == nil {
		key, perr := ParseKey(string(data))
		if perr != nil {
			return nil, perr
		}
		return key, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("transcript: read key: %w", err)
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, fmt.Errorf("transcript: generate key: %w", err)
	}
	payload := []byte(hex.EncodeToString(key) + "\n")
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".*")
	if err != nil {
		return nil, fmt.Errorf("transcript: create key temp: %w", err)
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(payload); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return nil, fmt.Errorf("transcript: write key: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return nil, fmt.Errorf("transcript: sync key: %w", err)
	}
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return nil, fmt.Errorf("transcript: chmod key: %w", err)
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpName)
		return nil, fmt.Errorf("transcript: close key: %w", err)
	}
	if err := os.Link(tmpName, path); err != nil {
		os.Remove(tmpName)
		// Lost a creation race or the filesystem lacks hard links: use the
		// installed key if present, otherwise fall back to an exclusive create.
		if existing, rerr := os.ReadFile(path); rerr == nil {
			return ParseKey(string(existing))
		}
		f, oerr := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if oerr != nil {
			if errors.Is(oerr, os.ErrExist) {
				existing, rerr := os.ReadFile(path)
				if rerr != nil {
					return nil, fmt.Errorf("transcript: read existing key: %w", rerr)
				}
				return ParseKey(string(existing))
			}
			return nil, fmt.Errorf("transcript: install key: %w", oerr)
		}
		if _, werr := f.Write(payload); werr != nil {
			f.Close()
			os.Remove(path)
			return nil, fmt.Errorf("transcript: write key: %w", werr)
		}
		if serr := f.Sync(); serr != nil {
			f.Close()
			os.Remove(path)
			return nil, fmt.Errorf("transcript: sync key: %w", serr)
		}
		if cerr := f.Close(); cerr != nil {
			os.Remove(path)
			return nil, fmt.Errorf("transcript: close key: %w", cerr)
		}
		return key, nil
	}
	os.Remove(tmpName)
	return key, nil
}

// Open creates or opens an encrypted transcript store using key.
func Open(path string, key []byte) (*Store, error) {
	if len(key) != 32 {
		return nil, errors.New("transcript: key must be 32 bytes")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	if err := f.Close(); err != nil {
		return nil, err
	}
	return &Store{path: path, aead: aead}, nil
}

func validate(r Record) error {
	if r.ReceiptID == "" || r.Seq <= 0 || r.Direction == "" || r.Operation == "" || len(r.Frame) == 0 || r.ClockTS == "" || r.Mode == "" {
		return errors.New("transcript: record missing required fields")
	}
	if r.Direction != "client" && r.Direction != "server" {
		return fmt.Errorf("transcript: invalid direction %q", r.Direction)
	}
	if r.WatermarkBefore == "" {
		return errors.New("transcript: record missing watermark_before")
	}
	return nil
}

// Append encrypts and durably appends one record.
func (s *Store) Append(rec Record) error {
	if s == nil {
		return nil
	}
	rec.Schema = SchemaV1
	if err := validate(rec); err != nil {
		return err
	}
	plain, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	nonce := make([]byte, s.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return fmt.Errorf("transcript: nonce: %w", err)
	}
	ct := s.aead.Seal(nil, nonce, plain, []byte(aad))
	env := envelope{
		V:          1,
		Alg:        EnvelopeAlg,
		Nonce:      base64.StdEncoding.EncodeToString(nonce),
		Ciphertext: base64.StdEncoding.EncodeToString(ct),
	}
	line, err := json.Marshal(env)
	if err != nil {
		return err
	}
	line = append(line, '\n')
	s.mu.Lock()
	defer s.mu.Unlock()
	f, err := os.OpenFile(s.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(line); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// Path returns the store file path.
func (s *Store) Path() string {
	if s == nil {
		return ""
	}
	return s.path
}

// ReadAll decrypts and returns every record in path under key.
func ReadAll(path string, key []byte) ([]Record, error) {
	if len(key) != 32 {
		return nil, errors.New("transcript: key must be 32 bytes")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("transcript: read store: %w", err)
	}
	const maxBytes = 256 << 20
	if len(data) > maxBytes {
		return nil, errors.New("transcript: store too large")
	}
	var out []Record
	seenSeq := make(map[int64]int)
	seenReceipt := make(map[string]int)
	lines := strings.Split(string(data), "\n")
	for i, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var env envelope
		if err := json.Unmarshal([]byte(line), &env); err != nil {
			return nil, fmt.Errorf("transcript: line %d: invalid envelope: %w", i+1, err)
		}
		if env.V != 1 || env.Alg != EnvelopeAlg {
			return nil, fmt.Errorf("transcript: line %d: unsupported envelope", i+1)
		}
		nonce, err := base64.StdEncoding.DecodeString(env.Nonce)
		if err != nil || len(nonce) != aead.NonceSize() {
			return nil, fmt.Errorf("transcript: line %d: invalid nonce", i+1)
		}
		ct, err := base64.StdEncoding.DecodeString(env.Ciphertext)
		if err != nil {
			return nil, fmt.Errorf("transcript: line %d: invalid ciphertext", i+1)
		}
		plain, err := aead.Open(nil, nonce, ct, []byte(aad))
		if err != nil {
			return nil, fmt.Errorf("transcript: line %d: decryption failed (wrong key or tampered record)", i+1)
		}
		var rec Record
		if err := json.Unmarshal(plain, &rec); err != nil {
			return nil, fmt.Errorf("transcript: line %d: invalid record: %w", i+1, err)
		}
		if rec.Schema != SchemaV1 {
			return nil, fmt.Errorf("transcript: line %d: unsupported record schema %q", i+1, rec.Schema)
		}
		if err := validate(rec); err != nil {
			return nil, fmt.Errorf("transcript: line %d: %w", i+1, err)
		}
		if first, dup := seenSeq[rec.Seq]; dup {
			return nil, fmt.Errorf("transcript: line %d: duplicate seq %d (first at line %d)", i+1, rec.Seq, first)
		}
		if first, dup := seenReceipt[rec.ReceiptID]; dup {
			return nil, fmt.Errorf("transcript: line %d: duplicate receipt_id %q (first at line %d)", i+1, rec.ReceiptID, first)
		}
		seenSeq[rec.Seq] = i + 1
		seenReceipt[rec.ReceiptID] = i + 1
		out = append(out, rec)
	}
	return out, nil
}

// BySeq indexes records by receipt sequence, rejecting duplicate sequences and
// duplicate receipt IDs.
func BySeq(records []Record) (map[int64]Record, error) {
	out := make(map[int64]Record, len(records))
	seenReceipt := make(map[string]int64, len(records))
	for _, r := range records {
		if prev, dup := out[r.Seq]; dup {
			return nil, fmt.Errorf("transcript: duplicate seq %d (receipts %s and %s)", r.Seq, prev.ReceiptID, r.ReceiptID)
		}
		if prevSeq, dup := seenReceipt[r.ReceiptID]; dup {
			return nil, fmt.Errorf("transcript: duplicate receipt_id %q (seqs %d and %d)", r.ReceiptID, prevSeq, r.Seq)
		}
		out[r.Seq] = r
		seenReceipt[r.ReceiptID] = r.Seq
	}
	return out, nil
}
