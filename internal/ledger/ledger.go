// Package ledger implements RFC 9162-shape Merkle checkpoints over the
// decision log and offline verification of the receipt chain.
package ledger

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/auditscan-sh/mcpproof/internal/evidence"
	"github.com/auditscan-sh/mcpproof/internal/jcs"
)

const (
	CheckpointSchema             = "mcpproof/checkpoint/v1"
	CheckpointDSSEPayloadType    = "application/vnd.mcpproof.checkpoint.v1+json"
	LimitationNoPinnedCheckpoint = "no_anti_truncation_without_pinned_checkpoint"
)

var (
	ErrChain     = errors.New("ledger: receipt chain verification failed")
	ErrTruncated = errors.New("ledger: ledger is truncated relative to the pinned checkpoint")
	ErrRollback  = errors.New("ledger: ledger prefix does not match the pinned checkpoint root")

	rootPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// LeafHash returns RFC 9162 leaf hash SHA-256(0x00 || data).
func LeafHash(data []byte) [32]byte {
	h := sha256.New()
	h.Write([]byte{0x00})
	h.Write(data)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func nodeHash(left, right [32]byte) [32]byte {
	h := sha256.New()
	h.Write([]byte{0x01})
	h.Write(left[:])
	h.Write(right[:])
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func mth(leaves [][32]byte) [32]byte {
	switch len(leaves) {
	case 0:
		return sha256.Sum256(nil)
	case 1:
		return leaves[0]
	}
	k := 1
	for k*2 < len(leaves) {
		k *= 2
	}
	return nodeHash(mth(leaves[:k]), mth(leaves[k:]))
}

// MerkleRootFromData computes the RFC 6962/9162 Merkle tree hash over raw leaf
// data items. It is used for golden vectors and tests.
func MerkleRootFromData(items [][]byte) [32]byte {
	leaves := make([][32]byte, len(items))
	for i, item := range items {
		leaves[i] = LeafHash(item)
	}
	return mth(leaves)
}

// Root computes the Merkle root over receipt hashes (each hash string is the
// leaf data). An empty ledger has the RFC 9162 empty root SHA-256("").
func Root(receiptHashes []string) [32]byte {
	leaves := make([][32]byte, len(receiptHashes))
	for i, h := range receiptHashes {
		leaves[i] = LeafHash([]byte(h))
	}
	return mth(leaves)
}

// RootHex returns the lowercase hex Merkle root over receipt hashes.
func RootHex(receiptHashes []string) string {
	root := Root(receiptHashes)
	return hex.EncodeToString(root[:])
}

// Checkpoint is a signed Merkle tree head.
type Checkpoint struct {
	Schema    string `json:"schema"`
	Size      int    `json:"size"`
	RootHash  string `json:"root_hash"`
	Timestamp string `json:"timestamp"`
	KeyID     string `json:"keyid"`
	Signature string `json:"signature"`
}

type checkpointPayload struct {
	Schema    string `json:"schema"`
	Size      int    `json:"size"`
	RootHash  string `json:"root_hash"`
	Timestamp string `json:"timestamp"`
	KeyID     string `json:"keyid"`
}

func payloadBytes(cp *Checkpoint) ([]byte, error) {
	raw, err := json.Marshal(checkpointPayload{
		Schema:    cp.Schema,
		Size:      cp.Size,
		RootHash:  cp.RootHash,
		Timestamp: cp.Timestamp,
		KeyID:     cp.KeyID,
	})
	if err != nil {
		return nil, err
	}
	return jcs.CanonicalizeJSON(raw)
}

// SignCheckpoint signs a tree head for size and root using the local receipt
// signer. The signature covers DSSE PAE of the canonical checkpoint payload.
func SignCheckpoint(s *evidence.Signer, size int, rootHex, timestamp string) (*Checkpoint, error) {
	if s == nil {
		return nil, errors.New("ledger: nil signer")
	}
	if size < 0 || !rootPattern.MatchString(rootHex) {
		return nil, errors.New("ledger: invalid checkpoint size or root")
	}
	if _, err := time.Parse(time.RFC3339, timestamp); err != nil {
		return nil, fmt.Errorf("ledger: checkpoint timestamp: %w", err)
	}
	cp := &Checkpoint{
		Schema:    CheckpointSchema,
		Size:      size,
		RootHash:  rootHex,
		Timestamp: timestamp,
		KeyID:     s.KeyID,
	}
	payload, err := payloadBytes(cp)
	if err != nil {
		return nil, err
	}
	sig := ed25519.Sign(s.Private, evidence.DSSEPAE(CheckpointDSSEPayloadType, payload))
	cp.Signature = base64.StdEncoding.EncodeToString(sig)
	return cp, nil
}

// VerifyCheckpoint verifies the checkpoint schema, key id, and Ed25519
// signature against pub.
func VerifyCheckpoint(cp *Checkpoint, pub ed25519.PublicKey) error {
	if cp == nil {
		return errors.New("ledger: nil checkpoint")
	}
	if cp.Schema != CheckpointSchema {
		return fmt.Errorf("ledger: unsupported checkpoint schema %q", cp.Schema)
	}
	if cp.Size < 0 || !rootPattern.MatchString(cp.RootHash) {
		return errors.New("ledger: invalid checkpoint size or root")
	}
	if _, err := time.Parse(time.RFC3339, cp.Timestamp); err != nil {
		return errors.New("ledger: invalid checkpoint timestamp")
	}
	if cp.KeyID != evidence.KeyID(pub) {
		return fmt.Errorf("ledger: checkpoint keyid %q does not match public key", cp.KeyID)
	}
	payload, err := payloadBytes(cp)
	if err != nil {
		return err
	}
	sig, err := base64.StdEncoding.DecodeString(cp.Signature)
	if err != nil {
		return errors.New("ledger: checkpoint signature is not valid base64")
	}
	if len(sig) != ed25519.SignatureSize || !ed25519.Verify(pub, evidence.DSSEPAE(CheckpointDSSEPayloadType, payload), sig) {
		return errors.New("ledger: checkpoint signature verification failed")
	}
	return nil
}

// SaveCheckpoint writes a checkpoint atomically.
func SaveCheckpoint(path string, cp *Checkpoint) error {
	data, err := json.MarshalIndent(cp, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".checkpoint.*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		os.Remove(name)
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		os.Remove(name)
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(name)
		return err
	}
	if err := os.Chmod(name, 0o644); err != nil {
		os.Remove(name)
		return err
	}
	if err := os.Rename(name, path); err != nil {
		os.Remove(name)
		return err
	}
	return nil
}

// LoadCheckpoint reads and structurally validates a checkpoint JSON file.
func LoadCheckpoint(path string) (*Checkpoint, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if len(data) > 1<<20 {
		return nil, errors.New("ledger: checkpoint file too large")
	}
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	var cp Checkpoint
	if err := dec.Decode(&cp); err != nil {
		return nil, fmt.Errorf("ledger: decode checkpoint: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, errors.New("ledger: checkpoint has trailing data")
	}
	if cp.Schema != CheckpointSchema || cp.Size < 0 || !rootPattern.MatchString(cp.RootHash) ||
		cp.Timestamp == "" || cp.KeyID == "" || cp.Signature == "" {
		return nil, errors.New("ledger: checkpoint missing required fields")
	}
	return &cp, nil
}

// VerifyEntries verifies each receipt signature, contiguous seq starting at 1,
// and the prev_hash chain. It returns the receipt hashes in ledger order.
func VerifyEntries(entries []evidence.DecisionEntry, pub ed25519.PublicKey) ([]string, error) {
	hashes := make([]string, 0, len(entries))
	var prev *string
	for i, e := range entries {
		r := e.Receipt
		if err := r.Verify(pub); err != nil {
			return nil, fmt.Errorf("%w: entry %d: %v", ErrChain, i, err)
		}
		if r.Seq != int64(i+1) {
			return nil, fmt.Errorf("%w: entry %d has seq %d", ErrChain, i, r.Seq)
		}
		if i == 0 {
			if r.PrevHash != nil {
				return nil, fmt.Errorf("%w: first entry has prev_hash", ErrChain)
			}
		} else if r.PrevHash == nil || subtle.ConstantTimeCompare([]byte(*r.PrevHash), []byte(*prev)) != 1 {
			return nil, fmt.Errorf("%w: entry %d prev_hash mismatch", ErrChain, i)
		}
		h := r.Hash
		hashes = append(hashes, h)
		prev = &h
	}
	return hashes, nil
}

// VerifyReport is the result of Verify.
type VerifyReport struct {
	Entries     int      `json:"entries"`
	RootHash    string   `json:"root_hash"`
	Pinned      bool     `json:"pinned"`
	PinnedSize  int      `json:"pinned_size,omitempty"`
	PinnedRoot  string   `json:"pinned_root,omitempty"`
	Truncated   bool     `json:"truncated,omitempty"`
	Rollback    bool     `json:"rollback,omitempty"`
	Limitations []string `json:"limitations"`
}

// Verify checks the receipt chain and, when pinned is supplied, verifies its
// signature and that the current ledger prefix still matches the pinned head.
// Without a pinned checkpoint it reports the anti-truncation limitation.
func Verify(entries []evidence.DecisionEntry, pub ed25519.PublicKey, pinned *Checkpoint) (VerifyReport, error) {
	hashes, err := VerifyEntries(entries, pub)
	if err != nil {
		return VerifyReport{}, err
	}
	report := VerifyReport{
		Entries:     len(entries),
		RootHash:    RootHex(hashes),
		Limitations: []string{},
	}
	if pinned == nil {
		report.Limitations = append(report.Limitations, LimitationNoPinnedCheckpoint)
		return report, nil
	}
	if err := VerifyCheckpoint(pinned, pub); err != nil {
		return report, err
	}
	report.Pinned = true
	report.PinnedSize = pinned.Size
	report.PinnedRoot = pinned.RootHash
	if pinned.Size > len(hashes) {
		report.Truncated = true
		report.Limitations = append(report.Limitations, LimitationNoPinnedCheckpoint)
		return report, ErrTruncated
	}
	prefixRoot := RootHex(hashes[:pinned.Size])
	if subtle.ConstantTimeCompare([]byte(prefixRoot), []byte(pinned.RootHash)) != 1 {
		report.Rollback = true
		report.Limitations = append(report.Limitations, LimitationNoPinnedCheckpoint)
		return report, ErrRollback
	}
	return report, nil
}
