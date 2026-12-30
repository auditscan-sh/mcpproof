package policypack

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Rejected records a pack file in a store directory that failed validation
// or signature verification.
type Rejected struct {
	File   string
	Reason string
}

// Store is a local directory of "*.json" policy packs verified against a
// trusted key set. Local override precedence (for example a user directory
// over a system directory) is the caller's responsibility: run Select on
// each store in priority order. A zero Now means time.Now() at call time.
type Store struct {
	Dir  string
	Keys *TrustedKeySet
	Now  time.Time
}

// NewStore returns a Store for dir.
func NewStore(dir string, keys *TrustedKeySet) *Store {
	return &Store{Dir: dir, Keys: keys}
}

func (s *Store) now() time.Time {
	if s != nil && !s.Now.IsZero() {
		return s.Now
	}
	return time.Now()
}

// LoadValid reads every "*.json" file in the store directory and returns the
// packs that strictly decode, validate at the store's time, satisfy the
// conservative policy rule, and verify under a trusted key. Files that fail
// are reported in rejected rather than as a fatal error. A missing or
// unreadable directory is fatal; a single bad file is not.
func (s *Store) LoadValid() ([]*Pack, []Rejected, error) {
	if s == nil {
		return nil, nil, errors.New("policypack: nil store")
	}
	if s.Keys == nil || s.Keys.Len() == 0 {
		return nil, nil, errors.New("policypack: store requires at least one trusted key")
	}
	if strings.TrimSpace(s.Dir) == "" {
		return nil, nil, errors.New("policypack: store directory must not be empty")
	}
	entries, err := os.ReadDir(s.Dir)
	if err != nil {
		return nil, nil, fmt.Errorf("policypack: read store directory: %w", err)
	}
	now := s.now()
	var valid []*Pack
	var rejected []Rejected
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".json") {
			continue
		}
		path := filepath.Join(s.Dir, name)
		info, err := os.Lstat(path)
		if err != nil {
			rejected = append(rejected, Rejected{File: name, Reason: "cannot stat file"})
			continue
		}
		if !info.Mode().IsRegular() {
			rejected = append(rejected, Rejected{File: name, Reason: "not a regular file"})
			continue
		}
		if info.Size() > MaxPackBytes {
			rejected = append(rejected, Rejected{File: name, Reason: fmt.Sprintf("exceeds %d bytes", MaxPackBytes)})
			continue
		}
		data, err := os.ReadFile(path)
		if err != nil {
			rejected = append(rejected, Rejected{File: name, Reason: "cannot read file"})
			continue
		}
		p, err := DecodePack(data)
		if err != nil {
			rejected = append(rejected, Rejected{File: name, Reason: err.Error()})
			continue
		}
		if err := s.Keys.VerifyPack(p, now); err != nil {
			rejected = append(rejected, Rejected{File: name, Reason: err.Error()})
			continue
		}
		valid = append(valid, p)
	}
	SortPacksNewestFirst(valid)
	sort.SliceStable(rejected, func(i, j int) bool { return rejected[i].File < rejected[j].File })
	return valid, rejected, nil
}

// Select chooses the highest-version (then latest issued_at) valid, unexpired
// pack whose kind and target kind equal target.Kind, whose
// target.identity_digest equals target.IdentityDigest, and whose optional
// tool_manifest_digest agrees when both the request and the pack set one.
// Expired, invalid, and mismatched packs are skipped. If no pack matches,
// the error wraps ErrNoMatchingPack.
func (s *Store) Select(target Target) (*Pack, error) {
	if !ValidTargetKind(target.Kind) {
		return nil, fmt.Errorf("policypack: invalid target kind %q", target.Kind)
	}
	if err := ValidateDigest(target.IdentityDigest); err != nil {
		return nil, fmt.Errorf("policypack: target identity_digest: %w", err)
	}
	if target.ToolManifestDigest != "" {
		if err := ValidateDigest(target.ToolManifestDigest); err != nil {
			return nil, fmt.Errorf("policypack: target tool_manifest_digest: %w", err)
		}
	}
	valid, rejected, err := s.LoadValid()
	if err != nil {
		return nil, err
	}
	for _, p := range valid {
		if p.Kind != target.Kind || p.Target.Kind != target.Kind {
			continue
		}
		if p.Target.IdentityDigest != target.IdentityDigest {
			continue
		}
		if target.ToolManifestDigest != "" && p.Target.ToolManifestDigest != "" && p.Target.ToolManifestDigest != target.ToolManifestDigest {
			continue
		}
		return p, nil
	}
	return nil, fmt.Errorf("%w for kind %s digest %s (%d valid, %d rejected in store)", ErrNoMatchingPack, target.Kind, target.IdentityDigest, len(valid), len(rejected))
}

// SelectPolicy returns the selected pack together with its policy document.
func (s *Store) SelectPolicy(target Target) (*Pack, json.RawMessage, error) {
	p, err := s.Select(target)
	if err != nil {
		return nil, nil, err
	}
	return p, p.Policy, nil
}
