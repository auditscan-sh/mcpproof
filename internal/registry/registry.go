// Package registry loads local registered values (secrets and canaries) and
// provides opaque references, keyed commitments, and matching.
package registry

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"

	"github.com/auditscan-sh/mcpproof/internal/jcs"
	"github.com/auditscan-sh/mcpproof/internal/lock"
)

const (
	SchemaV1    = "mcpproof/registry/v1"
	maxFileSize = 4 << 20
)

var (
	refPattern = regexp.MustCompile(`^vref_[0-9a-f]{12,64}$`)
	idPattern  = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)
)

// fileFormat is the on-disk registry. Values stay local and are never written
// to facts, receipts, or logs.
type fileFormat struct {
	Schema     string       `json:"schema"`
	RegistryID string       `json:"registry_id"`
	Secrets    []fileSecret `json:"secrets"`
}

type fileSecret struct {
	ID    string `json:"id"`
	Value string `json:"value"`
	Class string `json:"class,omitempty"`
	Ref   string `json:"ref,omitempty"`
}

// Entry is one registered value in memory.
type Entry struct {
	ID        string
	Ref       string
	Class     string
	Value     string // never log or serialize
	ValueHMAC string
}

// Registry is an immutable loaded registry.
type Registry struct {
	RegistryID string
	KeyID      string
	Entries    []Entry
	byRef      map[string]Entry
	digest     string
}

// Load reads a registry file. commitmentKey is the per-install key used for
// value commitments and the registry digest; it must be 32 bytes.
func Load(path string, commitmentKey []byte) (*Registry, error) {
	if len(commitmentKey) != 32 {
		return nil, errors.New("registry: commitment key must be 32 bytes")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("registry: read %s: %w", path, err)
	}
	if len(data) > maxFileSize {
		return nil, fmt.Errorf("registry: %s exceeds %d bytes", path, maxFileSize)
	}
	return Parse(data, commitmentKey)
}

// Parse decodes and validates a registry document.
func Parse(data []byte, commitmentKey []byte) (*Registry, error) {
	if len(commitmentKey) != 32 {
		return nil, errors.New("registry: commitment key must be 32 bytes")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var doc fileFormat
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("registry: decode: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err == nil {
		return nil, errors.New("registry: unexpected trailing data")
	}
	if doc.Schema != "" && doc.Schema != SchemaV1 {
		return nil, fmt.Errorf("registry: schema must be %q", SchemaV1)
	}
	if strings.TrimSpace(doc.RegistryID) == "" {
		return nil, errors.New("registry: registry_id must not be empty")
	}
	if len(doc.Secrets) == 0 {
		return nil, errors.New("registry: secrets must contain at least one entry")
	}
	r := &Registry{RegistryID: doc.RegistryID, byRef: make(map[string]Entry, len(doc.Secrets))}
	seenID := make(map[string]struct{}, len(doc.Secrets))
	seenRef := make(map[string]struct{}, len(doc.Secrets))
	seenValue := make(map[string]struct{}, len(doc.Secrets))
	for i, s := range doc.Secrets {
		id := strings.TrimSpace(s.ID)
		if id == "" || !idPattern.MatchString(id) {
			return nil, fmt.Errorf("registry: secrets[%d].id must match %s", i, idPattern)
		}
		if _, dup := seenID[id]; dup {
			return nil, fmt.Errorf("registry: duplicate secret id %q", id)
		}
		if s.Value == "" {
			return nil, fmt.Errorf("registry: secret %q has an empty value", id)
		}
		if _, dup := seenValue[s.Value]; dup {
			return nil, fmt.Errorf("registry: duplicate secret value")
		}
		class := s.Class
		if class == "" {
			class = "secret"
		}
		ref := s.Ref
		if ref == "" {
			// Opaque id derived from registry and entry id, not the value.
			h := sha256.Sum256([]byte(doc.RegistryID + ":" + id))
			ref = "vref_" + hex.EncodeToString(h[:12])
		}
		if !refPattern.MatchString(ref) {
			return nil, fmt.Errorf("registry: secret %q has invalid ref", id)
		}
		if _, dup := seenRef[ref]; dup {
			return nil, fmt.Errorf("registry: duplicate ref %q", ref)
		}
		mac := hmac.New(sha256.New, commitmentKey)
		mac.Write([]byte(s.Value))
		entry := Entry{
			ID:        id,
			Ref:       ref,
			Class:     class,
			Value:     s.Value,
			ValueHMAC: hex.EncodeToString(mac.Sum(nil)),
		}
		seenID[id] = struct{}{}
		seenRef[ref] = struct{}{}
		seenValue[s.Value] = struct{}{}
		r.Entries = append(r.Entries, entry)
		r.byRef[ref] = entry
	}
	sort.Slice(r.Entries, func(i, j int) bool { return r.Entries[i].Ref < r.Entries[j].Ref })

	keyHash := sha256.Sum256(commitmentKey)
	r.KeyID = "ck_" + hex.EncodeToString(keyHash[:8])

	// Digest commits to ids, refs, classes and keyed value commitments. It
	// contains no raw value and changes when a registered value changes.
	type digestEntry struct {
		ID        string `json:"id"`
		Ref       string `json:"ref"`
		Class     string `json:"class"`
		ValueHMAC string `json:"value_hmac"`
	}
	type digestDoc struct {
		RegistryID string        `json:"registry_id"`
		Entries    []digestEntry `json:"entries"`
	}
	dd := digestDoc{RegistryID: doc.RegistryID, Entries: make([]digestEntry, 0, len(r.Entries))}
	for _, e := range r.Entries {
		dd.Entries = append(dd.Entries, digestEntry{ID: e.ID, Ref: e.Ref, Class: e.Class, ValueHMAC: e.ValueHMAC})
	}
	raw, err := json.Marshal(dd)
	if err != nil {
		return nil, err
	}
	canon, err := jcs.CanonicalizeJSON(raw)
	if err != nil {
		return nil, err
	}
	r.digest = lock.DigestBytes(canon)
	return r, nil
}

// Empty returns an empty registry with a stable digest for the given id.
func Empty(registryID string, commitmentKey []byte) (*Registry, error) {
	if strings.TrimSpace(registryID) == "" {
		registryID = "none"
	}
	if len(commitmentKey) != 32 {
		return nil, errors.New("registry: commitment key must be 32 bytes")
	}
	r := &Registry{RegistryID: registryID, byRef: map[string]Entry{}}
	keyHash := sha256.Sum256(commitmentKey)
	r.KeyID = "ck_" + hex.EncodeToString(keyHash[:8])
	type digestDoc struct {
		RegistryID string `json:"registry_id"`
		Entries    []any  `json:"entries"`
	}
	raw, _ := json.Marshal(digestDoc{RegistryID: registryID, Entries: []any{}})
	canon, _ := jcs.CanonicalizeJSON(raw)
	r.digest = lock.DigestBytes(canon)
	return r, nil
}

// Digest returns the sha256 digest of the registry commitment document.
func (r *Registry) Digest() string {
	if r == nil {
		return ""
	}
	return r.digest
}

// MatchString finds registered values contained literally in s. Matching is
// exact and performs no decoding, case folding, or normalization.
func (r *Registry) MatchString(s string) (refs []string, classes []string) {
	if r == nil || s == "" {
		return nil, nil
	}
	seenRef := map[string]struct{}{}
	seenClass := map[string]struct{}{}
	for _, e := range r.Entries {
		if strings.Contains(s, e.Value) {
			if _, ok := seenRef[e.Ref]; !ok {
				seenRef[e.Ref] = struct{}{}
				refs = append(refs, e.Ref)
			}
			if _, ok := seenClass[e.Class]; !ok {
				seenClass[e.Class] = struct{}{}
				classes = append(classes, e.Class)
			}
		}
	}
	sort.Strings(refs)
	sort.Strings(classes)
	return refs, classes
}

// RedactString replaces every registered raw value in s with its opaque ref.
func (r *Registry) RedactString(s string) string {
	if r == nil {
		return s
	}
	// Longest values first so a shorter value cannot split a longer one.
	entries := append([]Entry(nil), r.Entries...)
	sort.Slice(entries, func(i, j int) bool { return len(entries[i].Value) > len(entries[j].Value) })
	for _, e := range entries {
		s = strings.ReplaceAll(s, e.Value, "<"+e.Ref+">")
	}
	return s
}

// EntryByRef returns the registered entry for ref.
func (r *Registry) EntryByRef(ref string) (Entry, bool) {
	if r == nil {
		return Entry{}, false
	}
	e, ok := r.byRef[ref]
	return e, ok
}

// CommitmentKeyID returns the key id associated with a commitment key.
func CommitmentKeyID(key []byte) string {
	h := sha256.Sum256(key)
	return "ck_" + hex.EncodeToString(h[:8])
}
