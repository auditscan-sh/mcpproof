package lockfile

import (
	"bytes"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/auditscan-sh/mcpproof/internal/jcs"
	"github.com/auditscan-sh/mcpproof/internal/lock"
)

const (
	// SchemaV1 is the only lock schema this package reads or writes.
	SchemaV1 = lock.SchemaVersionMCPLockV1
	// LockVersion is the only lock_version this package reads or writes.
	LockVersion = 1
	// IntegrityNote is stored next to the checksum so the file does not
	// overstate what the checksum proves.
	IntegrityNote = "Self-integrity only. Detects accidental edits; not authentication."
)

const (
	transportStdio          = "stdio"
	transportHTTPStreamable = "http_streamable"

	maxLockBytes = 16 << 20
)

var (
	// ErrIntegrity means the stored checksum does not match the lock contents.
	ErrIntegrity = errors.New("lockfile: integrity check failed")
	// ErrIntegrityMissing means the lock has no integrity member.
	ErrIntegrityMissing = errors.New("lockfile: integrity checksum missing")

	digestPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

// Integrity is the self-checksum recorded in a lock file.
type Integrity struct {
	Checksum string `json:"checksum"`
	Note     string `json:"note,omitempty"`
}

// Approved records when and how a server entry was approved.
type Approved struct {
	By     string `json:"by"`
	At     string `json:"at"`
	Method string `json:"method"`
}

// Server is one pinned server entry.
type Server struct {
	Transport string            `json:"transport"`
	Command   string            `json:"command,omitempty"`
	Args      []string          `json:"args,omitempty"`
	URL       string            `json:"url,omitempty"`
	Identity  lock.Identity     `json:"identity"`
	Approved  Approved          `json:"approved"`
	Tools     []lock.ToolHashes `json:"tools"`
}

// Lock is the on-disk mcp.lock document.
type Lock struct {
	Schema      string            `json:"schema"`
	LockVersion int               `json:"lock_version"`
	GeneratedBy string            `json:"generated_by"`
	GeneratedAt string            `json:"generated_at"`
	Servers     map[string]Server `json:"servers"`
	Integrity   *Integrity        `json:"integrity,omitempty"`
}

// New returns an empty lock with the current schema and version. Timestamps
// are stored in UTC without fractional seconds.
func New(generatedBy string, now time.Time) *Lock {
	return &Lock{
		Schema:      SchemaV1,
		LockVersion: LockVersion,
		GeneratedBy: generatedBy,
		GeneratedAt: now.UTC().Format(time.RFC3339),
		Servers:     make(map[string]Server),
	}
}

// Load reads and validates a lock file. It deliberately does not verify the
// integrity checksum so callers can report a missing or tampered checksum
// separately from a malformed document.
func Load(path string) (*Lock, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("lockfile: open %s: %w", path, err)
	}
	defer f.Close()

	data, err := io.ReadAll(io.LimitReader(f, maxLockBytes+1))
	if err != nil {
		return nil, fmt.Errorf("lockfile: read %s: %w", path, err)
	}
	if len(data) > maxLockBytes {
		return nil, fmt.Errorf("lockfile: %s: file exceeds %d bytes", path, maxLockBytes)
	}
	l, err := parse(data)
	if err != nil {
		return nil, fmt.Errorf("lockfile: %s: %w", path, err)
	}
	return l, nil
}

func parse(data []byte) (*Lock, error) {
	if !utf8.Valid(data) {
		return nil, errors.New("not valid UTF-8")
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, errors.New("file is empty")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var l Lock
	if err := dec.Decode(&l); err != nil {
		return nil, fmt.Errorf("decode: %w", err)
	}
	var trailing json.RawMessage
	if err := dec.Decode(&trailing); err != io.EOF {
		if err == nil {
			return nil, errors.New("decode: unexpected data after lock object")
		}
		return nil, fmt.Errorf("decode: trailing data: %w", err)
	}
	if err := l.Validate(); err != nil {
		return nil, fmt.Errorf("invalid lock: %w", err)
	}
	return &l, nil
}

// Validate reports the first structural problem in the lock. It covers the
// parts of the mcp.lock v1 schema that encoding/json cannot express: non-blank
// required strings, RFC 3339 timestamps, digest shape, and unique tool names.
// The integrity member is left to VerifyIntegrity so a bad checksum is
// reported as such.
func (l *Lock) Validate() error {
	if l == nil {
		return errors.New("lock is nil")
	}
	if l.Schema != SchemaV1 {
		return fmt.Errorf("schema must be %q, got %q", SchemaV1, l.Schema)
	}
	if l.LockVersion != LockVersion {
		return fmt.Errorf("lock_version must be %d, got %d", LockVersion, l.LockVersion)
	}
	if strings.TrimSpace(l.GeneratedBy) == "" {
		return errors.New("generated_by must not be empty")
	}
	if err := validateTimestamp("generated_at", l.GeneratedAt); err != nil {
		return err
	}
	if l.Servers == nil {
		return errors.New("servers must not be null")
	}
	if len(l.Servers) == 0 {
		return errors.New("servers must contain at least one server")
	}
	for _, id := range slices.Sorted(maps.Keys(l.Servers)) {
		if strings.TrimSpace(id) == "" {
			return errors.New("server id must not be empty")
		}
		if err := l.Servers[id].validate(); err != nil {
			return fmt.Errorf("server %q: %w", id, err)
		}
	}
	return nil
}

func (s Server) validate() error {
	switch s.Transport {
	case transportStdio:
		if strings.TrimSpace(s.Command) == "" {
			return errors.New("stdio transport requires a non-empty command")
		}
	case transportHTTPStreamable:
		if strings.TrimSpace(s.URL) == "" {
			return errors.New("http_streamable transport requires a non-empty url")
		}
	default:
		return fmt.Errorf("transport must be %q or %q, got %q", transportStdio, transportHTTPStreamable, s.Transport)
	}
	if strings.TrimSpace(s.Identity.ServerName) == "" {
		return errors.New("identity.server_name must not be empty")
	}
	if strings.TrimSpace(s.Identity.ServerVersion) == "" {
		return errors.New("identity.server_version must not be empty")
	}
	if len(s.Identity.ProtocolVersions) == 0 {
		return errors.New("identity.protocol_versions must contain at least one entry")
	}
	for i, version := range s.Identity.ProtocolVersions {
		if strings.TrimSpace(version) == "" {
			return fmt.Errorf("identity.protocol_versions[%d] must not be empty", i)
		}
	}
	if strings.TrimSpace(s.Approved.By) == "" {
		return errors.New("approved.by must not be empty")
	}
	if err := validateTimestamp("approved.at", s.Approved.At); err != nil {
		return err
	}
	if strings.TrimSpace(s.Approved.Method) == "" {
		return errors.New("approved.method must not be empty")
	}
	return validateTools(s.Tools)
}

func validateTools(tools []lock.ToolHashes) error {
	if len(tools) == 0 {
		return errors.New("tools must contain at least one tool")
	}
	seen := make(map[string]struct{}, len(tools))
	for i, tool := range tools {
		if strings.TrimSpace(tool.Name) == "" {
			return fmt.Errorf("tools[%d].name must not be empty", i)
		}
		if _, dup := seen[tool.Name]; dup {
			return fmt.Errorf("tools: duplicate tool name %q", tool.Name)
		}
		seen[tool.Name] = struct{}{}
		for _, digest := range []struct {
			field string
			value string
		}{
			{"description_hash", tool.DescriptionHash},
			{"input_schema_hash", tool.InputSchemaHash},
			{"annotations_hash", tool.AnnotationsHash},
			{"canonical_hash", tool.CanonicalHash},
		} {
			if err := validateDigest(digest.field, digest.value); err != nil {
				return fmt.Errorf("tool %q: %w", tool.Name, err)
			}
		}
		if tool.OutputSchemaHash != "" {
			if err := validateDigest("output_schema_hash", tool.OutputSchemaHash); err != nil {
				return fmt.Errorf("tool %q: %w", tool.Name, err)
			}
		}
	}
	return nil
}

func validateTimestamp(field, value string) error {
	if _, err := time.Parse(time.RFC3339, value); err != nil {
		return fmt.Errorf("%s must be an RFC 3339 timestamp, got %q", field, value)
	}
	return nil
}

func validateDigest(field, value string) error {
	if !digestPattern.MatchString(value) {
		return fmt.Errorf("%s must be \"sha256:\" followed by 64 lowercase hex digits", field)
	}
	return nil
}

// ComputeChecksum returns the digest of the lock with its integrity member
// removed, canonicalized as RFC 8785 JSON. The receiver is not modified.
func (l *Lock) ComputeChecksum() (string, error) {
	if l == nil {
		return "", errors.New("lockfile: nil lock")
	}
	unsigned := *l
	unsigned.Integrity = nil
	raw, err := json.Marshal(&unsigned)
	if err != nil {
		return "", fmt.Errorf("lockfile: checksum: %w", err)
	}
	canonical, err := jcs.CanonicalizeJSON(raw)
	if err != nil {
		return "", fmt.Errorf("lockfile: checksum: %w", err)
	}
	return lock.DigestBytes(canonical), nil
}

// VerifyIntegrity checks the stored checksum against the lock contents. A lock
// without an integrity member returns ErrIntegrityMissing; a checksum that does
// not match returns an error wrapping ErrIntegrity.
func (l *Lock) VerifyIntegrity() error {
	if err := l.Validate(); err != nil {
		return err
	}
	if l.Integrity == nil {
		return ErrIntegrityMissing
	}
	expected, err := l.ComputeChecksum()
	if err != nil {
		return fmt.Errorf("%w: cannot compute checksum: %v", ErrIntegrity, err)
	}
	if subtle.ConstantTimeCompare([]byte(expected), []byte(l.Integrity.Checksum)) != 1 {
		return fmt.Errorf("%w: stored checksum does not match lock contents", ErrIntegrity)
	}
	return nil
}

// UpdateIntegrity recomputes the checksum and records it with IntegrityNote.
func (l *Lock) UpdateIntegrity() error {
	if err := l.Validate(); err != nil {
		return err
	}
	sum, err := l.ComputeChecksum()
	if err != nil {
		return err
	}
	l.Integrity = &Integrity{Checksum: sum, Note: IntegrityNote}
	return nil
}

// Save seals the lock and writes it atomically, replacing any existing file
// only after the new contents are flushed to a temporary file in the same
// directory.
func (l *Lock) Save(path string) error {
	if err := l.UpdateIntegrity(); err != nil {
		return fmt.Errorf("lockfile: save %s: %w", path, err)
	}
	data, err := json.MarshalIndent(l, "", "  ")
	if err != nil {
		return fmt.Errorf("lockfile: save %s: %w", path, err)
	}
	data = append(data, '\n')

	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("lockfile: save %s: %w", path, err)
	}
	tmp, err := os.CreateTemp(dir, ".mcp.lock.*")
	if err != nil {
		return fmt.Errorf("lockfile: save %s: %w", path, err)
	}
	tmpName := tmp.Name()
	discard := func() {
		tmp.Close()
		os.Remove(tmpName)
	}

	if _, err := tmp.Write(data); err != nil {
		discard()
		return fmt.Errorf("lockfile: save %s: %w", path, err)
	}
	if err := tmp.Sync(); err != nil {
		discard()
		return fmt.Errorf("lockfile: save %s: %w", path, err)
	}
	if err := tmp.Chmod(0o644); err != nil {
		discard()
		return fmt.Errorf("lockfile: save %s: %w", path, err)
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpName)
		return fmt.Errorf("lockfile: save %s: %w", path, err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		os.Remove(tmpName)
		return fmt.Errorf("lockfile: save %s: %w", path, err)
	}
	return nil
}

// ServerIDs returns the server ids in sorted order.
func (l *Lock) ServerIDs() []string {
	if l == nil {
		return nil
	}
	ids := make([]string, 0, len(l.Servers))
	for id := range l.Servers {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	return ids
}

// Snapshot converts the server entry into the snapshot form used for drift
// detection. The identity's protocol versions are copied so the snapshot does
// not alias the lock.
func (s Server) Snapshot() (lock.Snapshot, error) {
	id := s.Identity
	id.ProtocolVersions = slices.Clone(s.Identity.ProtocolVersions)

	tools := make([]lock.ToolHashes, 0, len(s.Tools))
	seen := make(map[string]struct{}, len(s.Tools))
	for i, tool := range s.Tools {
		if strings.TrimSpace(tool.Name) == "" {
			return lock.Snapshot{}, fmt.Errorf("lockfile: tools[%d].name must not be empty", i)
		}
		if _, dup := seen[tool.Name]; dup {
			return lock.Snapshot{}, fmt.Errorf("lockfile: duplicate tool name %q", tool.Name)
		}
		seen[tool.Name] = struct{}{}
		tools = append(tools, tool)
	}
	snap, err := lock.NewSnapshot(id, tools)
	if err != nil {
		return lock.Snapshot{}, fmt.Errorf("lockfile: snapshot: %w", err)
	}
	return snap, nil
}
