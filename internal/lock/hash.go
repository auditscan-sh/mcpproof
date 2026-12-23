package lock

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/auditscan-sh/mcpproof/internal/jcs"
)

// SchemaVersionMCPLockV1 is the schema identifier recorded in mcp.lock files.
const SchemaVersionMCPLockV1 = "mcpproof/mcp.lock/v1"

// DigestBytes returns the digest of b as "sha256:<hex>".
func DigestBytes(b []byte) string {
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// DescriptionHash hashes a description as a JSON string value. The string is
// not trimmed or Unicode-normalized.
func DescriptionHash(description string) (string, error) {
	canonical, err := jcs.Canonicalize(description)
	if err != nil {
		return "", err
	}
	return DigestBytes(canonical), nil
}

// InputSchemaHash hashes an input schema. An absent schema is treated as JSON
// null so that "absent" and "null" agree.
func InputSchemaHash(raw json.RawMessage) (string, error) {
	if len(raw) == 0 {
		raw = json.RawMessage("null")
	}
	canonical, err := jcs.CanonicalizeJSON(raw)
	if err != nil {
		return "", fmt.Errorf("input schema: %w", err)
	}
	return DigestBytes(canonical), nil
}

// OutputSchemaHash hashes an optional output schema. An absent schema returns
// "" rather than a digest so callers can omit the field.
func OutputSchemaHash(raw json.RawMessage) (string, error) {
	if len(raw) == 0 {
		return "", nil
	}
	canonical, err := jcs.CanonicalizeJSON(raw)
	if err != nil {
		return "", fmt.Errorf("output schema: %w", err)
	}
	return DigestBytes(canonical), nil
}

// AnnotationsHash hashes a tool's annotations object. An absent annotations
// member is treated as {}, matching the MCP default of no hints.
func AnnotationsHash(raw json.RawMessage) (string, error) {
	if len(raw) == 0 {
		raw = json.RawMessage("{}")
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return "", errors.New("annotations must be a JSON object")
	}
	canonical, err := jcs.CanonicalizeJSON(trimmed)
	if err != nil {
		return "", fmt.Errorf("annotations: %w", err)
	}
	return DigestBytes(canonical), nil
}

// AnnotationsObserved records the MCP annotation hints a server advertised.
// Pointers keep "absent" distinct from an explicit false.
type AnnotationsObserved struct {
	ReadOnlyHint    *bool `json:"readOnlyHint,omitempty"`
	DestructiveHint *bool `json:"destructiveHint,omitempty"`
	IdempotentHint  *bool `json:"idempotentHint,omitempty"`
	OpenWorldHint   *bool `json:"openWorldHint,omitempty"`
}

// ToolHashes is the lock record for one tool.
type ToolHashes struct {
	Name                string               `json:"name"`
	Title               string               `json:"title,omitempty"`
	DescriptionHash     string               `json:"description_hash"`
	InputSchemaHash     string               `json:"input_schema_hash"`
	OutputSchemaHash    string               `json:"output_schema_hash,omitempty"`
	AnnotationsHash     string               `json:"annotations_hash"`
	CanonicalHash       string               `json:"canonical_hash"`
	AnnotationsObserved *AnnotationsObserved `json:"annotations_observed,omitempty"`
}

// HashTool validates a raw tool definition and returns its hashes. The input
// must be a JSON object with a non-empty string name; title and description,
// when present, must be strings. inputSchema and outputSchema may be any JSON
// value because the canonical hash covers them verbatim, while annotations
// must be an object. Unrecognized members are allowed and affect only
// canonical_hash.
func HashTool(raw json.RawMessage) (ToolHashes, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return ToolHashes{}, errors.New("lock: tool definition must be a JSON object")
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &fields); err != nil {
		return ToolHashes{}, fmt.Errorf("lock: tool definition: %w", err)
	}

	nameRaw, ok := fields["name"]
	if !ok {
		return ToolHashes{}, errors.New("lock: tool is missing name")
	}
	name, err := decodeString(nameRaw)
	if err != nil {
		return ToolHashes{}, fmt.Errorf("lock: tool name %w", err)
	}
	if name == "" {
		return ToolHashes{}, errors.New("lock: tool name must not be empty")
	}

	var title string
	if titleRaw, ok := fields["title"]; ok {
		if title, err = decodeString(titleRaw); err != nil {
			return ToolHashes{}, fmt.Errorf("lock: tool %q title %w", name, err)
		}
	}

	var description string
	if descRaw, ok := fields["description"]; ok {
		if description, err = decodeString(descRaw); err != nil {
			return ToolHashes{}, fmt.Errorf("lock: tool %q description %w", name, err)
		}
	}
	descHash, err := DescriptionHash(description)
	if err != nil {
		return ToolHashes{}, fmt.Errorf("lock: tool %q description: %w", name, err)
	}

	inputHash, err := InputSchemaHash(fields["inputSchema"])
	if err != nil {
		return ToolHashes{}, fmt.Errorf("lock: tool %q: %w", name, err)
	}

	var outputHash string
	if outRaw, ok := fields["outputSchema"]; ok {
		if outputHash, err = OutputSchemaHash(outRaw); err != nil {
			return ToolHashes{}, fmt.Errorf("lock: tool %q: %w", name, err)
		}
	}

	annRaw, hasAnnotations := fields["annotations"]
	if hasAnnotations {
		annRaw = bytes.TrimSpace(annRaw)
		if len(annRaw) == 0 || annRaw[0] != '{' {
			return ToolHashes{}, fmt.Errorf("lock: tool %q: annotations must be a JSON object", name)
		}
	}
	annotationsHash, err := AnnotationsHash(annRaw)
	if err != nil {
		return ToolHashes{}, fmt.Errorf("lock: tool %q: %w", name, err)
	}
	observed, err := observeAnnotations(annRaw)
	if err != nil {
		return ToolHashes{}, fmt.Errorf("lock: tool %q: %w", name, err)
	}

	canonical, err := jcs.CanonicalizeJSON(trimmed)
	if err != nil {
		return ToolHashes{}, fmt.Errorf("lock: tool %q: %w", name, err)
	}

	return ToolHashes{
		Name:                name,
		Title:               title,
		DescriptionHash:     descHash,
		InputSchemaHash:     inputHash,
		OutputSchemaHash:    outputHash,
		AnnotationsHash:     annotationsHash,
		CanonicalHash:       DigestBytes(canonical),
		AnnotationsObserved: observed,
	}, nil
}

// HashTools hashes raw tool definitions and returns the records sorted by tool
// name. Duplicate names are rejected: a server that lists the same tool twice
// is ambiguous, so there is no single definition to pin.
func HashTools(raws []json.RawMessage) ([]ToolHashes, error) {
	out := make([]ToolHashes, 0, len(raws))
	seen := make(map[string]struct{}, len(raws))
	for i, raw := range raws {
		hashes, err := HashTool(raw)
		if err != nil {
			return nil, fmt.Errorf("tool %d: %w", i, err)
		}
		if _, dup := seen[hashes.Name]; dup {
			return nil, fmt.Errorf("lock: duplicate tool name %q", hashes.Name)
		}
		seen[hashes.Name] = struct{}{}
		out = append(out, hashes)
	}
	slices.SortFunc(out, func(a, b ToolHashes) int {
		return strings.Compare(a.Name, b.Name)
	})
	return out, nil
}

func decodeString(raw json.RawMessage) (string, error) {
	var s *string
	if err := json.Unmarshal(raw, &s); err != nil || s == nil {
		return "", errors.New("must be a string")
	}
	return *s, nil
}

// observeAnnotations extracts the four hint booleans MCP defines. A known hint
// with a non-boolean value is an error rather than being dropped: a hint that
// silently disappears from the observed snapshot would look like an absent one.
func observeAnnotations(raw json.RawMessage) (*AnnotationsObserved, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return nil, fmt.Errorf("annotations: %w", err)
	}
	observed := &AnnotationsObserved{}
	hints := []struct {
		key string
		dst **bool
	}{
		{"readOnlyHint", &observed.ReadOnlyHint},
		{"destructiveHint", &observed.DestructiveHint},
		{"idempotentHint", &observed.IdempotentHint},
		{"openWorldHint", &observed.OpenWorldHint},
	}
	for _, hint := range hints {
		value, ok := fields[hint.key]
		if !ok {
			continue
		}
		var b *bool
		if err := json.Unmarshal(value, &b); err != nil || b == nil {
			return nil, fmt.Errorf("annotation %q must be a boolean", hint.key)
		}
		*hint.dst = b
	}
	return observed, nil
}
