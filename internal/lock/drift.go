package lock

import (
	"fmt"
	"slices"
)

// Identity identifies a server in a snapshot.
type Identity struct {
	ServerName       string   `json:"server_name"`
	ServerVersion    string   `json:"server_version"`
	ProtocolVersions []string `json:"protocol_versions,omitempty"`
}

// Snapshot is a server identity plus its hashed tools, keyed by tool name.
type Snapshot struct {
	Identity Identity              `json:"identity"`
	Tools    map[string]ToolHashes `json:"tools"`
}

// NewSnapshot builds a snapshot from hashed tools, rejecting duplicate names.
// The protocol versions slice is copied so later changes by the caller cannot
// alter the snapshot.
func NewSnapshot(id Identity, tools []ToolHashes) (Snapshot, error) {
	id.ProtocolVersions = slices.Clone(id.ProtocolVersions)
	byName := make(map[string]ToolHashes, len(tools))
	for _, tool := range tools {
		if _, dup := byName[tool.Name]; dup {
			return Snapshot{}, fmt.Errorf("lock: duplicate tool name %q", tool.Name)
		}
		byName[tool.Name] = tool
	}
	return Snapshot{Identity: id, Tools: byName}, nil
}

// DriftKind classifies one difference between two snapshots.
type DriftKind string

const (
	DriftServerIdentity DriftKind = "server_identity_changed"
	DriftToolAdded      DriftKind = "tool_added"
	DriftToolRemoved    DriftKind = "tool_removed"
	DriftDescription    DriftKind = "description_changed"
	DriftInputSchema    DriftKind = "input_schema_changed"
	DriftOutputSchema   DriftKind = "output_schema_changed"
	DriftAnnotations    DriftKind = "annotations_changed"
	DriftToolMetadata   DriftKind = "tool_metadata_changed"
)

// Drift is one detected difference. Tool is empty for server identity drifts;
// Detail carries a human-readable explanation and is set only for identity
// drifts, where the values are small enough to quote.
type Drift struct {
	Kind   DriftKind `json:"kind"`
	Tool   string    `json:"tool,omitempty"`
	Detail string    `json:"detail,omitempty"`
}

// Diff compares two snapshots and returns the drift between them. A nil slice
// means the snapshots match.
//
// The result order is fixed. Server identity drifts come first, one per
// differing field in the order server name, server version, protocol versions.
// Tool drifts follow, ordered by tool name and, within one tool, description,
// input schema, output schema, annotations, metadata. Metadata drift covers
// title and unrecognized fields; it is reported only when no per-field hash
// changed, because a per-field drift already accounts for that change.
func Diff(before, after Snapshot) []Drift {
	var drifts []Drift

	if before.Identity.ServerName != after.Identity.ServerName {
		drifts = append(drifts, Drift{
			Kind:   DriftServerIdentity,
			Detail: fmt.Sprintf("server name changed from %q to %q", before.Identity.ServerName, after.Identity.ServerName),
		})
	}
	if before.Identity.ServerVersion != after.Identity.ServerVersion {
		drifts = append(drifts, Drift{
			Kind:   DriftServerIdentity,
			Detail: fmt.Sprintf("server version changed from %q to %q", before.Identity.ServerVersion, after.Identity.ServerVersion),
		})
	}
	if !slices.Equal(before.Identity.ProtocolVersions, after.Identity.ProtocolVersions) {
		drifts = append(drifts, Drift{
			Kind:   DriftServerIdentity,
			Detail: "protocol versions changed",
		})
	}

	names := make([]string, 0, len(before.Tools)+len(after.Tools))
	for name := range before.Tools {
		names = append(names, name)
	}
	for name := range after.Tools {
		if _, ok := before.Tools[name]; !ok {
			names = append(names, name)
		}
	}
	slices.Sort(names)

	for _, name := range names {
		b, inBefore := before.Tools[name]
		a, inAfter := after.Tools[name]
		switch {
		case !inAfter:
			drifts = append(drifts, Drift{Kind: DriftToolRemoved, Tool: name})
			continue
		case !inBefore:
			drifts = append(drifts, Drift{Kind: DriftToolAdded, Tool: name})
			continue
		}

		partChanged := false
		parts := []struct {
			kind DriftKind
			was  string
			now  string
		}{
			{DriftDescription, b.DescriptionHash, a.DescriptionHash},
			{DriftInputSchema, b.InputSchemaHash, a.InputSchemaHash},
			{DriftOutputSchema, b.OutputSchemaHash, a.OutputSchemaHash},
			{DriftAnnotations, b.AnnotationsHash, a.AnnotationsHash},
		}
		for _, part := range parts {
			if part.was != part.now {
				partChanged = true
				drifts = append(drifts, Drift{Kind: part.kind, Tool: name})
			}
		}
		if !partChanged && b.CanonicalHash != a.CanonicalHash {
			drifts = append(drifts, Drift{Kind: DriftToolMetadata, Tool: name})
		}
	}

	return drifts
}
