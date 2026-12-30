package lock

import (
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func fakeDigest(fill byte) string {
	return "sha256:" + strings.Repeat(string(fill), 64)
}

func cloneSnapshot(s Snapshot) Snapshot {
	out := Snapshot{
		Identity: s.Identity,
		Tools:    make(map[string]ToolHashes, len(s.Tools)),
	}
	out.Identity.ProtocolVersions = slices.Clone(s.Identity.ProtocolVersions)
	for name, tool := range s.Tools {
		if tool.AnnotationsObserved != nil {
			observed := *tool.AnnotationsObserved
			tool.AnnotationsObserved = &observed
		}
		out.Tools[name] = tool
	}
	return out
}

func snapshotFromHashes(t *testing.T, id Identity, tools ...ToolHashes) Snapshot {
	t.Helper()
	snap, err := NewSnapshot(id, tools)
	if err != nil {
		t.Fatalf("NewSnapshot: %v", err)
	}
	return snap
}

func TestDriftKindValues(t *testing.T) {
	want := map[DriftKind]string{
		DriftServerIdentity: "server_identity_changed",
		DriftToolAdded:      "tool_added",
		DriftToolRemoved:    "tool_removed",
		DriftDescription:    "description_changed",
		DriftInputSchema:    "input_schema_changed",
		DriftOutputSchema:   "output_schema_changed",
		DriftAnnotations:    "annotations_changed",
		DriftToolMetadata:   "tool_metadata_changed",
	}
	for kind, value := range want {
		if string(kind) != value {
			t.Errorf("drift kind = %q, want %q", kind, value)
		}
	}
}

func TestDiffIdentical(t *testing.T) {
	id := Identity{ServerName: "files", ServerVersion: "1.0.0", ProtocolVersions: []string{"2025-06-18", "2025-03-26"}}
	snap := mustSnapshotFromRaw(t, id,
		`{"name":"read","description":"Read.","inputSchema":{"type":"object"},"annotations":{"readOnlyHint":true}}`,
		`{"name":"write","description":"Write.","inputSchema":{"type":"object"},"outputSchema":{"type":"boolean"}}`,
	)
	if got := Diff(snap, snap); got != nil {
		t.Errorf("Diff(snap, snap) = %s, want nil", mustJSON(t, got))
	}
	if got := Diff(snap, cloneSnapshot(snap)); got != nil {
		t.Errorf("Diff of independently copied identical snapshots = %s, want nil", mustJSON(t, got))
	}
}

func TestDiffServerIdentity(t *testing.T) {
	baseID := Identity{
		ServerName:       "files",
		ServerVersion:    "1.2.3",
		ProtocolVersions: []string{"2025-06-18", "2025-03-26"},
	}
	tools := mustHashAll(t, `{"name":"read","description":"Read.","inputSchema":{"type":"object"}}`)

	nameChanged := baseID
	nameChanged.ServerName = "fs"
	versionChanged := baseID
	versionChanged.ServerVersion = "1.2.4"
	versionSpace := baseID
	versionSpace.ServerVersion = "1.2.3 "
	versionCleared := baseID
	versionCleared.ServerVersion = ""
	protocolAdded := baseID
	protocolAdded.ProtocolVersions = []string{"2025-06-18", "2025-03-26", "2025-11-25"}
	protocolBumped := baseID
	protocolBumped.ProtocolVersions = []string{"2025-11-25", "2025-03-26"}
	protocolReordered := baseID
	protocolReordered.ProtocolVersions = []string{"2025-03-26", "2025-06-18"}
	protocolCleared := baseID
	protocolCleared.ProtocolVersions = nil
	allChanged := Identity{ServerName: "fs", ServerVersion: "2.0.0", ProtocolVersions: []string{"2025-11-25"}}

	nameDrift := Drift{Kind: DriftServerIdentity, Detail: `server name changed from "files" to "fs"`}
	versionDrift := Drift{Kind: DriftServerIdentity, Detail: `server version changed from "1.2.3" to "1.2.4"`}
	protocolDrift := Drift{Kind: DriftServerIdentity, Detail: "protocol versions changed"}

	tests := []struct {
		name   string
		before Identity
		after  Identity
		want   []Drift
	}{
		{"name changed", baseID, nameChanged, []Drift{nameDrift}},
		{"version changed", baseID, versionChanged, []Drift{versionDrift}},
		{"version trailing space", baseID, versionSpace, []Drift{{Kind: DriftServerIdentity, Detail: `server version changed from "1.2.3" to "1.2.3 "`}}},
		{"version cleared", baseID, versionCleared, []Drift{{Kind: DriftServerIdentity, Detail: `server version changed from "1.2.3" to ""`}}},
		{"name and version changed", baseID, Identity{ServerName: "fs", ServerVersion: "1.2.4", ProtocolVersions: baseID.ProtocolVersions}, []Drift{
			{Kind: DriftServerIdentity, Detail: `server name changed from "files" to "fs"`},
			{Kind: DriftServerIdentity, Detail: `server version changed from "1.2.3" to "1.2.4"`},
		}},
		{"protocol added", baseID, protocolAdded, []Drift{protocolDrift}},
		{"protocol bumped", baseID, protocolBumped, []Drift{protocolDrift}},
		{"protocol reordered", baseID, protocolReordered, []Drift{protocolDrift}},
		{"protocol cleared", baseID, protocolCleared, []Drift{protocolDrift}},
		{"nil and empty protocol versions match", Identity{ServerName: "files", ServerVersion: "1.2.3"}, protocolCleared, nil},
		{"all changed", baseID, allChanged, []Drift{
			nameDrift,
			{Kind: DriftServerIdentity, Detail: `server version changed from "1.2.3" to "2.0.0"`},
			protocolDrift,
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			before := snapshotFromHashes(t, tc.before, tools...)
			after := snapshotFromHashes(t, tc.after, tools...)
			got := Diff(before, after)
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("Diff = %s, want %s", mustJSON(t, got), mustJSON(t, tc.want))
			}
		})
	}
}

func TestDiffToolAddedRemoved(t *testing.T) {
	id := Identity{ServerName: "svc", ServerVersion: "1"}
	read := `{"name":"alpha","description":"Alpha."}`
	beta := `{"name":"beta","description":"Beta."}`
	gamma := `{"name":"gamma","description":"Gamma."}`

	tests := []struct {
		name          string
		before, after Snapshot
		want          []Drift
	}{
		{
			"removed and added",
			mustSnapshotFromRaw(t, id, read, beta),
			mustSnapshotFromRaw(t, id, beta, gamma),
			[]Drift{{Kind: DriftToolRemoved, Tool: "alpha"}, {Kind: DriftToolAdded, Tool: "gamma"}},
		},
		{
			"only added",
			snapshotFromHashes(t, id),
			mustSnapshotFromRaw(t, id, gamma),
			[]Drift{{Kind: DriftToolAdded, Tool: "gamma"}},
		},
		{
			"only removed",
			mustSnapshotFromRaw(t, id, gamma),
			snapshotFromHashes(t, id),
			[]Drift{{Kind: DriftToolRemoved, Tool: "gamma"}},
		},
		{
			"emptied",
			mustSnapshotFromRaw(t, id, read, beta),
			snapshotFromHashes(t, id),
			[]Drift{{Kind: DriftToolRemoved, Tool: "alpha"}, {Kind: DriftToolRemoved, Tool: "beta"}},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := Diff(tc.before, tc.after)
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("Diff = %s, want %s", mustJSON(t, got), mustJSON(t, tc.want))
			}
		})
	}
}

func TestDiffPartDrifts(t *testing.T) {
	id := Identity{ServerName: "svc", ServerVersion: "1"}
	base := ToolHashes{
		Name:             "t",
		Title:            "T",
		DescriptionHash:  fakeDigest('1'),
		InputSchemaHash:  fakeDigest('2'),
		OutputSchemaHash: fakeDigest('3'),
		AnnotationsHash:  fakeDigest('4'),
		CanonicalHash:    fakeDigest('5'),
	}
	with := func(edit func(*ToolHashes)) ToolHashes {
		tool := base
		edit(&tool)
		return tool
	}

	tests := []struct {
		name  string
		after ToolHashes
		want  []Drift
	}{
		{"no change", base, nil},
		{"description", with(func(t *ToolHashes) { t.DescriptionHash = fakeDigest('6') }), []Drift{{Kind: DriftDescription, Tool: "t"}}},
		{"input schema", with(func(t *ToolHashes) { t.InputSchemaHash = fakeDigest('6') }), []Drift{{Kind: DriftInputSchema, Tool: "t"}}},
		{"output schema", with(func(t *ToolHashes) { t.OutputSchemaHash = fakeDigest('6') }), []Drift{{Kind: DriftOutputSchema, Tool: "t"}}},
		{"annotations", with(func(t *ToolHashes) { t.AnnotationsHash = fakeDigest('6') }), []Drift{{Kind: DriftAnnotations, Tool: "t"}}},
		{"metadata only", with(func(t *ToolHashes) { t.CanonicalHash = fakeDigest('6') }), []Drift{{Kind: DriftToolMetadata, Tool: "t"}}},
		{"all parts and canonical", with(func(t *ToolHashes) {
			t.DescriptionHash = fakeDigest('6')
			t.InputSchemaHash = fakeDigest('6')
			t.OutputSchemaHash = fakeDigest('6')
			t.AnnotationsHash = fakeDigest('6')
			t.CanonicalHash = fakeDigest('6')
		}), []Drift{
			{Kind: DriftDescription, Tool: "t"},
			{Kind: DriftInputSchema, Tool: "t"},
			{Kind: DriftOutputSchema, Tool: "t"},
			{Kind: DriftAnnotations, Tool: "t"},
		}},
		{"description with canonical", with(func(t *ToolHashes) {
			t.DescriptionHash = fakeDigest('6')
			t.CanonicalHash = fakeDigest('6')
		}), []Drift{{Kind: DriftDescription, Tool: "t"}}},
		{"metadata only with title field touched", with(func(t *ToolHashes) { t.CanonicalHash = fakeDigest('7') }), []Drift{{Kind: DriftToolMetadata, Tool: "t"}}},
		{"title differs but hashes identical", with(func(t *ToolHashes) { t.Title = "Renamed" }), nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			before := snapshotFromHashes(t, id, base)
			after := snapshotFromHashes(t, id, tc.after)
			got := Diff(before, after)
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("Diff = %s, want %s", mustJSON(t, got), mustJSON(t, tc.want))
			}
		})
	}

	t.Run("output schema empty on both sides", func(t *testing.T) {
		noOutput := base
		noOutput.OutputSchemaHash = ""
		before := snapshotFromHashes(t, id, noOutput)
		after := snapshotFromHashes(t, id, noOutput)
		if got := Diff(before, after); got != nil {
			t.Errorf("Diff = %s, want nil", mustJSON(t, got))
		}

		withOutput := noOutput
		withOutput.OutputSchemaHash = fakeDigest('3')
		got := Diff(before, snapshotFromHashes(t, id, withOutput))
		want := []Drift{{Kind: DriftOutputSchema, Tool: "t"}}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("Diff = %s, want %s", mustJSON(t, got), mustJSON(t, want))
		}
	})

	t.Run("drift JSON shape", func(t *testing.T) {
		part := Drift{Kind: DriftDescription, Tool: "t"}
		if got := mustJSON(t, part); got != `{"kind":"description_changed","tool":"t"}` {
			t.Errorf("part drift JSON = %s", got)
		}
		added := Drift{Kind: DriftToolAdded, Tool: "new"}
		if got := mustJSON(t, added); got != `{"kind":"tool_added","tool":"new"}` {
			t.Errorf("added drift JSON = %s", got)
		}
		identity := Drift{Kind: DriftServerIdentity, Detail: "protocol versions changed"}
		if got := mustJSON(t, identity); got != `{"kind":"server_identity_changed","detail":"protocol versions changed"}` {
			t.Errorf("identity drift JSON = %s", got)
		}
	})
}

func TestDiffTitleAndUnknownFieldMetadata(t *testing.T) {
	id := Identity{ServerName: "svc", ServerVersion: "1"}
	before := mustSnapshotFromRaw(t, id,
		`{"name":"alpha","title":"Alpha","description":"A.","inputSchema":{"type":"object"}}`,
		`{"name":"beta","title":"Beta","description":"B.","inputSchema":{"type":"object"}}`,
	)
	after := mustSnapshotFromRaw(t, id,
		`{"name":"alpha","title":"Alpha Two","description":"A.","inputSchema":{"type":"object"}}`,
		`{"name":"beta","title":"Beta","description":"B.","inputSchema":{"type":"object"},"xCustom":{"retries":3}}`,
	)

	want := []Drift{
		{Kind: DriftToolMetadata, Tool: "alpha"},
		{Kind: DriftToolMetadata, Tool: "beta"},
	}
	if got := Diff(before, after); !reflect.DeepEqual(got, want) {
		t.Errorf("Diff = %s, want %s", mustJSON(t, got), mustJSON(t, want))
	}

	// Both changes are invisible to the per-field hashes; only canonical_hash moves.
	for _, name := range []string{"alpha", "beta"} {
		b, a := before.Tools[name], after.Tools[name]
		if a.CanonicalHash == b.CanonicalHash {
			t.Errorf("%s: canonical_hash should change", name)
		}
		if a.DescriptionHash != b.DescriptionHash || a.InputSchemaHash != b.InputSchemaHash ||
			a.OutputSchemaHash != b.OutputSchemaHash || a.AnnotationsHash != b.AnnotationsHash {
			t.Errorf("%s: per-field hashes should not change", name)
		}
	}
}

func TestDiffFixedOrderAcrossKinds(t *testing.T) {
	beforeID := Identity{ServerName: "svc", ServerVersion: "1.0.0", ProtocolVersions: []string{"2025-06-18"}}
	afterID := Identity{ServerName: "svc-renamed", ServerVersion: "1.0.1", ProtocolVersions: []string{"2025-11-25"}}

	aBase := `{"name":"a","title":"A","description":"desc a","inputSchema":{"type":"object","properties":{"x":{"type":"string"}}},"outputSchema":{"type":"object"},"annotations":{"readOnlyHint":true}}`
	aChanged := `{"name":"a","title":"A","description":"desc a changed","inputSchema":{"type":"object","properties":{"x":{"type":"number"}}},"outputSchema":{"type":"array"},"annotations":{"readOnlyHint":false,"openWorldHint":true}}`
	bBase := `{"name":"b","title":"B","description":"desc b","inputSchema":{"type":"object"}}`
	bTitleChanged := `{"name":"b","title":"B revised","description":"desc b","inputSchema":{"type":"object"}}`
	cRaw := `{"name":"c","description":"removed tool"}`
	dRaw := `{"name":"d","description":"unchanged"}`
	eRaw := `{"name":"e","description":"added tool"}`

	before := mustSnapshotFromRaw(t, beforeID, cRaw, bBase, aBase, dRaw)
	after := mustSnapshotFromRaw(t, afterID, eRaw, dRaw, bTitleChanged, aChanged)

	want := []Drift{
		{Kind: DriftServerIdentity, Detail: `server name changed from "svc" to "svc-renamed"`},
		{Kind: DriftServerIdentity, Detail: `server version changed from "1.0.0" to "1.0.1"`},
		{Kind: DriftServerIdentity, Detail: "protocol versions changed"},
		{Kind: DriftDescription, Tool: "a"},
		{Kind: DriftInputSchema, Tool: "a"},
		{Kind: DriftOutputSchema, Tool: "a"},
		{Kind: DriftAnnotations, Tool: "a"},
		{Kind: DriftToolMetadata, Tool: "b"},
		{Kind: DriftToolRemoved, Tool: "c"},
		{Kind: DriftToolAdded, Tool: "e"},
	}

	// Repeat to catch any ordering that depends on map iteration order.
	for i := 0; i < 25; i++ {
		got := Diff(before, after)
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("run %d: Diff = %s, want %s", i, mustJSON(t, got), mustJSON(t, want))
		}
	}
}

func TestDiffEndToEndHashedTools(t *testing.T) {
	id := Identity{ServerName: "files", ServerVersion: "2.0.0", ProtocolVersions: []string{"2025-06-18"}}
	before := mustSnapshotFromRaw(t, id,
		`{"name":"read_file","title":"Read File","description":"Read a file.","inputSchema":{"type":"object","properties":{"path":{"type":"string"}}},"annotations":{"readOnlyHint":true}}`,
		`{"name":"delete_file","title":"Delete File","description":"Delete a file.","inputSchema":{"type":"object","properties":{"path":{"type":"string"}}},"annotations":{"destructiveHint":true}}`,
	)
	after := mustSnapshotFromRaw(t, id,
		`{"name":"read_file","title":"Read File","description":"Read a file from disk.","inputSchema":{"type":"object","properties":{"path":{"type":"string"}}},"annotations":{"readOnlyHint":true}}`,
		`{"name":"delete_file","title":"Remove File","description":"Delete a file.","inputSchema":{"type":"object","properties":{"path":{"type":"string"}}},"annotations":{"destructiveHint":true}}`,
		`{"name":"purge_cache","description":"Purge the cache.","inputSchema":{"type":"object"}}`,
	)

	want := []Drift{
		{Kind: DriftToolMetadata, Tool: "delete_file"},
		{Kind: DriftToolAdded, Tool: "purge_cache"},
		{Kind: DriftDescription, Tool: "read_file"},
	}
	if got := Diff(before, after); !reflect.DeepEqual(got, want) {
		t.Errorf("Diff = %s, want %s", mustJSON(t, got), mustJSON(t, want))
	}
}

func TestDiffDoesNotMutateInputs(t *testing.T) {
	before := mustSnapshotFromRaw(t,
		Identity{ServerName: "files", ServerVersion: "1.0.0", ProtocolVersions: []string{"2025-06-18", "2025-03-26"}},
		`{"name":"read_file","title":"Read File","description":"Read a file.","inputSchema":{"type":"object"},"annotations":{"readOnlyHint":true,"destructiveHint":false}}`,
		`{"name":"delete_file","description":"Delete a file."}`,
	)
	after := mustSnapshotFromRaw(t,
		Identity{ServerName: "files", ServerVersion: "1.1.0", ProtocolVersions: []string{"2025-11-25"}},
		`{"name":"read_file","title":"Read File","description":"Read any file.","inputSchema":{"type":"object"},"annotations":{"readOnlyHint":false}}`,
		`{"name":"write_file","description":"Write a file."}`,
	)

	beforeCopy, afterCopy := cloneSnapshot(before), cloneSnapshot(after)
	beforeJSON, afterJSON := mustJSON(t, before), mustJSON(t, after)

	drifts := Diff(before, after)
	if len(drifts) != 6 {
		t.Fatalf("expected 6 drifts, got %s", mustJSON(t, drifts))
	}

	if !reflect.DeepEqual(before, beforeCopy) {
		t.Errorf("before snapshot was mutated:\n got: %s\nwant: %s", mustJSON(t, before), mustJSON(t, beforeCopy))
	}
	if !reflect.DeepEqual(after, afterCopy) {
		t.Errorf("after snapshot was mutated:\n got: %s\nwant: %s", mustJSON(t, after), mustJSON(t, afterCopy))
	}
	if mustJSON(t, before) != beforeJSON {
		t.Errorf("before snapshot JSON changed")
	}
	if mustJSON(t, after) != afterJSON {
		t.Errorf("after snapshot JSON changed")
	}

	// Editing the result must not reach back into either snapshot.
	drifts[0] = Drift{Kind: DriftToolMetadata, Tool: "tampered"}
	if !reflect.DeepEqual(before, beforeCopy) || !reflect.DeepEqual(after, afterCopy) {
		t.Errorf("mutating the returned drift slice changed a snapshot")
	}
}

func TestNewSnapshot(t *testing.T) {
	versions := []string{"2025-06-18", "2025-03-26"}
	id := Identity{ServerName: "files", ServerVersion: "1.0.0", ProtocolVersions: versions}

	read := mustToolHashes(t, `{"name":"read","description":"Read.","inputSchema":{"type":"object"},"annotations":{"readOnlyHint":true}}`)
	write := mustToolHashes(t, `{"name":"write","description":"Write."}`)

	snap, err := NewSnapshot(id, []ToolHashes{write, read})
	if err != nil {
		t.Fatalf("NewSnapshot: %v", err)
	}
	if len(snap.Tools) != 2 {
		t.Fatalf("expected 2 tools, got %d", len(snap.Tools))
	}
	if !reflect.DeepEqual(snap.Tools["read"], read) || !reflect.DeepEqual(snap.Tools["write"], write) {
		t.Errorf("tools should be keyed by name")
	}
	if !reflect.DeepEqual(snap.Identity, id) {
		t.Errorf("identity not preserved: %s", mustJSON(t, snap.Identity))
	}

	versions[0] = "mutated"
	if snap.Identity.ProtocolVersions[0] != "2025-06-18" {
		t.Errorf("NewSnapshot should copy protocol versions, got %v", snap.Identity.ProtocolVersions)
	}

	empty, err := NewSnapshot(id, nil)
	if err != nil {
		t.Fatalf("NewSnapshot(nil): %v", err)
	}
	if empty.Tools == nil || len(empty.Tools) != 0 {
		t.Errorf("expected non-nil empty tool map, got %#v", empty.Tools)
	}

	if _, err := NewSnapshot(id, []ToolHashes{read, read}); err == nil || !strings.Contains(err.Error(), "duplicate") {
		t.Errorf("duplicate tool names: got %v, want duplicate error", err)
	}
	if _, err := NewSnapshot(id, []ToolHashes{read, read, write}); err == nil {
		t.Errorf("duplicate tool names should fail regardless of position")
	}

	// Snapshot is a plain JSON record.
	encoded, err := json.Marshal(snap)
	if err != nil {
		t.Fatal(err)
	}
	var decoded Snapshot
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(decoded, snap) {
		t.Errorf("snapshot JSON round trip mismatch:\n got: %s\nwant: %s", mustJSON(t, decoded), mustJSON(t, snap))
	}
	for _, key := range []string{`"identity"`, `"tools"`, `"server_name"`, `"server_version"`, `"protocol_versions"`} {
		if !strings.Contains(string(encoded), key) {
			t.Errorf("snapshot JSON missing %s: %s", key, encoded)
		}
	}
}
