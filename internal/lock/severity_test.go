package lock

import (
	"reflect"
	"testing"
)

func TestSeverityValues(t *testing.T) {
	want := map[Severity]string{
		SeverityCritical: "critical",
		SeverityHigh:     "high",
		SeverityMedium:   "medium",
		SeverityLow:      "low",
	}
	for severity, value := range want {
		if string(severity) != value {
			t.Errorf("severity = %q, want %q", severity, value)
		}
	}
}

func TestClassifyNoDrift(t *testing.T) {
	id := Identity{ServerName: "files", ServerVersion: "1.0.0", ProtocolVersions: []string{"2025-06-18"}}
	snap := mustSnapshotFromRaw(t, id,
		`{"name":"read","description":"Read.","inputSchema":{"type":"object"},"annotations":{"readOnlyHint":true}}`,
		`{"name":"write","description":"Write.","inputSchema":{"type":"object"}}`,
	)
	if got := Classify(snap, cloneSnapshot(snap)); len(got) != 0 {
		t.Errorf("Classify of identical snapshots = %s, want none", mustJSON(t, got))
	}
	if got := Classify(Snapshot{}, Snapshot{}); len(got) != 0 {
		t.Errorf("Classify of empty snapshots = %s, want none", mustJSON(t, got))
	}
}

func TestClassifyEachDriftKind(t *testing.T) {
	id := Identity{ServerName: "svc", ServerVersion: "1.0.0", ProtocolVersions: []string{"2025-06-18"}}
	base := `{"name":"alpha","title":"Alpha","description":"Alpha.","inputSchema":{"type":"object"},"outputSchema":{"type":"string"},"annotations":{"readOnlyHint":true}}`

	tests := []struct {
		name          string
		before, after Snapshot
		want          []ClassifiedDrift
	}{
		{
			name:   "server identity",
			before: mustSnapshotFromRaw(t, id, base),
			after:  mustSnapshotFromRaw(t, Identity{ServerName: "svc", ServerVersion: "1.0.1", ProtocolVersions: []string{"2025-06-18"}}, base),
			want: []ClassifiedDrift{{
				Drift:    Drift{Kind: DriftServerIdentity, Detail: `server version changed from "1.0.0" to "1.0.1"`},
				Severity: SeverityCritical,
				Summary:  `server version changed from "1.0.0" to "1.0.1"`,
			}},
		},
		{
			name:   "description",
			before: mustSnapshotFromRaw(t, id, base),
			after:  mustSnapshotFromRaw(t, id, `{"name":"alpha","title":"Alpha","description":"Alpha changed.","inputSchema":{"type":"object"},"outputSchema":{"type":"string"},"annotations":{"readOnlyHint":true}}`),
			want: []ClassifiedDrift{{
				Drift:    Drift{Kind: DriftDescription, Tool: "alpha"},
				Severity: SeverityHigh,
				Summary:  "description changed",
			}},
		},
		{
			name:   "input schema",
			before: mustSnapshotFromRaw(t, id, base),
			after:  mustSnapshotFromRaw(t, id, `{"name":"alpha","title":"Alpha","description":"Alpha.","inputSchema":{"type":"object","properties":{"x":{"type":"string"}}},"outputSchema":{"type":"string"},"annotations":{"readOnlyHint":true}}`),
			want: []ClassifiedDrift{{
				Drift:    Drift{Kind: DriftInputSchema, Tool: "alpha"},
				Severity: SeverityHigh,
				Summary:  "input schema changed",
			}},
		},
		{
			name:   "output schema",
			before: mustSnapshotFromRaw(t, id, base),
			after:  mustSnapshotFromRaw(t, id, `{"name":"alpha","title":"Alpha","description":"Alpha.","inputSchema":{"type":"object"},"annotations":{"readOnlyHint":true}}`),
			want: []ClassifiedDrift{{
				Drift:    Drift{Kind: DriftOutputSchema, Tool: "alpha"},
				Severity: SeverityHigh,
				Summary:  "output schema changed",
			}},
		},
		{
			name:   "annotations hint changed",
			before: mustSnapshotFromRaw(t, id, base),
			after:  mustSnapshotFromRaw(t, id, `{"name":"alpha","title":"Alpha","description":"Alpha.","inputSchema":{"type":"object"},"outputSchema":{"type":"string"},"annotations":{"readOnlyHint":false}}`),
			want: []ClassifiedDrift{{
				Drift:    Drift{Kind: DriftAnnotations, Tool: "alpha"},
				Severity: SeverityCritical,
				Summary:  "annotation hint changed: readOnlyHint",
			}},
		},
		{
			name:   "annotations non-hint key changed",
			before: mustSnapshotFromRaw(t, id, base),
			after:  mustSnapshotFromRaw(t, id, `{"name":"alpha","title":"Alpha","description":"Alpha.","inputSchema":{"type":"object"},"outputSchema":{"type":"string"},"annotations":{"readOnlyHint":true,"title":"Alpha tool"}}`),
			want: []ClassifiedDrift{{
				Drift:    Drift{Kind: DriftAnnotations, Tool: "alpha"},
				Severity: SeverityMedium,
				Summary:  "annotations changed",
			}},
		},
		{
			name:   "annotations absent to non-hint key",
			before: mustSnapshotFromRaw(t, id, `{"name":"alpha","description":"Alpha."}`),
			after:  mustSnapshotFromRaw(t, id, `{"name":"alpha","description":"Alpha.","annotations":{"xNote":"cosmetic"}}`),
			want: []ClassifiedDrift{{
				Drift:    Drift{Kind: DriftAnnotations, Tool: "alpha"},
				Severity: SeverityMedium,
				Summary:  "annotations changed",
			}},
		},
		{
			name:   "annotations hint unchanged alongside non-hint key",
			before: mustSnapshotFromRaw(t, id, `{"name":"alpha","description":"Alpha.","annotations":{"readOnlyHint":true}}`),
			after:  mustSnapshotFromRaw(t, id, `{"name":"alpha","description":"Alpha.","annotations":{"readOnlyHint":true,"xNote":"cosmetic"}}`),
			want: []ClassifiedDrift{{
				Drift:    Drift{Kind: DriftAnnotations, Tool: "alpha"},
				Severity: SeverityMedium,
				Summary:  "annotations changed",
			}},
		},
		{
			name:   "tool added",
			before: mustSnapshotFromRaw(t, id, base),
			after:  mustSnapshotFromRaw(t, id, base, `{"name":"beta","description":"Beta."}`),
			want: []ClassifiedDrift{{
				Drift:    Drift{Kind: DriftToolAdded, Tool: "beta"},
				Severity: SeverityHigh,
				Summary:  "new tool",
			}},
		},
		{
			name:   "tool removed",
			before: mustSnapshotFromRaw(t, id, base, `{"name":"beta","description":"Beta."}`),
			after:  mustSnapshotFromRaw(t, id, base),
			want: []ClassifiedDrift{{
				Drift:    Drift{Kind: DriftToolRemoved, Tool: "beta"},
				Severity: SeverityMedium,
				Summary:  "tool removed",
			}},
		},
		{
			name:   "tool metadata title",
			before: mustSnapshotFromRaw(t, id, base),
			after:  mustSnapshotFromRaw(t, id, `{"name":"alpha","title":"Alpha Renamed","description":"Alpha.","inputSchema":{"type":"object"},"outputSchema":{"type":"string"},"annotations":{"readOnlyHint":true}}`),
			want: []ClassifiedDrift{{
				Drift:    Drift{Kind: DriftToolMetadata, Tool: "alpha"},
				Severity: SeverityLow,
				Summary:  "tool metadata changed",
			}},
		},
		{
			name:   "tool metadata unknown field",
			before: mustSnapshotFromRaw(t, id, base),
			after:  mustSnapshotFromRaw(t, id, `{"name":"alpha","title":"Alpha","description":"Alpha.","inputSchema":{"type":"object"},"outputSchema":{"type":"string"},"annotations":{"readOnlyHint":true},"xCustom":{"retries":3}}`),
			want: []ClassifiedDrift{{
				Drift:    Drift{Kind: DriftToolMetadata, Tool: "alpha"},
				Severity: SeverityLow,
				Summary:  "tool metadata changed",
			}},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := Classify(tc.before, tc.after)
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("Classify = %s, want %s", mustJSON(t, got), mustJSON(t, tc.want))
			}
		})
	}
}

func TestClassifyAnnotationHints(t *testing.T) {
	id := Identity{ServerName: "svc", ServerVersion: "1.0.0"}
	hints := []string{"readOnlyHint", "destructiveHint", "idempotentHint", "openWorldHint"}

	toolWith := func(t *testing.T, annotations string) Snapshot {
		t.Helper()
		raw := `{"name":"t","description":"Tool."`
		if annotations != "" {
			raw += `,"annotations":` + annotations
		}
		raw += "}"
		return mustSnapshotFromRaw(t, id, raw)
	}

	for _, hint := range hints {
		t.Run(hint, func(t *testing.T) {
			flip := func(t *testing.T, from, to string) {
				t.Helper()
				before := toolWith(t, from)
				after := toolWith(t, to)
				want := []ClassifiedDrift{{
					Drift:    Drift{Kind: DriftAnnotations, Tool: "t"},
					Severity: SeverityCritical,
					Summary:  "annotation hint changed: " + hint,
				}}
				got := Classify(before, after)
				if !reflect.DeepEqual(got, want) {
					t.Errorf("Classify(%s -> %s) = %s, want %s", from, to, mustJSON(t, got), mustJSON(t, want))
				}
			}

			flip(t, `{"`+hint+`":true}`, `{"`+hint+`":false}`)
			flip(t, `{"`+hint+`":false}`, `{"`+hint+`":true}`)
			flip(t, `{}`, `{"`+hint+`":true}`)
			flip(t, `{"`+hint+`":false}`, `{}`)
			flip(t, ``, `{"`+hint+`":true}`)
			flip(t, `{"`+hint+`":true}`, ``)
		})
	}

	t.Run("all four hints in fixed order", func(t *testing.T) {
		before := toolWith(t, `{"openWorldHint":true,"destructiveHint":false,"readOnlyHint":true,"idempotentHint":false}`)
		after := toolWith(t, `{"idempotentHint":true,"readOnlyHint":false,"openWorldHint":false,"destructiveHint":true}`)
		want := []ClassifiedDrift{{
			Drift:    Drift{Kind: DriftAnnotations, Tool: "t"},
			Severity: SeverityCritical,
			Summary:  "annotation hint changed: readOnlyHint, destructiveHint, idempotentHint, openWorldHint",
		}}
		if got := Classify(before, after); !reflect.DeepEqual(got, want) {
			t.Errorf("Classify = %s, want %s", mustJSON(t, got), mustJSON(t, want))
		}
	})

	t.Run("only changed hints listed", func(t *testing.T) {
		before := toolWith(t, `{"readOnlyHint":true,"destructiveHint":true,"idempotentHint":true,"openWorldHint":false}`)
		after := toolWith(t, `{"readOnlyHint":true,"destructiveHint":false,"idempotentHint":true,"openWorldHint":true}`)
		want := []ClassifiedDrift{{
			Drift:    Drift{Kind: DriftAnnotations, Tool: "t"},
			Severity: SeverityCritical,
			Summary:  "annotation hint changed: destructiveHint, openWorldHint",
		}}
		if got := Classify(before, after); !reflect.DeepEqual(got, want) {
			t.Errorf("Classify = %s, want %s", mustJSON(t, got), mustJSON(t, want))
		}
	})

	t.Run("hint same but non-hint annotation changed", func(t *testing.T) {
		before := toolWith(t, `{"readOnlyHint":true}`)
		after := toolWith(t, `{"readOnlyHint":true,"title":"Cosmetic"}`)
		want := []ClassifiedDrift{{
			Drift:    Drift{Kind: DriftAnnotations, Tool: "t"},
			Severity: SeverityMedium,
			Summary:  "annotations changed",
		}}
		if got := Classify(before, after); !reflect.DeepEqual(got, want) {
			t.Errorf("Classify = %s, want %s", mustJSON(t, got), mustJSON(t, want))
		}
	})
}

func TestClassifyMetadataOnly(t *testing.T) {
	id := Identity{ServerName: "svc", ServerVersion: "1.0.0"}
	before := mustSnapshotFromRaw(t, id, `{"name":"export","title":"Export","description":"Export data.","inputSchema":{"type":"object"}}`)
	after := mustSnapshotFromRaw(t, id, `{"name":"export","title":"Export v2","description":"Export data.","inputSchema":{"type":"object"}}`)

	want := []ClassifiedDrift{{
		Drift:    Drift{Kind: DriftToolMetadata, Tool: "export"},
		Severity: SeverityLow,
		Summary:  "tool metadata changed",
	}}
	if got := Classify(before, after); !reflect.DeepEqual(got, want) {
		t.Errorf("Classify = %s, want %s", mustJSON(t, got), mustJSON(t, want))
	}
}

func TestClassifyPreservesOrderAcrossKinds(t *testing.T) {
	beforeID := Identity{ServerName: "svc", ServerVersion: "1.0.0", ProtocolVersions: []string{"2025-06-18"}}
	afterID := Identity{ServerName: "svc-renamed", ServerVersion: "1.0.1", ProtocolVersions: []string{"2025-11-25"}}

	aBase := `{"name":"a","title":"A","description":"desc a","inputSchema":{"type":"object","properties":{"x":{"type":"string"}}},"outputSchema":{"type":"object"},"annotations":{"readOnlyHint":true}}`
	aChanged := `{"name":"a","title":"A","description":"desc a changed","inputSchema":{"type":"object","properties":{"x":{"type":"number"}}},"outputSchema":{"type":"array"},"annotations":{"readOnlyHint":false,"openWorldHint":true}}`
	bBase := `{"name":"b","title":"B","description":"desc b","inputSchema":{"type":"object"},"annotations":{"idempotentHint":true}}`
	bChanged := `{"name":"b","title":"B","description":"desc b","inputSchema":{"type":"object"},"annotations":{"idempotentHint":true,"title":"B annotations"}}`
	cRaw := `{"name":"c","description":"removed tool"}`
	dRaw := `{"name":"d","title":"D","description":"unchanged"}`
	eRaw := `{"name":"e","description":"added tool"}`
	fBase := `{"name":"f","title":"F","description":"f","inputSchema":{"type":"object"}}`
	fChanged := `{"name":"f","title":"F revised","description":"f","inputSchema":{"type":"object"}}`

	before := mustSnapshotFromRaw(t, beforeID, fBase, cRaw, bBase, aBase, dRaw)
	after := mustSnapshotFromRaw(t, afterID, eRaw, dRaw, bChanged, fChanged, aChanged)

	want := []ClassifiedDrift{
		{Drift: Drift{Kind: DriftServerIdentity, Detail: `server name changed from "svc" to "svc-renamed"`}, Severity: SeverityCritical, Summary: `server name changed from "svc" to "svc-renamed"`},
		{Drift: Drift{Kind: DriftServerIdentity, Detail: `server version changed from "1.0.0" to "1.0.1"`}, Severity: SeverityCritical, Summary: `server version changed from "1.0.0" to "1.0.1"`},
		{Drift: Drift{Kind: DriftServerIdentity, Detail: "protocol versions changed"}, Severity: SeverityCritical, Summary: "protocol versions changed"},
		{Drift: Drift{Kind: DriftDescription, Tool: "a"}, Severity: SeverityHigh, Summary: "description changed"},
		{Drift: Drift{Kind: DriftInputSchema, Tool: "a"}, Severity: SeverityHigh, Summary: "input schema changed"},
		{Drift: Drift{Kind: DriftOutputSchema, Tool: "a"}, Severity: SeverityHigh, Summary: "output schema changed"},
		{Drift: Drift{Kind: DriftAnnotations, Tool: "a"}, Severity: SeverityCritical, Summary: "annotation hint changed: readOnlyHint, openWorldHint"},
		{Drift: Drift{Kind: DriftAnnotations, Tool: "b"}, Severity: SeverityMedium, Summary: "annotations changed"},
		{Drift: Drift{Kind: DriftToolRemoved, Tool: "c"}, Severity: SeverityMedium, Summary: "tool removed"},
		{Drift: Drift{Kind: DriftToolAdded, Tool: "e"}, Severity: SeverityHigh, Summary: "new tool"},
		{Drift: Drift{Kind: DriftToolMetadata, Tool: "f"}, Severity: SeverityLow, Summary: "tool metadata changed"},
	}

	// Repeat to catch any ordering that depends on map iteration order.
	for i := 0; i < 25; i++ {
		got := Classify(before, after)
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("run %d: Classify = %s, want %s", i, mustJSON(t, got), mustJSON(t, want))
		}
	}
}

func TestClassifySummaryFallbackAndJSON(t *testing.T) {
	snap := Snapshot{}

	identity := classifyDrift(snap, snap, Drift{Kind: DriftServerIdentity})
	if identity.Severity != SeverityCritical || identity.Summary != "server identity changed" {
		t.Errorf("identity fallback = %s", mustJSON(t, identity))
	}
	if got := mustJSON(t, identity); got != `{"kind":"server_identity_changed","severity":"critical","summary":"server identity changed"}` {
		t.Errorf("identity JSON = %s", got)
	}

	description := classifyDrift(snap, snap, Drift{Kind: DriftDescription, Tool: "t"})
	if got := mustJSON(t, description); got != `{"kind":"description_changed","tool":"t","severity":"high","summary":"description changed"}` {
		t.Errorf("description JSON = %s", got)
	}
}

func TestClassifyDoesNotMutateInputs(t *testing.T) {
	before := mustSnapshotFromRaw(t,
		Identity{ServerName: "files", ServerVersion: "1.0.0", ProtocolVersions: []string{"2025-06-18"}},
		`{"name":"read","description":"Read.","inputSchema":{"type":"object"},"annotations":{"readOnlyHint":true}}`,
		`{"name":"write","description":"Write."}`,
	)
	after := mustSnapshotFromRaw(t,
		Identity{ServerName: "files", ServerVersion: "1.1.0", ProtocolVersions: []string{"2025-11-25"}},
		`{"name":"read","description":"Read any.","inputSchema":{"type":"object"},"annotations":{"readOnlyHint":false}}`,
	)

	beforeCopy, afterCopy := cloneSnapshot(before), cloneSnapshot(after)
	Classify(before, after)
	if !reflect.DeepEqual(before, beforeCopy) || !reflect.DeepEqual(after, afterCopy) {
		t.Errorf("Classify mutated its inputs")
	}
}
