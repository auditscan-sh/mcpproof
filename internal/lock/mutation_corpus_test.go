package lock

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

type mutationCorpus struct {
	Base struct {
		Identity Identity          `json:"identity"`
		Tools    []json.RawMessage `json:"tools"`
	} `json:"base"`
	Cases []struct {
		Name     string `json:"name"`
		Identity *struct {
			ServerName       *string  `json:"server_name,omitempty"`
			ServerVersion    *string  `json:"server_version,omitempty"`
			ProtocolVersions []string `json:"protocol_versions,omitempty"`
		} `json:"identity,omitempty"`
		ToolsPatch  []toolPatch       `json:"tools_patch,omitempty"`
		ToolsAppend []json.RawMessage `json:"tools_append,omitempty"`
		ToolsRemove []string          `json:"tools_remove,omitempty"`
		Expected    []struct {
			Kind     DriftKind `json:"kind"`
			Tool     string    `json:"tool,omitempty"`
			Severity Severity  `json:"severity"`
			Detail   string    `json:"detail,omitempty"`
			Summary  string    `json:"summary,omitempty"`
		} `json:"expected"`
	} `json:"cases"`
}

type toolPatch struct {
	Tool           string                     `json:"tool"`
	Set            map[string]json.RawMessage `json:"set,omitempty"`
	Path           []string                   `json:"path,omitempty"`
	SetKey         map[string]json.RawMessage `json:"set_key,omitempty"`
	DeleteKey      string                     `json:"delete_key,omitempty"`
	RequiredAppend string                     `json:"required_append,omitempty"`
}

func snapshotFromRaw(t *testing.T, id Identity, tools []json.RawMessage) Snapshot {
	t.Helper()
	hashes, err := HashTools(tools)
	if err != nil {
		t.Fatalf("HashTools: %v", err)
	}
	snap, err := NewSnapshot(id, hashes)
	if err != nil {
		t.Fatalf("NewSnapshot: %v", err)
	}
	return snap
}

func applyToolPatches(t *testing.T, raw []json.RawMessage, patches []toolPatch, appendRaw []json.RawMessage, remove []string) []json.RawMessage {
	t.Helper()
	tools := make([]map[string]any, 0, len(raw)+len(appendRaw))
	for _, r := range raw {
		var m map[string]any
		if err := json.Unmarshal(r, &m); err != nil {
			t.Fatalf("decode tool: %v", err)
		}
		tools = append(tools, m)
	}
	for _, p := range patches {
		found := false
		for _, m := range tools {
			if m["name"] != p.Tool {
				continue
			}
			found = true
			for k, v := range p.Set {
				var val any
				if err := json.Unmarshal(v, &val); err != nil {
					t.Fatalf("patch set %s: %v", k, err)
				}
				m[k] = val
			}
			if len(p.Path) > 0 {
				target := m
				for _, seg := range p.Path[:len(p.Path)-1] {
					next, ok := target[seg].(map[string]any)
					if !ok {
						t.Fatalf("patch path %v missing at %q", p.Path, seg)
					}
					target = next
				}
				last := p.Path[len(p.Path)-1]
				obj, ok := target[last].(map[string]any)
				if !ok {
					obj = map[string]any{}
					target[last] = obj
				}
				for k, v := range p.SetKey {
					var val any
					if err := json.Unmarshal(v, &val); err != nil {
						t.Fatalf("patch set_key %s: %v", k, err)
					}
					obj[k] = val
				}
				if p.DeleteKey != "" {
					delete(obj, p.DeleteKey)
				}
			}
			if p.RequiredAppend != "" {
				schema, ok := m["inputSchema"].(map[string]any)
				if !ok {
					t.Fatalf("patch %s has no inputSchema object", p.Tool)
				}
				req, _ := schema["required"].([]any)
				schema["required"] = append(req, p.RequiredAppend)
			}
		}
		if !found {
			t.Fatalf("patch target tool %q not found", p.Tool)
		}
	}
	if len(remove) > 0 {
		drop := make(map[string]bool, len(remove))
		for _, name := range remove {
			drop[name] = true
		}
		kept := tools[:0]
		for _, m := range tools {
			if name, _ := m["name"].(string); drop[name] {
				continue
			}
			kept = append(kept, m)
		}
		tools = kept
	}
	for _, r := range appendRaw {
		var m map[string]any
		if err := json.Unmarshal(r, &m); err != nil {
			t.Fatalf("decode appended tool: %v", err)
		}
		tools = append(tools, m)
	}
	out := make([]json.RawMessage, 0, len(tools))
	for _, m := range tools {
		b, err := json.Marshal(m)
		if err != nil {
			t.Fatalf("encode tool: %v", err)
		}
		out = append(out, b)
	}
	return out
}

func TestMutationCorpus(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "mutation_corpus.json"))
	if err != nil {
		t.Fatalf("read corpus: %v", err)
	}
	var corpus mutationCorpus
	if err := json.Unmarshal(raw, &corpus); err != nil {
		t.Fatalf("parse corpus: %v", err)
	}
	base := snapshotFromRaw(t, corpus.Base.Identity, corpus.Base.Tools)
	if len(corpus.Cases) < 15 {
		t.Fatalf("corpus unexpectedly small: %d cases", len(corpus.Cases))
	}
	for _, tc := range corpus.Cases {
		t.Run(tc.Name, func(t *testing.T) {
			id := corpus.Base.Identity
			if tc.Identity != nil {
				if tc.Identity.ServerName != nil {
					id.ServerName = *tc.Identity.ServerName
				}
				if tc.Identity.ServerVersion != nil {
					id.ServerVersion = *tc.Identity.ServerVersion
				}
				if tc.Identity.ProtocolVersions != nil {
					id.ProtocolVersions = tc.Identity.ProtocolVersions
				}
			}
			tools := corpus.Base.Tools
			if len(tc.ToolsPatch) > 0 || len(tc.ToolsAppend) > 0 || len(tc.ToolsRemove) > 0 {
				tools = applyToolPatches(t, tools, tc.ToolsPatch, tc.ToolsAppend, tc.ToolsRemove)
			}
			after := snapshotFromRaw(t, id, tools)
			got := Classify(base, after)
			if len(got) != len(tc.Expected) {
				t.Fatalf("got %d findings, want %d: %+v", len(got), len(tc.Expected), got)
			}
			for i, want := range tc.Expected {
				g := got[i]
				if g.Kind != want.Kind || g.Tool != want.Tool || g.Severity != want.Severity || g.Detail != want.Detail || g.Summary != want.Summary {
					t.Errorf("finding %d: got %+v, want kind=%s tool=%q severity=%s detail=%q summary=%q", i, g, want.Kind, want.Tool, want.Severity, want.Detail, want.Summary)
				}
			}
			if !reflect.DeepEqual(got, Classify(base, after)) {
				t.Error("Classify must be deterministic")
			}
		})
	}
}
