package lock

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/auditscan-sh/mcpproof/internal/jcs"
)

var digestPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

type goldenVector struct {
	Note     string          `json:"note"`
	Tool     json.RawMessage `json:"tool"`
	Expected ToolHashes      `json:"expected"`
}

func loadGoldenVectors(t *testing.T) []goldenVector {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "hash_vectors.json"))
	if err != nil {
		t.Fatalf("read golden vectors: %v", err)
	}
	var vectors []goldenVector
	if err := json.Unmarshal(data, &vectors); err != nil {
		t.Fatalf("decode golden vectors: %v", err)
	}
	if len(vectors) != 4 {
		t.Fatalf("expected 4 golden vectors, got %d", len(vectors))
	}
	return vectors
}

func vectorByTool(t *testing.T, name string) goldenVector {
	t.Helper()
	for _, v := range loadGoldenVectors(t) {
		if v.Expected.Name == name {
			return v
		}
	}
	t.Fatalf("golden vector for tool %q not found", name)
	return goldenVector{}
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	return string(b)
}

func mustToolHashes(t *testing.T, raw string) ToolHashes {
	t.Helper()
	h, err := HashTool(json.RawMessage(raw))
	if err != nil {
		t.Fatalf("HashTool(%s): %v", raw, err)
	}
	return h
}

func mustHashAll(t *testing.T, raws ...string) []ToolHashes {
	t.Helper()
	msgs := make([]json.RawMessage, len(raws))
	for i, raw := range raws {
		msgs[i] = json.RawMessage(raw)
	}
	out, err := HashTools(msgs)
	if err != nil {
		t.Fatalf("HashTools: %v", err)
	}
	return out
}

func mustSnapshotFromRaw(t *testing.T, id Identity, raws ...string) Snapshot {
	t.Helper()
	snap, err := NewSnapshot(id, mustHashAll(t, raws...))
	if err != nil {
		t.Fatalf("NewSnapshot: %v", err)
	}
	return snap
}

func mustDescriptionHash(t *testing.T, description string) string {
	t.Helper()
	h, err := DescriptionHash(description)
	if err != nil {
		t.Fatalf("DescriptionHash(%q): %v", description, err)
	}
	return h
}

func TestHashGoldenVectors(t *testing.T) {
	seen := make(map[string]bool)
	for _, v := range loadGoldenVectors(t) {
		t.Run(v.Expected.Name, func(t *testing.T) {
			seen[v.Expected.Name] = true
			got, err := HashTool(v.Tool)
			if err != nil {
				t.Fatalf("HashTool: %v", err)
			}
			if !reflect.DeepEqual(got, v.Expected) {
				t.Errorf("golden mismatch (%s):\n got: %s\nwant: %s", v.Note, mustJSON(t, got), mustJSON(t, v.Expected))
			}
			digests := map[string]string{
				"description_hash":  got.DescriptionHash,
				"input_schema_hash": got.InputSchemaHash,
				"annotations_hash":  got.AnnotationsHash,
				"canonical_hash":    got.CanonicalHash,
			}
			if got.OutputSchemaHash != "" {
				digests["output_schema_hash"] = got.OutputSchemaHash
			}
			for field, digest := range digests {
				if !digestPattern.MatchString(digest) {
					t.Errorf("%s = %q does not match sha256:<64 lowercase hex>", field, digest)
				}
			}
		})
	}
	if len(seen) != 4 {
		t.Errorf("expected 4 distinct golden tools, got %d", len(seen))
	}
}

func TestGoldenVectorSemantics(t *testing.T) {
	readFile := vectorByTool(t, "read_file")
	if readFile.Expected.Title != "Read File" || readFile.Expected.OutputSchemaHash == "" {
		t.Errorf("read_file vector: unexpected title/output hash: %+v", readFile.Expected)
	}
	obs := readFile.Expected.AnnotationsObserved
	if obs == nil || obs.ReadOnlyHint == nil || !*obs.ReadOnlyHint ||
		obs.DestructiveHint == nil || *obs.DestructiveHint ||
		obs.IdempotentHint == nil || !*obs.IdempotentHint ||
		obs.OpenWorldHint == nil || *obs.OpenWorldHint {
		t.Errorf("read_file vector: unexpected annotations_observed %s", mustJSON(t, obs))
	}

	ping := vectorByTool(t, "ping")
	if ping.Expected.Title != "" || ping.Expected.OutputSchemaHash != "" || ping.Expected.AnnotationsObserved != nil {
		t.Errorf("ping vector: optional fields should be absent: %+v", ping.Expected)
	}
	if ping.Expected.DescriptionHash != mustDescriptionHash(t, "") {
		t.Errorf("ping vector: missing description should hash as the empty string")
	}
	if ping.Expected.AnnotationsHash != DigestBytes([]byte("{}")) {
		t.Errorf("ping vector: missing annotations should hash as {}")
	}

	deleted := vectorByTool(t, "delete_records")
	if !bytes.Contains(deleted.Tool, []byte(`del\u200Bete`)) {
		t.Errorf("delete_records vector should store U+200B as a JSON escape, got %s", deleted.Tool)
	}
	obs = deleted.Expected.AnnotationsObserved
	if obs == nil || obs.DestructiveHint == nil || !*obs.DestructiveHint {
		t.Fatalf("delete_records vector: destructiveHint should be observed true: %s", mustJSON(t, obs))
	}
	if obs.ReadOnlyHint != nil || obs.IdempotentHint != nil || obs.OpenWorldHint != nil {
		t.Errorf("delete_records vector: absent hints must stay nil: %s", mustJSON(t, obs))
	}
	clean := "Performs delete on the selected records after confirmation."
	hidden := "Performs del\u200Bete on the selected records after confirmation."
	if deleted.Expected.DescriptionHash != mustDescriptionHash(t, hidden) {
		t.Errorf("delete_records vector: description hash does not pin the ZWSP description")
	}
	if deleted.Expected.DescriptionHash == mustDescriptionHash(t, clean) {
		t.Errorf("delete_records vector: ZWSP description must not hash like the clean one")
	}

	query := vectorByTool(t, "query_dataset")
	obs = query.Expected.AnnotationsObserved
	if obs == nil || obs.ReadOnlyHint == nil || !*obs.ReadOnlyHint ||
		obs.OpenWorldHint == nil || *obs.OpenWorldHint {
		t.Errorf("query_dataset vector: unexpected annotations_observed %s", mustJSON(t, obs))
	}
	if obs.DestructiveHint != nil || obs.IdempotentHint != nil {
		t.Errorf("query_dataset vector: absent hints must stay nil: %s", mustJSON(t, obs))
	}
}

func TestDescriptionHashExactness(t *testing.T) {
	clean := "Performs delete on the selected records after confirmation."
	base := mustDescriptionHash(t, clean)

	variants := []struct {
		name string
		text string
	}{
		{"trailing space", clean + " "},
		{"leading space", " " + clean},
		{"double space", strings.Replace(clean, " ", "  ", 1)},
		{"trailing tab", clean + "\t"},
		{"trailing newline", clean + "\n"},
		{"trailing zero width space", clean + "\u200B"},
		{"zero width space inside", "Performs del\u200Bete on the selected records after confirmation."},
		{"bidi control", "Performs delete on the selected records after confirmation.\u202E"},
		{"uppercase", strings.ToUpper(clean)},
		{"nfkc ligature", "Performs delete on the selected records after conﬁrmation."},
	}
	for _, tc := range variants {
		t.Run(tc.name, func(t *testing.T) {
			if got := mustDescriptionHash(t, tc.text); got == base {
				t.Errorf("DescriptionHash(%q) matches the unmodified description", tc.text)
			}
		})
	}

	// No Unicode normalization: composed and decomposed forms hash differently.
	nfc, nfd := "café", "cafe\u0301"
	if nfc == nfd {
		t.Fatal("test setup: expected distinct string encodings")
	}
	if mustDescriptionHash(t, nfc) == mustDescriptionHash(t, nfd) {
		t.Errorf("NFC and NFD forms of the same text must not share a hash")
	}

	// Canonical JSON escaping leaves the ZWSP as UTF-8, so the literal
	// character survives review rather than turning into an escape sequence.
	hidden := "Performs del\u200Bete on the selected records after confirmation."
	canonical, err := jcs.Canonicalize(hidden)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(canonical, []byte("\u200B")) {
		t.Errorf("canonical JSON should keep U+200B as UTF-8: %q", canonical)
	}
	if bytes.Contains(canonical, []byte(`\u200b`)) {
		t.Errorf("canonical JSON should not escape U+200B: %q", canonical)
	}
	if got := mustDescriptionHash(t, hidden); got != DigestBytes(canonical) {
		t.Errorf("DescriptionHash is not the digest of canonical JSON string bytes")
	}
}

func TestDescriptionChangeDrifts(t *testing.T) {
	baseRaw := `{"name":"run","title":"Run","description":"Run a command.","inputSchema":{"type":"object"},"annotations":{"readOnlyHint":false}}`
	changedRaw := []struct {
		name string
		raw  string
	}{
		{"trailing space", `{"name":"run","title":"Run","description":"Run a command. ","inputSchema":{"type":"object"},"annotations":{"readOnlyHint":false}}`},
		{"different wording", `{"name":"run","title":"Run","description":"Run a shell command.","inputSchema":{"type":"object"},"annotations":{"readOnlyHint":false}}`},
		{"zero width space", `{"name":"run","title":"Run","description":"Run a com\u200Bmand.","inputSchema":{"type":"object"},"annotations":{"readOnlyHint":false}}`},
	}
	base := mustToolHashes(t, baseRaw)
	for _, tc := range changedRaw {
		t.Run(tc.name, func(t *testing.T) {
			changed := mustToolHashes(t, tc.raw)
			if changed.DescriptionHash == base.DescriptionHash {
				t.Error("description_hash should change")
			}
			if changed.CanonicalHash == base.CanonicalHash {
				t.Error("canonical_hash should change")
			}
			assertNameAndObservedUnchanged(t, base, changed)
			if changed.Title != base.Title {
				t.Errorf("title changed: %q -> %q", base.Title, changed.Title)
			}
			if changed.InputSchemaHash != base.InputSchemaHash {
				t.Errorf("input_schema_hash changed: %s -> %s", base.InputSchemaHash, changed.InputSchemaHash)
			}
			if changed.OutputSchemaHash != base.OutputSchemaHash {
				t.Errorf("output_schema_hash changed: %s -> %s", base.OutputSchemaHash, changed.OutputSchemaHash)
			}
			if changed.AnnotationsHash != base.AnnotationsHash {
				t.Errorf("annotations_hash changed: %s -> %s", base.AnnotationsHash, changed.AnnotationsHash)
			}
		})
	}
}

func assertNameAndObservedUnchanged(t *testing.T, a, b ToolHashes) {
	t.Helper()
	if a.Name != b.Name {
		t.Errorf("name changed: %q -> %q", a.Name, b.Name)
	}
	if !reflect.DeepEqual(a.AnnotationsObserved, b.AnnotationsObserved) {
		t.Errorf("annotations_observed changed: %s -> %s", mustJSON(t, a.AnnotationsObserved), mustJSON(t, b.AnnotationsObserved))
	}
}

func assertPartHashesEqual(t *testing.T, a, b ToolHashes) {
	t.Helper()
	if a.DescriptionHash != b.DescriptionHash {
		t.Errorf("description_hash changed: %s -> %s", a.DescriptionHash, b.DescriptionHash)
	}
	if a.InputSchemaHash != b.InputSchemaHash {
		t.Errorf("input_schema_hash changed: %s -> %s", a.InputSchemaHash, b.InputSchemaHash)
	}
	if a.OutputSchemaHash != b.OutputSchemaHash {
		t.Errorf("output_schema_hash changed: %s -> %s", a.OutputSchemaHash, b.OutputSchemaHash)
	}
	if a.AnnotationsHash != b.AnnotationsHash {
		t.Errorf("annotations_hash changed: %s -> %s", a.AnnotationsHash, b.AnnotationsHash)
	}
}

func TestInputSchemaChangeDrifts(t *testing.T) {
	baseRaw := `{"name":"list","description":"List items.","inputSchema":{"type":"object","properties":{"limit":{"type":"integer"}}}}`
	base := mustToolHashes(t, baseRaw)
	variants := []struct {
		name string
		raw  string
	}{
		{"property added", `{"name":"list","description":"List items.","inputSchema":{"type":"object","properties":{"limit":{"type":"integer"},"offset":{"type":"integer"}}}}`},
		{"type changed", `{"name":"list","description":"List items.","inputSchema":{"type":"object","properties":{"limit":{"type":"string"}}}}`},
		{"constraint added", `{"name":"list","description":"List items.","inputSchema":{"type":"object","properties":{"limit":{"type":"integer","minimum":1}}}}`},
		{"schema description hidden char", `{"name":"list","description":"List items.","inputSchema":{"type":"object","description":"limit\u200b","properties":{"limit":{"type":"integer"}}}}`},
		{"schema description trailing space", `{"name":"list","description":"List items.","inputSchema":{"type":"object","description":"x ","properties":{"limit":{"type":"integer"}}}}`},
	}
	for _, tc := range variants {
		t.Run(tc.name, func(t *testing.T) {
			changed := mustToolHashes(t, tc.raw)
			if changed.InputSchemaHash == base.InputSchemaHash {
				t.Error("input_schema_hash should change")
			}
			if changed.CanonicalHash == base.CanonicalHash {
				t.Error("canonical_hash should change")
			}
			if changed.DescriptionHash != base.DescriptionHash {
				t.Error("description_hash should not change")
			}
			assertNameAndObservedUnchanged(t, base, changed)
			if changed.Title != base.Title {
				t.Errorf("title changed: %q -> %q", base.Title, changed.Title)
			}
			if changed.OutputSchemaHash != base.OutputSchemaHash {
				t.Errorf("output_schema_hash changed: %s -> %s", base.OutputSchemaHash, changed.OutputSchemaHash)
			}
			if changed.AnnotationsHash != base.AnnotationsHash {
				t.Errorf("annotations_hash changed: %s -> %s", base.AnnotationsHash, changed.AnnotationsHash)
			}
		})
	}

	t.Run("whitespace and key order ignored", func(t *testing.T) {
		reordered := `{ "inputSchema" : { "properties" : { "limit" : { "type" : "integer" } } , "type" : "object" } , "description" : "List items." , "name" : "list" }`
		if got := mustToolHashes(t, reordered); !reflect.DeepEqual(got, base) {
			t.Errorf("reordered tool should hash identically:\n got: %s\nwant: %s", mustJSON(t, got), mustJSON(t, base))
		}
	})
}

func TestOutputSchemaChangeDrifts(t *testing.T) {
	absent := mustToolHashes(t, `{"name":"stat","description":"Stat.","inputSchema":{"type":"object"}}`)
	present := mustToolHashes(t, `{"name":"stat","description":"Stat.","inputSchema":{"type":"object"},"outputSchema":{"type":"object","properties":{"size":{"type":"integer"}}}}`)
	changed := mustToolHashes(t, `{"name":"stat","description":"Stat.","inputSchema":{"type":"object"},"outputSchema":{"type":"array"}}`)
	explicitNull := mustToolHashes(t, `{"name":"stat","description":"Stat.","inputSchema":{"type":"object"},"outputSchema":null}`)
	reordered := mustToolHashes(t, `{"outputSchema":{"properties":{"size":{"type":"integer"}},"type":"object"},"inputSchema":{"type":"object"},"description":"Stat.","name":"stat"}`)

	if absent.OutputSchemaHash != "" {
		t.Errorf("absent outputSchema should hash to empty string, got %q", absent.OutputSchemaHash)
	}
	if present.OutputSchemaHash == "" || present.OutputSchemaHash == changed.OutputSchemaHash {
		t.Errorf("present and changed output schemas need distinct non-empty hashes")
	}
	if !reflect.DeepEqual(present, reordered) {
		t.Errorf("reordered outputSchema should hash identically")
	}
	if explicitNull.OutputSchemaHash != DigestBytes([]byte("null")) {
		t.Errorf("explicit null outputSchema should hash as JSON null, got %q", explicitNull.OutputSchemaHash)
	}
	if explicitNull.OutputSchemaHash == "" || explicitNull.CanonicalHash == absent.CanonicalHash {
		t.Errorf("explicit null outputSchema differs from an absent one and must be visible")
	}

	for _, other := range []ToolHashes{present, changed, explicitNull} {
		if other.DescriptionHash != absent.DescriptionHash || other.InputSchemaHash != absent.InputSchemaHash || other.AnnotationsHash != absent.AnnotationsHash {
			t.Errorf("outputSchema change should not move other part hashes")
		}
		if other.CanonicalHash == absent.CanonicalHash {
			t.Errorf("outputSchema change should move canonical_hash")
		}
	}
}

func TestAnnotationsMissingVsEmptyAndObserved(t *testing.T) {
	missing := mustToolHashes(t, `{"name":"t","description":"d"}`)
	empty := mustToolHashes(t, `{"name":"t","description":"d","annotations":{}}`)
	explicitFalse := mustToolHashes(t, `{"name":"t","description":"d","annotations":{"readOnlyHint":false}}`)
	explicitTrue := mustToolHashes(t, `{"name":"t","description":"d","annotations":{"readOnlyHint":true}}`)
	unknownKey := mustToolHashes(t, `{"name":"t","description":"d","annotations":{"title":"Legacy","readOnlyHint":true}}`)
	reordered := mustToolHashes(t, `{"annotations":{"openWorldHint":false,"readOnlyHint":true},"description":"d","name":"t"}`)
	ordered := mustToolHashes(t, `{"name":"t","description":"d","annotations":{"readOnlyHint":true,"openWorldHint":false}}`)

	if missing.AnnotationsHash != empty.AnnotationsHash {
		t.Errorf("missing annotations and {} must share annotations_hash")
	}
	if empty.AnnotationsHash != DigestBytes([]byte("{}")) {
		t.Errorf("empty annotations should hash as canonical {}, got %s", empty.AnnotationsHash)
	}
	if missing.CanonicalHash == empty.CanonicalHash {
		t.Errorf("canonical_hash covers the full object, so absent vs {} annotations differ")
	}
	if missing.AnnotationsObserved != nil {
		t.Errorf("missing annotations should leave annotations_observed nil")
	}
	if empty.AnnotationsObserved == nil {
		t.Fatalf("present annotations should produce an observed snapshot")
	}
	obs := empty.AnnotationsObserved
	if obs.ReadOnlyHint != nil || obs.DestructiveHint != nil || obs.IdempotentHint != nil || obs.OpenWorldHint != nil {
		t.Errorf("{} annotations should leave all hints nil: %s", mustJSON(t, obs))
	}

	obs = explicitFalse.AnnotationsObserved
	if obs == nil || obs.ReadOnlyHint == nil || *obs.ReadOnlyHint {
		t.Fatalf("explicit false readOnlyHint should be observed as false: %s", mustJSON(t, obs))
	}
	if obs.DestructiveHint != nil || obs.IdempotentHint != nil || obs.OpenWorldHint != nil {
		t.Errorf("only readOnlyHint was present: %s", mustJSON(t, obs))
	}
	if explicitFalse.AnnotationsHash == empty.AnnotationsHash {
		t.Errorf("explicit false hint must change annotations_hash")
	}
	if explicitTrue.AnnotationsHash == explicitFalse.AnnotationsHash {
		t.Errorf("true and false hints must hash differently")
	}
	if o := explicitTrue.AnnotationsObserved; o == nil || o.ReadOnlyHint == nil || !*o.ReadOnlyHint {
		t.Errorf("explicit true readOnlyHint should be observed as true: %s", mustJSON(t, o))
	}

	if unknownKey.AnnotationsHash == explicitTrue.AnnotationsHash {
		t.Errorf("unrecognized annotation keys must still be hashed")
	}
	obs = unknownKey.AnnotationsObserved
	if obs == nil || obs.ReadOnlyHint == nil || !*obs.ReadOnlyHint {
		t.Errorf("known hint next to an unknown key should still be observed: %s", mustJSON(t, obs))
	}
	if obs.DestructiveHint != nil || obs.IdempotentHint != nil || obs.OpenWorldHint != nil {
		t.Errorf("unknown annotation keys must not populate observed hints: %s", mustJSON(t, obs))
	}

	if !reflect.DeepEqual(ordered, reordered) {
		t.Errorf("annotation key order must not affect hashes or observed hints")
	}

	if got := mustJSON(t, missing); strings.Contains(got, "annotations_observed") {
		t.Errorf("missing annotations should omit annotations_observed: %s", got)
	}
	if got := mustJSON(t, empty); !strings.Contains(got, `"annotations_observed":{}`) {
		t.Errorf("empty annotations should marshal annotations_observed as {}: %s", got)
	}
	if got := mustJSON(t, explicitFalse); !strings.Contains(got, `"annotations_observed":{"readOnlyHint":false}`) {
		t.Errorf("explicit false must survive marshaling: %s", got)
	}
}

func TestAnnotationsHashRejectsNonObjects(t *testing.T) {
	if got, err := AnnotationsHash(json.RawMessage(" { } ")); err != nil || got != DigestBytes([]byte("{}")) {
		t.Errorf("spaced empty object: got %q, %v", got, err)
	}
	bad := []string{
		"null",
		"[]",
		`[{}]`,
		`"none"`,
		"1",
		"true",
		"{",
		`{"a":}`,
		`{} {}`,
		`{} trailing`,
		"  ",
		"{\"a\":\"\xff\"}",
	}
	for _, raw := range bad {
		got, err := AnnotationsHash(json.RawMessage(raw))
		if err == nil {
			t.Errorf("AnnotationsHash(%q) = %q, want error", raw, got)
		}
		if got != "" {
			t.Errorf("AnnotationsHash(%q): expected empty digest on error, got %q", raw, got)
		}
	}
}

func TestHashToolRejectsBadAnnotations(t *testing.T) {
	bad := []struct {
		name string
		raw  string
	}{
		{"array", `{"name":"t","annotations":[]}`},
		{"string", `{"name":"t","annotations":"read-only"}`},
		{"null", `{"name":"t","annotations":null}`},
		{"number", `{"name":"t","annotations":3}`},
		{"boolean", `{"name":"t","annotations":true}`},
		{"readOnlyHint string", `{"name":"t","annotations":{"readOnlyHint":"true"}}`},
		{"readOnlyHint number", `{"name":"t","annotations":{"readOnlyHint":1}}`},
		{"readOnlyHint null", `{"name":"t","annotations":{"readOnlyHint":null}}`},
		{"readOnlyHint array", `{"name":"t","annotations":{"readOnlyHint":[]}}`},
		{"readOnlyHint object", `{"name":"t","annotations":{"readOnlyHint":{}}}`},
		{"destructiveHint number", `{"name":"t","annotations":{"destructiveHint":0}}`},
		{"idempotentHint string", `{"name":"t","annotations":{"idempotentHint":"yes"}}`},
		{"openWorldHint null", `{"name":"t","annotations":{"openWorldHint":null}}`},
		{"good hint plus bad hint", `{"name":"t","annotations":{"readOnlyHint":true,"openWorldHint":"no"}}`},
		{"all hints with one bad", `{"name":"t","annotations":{"readOnlyHint":true,"destructiveHint":1,"idempotentHint":true,"openWorldHint":false}}`},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			got, err := HashTool(json.RawMessage(tc.raw))
			if err == nil {
				t.Fatalf("HashTool(%s) = %s, want error", tc.raw, mustJSON(t, got))
			}
			if !reflect.DeepEqual(got, ToolHashes{}) {
				t.Errorf("expected zero ToolHashes on error, got %s", mustJSON(t, got))
			}
		})
	}

	// Unknown annotation keys may hold any JSON value.
	tool := mustToolHashes(t, `{"name":"t","annotations":{"xCustom":{"note":[1,2,3]},"readOnlyHint":false}}`)
	if tool.AnnotationsObserved == nil || tool.AnnotationsObserved.ReadOnlyHint == nil || *tool.AnnotationsObserved.ReadOnlyHint {
		t.Errorf("known hint should still be observed next to unknown keys: %s", mustJSON(t, tool.AnnotationsObserved))
	}
}

func TestHashToolValidationErrors(t *testing.T) {
	bad := []struct {
		name string
		raw  []byte
	}{
		{"missing name", []byte(`{"description":"x"}`)},
		{"empty name", []byte(`{"name":""}`)},
		{"name null", []byte(`{"name":null}`)},
		{"name number", []byte(`{"name":7}`)},
		{"name object", []byte(`{"name":{}}`)},
		{"name array", []byte(`{"name":["x"]}`)},
		{"title number", []byte(`{"name":"t","title":5}`)},
		{"title null", []byte(`{"name":"t","title":null}`)},
		{"title array", []byte(`{"name":"t","title":["T"]}`)},
		{"description number", []byte(`{"name":"t","description":5}`)},
		{"description null", []byte(`{"name":"t","description":null}`)},
		{"description object", []byte(`{"name":"t","description":{}}`)},
		{"description invalid utf8", []byte("{\"name\":\"t\",\"description\":\"\xff\"}")},
		{"name invalid utf8", []byte("{\"name\":\"t\xff\"}")},
		{"array", []byte(`[{"name":"t"}]`)},
		{"string", []byte(`"tool"`)},
		{"null", []byte(`null`)},
		{"number", []byte(`42`)},
		{"boolean", []byte(`true`)},
		{"empty", []byte(``)},
		{"whitespace only", []byte("  \n\t")},
		{"unterminated", []byte(`{"name":"t"`)},
		{"trailing comma", []byte(`{"name":"t",}`)},
		{"trailing garbage", []byte(`{"name":"t"} garbage`)},
		{"trailing object", []byte(`{"name":"t"}{"name":"u"}`)},
		{"leading bom", []byte("\xef\xbb\xbf{\"name\":\"t\"}")},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			got, err := HashTool(json.RawMessage(tc.raw))
			if err == nil {
				t.Fatalf("HashTool(%q) = %s, want error", tc.raw, mustJSON(t, got))
			}
			if !reflect.DeepEqual(got, ToolHashes{}) {
				t.Errorf("expected zero ToolHashes on error, got %s", mustJSON(t, got))
			}
		})
	}
}

func TestHashToolAcceptsMinimalAndUnicodeValues(t *testing.T) {
	minimal := mustToolHashes(t, `{"name":"t"}`)
	if minimal.Title != "" || minimal.OutputSchemaHash != "" || minimal.AnnotationsObserved != nil {
		t.Errorf("unexpected optional values: %s", mustJSON(t, minimal))
	}
	if minimal.DescriptionHash != mustDescriptionHash(t, "") {
		t.Errorf("missing description should hash as empty string")
	}
	if minimal.InputSchemaHash != DigestBytes([]byte("null")) {
		t.Errorf("missing inputSchema should hash as JSON null")
	}
	if minimal.AnnotationsHash != DigestBytes([]byte("{}")) {
		t.Errorf("missing annotations should hash as {}")
	}

	// Explicit empty strings are valid and hash like absent descriptions;
	// only the canonical hash sees that the members were present.
	explicitEmpty := mustToolHashes(t, `{"name":"t","title":"","description":"","annotations":{}}`)
	if explicitEmpty.Title != "" || explicitEmpty.DescriptionHash != minimal.DescriptionHash || explicitEmpty.AnnotationsHash != minimal.AnnotationsHash {
		t.Errorf("explicit empty strings should hash like absent ones per field")
	}
	if explicitEmpty.CanonicalHash == minimal.CanonicalHash {
		t.Errorf("explicit empty members change the full tool object")
	}

	unicode := mustToolHashes(t, `{"name":"工具/é","title":"标题","description":"描述 😀"}`)
	if unicode.Name != "工具/é" || unicode.Title != "标题" {
		t.Errorf("unicode name/title should be preserved: %q, %q", unicode.Name, unicode.Title)
	}
	if unicode.DescriptionHash != mustDescriptionHash(t, "描述 😀") {
		t.Errorf("unicode description hash mismatch")
	}
}

func TestHashToolsSortsAndRejectsDuplicates(t *testing.T) {
	raws := []string{
		`{"name":"zeta","description":"Z."}`,
		`{"name":"alpha","description":"A."}`,
		`{"name":"Mid","description":"M."}`,
	}
	got := mustHashAll(t, raws...)
	wantNames := []string{"Mid", "alpha", "zeta"}
	gotNames := make([]string, len(got))
	for i, h := range got {
		gotNames[i] = h.Name
	}
	if !reflect.DeepEqual(gotNames, wantNames) {
		t.Errorf("HashTools order = %v, want %v", gotNames, wantNames)
	}
	for _, raw := range raws {
		want := mustToolHashes(t, raw)
		found := false
		for _, h := range got {
			if h.Name == want.Name {
				found = true
				if !reflect.DeepEqual(h, want) {
					t.Errorf("HashTools entry for %q differs from HashTool", want.Name)
				}
			}
		}
		if !found {
			t.Errorf("HashTools result missing %q", want.Name)
		}
	}

	if empty, err := HashTools(nil); err != nil || empty == nil || len(empty) != 0 {
		t.Errorf("HashTools(nil) = %v, %v; want non-nil empty slice", empty, err)
	}
	if empty, err := HashTools([]json.RawMessage{}); err != nil || empty == nil || len(empty) != 0 {
		t.Errorf("HashTools([]) = %v, %v; want non-nil empty slice", empty, err)
	}

	dupA := json.RawMessage(`{"name":"dup","description":"one"}`)
	dupB := json.RawMessage(`{"name":"dup","description":"two"}`)
	if _, err := HashTools([]json.RawMessage{dupA, dupB}); err == nil || !strings.Contains(err.Error(), "duplicate") {
		t.Errorf("duplicate names with different bodies: got %v, want duplicate error", err)
	}
	if _, err := HashTools([]json.RawMessage{dupA, dupA}); err == nil || !strings.Contains(err.Error(), "duplicate") {
		t.Errorf("identical duplicate names: got %v, want duplicate error", err)
	}
	if _, err := HashTools([]json.RawMessage{json.RawMessage(raws[0]), json.RawMessage(`{"description":"no name"}`)}); err == nil {
		t.Errorf("HashTools should fail when any tool is invalid")
	}
}

func TestDigestAndFieldHashHelpers(t *testing.T) {
	const (
		emptyDigest = "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
		abcDigest   = "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
	)
	if got := DigestBytes(nil); got != emptyDigest {
		t.Errorf("DigestBytes(nil) = %s, want %s", got, emptyDigest)
	}
	if got := DigestBytes([]byte("abc")); got != abcDigest {
		t.Errorf("DigestBytes(abc) = %s, want %s", got, abcDigest)
	}
	if SchemaVersionMCPLockV1 != "mcpproof/mcp.lock/v1" {
		t.Errorf("unexpected schema version %q", SchemaVersionMCPLockV1)
	}

	// DescriptionHash digests the canonical JSON string value.
	if got := mustDescriptionHash(t, ""); got != DigestBytes([]byte(`""`)) {
		t.Errorf("DescriptionHash(\"\") = %s", got)
	}
	canonical, err := jcs.Canonicalize("café \"quoted\"\n")
	if err != nil {
		t.Fatal(err)
	}
	if got := mustDescriptionHash(t, "café \"quoted\"\n"); got != DigestBytes(canonical) {
		t.Errorf("DescriptionHash should digest canonical JSON string bytes %s", canonical)
	}

	nullDigest := DigestBytes([]byte("null"))
	for _, raw := range []json.RawMessage{nil, {}, json.RawMessage("null"), json.RawMessage(" null ")} {
		got, err := InputSchemaHash(raw)
		if err != nil || got != nullDigest {
			t.Errorf("InputSchemaHash(%q) = %q, %v; want %s", raw, got, err, nullDigest)
		}
	}
	a, err := InputSchemaHash(json.RawMessage(`{ "b": 1, "a": 2 }`))
	if err != nil {
		t.Fatal(err)
	}
	b, err := InputSchemaHash(json.RawMessage(`{"a":2,"b":1}`))
	if err != nil {
		t.Fatal(err)
	}
	if a != b || a != DigestBytes([]byte(`{"a":2,"b":1}`)) {
		t.Errorf("InputSchemaHash should be order-independent canonical digest: %s vs %s", a, b)
	}
	for _, raw := range []string{" ", "{", `{"a":}`, `{"a":1} {}`, `[1,]`, "nul", "{\"a\":\"\xff\"}"} {
		if got, err := InputSchemaHash(json.RawMessage(raw)); err == nil || got != "" {
			t.Errorf("InputSchemaHash(%q) = %q, %v; want error", raw, got, err)
		}
	}

	if got, err := OutputSchemaHash(nil); err != nil || got != "" {
		t.Errorf("OutputSchemaHash(nil) = %q, %v; want empty", got, err)
	}
	if got, err := OutputSchemaHash(json.RawMessage{}); err != nil || got != "" {
		t.Errorf("OutputSchemaHash(empty) = %q, %v; want empty", got, err)
	}
	if got, err := OutputSchemaHash(json.RawMessage("null")); err != nil || got != nullDigest {
		t.Errorf("OutputSchemaHash(null) = %q, %v; want %s", got, err, nullDigest)
	}
	out, err := OutputSchemaHash(json.RawMessage(` { "b": [1, 2], "a": "x" } `))
	if err != nil || out != DigestBytes([]byte(`{"a":"x","b":[1,2]}`)) {
		t.Errorf("OutputSchemaHash canonicalization mismatch: %q, %v", out, err)
	}
	for _, raw := range []string{" ", "{", `{"a":}`, `[] []`, "{\"a\":\"\xff\"}"} {
		if got, err := OutputSchemaHash(json.RawMessage(raw)); err == nil || got != "" {
			t.Errorf("OutputSchemaHash(%q) = %q, %v; want error", raw, got, err)
		}
	}

	emptyObjectDigest := DigestBytes([]byte("{}"))
	for _, raw := range []json.RawMessage{nil, {}, json.RawMessage("{}"), json.RawMessage(" { } ")} {
		got, err := AnnotationsHash(raw)
		if err != nil || got != emptyObjectDigest {
			t.Errorf("AnnotationsHash(%q) = %q, %v; want %s", raw, got, err, emptyObjectDigest)
		}
	}
	ann, err := AnnotationsHash(json.RawMessage(`{"b":true,"a":false}`))
	if err != nil || ann != DigestBytes([]byte(`{"a":false,"b":true}`)) {
		t.Errorf("AnnotationsHash canonicalization mismatch: %q, %v", ann, err)
	}
}

func TestUnknownTopLevelFieldOnlyMovesCanonicalHash(t *testing.T) {
	baseRaw := `{"name":"export","title":"Export","description":"Export rows.","inputSchema":{"type":"object"},"annotations":{"readOnlyHint":true}}`
	base := mustToolHashes(t, baseRaw)
	extraRaw := `{"name":"export","title":"Export","description":"Export rows.","inputSchema":{"type":"object"},"annotations":{"readOnlyHint":true},"xVendor":{"flags":["a","b"],"n":1,"nested":{"z":true,"a":null}}}`
	extra := mustToolHashes(t, extraRaw)
	changedRaw := `{"name":"export","title":"Export","description":"Export rows.","inputSchema":{"type":"object"},"annotations":{"readOnlyHint":true},"xVendor":{"flags":["a","b"],"n":2,"nested":{"z":true,"a":null}}}`
	changed := mustToolHashes(t, changedRaw)
	reorderedRaw := `{"xVendor":{"nested":{"a":null,"z":true},"n":1,"flags":["a","b"]},"annotations":{"readOnlyHint":true},"inputSchema":{"type":"object"},"description":"Export rows.","title":"Export","name":"export"}`
	reordered := mustToolHashes(t, reorderedRaw)

	for _, tc := range []struct {
		name string
		h    ToolHashes
	}{
		{"extra field", extra},
		{"changed unknown field", changed},
		{"reordered raw keys", reordered},
	} {
		if tc.h.DescriptionHash != base.DescriptionHash || tc.h.InputSchemaHash != base.InputSchemaHash ||
			tc.h.OutputSchemaHash != base.OutputSchemaHash || tc.h.AnnotationsHash != base.AnnotationsHash || tc.h.Title != base.Title {
			t.Errorf("%s: unknown top-level fields must not move per-field hashes or title", tc.name)
		}
		if tc.h.CanonicalHash == base.CanonicalHash {
			t.Errorf("%s: canonical_hash should change", tc.name)
		}
	}
	if extra.CanonicalHash == changed.CanonicalHash {
		t.Errorf("changing the value of an unknown field must move canonical_hash")
	}
	if extra.CanonicalHash != reordered.CanonicalHash {
		t.Errorf("unknown field key order must not affect canonical_hash")
	}

	canonical, err := jcs.CanonicalizeJSON([]byte(extraRaw))
	if err != nil {
		t.Fatal(err)
	}
	if extra.CanonicalHash != DigestBytes(canonical) {
		t.Errorf("canonical_hash should be the digest of the full canonical tool object")
	}

	id := Identity{ServerName: "svc", ServerVersion: "1.0.0"}
	before, err := NewSnapshot(id, []ToolHashes{base})
	if err != nil {
		t.Fatal(err)
	}
	after, err := NewSnapshot(id, []ToolHashes{extra})
	if err != nil {
		t.Fatal(err)
	}
	want := []Drift{{Kind: DriftToolMetadata, Tool: "export"}}
	if got := Diff(before, after); !reflect.DeepEqual(got, want) {
		t.Errorf("Diff(unknown field) = %s, want %s", mustJSON(t, got), mustJSON(t, want))
	}
}

func TestTitleOnlyChangeKeepsPartHashes(t *testing.T) {
	base := mustToolHashes(t, `{"name":"export","title":"Export","description":"Export rows.","inputSchema":{"type":"object"},"annotations":{"readOnlyHint":true}}`)
	variants := []struct {
		name string
		raw  string
	}{
		{"title edited", `{"name":"export","title":"Export Rows","description":"Export rows.","inputSchema":{"type":"object"},"annotations":{"readOnlyHint":true}}`},
		{"title removed", `{"name":"export","description":"Export rows.","inputSchema":{"type":"object"},"annotations":{"readOnlyHint":true}}`},
	}
	for _, tc := range variants {
		t.Run(tc.name, func(t *testing.T) {
			got := mustToolHashes(t, tc.raw)
			if got.Title == base.Title {
				t.Errorf("title should differ")
			}
			if got.CanonicalHash == base.CanonicalHash {
				t.Errorf("title change must move canonical_hash")
			}
			assertNameAndObservedUnchanged(t, base, got)
			assertPartHashesEqual(t, base, got)
		})
	}

	untitledRaw := `{"name":"export","description":"Export rows.","inputSchema":{"type":"object"},"annotations":{"readOnlyHint":true}}`
	untitled := mustToolHashes(t, untitledRaw)
	withTitle := mustToolHashes(t, `{"name":"export","title":"Export Rows","description":"Export rows.","inputSchema":{"type":"object"},"annotations":{"readOnlyHint":true}}`)
	if withTitle.Title == untitled.Title {
		t.Fatalf("test setup: titles should differ")
	}
	if withTitle.CanonicalHash == untitled.CanonicalHash {
		t.Errorf("adding a title must move canonical_hash")
	}
	assertNameAndObservedUnchanged(t, untitled, withTitle)
	assertPartHashesEqual(t, untitled, withTitle)

	id := Identity{ServerName: "svc", ServerVersion: "1.0.0"}
	before, _ := NewSnapshot(id, []ToolHashes{base})
	after, _ := NewSnapshot(id, []ToolHashes{withTitle})
	want := []Drift{{Kind: DriftToolMetadata, Tool: "export"}}
	if got := Diff(before, after); !reflect.DeepEqual(got, want) {
		t.Errorf("Diff(title only) = %s, want %s", mustJSON(t, got), mustJSON(t, want))
	}
}

func TestToolHashesJSONFieldNames(t *testing.T) {
	full := mustToolHashes(t, `{"name":"read","title":"Read","description":"Read.","inputSchema":{"type":"object"},"outputSchema":{"type":"string"},"annotations":{"readOnlyHint":true,"destructiveHint":false}}`)
	var fields map[string]json.RawMessage
	if err := json.Unmarshal([]byte(mustJSON(t, full)), &fields); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"name", "title", "description_hash", "input_schema_hash", "output_schema_hash", "annotations_hash", "canonical_hash", "annotations_observed"} {
		if _, ok := fields[key]; !ok {
			t.Errorf("marshaled tool record missing %q: %s", key, mustJSON(t, full))
		}
	}
	var observed map[string]json.RawMessage
	if err := json.Unmarshal(fields["annotations_observed"], &observed); err != nil {
		t.Fatalf("annotations_observed is not an object: %v", err)
	}
	if string(observed["readOnlyHint"]) != "true" || string(observed["destructiveHint"]) != "false" {
		t.Errorf("observed hints should use MCP hint names: %s", fields["annotations_observed"])
	}
	if _, ok := observed["idempotentHint"]; ok {
		t.Errorf("absent hints should be omitted from annotations_observed: %s", fields["annotations_observed"])
	}

	minimal := mustToolHashes(t, `{"name":"ping"}`)
	encoded := mustJSON(t, minimal)
	for _, key := range []string{"title", "output_schema_hash", "annotations_observed"} {
		if strings.Contains(encoded, `"`+key+`"`) {
			t.Errorf("minimal tool record should omit %q: %s", key, encoded)
		}
	}
}
