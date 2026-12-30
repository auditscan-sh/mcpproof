package registry

import (
	"strings"
	"testing"
)

var testKey = []byte("0123456789abcdef0123456789abcdef")

func TestParseMatchRedactAndDigest(t *testing.T) {
	doc := `{"schema":"mcpproof/registry/v1","registry_id":"reg-one","secrets":[
		{"id":"api","value":"CANARY-API-9f3a","class":"canary"},
		{"id":"stmt","value":"CANARY-STMT-7c2d","class":"secret","ref":"vref_0123456789ab"}]}`
	r, err := Parse([]byte(doc), testKey)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if r.RegistryID != "reg-one" || len(r.Entries) != 2 {
		t.Fatalf("unexpected registry: %+v", r.Entries)
	}
	refs, classes := r.MatchString("prefix CANARY-API-9f3a and CANARY-STMT-7c2d suffix")
	if strings.Join(refs, ",") != r.Entries[0].Ref+","+r.Entries[1].Ref && len(refs) != 2 {
		t.Fatalf("unexpected refs %v", refs)
	}
	if len(classes) != 2 || classes[0] != "canary" || classes[1] != "secret" {
		t.Fatalf("unexpected classes %v", classes)
	}
	red := r.RedactString("x CANARY-STMT-7c2d y CANARY-API-9f3a")
	if strings.Contains(red, "CANARY-") || !strings.Contains(red, "<vref_0123456789ab>") {
		t.Fatalf("redaction failed: %q", red)
	}
	if _, ok := r.EntryByRef("vref_0123456789ab"); !ok {
		t.Fatal("explicit ref missing")
	}
	if !strings.HasPrefix(r.Digest(), "sha256:") || len(r.Digest()) != len("sha256:")+64 {
		t.Fatalf("bad digest %q", r.Digest())
	}
	if strings.Contains(r.Digest(), "CANARY") {
		t.Fatal("raw value in digest")
	}

	// Secret order must not affect the registry digest.
	reordered := `{"schema":"mcpproof/registry/v1","registry_id":"reg-one","secrets":[
		{"id":"stmt","value":"CANARY-STMT-7c2d","class":"secret","ref":"vref_0123456789ab"},
		{"id":"api","value":"CANARY-API-9f3a","class":"canary"}]}`
	r2, err := Parse([]byte(reordered), testKey)
	if err != nil || r2.Digest() != r.Digest() {
		t.Fatalf("order changed digest: %v", err)
	}
	// Value change must change the digest.
	changed := strings.Replace(doc, "CANARY-API-9f3a", "CANARY-API-0000", 1)
	r3, err := Parse([]byte(changed), testKey)
	if err != nil || r3.Digest() == r.Digest() {
		t.Fatal("value change did not change registry digest")
	}
	// Different commitment key must change digest and refs? refs stay ids, digest changes.
	r4, err := Parse([]byte(doc), []byte("abcdef0123456789abcdef0123456789"))
	if err != nil || r4.Digest() == r.Digest() {
		t.Fatal("key change did not change registry digest")
	}
}

func TestRegistryValidation(t *testing.T) {
	cases := map[string]string{
		"bad json":       `{`,
		"wrong schema":   `{"schema":"other","registry_id":"r","secrets":[{"id":"a","value":"v"}]}`,
		"empty registry": `{"schema":"mcpproof/registry/v1","registry_id":"r","secrets":[]}`,
		"no registry id": `{"schema":"mcpproof/registry/v1","registry_id":" ","secrets":[{"id":"a","value":"v"}]}`,
		"bad id":         `{"schema":"mcpproof/registry/v1","registry_id":"r","secrets":[{"id":"bad id","value":"v"}]}`,
		"empty value":    `{"schema":"mcpproof/registry/v1","registry_id":"r","secrets":[{"id":"a","value":""}]}`,
		"duplicate id":   `{"schema":"mcpproof/registry/v1","registry_id":"r","secrets":[{"id":"a","value":"v"},{"id":"a","value":"w"}]}`,
		"duplicate val":  `{"schema":"mcpproof/registry/v1","registry_id":"r","secrets":[{"id":"a","value":"v"},{"id":"b","value":"v"}]}`,
		"bad ref":        `{"schema":"mcpproof/registry/v1","registry_id":"r","secrets":[{"id":"a","value":"v","ref":"nope"}]}`,
		"duplicate ref":  `{"schema":"mcpproof/registry/v1","registry_id":"r","secrets":[{"id":"a","value":"v1","ref":"vref_0123456789ab"},{"id":"b","value":"v2","ref":"vref_0123456789ab"}]}`,
		"unknown field":  `{"schema":"mcpproof/registry/v1","registry_id":"r","secrets":[{"id":"a","value":"v"}],"extra":1}`,
		"trailing":       `{"schema":"mcpproof/registry/v1","registry_id":"r","secrets":[{"id":"a","value":"v"}]} {}`,
	}
	for name, doc := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := Parse([]byte(doc), testKey); err == nil {
				t.Fatal("expected error")
			}
		})
	}
	if _, err := Parse([]byte(`{"schema":"mcpproof/registry/v1","registry_id":"r","secrets":[{"id":"a","value":"v"}]}`), []byte("short")); err == nil {
		t.Fatal("short commitment key accepted")
	}
	if _, err := Load(`Z:\no-such-registry.json`, testKey); err == nil {
		t.Fatal("missing file accepted")
	}
	empty, err := Empty("", testKey)
	if err != nil || empty.RegistryID != "none" || len(empty.Entries) != 0 {
		t.Fatalf("Empty: %+v %v", empty, err)
	}
	if refs, classes := empty.MatchString("anything"); len(refs) != 0 || len(classes) != 0 {
		t.Fatal("empty registry matched")
	}
}
