package policypack

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestPackKindAndKeyIDAliases(t *testing.T) {
	pub, priv := newTestKey(t)
	now := time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)
	p := mcpPack(t)
	p.Target.Kind = "mcp-server"
	p.KeyID = ""
	p.KeyIDLegacy = keyIDFor(pub)
	p.Signature = base64.StdEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))
	if err := p.ValidateAt(now); err != nil {
		t.Fatalf("ValidateAt alias: %v", err)
	}
	input, err := p.PackSigningInput()
	if err != nil {
		t.Fatal(err)
	}
	p.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, input))
	raw, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := DecodePack(raw)
	if err != nil {
		t.Fatalf("DecodePack alias: %v", err)
	}
	if err := VerifyPack(decoded, pub, now); err != nil {
		t.Fatalf("VerifyPack alias: %v", err)
	}
	if decoded.EffectiveKeyID() != keyIDFor(pub) {
		t.Fatalf("EffectiveKeyID = %q", decoded.EffectiveKeyID())
	}
}

func TestReportTargetAndSignatureObjectAliases(t *testing.T) {
	pub, priv := newTestKey(t)
	r := sampleReport()
	r.Target = ReportTarget{
		Kind: "skill", Name: "demo-skill", IdentityDigest: testDigestA,
		Version: "1.2.3", SourceURL: "https://example.test/skill",
	}
	r.Signature = ""
	if err := r.Validate(); err != nil {
		t.Fatalf("Validate alias target: %v", err)
	}
	payload, err := r.CanonicalPayload()
	if err != nil {
		t.Fatal(err)
	}
	sig := base64.StdEncoding.EncodeToString(ed25519.Sign(priv, dssePAE(ReportPayloadType, payload)))
	raw, _ := json.Marshal(&r)
	var doc map[string]any
	_ = json.Unmarshal(raw, &doc)
	doc["signature"] = map[string]any{"keyid": keyIDFor(pub), "alg": "ed25519", "signature": sig}
	withObj, _ := json.Marshal(doc)
	decoded, err := DecodeReport(withObj)
	if err != nil {
		t.Fatalf("DecodeReport object signature: %v", err)
	}
	if err := VerifyReport(decoded, pub); err != nil {
		t.Fatalf("VerifyReport object signature: %v", err)
	}
	if decoded.Target.EffectiveDigest() != testDigestA || decoded.Target.Version != "1.2.3" {
		t.Fatalf("target aliases lost: %+v", decoded.Target)
	}
}

func TestClientInspectArchiveMultipart(t *testing.T) {
	report := sampleReport()
	var gotKind, gotName, gotSchema, gotFile string
	archive := []byte("PK\x03\x04fake-zip")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/inspect" {
			http.NotFound(w, r)
			return
		}
		if err := r.ParseMultipartForm(1 << 20); err != nil {
			http.Error(w, "bad multipart", http.StatusBadRequest)
			return
		}
		gotSchema, gotKind, gotName = r.FormValue("schema"), r.FormValue("kind"), r.FormValue("name")
		f, h, err := r.FormFile("archive")
		if err != nil {
			http.Error(w, "missing archive", http.StatusBadRequest)
			return
		}
		b, _ := io.ReadAll(f)
		gotFile = h.Filename + ":" + string(b)
		_ = json.NewEncoder(w).Encode(report)
	}))
	defer srv.Close()
	c, err := NewClient(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	r, err := c.InspectArchive(context.Background(), InspectArchiveInfo{Kind: "mcp-server", Name: "demo", Filename: "demo.zip", Archive: archive})
	if err != nil {
		t.Fatalf("InspectArchive: %v", err)
	}
	if gotSchema != InspectRequestSchema || gotKind != "mcp-server" || gotName != "demo" || gotFile != "demo.zip:"+string(archive) {
		t.Fatalf("multipart fields wrong: schema=%q kind=%q name=%q file=%q", gotSchema, gotKind, gotName, gotFile)
	}
	if r.ReportID != report.ReportID {
		t.Fatalf("report = %+v", r)
	}
	if _, err := c.InspectArchive(context.Background(), InspectArchiveInfo{Kind: "bad", Archive: archive}); err == nil {
		t.Fatal("invalid inspect kind accepted")
	}
	if _, err := c.InspectArchive(context.Background(), InspectArchiveInfo{Kind: "skill", Archive: nil}); err == nil {
		t.Fatal("empty archive accepted")
	}
}
