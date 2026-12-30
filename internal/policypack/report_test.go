package policypack

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/auditscan-sh/mcpproof/internal/evidence"
)

func sampleReport() Report {
	return Report{
		Schema:         ReportSchemaV1,
		ReportID:       "rep_0123456789abcdef",
		GeneratedAt:    "2026-12-25T10:00:00Z",
		ScannerVersion: "mcpproof-skillscan/0.1",
		Target: ReportTarget{
			Kind:   "local-directory",
			Name:   "demo-skill",
			Digest: testDigestA,
		},
		Risk:    "medium",
		Summary: "Static preflight risk medium: 1 of 10 capabilities observed.",
		Capabilities: []Capability{
			{ID: "env_read", Present: true, Severity: "medium", Summary: "1 finding(s); highest severity medium"},
			{ID: "shell_exec", Present: false, Severity: "low", Summary: "not detected"},
		},
		Findings: []Finding{{
			ID:              "f0001",
			Capability:      "env_read",
			Severity:        "medium",
			File:            "scripts/run.py",
			Line:            3,
			Column:          5,
			RuleID:          "env.os_environ",
			Message:         "reads environment variables",
			EvidenceExcerpt: "key = os.environ['API_KEY']",
		}},
		Limitations: []string{"static_pattern_scan_only"},
		Signature:   "",
	}
}

func TestReportValidateAndSign(t *testing.T) {
	pub, priv := newTestKey(t)
	r := sampleReport()
	if err := r.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	// Unsigned report round trips through strict decoding.
	raw, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := DecodeReport(raw)
	if err != nil {
		t.Fatalf("DecodeReport: %v", err)
	}
	if decoded.Signature != "" {
		t.Fatal("expected unsigned report")
	}
	if err := VerifyReport(decoded, pub); !errors.Is(err, ErrSignature) {
		t.Fatalf("unsigned VerifyReport error = %v, want ErrSignature", err)
	}
	// Sign and verify.
	payloadBefore, _ := r.CanonicalPayload()
	if err := SignReport(&r, priv); err != nil {
		t.Fatalf("SignReport: %v", err)
	}
	if r.Signature == "" {
		t.Fatal("SignReport left signature empty")
	}
	payloadAfter, _ := r.CanonicalPayload()
	if string(payloadBefore) != string(payloadAfter) {
		t.Fatal("canonical payload depends on signature")
	}
	if err := VerifyReport(&r, pub); err != nil {
		t.Fatalf("VerifyReport: %v", err)
	}
	otherPub, _ := newTestKey(t)
	if err := VerifyReport(&r, otherPub); !errors.Is(err, ErrSignature) {
		t.Fatalf("wrong key error = %v, want ErrSignature", err)
	}
	signedRaw, _ := json.Marshal(r)
	round, err := DecodeReport(signedRaw)
	if err != nil {
		t.Fatalf("DecodeReport(signed): %v", err)
	}
	if err := VerifyReport(round, pub); err != nil {
		t.Fatalf("VerifyReport(round): %v", err)
	}
	// Tampering breaks the signature.
	tampered, _ := DecodeReport(signedRaw)
	tampered.Risk = "low"
	if err := VerifyReport(tampered, pub); !errors.Is(err, ErrSignature) {
		t.Fatalf("tampered error = %v, want ErrSignature", err)
	}
	// Wrong domain separator fails.
	rr := sampleReport()
	payload, _ := rr.CanonicalPayload()
	rr.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, dssePAE(PackPayloadType, payload)))
	if err := VerifyReport(&rr, pub); !errors.Is(err, ErrSignature) {
		t.Fatalf("cross-domain report signature error = %v, want ErrSignature", err)
	}
	// Content digest is stable and excludes signature.
	d1, _ := round.ContentDigest()
	round.Signature = ""
	d2, _ := round.ContentDigest()
	if d1 != d2 || !strings.HasPrefix(d1, "sha256:") {
		t.Fatalf("digest changed with signature: %s %s", d1, d2)
	}
	// Signing invalid report fails.
	bad := sampleReport()
	bad.Risk = "critical"
	if err := SignReport(&bad, priv); err == nil {
		t.Fatal("invalid report signed")
	}
	if err := SignReport(&r, []byte("short")); err == nil {
		t.Fatal("short key accepted")
	}
}

func TestReportValidationFailures(t *testing.T) {
	cases := []struct {
		name string
		mut  func(*Report)
	}{
		{"schema", func(r *Report) { r.Schema = "auditscan/skill-report/v2" }},
		{"report id", func(r *Report) { r.ReportID = "" }},
		{"generated at", func(r *Report) { r.GeneratedAt = "today" }},
		{"scanner version", func(r *Report) { r.ScannerVersion = " " }},
		{"target empty", func(r *Report) { r.Target = ReportTarget{} }},
		{"target digest", func(r *Report) { r.Target.Digest = "sha256:xyz" }},
		{"risk", func(r *Report) { r.Risk = "critical" }},
		{"summary", func(r *Report) { r.Summary = " " }},
		{"capabilities nil", func(r *Report) { r.Capabilities = nil }},
		{"capability id", func(r *Report) { r.Capabilities[0].ID = "exec" }},
		{"capability dup", func(r *Report) { r.Capabilities = append(r.Capabilities, r.Capabilities[0]) }},
		{"capability severity", func(r *Report) { r.Capabilities[0].Severity = "critical" }},
		{"capability summary", func(r *Report) { r.Capabilities[0].Summary = "" }},
		{"findings nil", func(r *Report) { r.Findings = nil }},
		{"finding id", func(r *Report) { r.Findings[0].ID = "" }},
		{"finding dup id", func(r *Report) { r.Findings = append(r.Findings, r.Findings[0]) }},
		{"finding capability", func(r *Report) { r.Findings[0].Capability = "nope" }},
		{"finding severity", func(r *Report) { r.Findings[0].Severity = "info" }},
		{"finding file", func(r *Report) { r.Findings[0].File = "" }},
		{"finding line zero", func(r *Report) { r.Findings[0].Line = 0 }},
		{"finding column negative", func(r *Report) { r.Findings[0].Column = -1 }},
		{"finding rule id", func(r *Report) { r.Findings[0].RuleID = "" }},
		{"finding message", func(r *Report) { r.Findings[0].Message = "" }},
		{"limitations empty", func(r *Report) { r.Limitations = []string{} }},
		{"limitations blank", func(r *Report) { r.Limitations = []string{" "} }},
		{"signature bad", func(r *Report) { r.Signature = "not-base64!" }},
		{"signature short", func(r *Report) { r.Signature = base64.StdEncoding.EncodeToString([]byte("x")) }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := sampleReport()
			tc.mut(&r)
			if err := r.Validate(); err == nil {
				t.Fatal("expected validation error")
			}
		})
	}
	var nilReport *Report
	if err := nilReport.Validate(); err == nil {
		t.Fatal("nil report validated")
	}
	// Empty capabilities and findings arrays are valid.
	r := sampleReport()
	r.Capabilities = []Capability{}
	r.Findings = []Finding{}
	if err := r.Validate(); err != nil {
		t.Fatalf("empty arrays rejected: %v", err)
	}
	// Column zero is allowed (unknown column).
	r = sampleReport()
	r.Findings[0].Column = 0
	if err := r.Validate(); err != nil {
		t.Fatalf("zero column rejected: %v", err)
	}
}

func TestReportDecodeStrictAndVerdictRejected(t *testing.T) {
	base, _ := json.Marshal(sampleReport())
	var m map[string]any
	_ = json.Unmarshal(base, &m)

	mutate := func(key string, value any) []byte {
		cp := map[string]any{}
		for k, v := range m {
			cp[k] = v
		}
		cp[key] = value
		raw, _ := json.Marshal(cp)
		return raw
	}
	for _, field := range []string{"verdict", "malicious", "safe"} {
		if _, err := DecodeReport(mutate(field, true)); err == nil {
			t.Errorf("unknown verdict field %q accepted", field)
		}
	}
	// Nested unknown fields in capability and finding are rejected too.
	caps := []any{map[string]any{"id": "env_read", "present": true, "severity": "low", "summary": "x", "verdict": "safe"}}
	if _, err := DecodeReport(mutate("capabilities", caps)); err == nil {
		t.Error("unknown capability field accepted")
	}
	findings := []any{map[string]any{
		"id": "f0001", "capability": "env_read", "severity": "low", "file": "a", "line": 1, "column": 1,
		"rule_id": "r", "message": "m", "evidence_excerpt": "e", "malicious": true,
	}}
	if _, err := DecodeReport(mutate("findings", findings)); err == nil {
		t.Error("unknown finding field accepted")
	}
	if _, err := DecodeReport(append(base, []byte(" x")...)); err == nil {
		t.Error("trailing data accepted")
	}
	if _, err := DecodeReport([]byte("[]")); err == nil {
		t.Error("array report accepted")
	}
	if _, err := DecodeReport(make([]byte, MaxReportBytes+1)); err == nil {
		t.Error("oversized report accepted")
	}
	// Target may be a plain string.
	targets := map[string]any{
		"schema": ReportSchemaV1, "report_id": "r", "generated_at": "2026-12-25T00:00:00Z", "scanner_version": "v",
		"target": "demo-skill", "risk": "low", "summary": "s", "capabilities": []any{}, "findings": []any{},
		"limitations": []any{"l"}, "signature": "",
	}
	raw, _ := json.Marshal(targets)
	rep, err := DecodeReport(raw)
	if err != nil {
		t.Fatalf("string target rejected: %v", err)
	}
	if rep.Target.Name != "demo-skill" {
		t.Fatalf("string target = %+v", rep.Target)
	}
	// Target objects reject unknown fields and non-object values.
	for _, bad := range []string{`{"target":{"kind":"x","bogus":1},"rest":0}`, `{"target":[1,2],"rest":0}`, `[1,2]`} {
		var tgt ReportTarget
		if err := json.Unmarshal([]byte(bad), &tgt); err == nil {
			t.Errorf("bad target accepted: %s", bad)
		}
	}
}

func TestTrustedKeysParsingAndSet(t *testing.T) {
	pub, priv := newTestKey(t)
	pub2, _ := newTestKey(t)

	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	pem2 := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: mustDER(t, pub2)})
	forms := map[string][]byte{
		"pem":             pemBytes,
		"two pem":         append(append([]byte{}, pemBytes...), pem2...),
		"hex":             []byte(hex.EncodeToString(pub)),
		"base64":          []byte(base64.StdEncoding.EncodeToString(pub)),
		"base64 raw":      []byte(base64.RawStdEncoding.EncodeToString(pub)),
		"hex newline hex": []byte(hex.EncodeToString(pub) + "\n" + hex.EncodeToString(pub2) + "\n"),
	}
	for name, data := range forms {
		keys, err := ParsePublicKeys(data)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if len(keys) == 0 || !keys[0].Equal(pub) {
			t.Errorf("%s: unexpected keys", name)
		}
	}
	for _, bad := range [][]byte{nil, []byte("not a key"), []byte("-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n"), append(append([]byte{}, pemBytes...), []byte("junk")...)} {
		if _, err := ParsePublicKeys(bad); err == nil {
			t.Errorf("bad key data accepted: %q", bad)
		}
	}
	// Non-Ed25519 PEM is rejected.
	ecDER := mustECPublicKeyDER(t, priv)
	ecPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: ecDER})
	if _, err := ParsePublicKeys(ecPEM); err == nil {
		t.Error("non-Ed25519 PEM accepted")
	}
	// Certificate block with Ed25519 key.
	certPEM := selfSignedCertPEM(t, priv)
	if keys, err := ParsePublicKeys(certPEM); err != nil || len(keys) != 1 || !keys[0].Equal(pub) {
		t.Errorf("certificate key parse: %v, %d keys", err, len(keys))
	}
	// Wrong block type rejected.
	privDER, _ := x509.MarshalPKCS8PrivateKey(priv)
	privPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privDER})
	if _, err := ParsePublicKeys(privPEM); err == nil {
		t.Error("private key accepted as public key")
	}

	set, err := NewTrustedKeySet(pub, pub2, pub)
	if err != nil {
		t.Fatal(err)
	}
	if set.Len() != 2 {
		t.Fatalf("set len = %d, want 2 (duplicates collapse)", set.Len())
	}
	if _, ok := set.Lookup(evidence.KeyID(pub)); !ok {
		t.Fatal("key id lookup failed")
	}
	if set.HasKeyID("k_missing") {
		t.Fatal("missing key reported present")
	}
	if _, err := NewTrustedKeySet([]byte("short")); err == nil {
		t.Error("short key accepted in set")
	}
	if _, err := NewTrustedKeySet(); err == nil {
		t.Error("empty set accepted")
	}
	if _, err := NewTrustedKeySet(nil); err == nil {
		t.Error("nil key accepted")
	}

	// File loading (PEM and hex) and error cases.
	dir := t.TempDir()
	pemPath := filepath.Join(dir, "pub.pem")
	if err := os.WriteFile(pemPath, pemBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	hexPath := filepath.Join(dir, "pub.hex")
	if err := os.WriteFile(hexPath, []byte(hex.EncodeToString(pub2)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadTrustedKeySet(pemPath, hexPath)
	if err != nil {
		t.Fatalf("LoadTrustedKeySet: %v", err)
	}
	if loaded.Len() != 2 {
		t.Fatalf("loaded len = %d, want 2", loaded.Len())
	}
	if _, err := LoadPublicKeysFile(filepath.Join(dir, "missing.pem")); err == nil {
		t.Error("missing key file accepted")
	}
	if _, err := LoadPublicKeysFile(dir); err == nil {
		t.Error("directory accepted as key file")
	}
	badPath := filepath.Join(dir, "bad.pem")
	_ = os.WriteFile(badPath, []byte("nope"), 0o600)
	if _, err := LoadPublicKeysFile(badPath); err == nil {
		t.Error("bad key file accepted")
	}

	now := time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)
	p := mustSign(t, mcpPack(t), priv)
	if err := set.VerifyPack(p, now); err != nil {
		t.Fatalf("VerifyPack via set: %v", err)
	}
	// A pack signed by an untrusted key fails through the set.
	otherPub, otherPriv := newTestKey(t)
	untrusted := mustSign(t, mcpPack(t), otherPriv)
	if err := set.VerifyPack(untrusted, now); !errors.Is(err, ErrSignature) {
		t.Fatalf("untrusted pack error = %v, want ErrSignature", err)
	}
	set3, _ := NewTrustedKeySet(otherPub)
	if err := set3.VerifyPack(untrusted, now); err != nil {
		t.Fatalf("untrusted set verify: %v", err)
	}
	// Report verification tries every trusted key.
	r := sampleReport()
	if err := SignReport(&r, otherPriv); err != nil {
		t.Fatal(err)
	}
	if err := set3.VerifyReport(&r); err != nil {
		t.Fatalf("VerifyReport via set: %v", err)
	}
	if err := set.VerifyReport(&r); !errors.Is(err, ErrSignature) {
		t.Fatalf("report with no matching trusted key error = %v", err)
	}
	var nilSet *TrustedKeySet
	if err := nilSet.VerifyPack(p, now); err == nil {
		t.Error("nil set verified pack")
	}
	if nilSet.Len() != 0 || nilSet.HasKeyID("k_x") {
		t.Error("nil set accessors misbehave")
	}
	emptySet := &TrustedKeySet{}
	if added := emptySet.Add(pub, []byte("short")); added != 1 || emptySet.Len() != 1 {
		t.Error("empty set Add failed")
	}
	if added := set.Add(pub, pub2); added != 0 {
		t.Error("duplicate Add counted")
	}
}

func mustDER(t *testing.T, pub ed25519.PublicKey) []byte {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func mustECPublicKeyDER(t *testing.T, _ ed25519.PrivateKey) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func selfSignedCertPEM(t *testing.T, priv ed25519.PrivateKey) []byte {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "policypack-test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, priv.Public(), priv)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}
