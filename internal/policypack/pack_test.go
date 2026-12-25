package policypack

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/auditscan-sh/mcpproof/internal/evidence"
)

var (
	testDigestA = "sha256:" + strings.Repeat("a", 64)
	testDigestB = "sha256:" + strings.Repeat("b", 64)
	testDigestC = "sha256:" + strings.Repeat("c", 64)
)

const testMCPPolicy = `{
  "schema": "mcpproof/policy/v1",
  "policy_version": 1,
  "name": "pack-policy",
  "defaults": {"decision": "deny", "on_error": "deny", "on_ledger_failure": "deny"},
  "egress": {"allow_hosts": [], "deny_private_ranges": true, "deny_link_previews": true, "deny_shell_redirects": true},
  "secrets": {"registry_id": "local", "registry_digest": "auto", "value_ref_mode": "opaque_id"},
  "tools": {
    "read_note": {"effect": "read", "privileged": false, "require_approval_when_untrusted": false},
    "write_note": {"effect": "write", "privileged": true, "require_approval_when_untrusted": true}
  },
  "approvals": {"scope": "call", "default_ttl_seconds": 300, "require_local_method": "tty:local-user"}
}`

const testSkillPolicy = `{
  "schema": "mcpproof/skill-policy/v1",
  "defaults": {"decision": "deny"},
  "capabilities": {
    "shell_exec": {"decision": "require_approval", "reason": "review"},
    "credential_file_access": {"decision": "deny"}
  }
}`

func newTestKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	return pub, priv
}

func mcpPack(t *testing.T) *Pack {
	t.Helper()
	return &Pack{
		Schema:  SchemaV1,
		PackID:  "pack-mcp-1",
		Version: "1.2.3",
		Kind:    KindMCPPolicy,
		Target: Target{
			Kind:               KindMCPPolicy,
			IdentityDigest:     testDigestA,
			ServerName:         "demo-server",
			ToolManifestDigest: testDigestB,
			ToolNames:          []string{"read_note", "write_note"},
		},
		Policy:      json.RawMessage(testMCPPolicy),
		IssuedAt:    "2026-12-01T00:00:00Z",
		ExpiresAt:   "2027-01-01T00:00:00Z",
		Issuer:      "auditscan-test",
		Limitations: []string{"test_pack_only"},
	}
}

func skillPack(t *testing.T) *Pack {
	t.Helper()
	return &Pack{
		Schema:  SchemaV1,
		PackID:  "pack-skill-1",
		Version: "0.1.0",
		Kind:    KindSkillPolicy,
		Target: Target{
			Kind:           KindSkillPolicy,
			IdentityDigest: testDigestA,
			Name:           "demo-skill",
		},
		Policy:      json.RawMessage(testSkillPolicy),
		IssuedAt:    "2026-12-01T00:00:00Z",
		Issuer:      "auditscan-test",
		Limitations: []string{"test_pack_only"},
	}
}

func mustSign(t *testing.T, p *Pack, priv ed25519.PrivateKey) *Pack {
	t.Helper()
	if err := SignPack(p, priv); err != nil {
		t.Fatalf("SignPack: %v", err)
	}
	return p
}

func TestSignVerifyRoundTrip(t *testing.T) {
	pub, priv := newTestKey(t)
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	p := mustSign(t, mcpPack(t), priv)
	if p.KeyID != evidence.KeyID(pub) {
		t.Fatalf("key id = %q, want %q", p.KeyID, evidence.KeyID(pub))
	}
	payload1, err := p.CanonicalPayload()
	if err != nil {
		t.Fatal(err)
	}
	// The signature member must not affect the canonical payload.
	sig := p.Signature
	p.Signature = base64.StdEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))
	payload2, _ := p.CanonicalPayload()
	p.Signature = sig
	if string(payload1) != string(payload2) {
		t.Fatal("canonical payload depends on signature")
	}
	if err := VerifyPack(p, pub, now); err != nil {
		t.Fatalf("VerifyPack: %v", err)
	}
	// Raw JSON round trip preserves validity.
	raw, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := DecodePack(raw)
	if err != nil {
		t.Fatalf("DecodePack: %v", err)
	}
	if err := VerifyPack(decoded, pub, now); err != nil {
		t.Fatalf("VerifyPack(decoded): %v", err)
	}
	// Wrong key fails.
	otherPub, _ := newTestKey(t)
	if err := VerifyPack(p, otherPub, now); !errors.Is(err, ErrSignature) {
		t.Fatalf("wrong key error = %v, want ErrSignature", err)
	}
	// Tampered field fails.
	tampered, _ := DecodePack(raw)
	tampered.Version = "1.2.4"
	if err := VerifyPack(tampered, pub, now); !errors.Is(err, ErrSignature) {
		t.Fatalf("tampered version error = %v, want ErrSignature", err)
	}
	// Tampered policy fails.
	tampered, _ = DecodePack(raw)
	tampered.Policy = json.RawMessage(strings.Replace(testMCPPolicy, `"read_note": {"effect": "read"`, `"read_note": {"effect": "net"`, 1))
	if err := VerifyPack(tampered, pub, now); !errors.Is(err, ErrSignature) {
		t.Fatalf("tampered policy error = %v, want ErrSignature", err)
	}
	// Expired pack is rejected at and after expires_at.
	expires := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	if err := VerifyPack(p, pub, expires); !errors.Is(err, ErrExpired) {
		t.Fatalf("expired error = %v, want ErrExpired", err)
	}
	if err := VerifyPack(p, pub, expires.Add(-time.Second)); err != nil {
		t.Fatalf("one second before expiry: %v", err)
	}
	// Skill pack round trip.
	sp := mustSign(t, skillPack(t), priv)
	if err := VerifyPack(sp, pub, now); err != nil {
		t.Fatalf("skill VerifyPack: %v", err)
	}
}

func TestSignPackWithSignerAndDomainSeparator(t *testing.T) {
	pub, priv := newTestKey(t)
	s := &evidence.Signer{Private: priv, Public: pub, KeyID: evidence.KeyID(pub)}
	p := mcpPack(t)
	if err := SignPackWithSigner(p, s); err != nil {
		t.Fatalf("SignPackWithSigner: %v", err)
	}
	now := time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)
	if err := VerifyPack(p, pub, now); err != nil {
		t.Fatalf("VerifyPack: %v", err)
	}
	// A mismatched signer key id is rejected.
	bad := &evidence.Signer{Private: priv, Public: pub, KeyID: "k_wrong"}
	if err := SignPackWithSigner(mcpPack(t), bad); err == nil {
		t.Fatal("mismatched signer key id accepted")
	}
	// A signature made with the wrong DSSE payload type (domain separator)
	// must not verify as a pack signature.
	p2 := mcpPack(t)
	p2.KeyID = evidence.KeyID(pub)
	payload, err := p2.CanonicalPayload()
	if err != nil {
		t.Fatal(err)
	}
	wrong := ed25519.Sign(priv, dssePAE("application/vnd.mcpproof.receipt.v1+json", payload))
	p2.Signature = base64.StdEncoding.EncodeToString(wrong)
	if err := VerifyPack(p2, pub, now); !errors.Is(err, ErrSignature) {
		t.Fatalf("cross-domain signature error = %v, want ErrSignature", err)
	}
	// Signing with an invalid key fails.
	if err := SignPack(mcpPack(t), []byte("short")); err == nil {
		t.Fatal("short private key accepted")
	}
	if err := SignPack(nil, priv); err == nil {
		t.Fatal("nil pack signed")
	}
	if err := SignPackWithSigner(mcpPack(t), nil); err == nil {
		t.Fatal("nil signer accepted")
	}
}

func TestValidateFailures(t *testing.T) {
	dummySig := base64.StdEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))
	base := func() *Pack {
		p := mcpPack(t)
		p.Signature = dummySig
		p.KeyID = "k_test"
		return p
	}
	cases := []struct {
		name string
		mut  func(*Pack)
	}{
		{"schema", func(p *Pack) { p.Schema = "x" }},
		{"pack id", func(p *Pack) { p.PackID = " " }},
		{"version", func(p *Pack) { p.Version = "1.2" }},
		{"version leading zero", func(p *Pack) { p.Version = "01.2.3" }},
		{"kind", func(p *Pack) { p.Kind = "skill" }},
		{"target kind mismatch", func(p *Pack) { p.Target.Kind = KindSkillPolicy }},
		{"identity digest", func(p *Pack) { p.Target.IdentityDigest = "sha256:abc" }},
		{"identity digest uppercase", func(p *Pack) { p.Target.IdentityDigest = "sha256:" + strings.Repeat("A", 64) }},
		{"manifest digest", func(p *Pack) { p.Target.ToolManifestDigest = "md5:abc" }},
		{"server name", func(p *Pack) { p.Target.ServerName = "" }},
		{"empty tool name", func(p *Pack) { p.Target.ToolNames = []string{"read", " "} }},
		{"dup tool name", func(p *Pack) { p.Target.ToolNames = []string{"a", "a"} }},
		{"skill target name", func(p *Pack) {
			p.Kind = KindSkillPolicy
			p.Target.Kind = KindSkillPolicy
			p.Target.Name = ""
			p.Target.ServerName = ""
		}},
		{"policy empty", func(p *Pack) { p.Policy = nil }},
		{"policy not object", func(p *Pack) { p.Policy = json.RawMessage(`[1,2]`) }},
		{"policy invalid json", func(p *Pack) { p.Policy = json.RawMessage(`{`) }},
		{"issued at empty", func(p *Pack) { p.IssuedAt = "" }},
		{"issued at format", func(p *Pack) { p.IssuedAt = "yesterday" }},
		{"expires at format", func(p *Pack) { p.ExpiresAt = "tomorrow" }},
		{"expires before issued", func(p *Pack) { p.ExpiresAt = "2026-11-01T00:00:00Z" }},
		{"expires equal issued", func(p *Pack) { p.ExpiresAt = p.IssuedAt }},
		{"issuer", func(p *Pack) { p.Issuer = "" }},
		{"key id", func(p *Pack) { p.KeyID = "" }},
		{"signature empty", func(p *Pack) { p.Signature = "" }},
		{"signature base64", func(p *Pack) { p.Signature = "!!!" }},
		{"signature short", func(p *Pack) { p.Signature = base64.StdEncoding.EncodeToString([]byte("short")) }},
		{"limitations empty", func(p *Pack) { p.Limitations = nil }},
		{"limitations blank", func(p *Pack) { p.Limitations = []string{"ok", " "} }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := base()
			tc.mut(p)
			if err := p.ValidateAt(time.Time{}); err == nil {
				t.Fatal("expected validation error")
			}
		})
	}
	var nilPack *Pack
	if err := nilPack.ValidateAt(time.Time{}); err == nil {
		t.Fatal("nil pack validated")
	}
	// validateSignatureString is not applied to empty optional fields of Target.
	p := base()
	p.ExpiresAt = ""
	if err := p.ValidateAt(time.Time{}); err != nil {
		t.Fatalf("optional expires_at rejected: %v", err)
	}
}

func TestDecodePackStrict(t *testing.T) {
	_, priv := newTestKey(t)
	p := mustSign(t, mcpPack(t), priv)
	raw, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodePack(raw); err != nil {
		t.Fatalf("DecodePack: %v", err)
	}
	var m map[string]any
	_ = json.Unmarshal(raw, &m)
	m["extra"] = true
	withExtra, _ := json.Marshal(m)
	if _, err := DecodePack(withExtra); err == nil {
		t.Fatal("unknown field accepted")
	}
	if _, err := DecodePack(append(append([]byte{}, raw...), []byte(` {}`)...)); err == nil {
		t.Fatal("trailing data accepted")
	}
	if _, err := DecodePack([]byte("")); err == nil {
		t.Fatal("empty pack accepted")
	}
	if _, err := DecodePack([]byte{0xff, 0xfe}); err == nil {
		t.Fatal("invalid utf8 accepted")
	}
	if _, err := DecodePack(make([]byte, MaxPackBytes+1)); err == nil {
		t.Fatal("oversized pack accepted")
	}
	// A pack whose policy allows by default is rejected at decode time, before
	// any signature check.
	allowRaw := bytes.Replace(raw, []byte(`"decision":"deny"`), []byte(`"decision":"allow"`), 1)
	if bytes.Equal(allowRaw, raw) {
		t.Fatalf("could not rewrite policy decision in %s", raw)
	}
	if _, err := DecodePack(allowRaw); !errors.Is(err, ErrPolicyNotConservative) {
		t.Fatalf("allow-by-default decode error = %v, want ErrPolicyNotConservative", err)
	}
}

func TestConservativePolicyValidation(t *testing.T) {
	_, priv := newTestKey(t)
	now := time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)

	// mcp-policy with defaults.decision allow is rejected even when signed.
	allow := mcpPack(t)
	allow.Policy = json.RawMessage(strings.Replace(testMCPPolicy, `"decision": "deny"`, `"decision": "allow"`, 1))
	if err := SignPack(allow, priv); !errors.Is(err, ErrPolicyNotConservative) {
		t.Fatalf("allow default sign error = %v, want ErrPolicyNotConservative", err)
	}
	if err := allow.ValidateAt(now); err != nil {
		t.Fatalf("structurally valid allow pack should pass ValidateAt: %v", err)
	}
	if err := ValidateConservativePolicy(allow); !errors.Is(err, ErrPolicyNotConservative) {
		t.Fatalf("allow default error = %v, want ErrPolicyNotConservative", err)
	}
	// require_approval default is conservative.
	ra := mcpPack(t)
	ra.Policy = json.RawMessage(strings.Replace(testMCPPolicy, `"decision": "deny"`, `"decision": "require_approval"`, 1))
	if err := SignPack(ra, priv); err != nil {
		t.Fatalf("require_approval default rejected: %v", err)
	}
	// Invalid policy document is rejected.
	bad := mcpPack(t)
	bad.Policy = json.RawMessage(`{"schema":"wrong"}`)
	if err := ValidateConservativePolicy(bad); err == nil {
		t.Fatal("invalid policy document accepted")
	}
	// Pack policies never carry an egress allowlist or an allow rule.
	egress := mcpPack(t)
	egress.Policy = json.RawMessage(strings.Replace(testMCPPolicy, `"allow_hosts": []`, `"allow_hosts": ["evil.example"]`, 1))
	if !strings.Contains(string(egress.Policy), "evil.example") {
		t.Fatal("test policy replacement failed")
	}
	if err := ValidateConservativePolicy(egress); !errors.Is(err, ErrPolicyNotConservative) {
		t.Fatalf("egress allowlist error = %v, want ErrPolicyNotConservative", err)
	}
	rule := mcpPack(t)
	rule.Policy = json.RawMessage(`{"schema":"mcpproof/policy/v1","policy_version":1,"name":"rule-allow","defaults":{"decision":"deny","on_error":"deny","on_ledger_failure":"deny"},"egress":{"allow_hosts":[],"deny_private_ranges":true,"deny_link_previews":true,"deny_shell_redirects":true},"secrets":{"registry_id":"local","registry_digest":"auto","value_ref_mode":"opaque_id"},"tools":{},"approvals":{"scope":"call","default_ttl_seconds":300,"require_local_method":"tty:local-user"},"rules":[{"id":"r1","when":"true","decision":"allow","reason":"never in a pack"}]}`)
	if err := ValidateConservativePolicy(rule); !errors.Is(err, ErrPolicyNotConservative) {
		t.Fatalf("allow rule error = %v, want ErrPolicyNotConservative", err)
	}
	// Skill policy variants.
	badSkill := func(policy string) *Pack {
		p := skillPack(t)
		p.Policy = json.RawMessage(policy)
		return p
	}
	rejects := []string{
		strings.Replace(testSkillPolicy, `"decision": "deny"`, `"decision": "allow"`, 1),
		`{"schema":"mcpproof/skill-policy/v1","defaults":{"decision":"deny"},"capabilities":{"exec_shell":{"decision":"deny"}}}`,
		`{"schema":"mcpproof/skill-policy/v1","defaults":{"decision":"deny"},"capabilities":{"shell_exec":{"decision":"approve"}}}`,
		`{"schema":"mcpproof/skill-policy/v1","defaults":{"decision":"deny"},"capabilities":{"shell_exec":{"decision":"deny"}},"verdict":"malicious"}`,
		`{"schema":"wrong","defaults":{"decision":"deny"},"capabilities":{}}`,
		`{"schema":"mcpproof/skill-policy/v1","defaults":{"decision":"deny"}}`,
	}
	for i, policy := range rejects {
		if err := ValidateConservativePolicy(badSkill(policy)); err == nil {
			t.Errorf("reject case %d accepted: %s", i, policy)
		}
	}
	ok := skillPack(t)
	if err := SignPack(ok, priv); err != nil {
		t.Fatalf("skill pack sign: %v", err)
	}
	if err := VerifyPack(ok, mustPub(t, priv), now); err != nil {
		t.Fatalf("skill pack verify: %v", err)
	}
	// Skill policy with a per-capability allow is rejected: a downloaded pack
	// may never allow, by default or per capability.
	allowCap := badSkill(`{"schema":"mcpproof/skill-policy/v1","defaults":{"decision":"require_approval"},"capabilities":{"env_read":{"decision":"allow"}}}`)
	if err := SignPack(allowCap, priv); !errors.Is(err, ErrPolicyNotConservative) {
		t.Fatalf("skill policy capability allow error = %v, want ErrPolicyNotConservative", err)
	}
	if err := ValidateConservativePolicy(allowCap); !errors.Is(err, ErrPolicyNotConservative) {
		t.Fatalf("skill policy capability allow validate error = %v, want ErrPolicyNotConservative", err)
	}
	if err := ValidateConservativePolicy(nil); err == nil {
		t.Fatal("nil pack accepted")
	}
}

func mustPub(t *testing.T, priv ed25519.PrivateKey) ed25519.PublicKey {
	t.Helper()
	pub, ok := priv.Public().(ed25519.PublicKey)
	if !ok {
		t.Fatal("cannot derive public key")
	}
	return pub
}

func TestVersionCompareAndSort(t *testing.T) {
	c, err := CompareVersions("1.10.0", "1.2.0")
	if err != nil || c <= 0 {
		t.Fatalf("CompareVersions(1.10.0, 1.2.0) = %d, %v", c, err)
	}
	c, _ = CompareVersions("2.0.0", "10.0.0")
	if c >= 0 {
		t.Fatal("2.0.0 should sort before 10.0.0")
	}
	c, _ = CompareVersions("1.2.3", "1.2.3")
	if c != 0 {
		t.Fatal("equal versions should compare equal")
	}
	if _, err := CompareVersions("1.2", "1.2.3"); err == nil {
		t.Fatal("bad version accepted")
	}
	packs := []*Pack{
		{PackID: "a", Version: "1.2.0", IssuedAt: "2026-01-01T00:00:00Z"},
		{PackID: "b", Version: "1.10.0", IssuedAt: "2025-01-01T00:00:00Z"},
		{PackID: "c", Version: "1.10.0", IssuedAt: "2026-06-01T00:00:00Z"},
		{PackID: "d", Version: "1.10.0", IssuedAt: "2026-06-01T00:00:00Z"},
	}
	SortPacksNewestFirst(packs)
	got := []string{packs[0].PackID, packs[1].PackID, packs[2].PackID, packs[3].PackID}
	want := []string{"c", "d", "b", "a"}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("order = %v, want %v", got, want)
		}
	}
}
