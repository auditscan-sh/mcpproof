package policypack

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writePackFile(t *testing.T, dir, file string, p *Pack) {
	t.Helper()
	raw, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, file), raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

func variantPack(t *testing.T, version, packID, issuedAt, expiresAt string, target Target) *Pack {
	t.Helper()
	p := mcpPack(t)
	p.Version = version
	p.PackID = packID
	p.IssuedAt = issuedAt
	p.ExpiresAt = expiresAt
	p.Target = target
	return p
}

func storeTarget() Target {
	return Target{
		Kind:           KindMCPPolicy,
		IdentityDigest: testDigestA,
		ServerName:     "demo-server",
		ToolNames:      []string{"read_note", "write_note"},
	}
}

func TestStoreSelectHighestValidPack(t *testing.T) {
	pub, priv := newTestKey(t)
	_, otherPriv := newTestKey(t)
	dir := t.TempDir()
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	baseTarget := storeTarget()

	mk := func(version, id, issued, expires string, mut func(*Target)) *Pack {
		tgt := baseTarget
		if mut != nil {
			mut(&tgt)
		}
		return variantPack(t, version, id, issued, expires, tgt)
	}
	writePackFile(t, dir, "01-v1.0.0.json", mustSign(t, mk("1.0.0", "pack-1", "2026-01-01T00:00:00Z", "2027-06-01T00:00:00Z", nil), priv))
	writePackFile(t, dir, "02-v1.10.0.json", mustSign(t, mk("1.10.0", "pack-2", "2026-02-01T00:00:00Z", "2027-06-01T00:00:00Z", nil), priv))
	writePackFile(t, dir, "03-v1.2.0.json", mustSign(t, mk("1.2.0", "pack-3", "2026-03-01T00:00:00Z", "2027-06-01T00:00:00Z", nil), priv))
	// Expired.
	writePackFile(t, dir, "04-v2.0.0-expired.json", mustSign(t, mk("2.0.0", "pack-4", "2025-01-01T00:00:00Z", "2026-01-01T00:00:00Z", nil), priv))
	// Signed by an untrusted key.
	writePackFile(t, dir, "05-v3.0.0-untrusted.json", mustSign(t, mk("3.0.0", "pack-5", "2026-01-01T00:00:00Z", "2027-06-01T00:00:00Z", nil), otherPriv))
	// Different identity digest.
	writePackFile(t, dir, "06-v4.0.0-other-target.json", mustSign(t, mk("4.0.0", "pack-6", "2026-01-01T00:00:00Z", "2027-06-01T00:00:00Z", func(tg *Target) { tg.IdentityDigest = testDigestC }), priv))
	// Pinned to a different tool manifest.
	writePackFile(t, dir, "07-v1.11.0-other-manifest.json", mustSign(t, mk("1.11.0", "pack-7", "2026-01-01T00:00:00Z", "2027-06-01T00:00:00Z", func(tg *Target) { tg.ToolManifestDigest = testDigestC }), priv))
	// Pinned to the matching tool manifest.
	writePackFile(t, dir, "08-v1.12.0-matching-manifest.json", mustSign(t, mk("1.12.0", "pack-8", "2026-01-01T00:00:00Z", "2027-06-01T00:00:00Z", func(tg *Target) { tg.ToolManifestDigest = testDigestB }), priv))
	// Same version as 1.12.0, later issued_at, must win.
	writePackFile(t, dir, "09-v1.12.0-later.json", mustSign(t, mk("1.12.0", "pack-9", "2026-06-01T00:00:00Z", "2027-06-01T00:00:00Z", func(tg *Target) { tg.ToolManifestDigest = testDigestB }), priv))
	// Same version, earlier issued_at, lower pack id: still loses to pack-9.
	writePackFile(t, dir, "10-v1.12.0-earlier-issued.json", mustSign(t, mk("1.12.0", "pack-0", "2026-05-01T00:00:00Z", "2027-06-01T00:00:00Z", func(tg *Target) { tg.ToolManifestDigest = testDigestB }), priv))
	// Skill pack with the same identity digest must not match an mcp-policy target.
	writePackFile(t, dir, "11-skill.json", mustSign(t, skillPack(t), priv))
	// Tampered file: signature made before policy was edited.
	orig := mustSign(t, mk("9.0.0", "pack-tampered", "2026-01-01T00:00:00Z", "2027-06-01T00:00:00Z", nil), priv)
	tampered := *orig
	tampered.Target.ToolNames = []string{"read_note"}
	writePackFile(t, dir, "12-tampered.json", &tampered)
	// Structurally invalid JSON.
	if err := os.WriteFile(filepath.Join(dir, "13-bad.json"), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Ignored non-json entries and directories.
	if err := os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("ignore me"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "subdir.json"), 0o700); err != nil {
		t.Fatal(err)
	}

	keys, err := NewTrustedKeySet(pub)
	if err != nil {
		t.Fatal(err)
	}
	store := NewStore(dir, keys)
	store.Now = now

	// Target with matching manifest digest: 1.12.0 later issued_at wins.
	tgt := Target{Kind: KindMCPPolicy, IdentityDigest: testDigestA, ToolManifestDigest: testDigestB}
	p, err := store.Select(tgt)
	if err != nil {
		t.Fatalf("Select: %v", err)
	}
	if p.PackID != "pack-9" || p.Version != "1.12.0" {
		t.Fatalf("selected %s %s, want pack-9 1.12.0", p.PackID, p.Version)
	}
	_, policyRaw, err := store.SelectPolicy(tgt)
	if err != nil || !strings.Contains(string(policyRaw), "pack-policy") {
		t.Fatalf("SelectPolicy: %v %s", err, policyRaw)
	}

	// Target with an unconstrained manifest still matches the highest valid
	// pack (1.12.0; pack-9 wins on later issued_at over pack-0).
	p, err = store.Select(Target{Kind: KindMCPPolicy, IdentityDigest: testDigestA})
	if err != nil || p.PackID != "pack-9" {
		t.Fatalf("unconstrained select = %v, %v", p, err)
	}

	// Target pinned to an unknown manifest: packs pinned to a different
	// manifest are skipped, unpinned packs still match; highest is 1.10.0.
	otherManifest := "sha256:" + strings.Repeat("d", 64)
	p, err = store.Select(Target{Kind: KindMCPPolicy, IdentityDigest: testDigestA, ToolManifestDigest: otherManifest})
	if err != nil || p.PackID != "pack-2" {
		t.Fatalf("other manifest select = %v, %v", p, err)
	}

	// Kind isolation: the skill pack matches only the skill-policy target.
	if sp, err := store.Select(Target{Kind: KindSkillPolicy, IdentityDigest: testDigestA}); err != nil || sp.PackID != "pack-skill-1" {
		t.Fatalf("skill target select = %v, %v", sp, err)
	}
	if _, err := store.Select(Target{Kind: KindSkillPolicy, IdentityDigest: testDigestC}); !errors.Is(err, ErrNoMatchingPack) {
		t.Fatalf("unmatched skill target error = %v, want ErrNoMatchingPack", err)
	}
	// No matching identity.
	if _, err := store.Select(Target{Kind: KindMCPPolicy, IdentityDigest: "sha256:" + strings.Repeat("e", 64)}); !errors.Is(err, ErrNoMatchingPack) {
		t.Fatalf("unknown identity error = %v, want ErrNoMatchingPack", err)
	}
	// Invalid target inputs.
	for _, bad := range []Target{
		{Kind: "bogus", IdentityDigest: testDigestA},
		{Kind: KindMCPPolicy, IdentityDigest: "nope"},
		{Kind: KindMCPPolicy, IdentityDigest: testDigestA, ToolManifestDigest: "nope"},
	} {
		if _, err := store.Select(bad); err == nil {
			t.Errorf("bad target accepted: %+v", bad)
		}
	}

	// LoadValid reports valid packs and rejects the bad ones.
	valid, rejected, err := store.LoadValid()
	if err != nil {
		t.Fatalf("LoadValid: %v", err)
	}
	// Valid: 1.0.0, 1.10.0, 1.2.0, 1.11.0-other-manifest, 1.12.0 x3, skill.
	if len(valid) != 9 {
		t.Fatalf("valid count = %d, want 9", len(valid))
	}
	rejFiles := map[string]bool{}
	for _, r := range rejected {
		rejFiles[r.File] = true
	}
	for _, want := range []string{"04-v2.0.0-expired.json", "05-v3.0.0-untrusted.json", "12-tampered.json", "13-bad.json"} {
		if !rejFiles[want] {
			t.Errorf("expected %s in rejected list, got %v", want, rejected)
		}
	}
	if len(rejected) != 4 {
		t.Errorf("rejected count = %d, want 4: %v", len(rejected), rejected)
	}
	for _, r := range rejected {
		if strings.Contains(r.Reason, "token") {
			t.Errorf("unexpected reason %q", r.Reason)
		}
	}

	// After all packs for the identity expire, Select returns ErrNoMatchingPack.
	store.Now = time.Date(2028, 1, 1, 0, 0, 0, 0, time.UTC)
	if _, err := store.Select(tgt); !errors.Is(err, ErrNoMatchingPack) {
		t.Fatalf("all-expired select error = %v, want ErrNoMatchingPack", err)
	}

	// Store misconfiguration.
	if _, err := NewStore(dir, nil).Select(tgt); err == nil {
		t.Error("nil key store selected")
	}
	emptyKeys := &TrustedKeySet{}
	if _, _, err := NewStore(dir, emptyKeys).LoadValid(); err == nil {
		t.Error("empty key store loaded")
	}
	if _, _, err := NewStore("", keys).LoadValid(); err == nil {
		t.Error("empty dir store loaded")
	}
	if _, err := NewStore(filepath.Join(dir, "missing"), keys).Select(tgt); err == nil {
		t.Error("missing dir store selected")
	}
	var nilStore *Store
	if _, _, err := nilStore.LoadValid(); err == nil {
		t.Error("nil store loaded")
	}
}

func TestStoreSkillPolicyPack(t *testing.T) {
	pub, priv := newTestKey(t)
	dir := t.TempDir()
	sp := variantPack(t, "1.0.0", "skill-1", "2026-12-01T00:00:00Z", "", Target{Kind: KindSkillPolicy, IdentityDigest: testDigestA, Name: "demo-skill"})
	sp.Kind = KindSkillPolicy
	sp.Policy = json.RawMessage(testSkillPolicy)
	writePackFile(t, dir, "skill.json", mustSign(t, sp, priv))
	keys, _ := NewTrustedKeySet(pub)
	store := NewStore(dir, keys)
	store.Now = time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)
	p, err := store.Select(Target{Kind: KindSkillPolicy, IdentityDigest: testDigestA})
	if err != nil {
		t.Fatalf("Select skill: %v", err)
	}
	if p.Kind != KindSkillPolicy || p.Target.Name != "demo-skill" {
		t.Fatalf("unexpected skill pack: %+v", p)
	}
	// A pack with no expires_at is never expired.
	store.Now = time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC)
	if _, err := store.Select(Target{Kind: KindSkillPolicy, IdentityDigest: testDigestA}); err != nil {
		t.Fatalf("non-expiring pack rejected: %v", err)
	}
}

func TestStoreIgnoresSymlinksAndOversized(t *testing.T) {
	pub, priv := newTestKey(t)
	dir := t.TempDir()
	real := mustSign(t, variantPack(t, "1.0.0", "pack-1", "2026-01-01T00:00:00Z", "", storeTarget()), priv)
	realPath := filepath.Join(dir, "real.json")
	writePackFile(t, dir, "real.json", real)
	// Symlink (or Windows copy fallback) must not be followed as a pack.
	if err := os.Symlink(realPath, filepath.Join(dir, "link.json")); err == nil {
		keys, _ := NewTrustedKeySet(pub)
		_, rejected, err := NewStore(dir, keys).LoadValid()
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range rejected {
			if r.File == "link.json" && r.Reason != "not a regular file" {
				t.Errorf("symlink reason = %q", r.Reason)
			}
		}
	}
	// Oversized file is rejected without reading it into a pack.
	big := make([]byte, MaxPackBytes+1)
	if err := os.WriteFile(filepath.Join(dir, "big.json"), big, 0o600); err != nil {
		t.Fatal(err)
	}
	keys, _ := NewTrustedKeySet(pub)
	_, rejected, err := NewStore(dir, keys).LoadValid()
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, r := range rejected {
		if r.File == "big.json" && strings.Contains(r.Reason, "exceeds") {
			found = true
		}
	}
	if !found {
		t.Errorf("oversized file not rejected properly: %v", rejected)
	}
}
