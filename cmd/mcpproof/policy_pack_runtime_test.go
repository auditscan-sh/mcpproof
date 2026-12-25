package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/auditscan-sh/mcpproof/internal/lock"
	"github.com/auditscan-sh/mcpproof/internal/lockfile"
	"github.com/auditscan-sh/mcpproof/internal/policypack"
)

const runtimeTestPolicy = `{
  "schema": "mcpproof/policy/v1",
  "policy_version": 1,
  "name": "from-pack",
  "defaults": {"decision": "deny", "on_error": "deny", "on_ledger_failure": "deny"},
  "egress": {"allow_hosts": [], "deny_private_ranges": true, "deny_link_previews": true, "deny_shell_redirects": true},
  "secrets": {"registry_id": "local", "registry_digest": "auto", "value_ref_mode": "opaque_id"},
  "tools": {"read_note": {"effect": "read", "privileged": false, "require_approval_when_untrusted": false}},
  "approvals": {"scope": "call", "default_ttl_seconds": 300, "require_local_method": "tty:local-user"}
}`

func runtimeTestKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

func writeRuntimePublicKey(t *testing.T, dir string, pub ed25519.PublicKey) string {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "trusted.pub")
	data := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func runtimeTestLock() *lockfile.Lock {
	return &lockfile.Lock{
		Servers: map[string]lockfile.Server{
			"notes": {
				Identity: lock.Identity{ServerName: "notes", ServerVersion: "1.0.0"},
				Tools:    []lock.ToolHashes{{Name: "read_note"}, {Name: "write_note"}},
			},
		},
	}
}

func runtimeTestPack(t *testing.T, version, serverName string, toolNames []string, priv ed25519.PrivateKey, expires string) *policypack.Pack {
	t.Helper()
	p := &policypack.Pack{
		Schema:      policypack.SchemaV1,
		PackID:      "pack-" + version + "-" + serverName,
		Version:     version,
		Kind:        policypack.KindMCPPolicy,
		Target:      policypack.Target{Kind: "mcp-server", IdentityDigest: "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", ServerName: serverName, ToolNames: toolNames},
		Policy:      json.RawMessage(runtimeTestPolicy),
		IssuedAt:    "2026-12-25T00:00:00Z",
		ExpiresAt:   expires,
		Issuer:      "auditscan-test",
		Alg:         "ed25519",
		Limitations: []string{"test_only"},
	}
	if err := policypack.SignPack(p, priv); err != nil {
		t.Fatalf("SignPack: %v", err)
	}
	return p
}

func writeRuntimePack(t *testing.T, dir, name string, p *policypack.Pack) string {
	t.Helper()
	data, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestResolveRuntimePolicyPackDirectSelection(t *testing.T) {
	origNow := now
	now = func() time.Time { return time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC) }
	t.Cleanup(func() { now = origNow })
	pub, priv := runtimeTestKey(t)
	dir := t.TempDir()
	keyPath := writeRuntimePublicKey(t, dir, pub)
	packPath := writeRuntimePack(t, dir, "pack.json", runtimeTestPack(t, "1", "notes", []string{"read_note", "write_note"}, priv, "2027-01-01T00:00:00Z"))
	lock := runtimeTestLock()

	var stderr strings.Builder
	pol, err := resolveRuntimePolicy(wrapOptions{policyPackPath: packPath, policyPackKey: keyPath}, lock, "notes", &stderr)
	if err != nil {
		t.Fatalf("resolve pack: %v", err)
	}
	if pol.Name != "from-pack" || pol.Tools["read_note"].Effect != "read" {
		t.Fatalf("resolved policy = %+v", pol)
	}
	if !strings.Contains(stderr.String(), "policy pack=pack-1-notes version=1") {
		t.Fatalf("stderr = %q", stderr.String())
	}

	// Local policy wins over pack flags.
	localPath := filepath.Join(dir, "local.json")
	if err := os.WriteFile(localPath, []byte(runtimeTestPolicy), 0o600); err != nil {
		t.Fatal(err)
	}
	stderr.Reset()
	pol, err = resolveRuntimePolicy(wrapOptions{policyPath: localPath, policyPackPath: packPath, policyPackKey: keyPath}, lock, "notes", &stderr)
	if err != nil || pol.Name != "from-pack" {
		t.Fatalf("local override: pol=%+v err=%v", pol, err)
	}
	if !strings.Contains(stderr.String(), "local policy") {
		t.Fatalf("local override stderr = %q", stderr.String())
	}

	// Tampered pack -> conservative deny-by-default baseline.
	tamperedPath := filepath.Join(dir, "tampered.json")
	raw, _ := os.ReadFile(packPath)
	if err := os.WriteFile(tamperedPath, []byte(strings.Replace(string(raw), `"version": "1"`, `"version": "2"`, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	stderr.Reset()
	pol, err = resolveRuntimePolicy(wrapOptions{policyPackPath: tamperedPath, policyPackKey: keyPath}, lock, "notes", &stderr)
	if err != nil {
		t.Fatalf("tampered pack should fall back: %v", err)
	}
	if pol.Defaults.Decision != "deny" || len(pol.Tools) != 0 || len(pol.Egress.AllowHosts) != 0 {
		t.Fatalf("baseline policy not conservative: %+v", pol)
	}
	if !strings.Contains(stderr.String(), "conservative deny-by-default baseline") {
		t.Fatalf("fallback stderr = %q", stderr.String())
	}

	// Wrong server name -> baseline.
	wrongServer := writeRuntimePack(t, dir, "wrong-server.json", runtimeTestPack(t, "1", "other", []string{"read_note", "write_note"}, priv, "2027-01-01T00:00:00Z"))
	stderr.Reset()
	pol, err = resolveRuntimePolicy(wrapOptions{policyPackPath: wrongServer, policyPackKey: keyPath}, lock, "notes", &stderr)
	if err != nil || len(pol.Tools) != 0 {
		t.Fatalf("wrong server pack: pol=%+v err=%v", pol, err)
	}

	// Expired pack -> baseline.
	expired := writeRuntimePack(t, dir, "expired.json", runtimeTestPack(t, "1", "notes", []string{"read_note", "write_note"}, priv, "2026-12-25T06:00:00Z"))
	stderr.Reset()
	pol, err = resolveRuntimePolicy(wrapOptions{policyPackPath: expired, policyPackKey: keyPath}, lock, "notes", &stderr)
	if err != nil || len(pol.Tools) != 0 {
		t.Fatalf("expired pack: pol=%+v err=%v", pol, err)
	}
}

func TestResolveRuntimePolicyPackDirectorySelection(t *testing.T) {
	origNow := now
	now = func() time.Time { return time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC) }
	t.Cleanup(func() { now = origNow })
	pub, priv := runtimeTestKey(t)
	dir := t.TempDir()
	keyPath := writeRuntimePublicKey(t, dir, pub)
	packDir := filepath.Join(dir, "packs")
	if err := os.Mkdir(packDir, 0o700); err != nil {
		t.Fatal(err)
	}
	writeRuntimePack(t, packDir, "v1.json", runtimeTestPack(t, "1", "notes", []string{"read_note", "write_note"}, priv, "2027-01-01T00:00:00Z"))
	writeRuntimePack(t, packDir, "v2.json", runtimeTestPack(t, "2", "notes", []string{"read_note", "write_note"}, priv, "2027-01-01T00:00:00Z"))
	writeRuntimePack(t, packDir, "other.json", runtimeTestPack(t, "9", "other", []string{"read_note"}, priv, "2027-01-01T00:00:00Z"))
	lock := runtimeTestLock()

	var stderr strings.Builder
	opts := wrapOptions{policyPackDir: packDir, policyPackKey: keyPath}
	pol, err := resolveRuntimePolicy(opts, lock, "notes", &stderr)
	if err != nil || pol.Name != "from-pack" {
		t.Fatalf("dir select: pol=%+v err=%v", pol, err)
	}
	if !strings.Contains(stderr.String(), "version=2") {
		t.Fatalf("expected newest matching pack v2, stderr=%q", stderr.String())
	}

	// Digest filter that matches none -> baseline.
	stderr.Reset()
	opts.policyPackDigest = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	pol, err = resolveRuntimePolicy(opts, lock, "notes", &stderr)
	if err != nil || len(pol.Tools) != 0 {
		t.Fatalf("digest filter baseline: pol=%+v err=%v", pol, err)
	}

	// Missing key file is a configuration error, not a silent baseline.
	if _, err := resolveRuntimePolicy(wrapOptions{policyPackDir: packDir, policyPackKey: filepath.Join(dir, "missing.pub")}, lock, "notes", &stderr); err == nil {
		t.Fatal("missing policy pack key accepted")
	}
}

func TestValidatePackPolicyOptions(t *testing.T) {
	good := wrapOptions{policyPackPath: "p.json", policyPackKey: "k.pub"}
	if err := validatePackPolicyOptions(good); err != nil {
		t.Fatalf("good options: %v", err)
	}
	bad := []wrapOptions{
		{policyPackKey: "k.pub"},
		{policyPackPath: "p.json"},
		{policyPackPath: "p.json", policyPackDir: "d", policyPackKey: "k.pub"},
		{policyPackPath: "p.json", policyPackKey: "k.pub", policyPackDigest: "sha256:short"},
	}
	for i, opts := range bad {
		if err := validatePackPolicyOptions(opts); err == nil {
			t.Errorf("case %d accepted: %+v", i, opts)
		}
	}
	// Local policy wins and does not require pack options.
	if err := validatePackPolicyOptions(wrapOptions{policyPath: "local.json", policyPackPath: "p.json"}); err != nil {
		t.Fatalf("local override flags: %v", err)
	}
}
