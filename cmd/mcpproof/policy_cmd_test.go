package main

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/auditscan-sh/mcpproof/internal/policy"
	"github.com/auditscan-sh/mcpproof/internal/policypack"
)

func cmdWritePackFile(t *testing.T, dir, name string, p *policypack.Pack) string {
	t.Helper()
	raw, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, append(raw, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestPolicyHelpAndUsageErrors(t *testing.T) {
	helpCases := []struct {
		args []string
		want []string
	}{
		{[]string{"help", "policy"}, []string{"usage: mcpproof policy", "init", "pack"}},
		{[]string{"policy", "--help"}, []string{"usage: mcpproof policy", "init", "pack"}},
		{[]string{"policy", "-h"}, []string{"usage: mcpproof policy"}},
		{[]string{"policy", "help"}, []string{"usage: mcpproof policy"}},
		{[]string{"policy", "init", "--help"}, []string{"usage: mcpproof policy init", "--lock", "--server", "--registry-id", "--out", "--force"}},
		{[]string{"policy", "pack", "--help"}, []string{"usage: mcpproof policy pack", "pull", "verify", "list"}},
		{[]string{"policy", "pack", "help"}, []string{"usage: mcpproof policy pack"}},
		{[]string{"policy", "pack", "pull", "--help"}, []string{"usage: mcpproof policy pack pull", "--kind", "--digest", "--auditscan-url", "--cache-dir", "--public-key", "--out", "--force"}},
		{[]string{"policy", "pack", "verify", "--help"}, []string{"usage: mcpproof policy pack verify", "--pack", "--public-key"}},
		{[]string{"policy", "pack", "list", "--help"}, []string{"usage: mcpproof policy pack list", "--dir", "--public-key"}},
	}
	for _, tc := range helpCases {
		code, stdout, stderr := runCLI(tc.args, "")
		if code != 0 || stderr != "" {
			t.Errorf("%v: code=%d stderr=%q", tc.args, code, stderr)
			continue
		}
		for _, want := range tc.want {
			if !strings.Contains(stdout, want) {
				t.Errorf("%v: stdout missing %q", tc.args, want)
			}
		}
	}
	// "policy pack" with no subcommand is a usage error on stderr.
	code, stdout, stderr := runCLI([]string{"policy", "pack"}, "")
	if code != 2 || stdout != "" || !strings.Contains(stderr, "usage: mcpproof policy pack") {
		t.Errorf("policy pack bare: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}

	usageErrs := []struct {
		args []string
		want string
		use  string
	}{
		{[]string{"policy"}, "usage: mcpproof policy", "usage: mcpproof policy"},
		{[]string{"policy", "pack"}, "usage: mcpproof policy pack", "usage: mcpproof policy pack"},
		{[]string{"policy", "bogus"}, `unknown subcommand "bogus"`, "usage: mcpproof policy"},
		{[]string{"policy", "pack", "bogus"}, `unknown subcommand "bogus"`, "usage: mcpproof policy pack"},
		{[]string{"policy", "init", "--bogus"}, `unknown flag "--bogus"`, "usage: mcpproof policy init"},
		{[]string{"policy", "init"}, "--server is required", "usage: mcpproof policy init"},
		{[]string{"policy", "init", "--server", ""}, "invalid --server", "usage: mcpproof policy init"},
		{[]string{"policy", "init", "--server", "demo", "extra"}, `unexpected argument "extra"`, "usage: mcpproof policy init"},
		{[]string{"policy", "init", "--server", "demo", "--registry-id="}, "invalid --registry-id", "usage: mcpproof policy init"},
		{[]string{"policy", "pack", "pull"}, "--kind is required", "usage: mcpproof policy pack pull"},
		{[]string{"policy", "pack", "pull", "--kind", "bogus", "--digest", cmdDigestA}, `invalid --kind "bogus"`, "usage: mcpproof policy pack pull"},
		{[]string{"policy", "pack", "pull", "--kind", "mcp-policy", "--digest", "nope"}, `invalid --digest "nope"`, "usage: mcpproof policy pack pull"},
		{[]string{"policy", "pack", "pull", "--kind", "mcp-policy"}, "--digest is required", "usage: mcpproof policy pack pull"},
		{[]string{"policy", "pack", "pull", "--kind"}, "requires a value", "usage: mcpproof policy pack pull"},
		{[]string{"policy", "pack", "verify"}, "--pack is required", "usage: mcpproof policy pack verify"},
		{[]string{"policy", "pack", "verify", "--pack", "x"}, "--public-key is required", "usage: mcpproof policy pack verify"},
		{[]string{"policy", "pack", "list"}, "--dir is required", "usage: mcpproof policy pack list"},
		{[]string{"policy", "pack", "list", "--dir", "x"}, "--public-key is required", "usage: mcpproof policy pack list"},
	}
	for _, tc := range usageErrs {
		code, stdout, stderr := runCLI(tc.args, "")
		if code != 2 || stdout != "" {
			t.Errorf("%v: code=%d stdout=%q, want usage error", tc.args, code, stdout)
			continue
		}
		if !strings.Contains(stderr, tc.want) || !strings.Contains(stderr, tc.use) {
			t.Errorf("%v: stderr=%q, want %q and %q", tc.args, stderr, tc.want, tc.use)
		}
	}
}

func TestPolicyInitCLI(t *testing.T) {
	withFixedNow(t, time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC))
	lockPath := cmdTestLock(t, "read_file", "get_weather", "write_file", "delete_file", "run_command", "fetch_url", "frobnicate")
	digest := "sha256:" + strings.Repeat("a", 64)

	code, stdout, stderr := runCLI([]string{"policy", "init", "--lock", lockPath, "--server", "demo"}, "")
	if code != 0 || stderr != "" {
		t.Fatalf("policy init: code=%d stderr=%q", code, stderr)
	}
	p, err := policy.Parse([]byte(stdout))
	if err != nil {
		t.Fatalf("Parse generated policy: %v\n%s", err, stdout)
	}
	if err := p.BindRegistry("local", digest); err != nil {
		t.Fatalf("BindRegistry: %v", err)
	}
	wantTools := map[string]struct {
		effect     string
		privileged bool
	}{
		"read_file":   {"read", false},
		"get_weather": {"read", false},
		"write_file":  {"write", true},
		"delete_file": {"delete", true},
		"run_command": {"exec", true},
		"fetch_url":   {"net", true},
	}
	if len(p.Tools) != len(wantTools) {
		t.Fatalf("tools = %+v", p.Tools)
	}
	for name, want := range wantTools {
		tp, ok := p.Tools[name]
		if !ok || tp.Effect != want.effect || tp.Privileged != want.privileged {
			t.Errorf("tool %s = %+v, want %+v", name, tp, want)
		}
	}
	if _, ok := p.Tools["frobnicate"]; ok {
		t.Error("unclassified tool present in policy")
	}
	if len(p.Rules) != 4 {
		t.Fatalf("rules = %d, want 4: %+v", len(p.Rules), p.Rules)
	}
	for _, r := range p.Rules {
		if r.Decision != "require_approval" {
			t.Errorf("rule %s decision = %s", r.ID, r.Decision)
		}
	}
	if p.Defaults.Decision != "deny" || p.Approvals.DefaultTTLSeconds != 300 {
		t.Errorf("defaults/approvals = %+v %+v", p.Defaults, p.Approvals)
	}

	// Custom registry id is honored and bound.
	code, stdout, stderr = runCLI([]string{"policy", "init", "--lock=" + lockPath, "--server=demo", "--registry-id", "team-reg"}, "")
	if code != 0 || stderr != "" {
		t.Fatalf("policy init custom registry: code=%d stderr=%q", code, stderr)
	}
	p2, err := policy.Parse([]byte(stdout))
	if err != nil {
		t.Fatal(err)
	}
	if err := p2.BindRegistry("team-reg", digest); err != nil {
		t.Fatalf("BindRegistry(team-reg): %v", err)
	}

	// --out writes; existing file is refused unless --force.
	outPath := filepath.Join(t.TempDir(), "policy.yaml")
	code, stdout, stderr = runCLI([]string{"policy", "init", "--lock", lockPath, "--server", "demo", "--out", outPath}, "")
	if code != 0 || stderr != "" || !strings.Contains(stdout, "wrote starter policy") {
		t.Fatalf("policy init --out: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	written, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(written), "# Generated by mcpproof policy init") || !strings.Contains(string(written), "schema: mcpproof/policy/v1") {
		t.Errorf("unexpected written policy:\n%s", written)
	}
	if err := os.WriteFile(outPath, []byte("sentinel"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr = runCLI([]string{"policy", "init", "--lock", lockPath, "--server", "demo", "--out", outPath}, "")
	if code != 1 || stdout != "" || !strings.Contains(stderr, "refusing to overwrite") {
		t.Fatalf("overwrite refusal: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	if cur, _ := os.ReadFile(outPath); string(cur) != "sentinel" {
		t.Error("refused overwrite modified the file")
	}
	code, _, stderr = runCLI([]string{"policy", "init", "--lock", lockPath, "--server", "demo", "--out", outPath, "--force"}, "")
	if code != 0 || stderr != "" {
		t.Fatalf("force overwrite: code=%d stderr=%q", code, stderr)
	}
	if cur, _ := os.ReadFile(outPath); !strings.Contains(string(cur), "schema: mcpproof/policy/v1") {
		t.Error("--force did not overwrite with policy")
	}

	// Missing lock, missing server, tampered lock, and bad output dir exit 1.
	code, _, stderr = runCLI([]string{"policy", "init", "--lock", filepath.Join(t.TempDir(), "missing.lock"), "--server", "demo"}, "")
	if code != 1 || !strings.Contains(stderr, "mcpproof: policy init:") {
		t.Errorf("missing lock: code=%d stderr=%q", code, stderr)
	}
	code, _, stderr = runCLI([]string{"policy", "init", "--lock", lockPath, "--server", "nope"}, "")
	if code != 1 || !strings.Contains(stderr, "not found") {
		t.Errorf("missing server: code=%d stderr=%q", code, stderr)
	}
	rawLock, err := os.ReadFile(lockPath)
	if err != nil {
		t.Fatal(err)
	}
	tampered := strings.Replace(string(rawLock), `"generated_by": "mcpproof/test"`, `"generated_by": "evil"`, 1)
	if tampered == string(rawLock) {
		// Compact JSON fallback.
		tampered = strings.Replace(string(rawLock), `"mcpproof/test"`, `"evil"`, 1)
	}
	if tampered == string(rawLock) {
		t.Fatalf("could not tamper lock: %s", rawLock)
	}
	tamperedPath := filepath.Join(t.TempDir(), "tampered.lock")
	_ = os.WriteFile(tamperedPath, []byte(tampered), 0o600)
	code, _, stderr = runCLI([]string{"policy", "init", "--lock", tamperedPath, "--server", "demo"}, "")
	if code != 1 || !strings.Contains(stderr, "integrity") {
		t.Errorf("tampered lock: code=%d stderr=%q", code, stderr)
	}
	code, _, stderr = runCLI([]string{"policy", "init", "--lock", lockPath, "--server", "demo", "--out", filepath.Join(t.TempDir(), "nodir", "p.yaml")}, "")
	if code != 1 || !strings.Contains(stderr, "write") {
		t.Errorf("bad --out dir: code=%d stderr=%q", code, stderr)
	}
}

func TestPolicyPackPullVerifyListCLI(t *testing.T) {
	withFixedNow(t, time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC))
	keyDir := t.TempDir()
	pub, priv := cmdKeyPair(t)
	pubPath := cmdWritePubPEM(t, keyDir, "pub.pem", pub)
	otherPub, otherPriv := cmdKeyPair(t)
	otherPubPath := cmdWritePubPEM(t, keyDir, "other.pem", otherPub)

	pack := cmdTestPack(t, "pack-mcp-1", "1.2.3", policypack.KindMCPPolicy, cmdDigestA, "2026-12-01T00:00:00Z", "2099-01-01T00:00:00Z", priv)
	srv := newCmdServer(t, pack, nil, pub)
	defer srv.Close()
	hexDigest := strings.TrimPrefix(cmdDigestA, "sha256:")

	// Pull with a pinned key: verifies without calling /v1/keys and caches.
	cacheDir := t.TempDir()
	code, stdout, stderr := runCLI([]string{
		"policy", "pack", "pull", "--kind", "mcp-policy", "--digest", cmdDigestA,
		"--auditscan-url", srv.server.URL, "--cache-dir", cacheDir, "--public-key", pubPath,
	}, "")
	if code != 0 || stderr != "" {
		t.Fatalf("pull pinned: code=%d stderr=%q", code, stderr)
	}
	var got policypack.Pack
	if err := json.Unmarshal([]byte(stdout), &got); err != nil {
		t.Fatalf("pull stdout not a pack: %v\n%s", err, stdout)
	}
	decoded, err := policypack.DecodePack([]byte(stdout))
	if err != nil {
		t.Fatalf("DecodePack(pull stdout): %v", err)
	}
	if err := policypack.VerifyPack(decoded, pub, time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)); err != nil {
		t.Fatalf("VerifyPack(pull stdout): %v", err)
	}
	if got.PackID != "pack-mcp-1" || got.Version != "1.2.3" || got.Kind != policypack.KindMCPPolicy {
		t.Errorf("pulled pack = %+v", got)
	}
	packCache := filepath.Join(cacheDir, "packs", "mcp-policy-"+hexDigest+".json")
	if _, err := os.Stat(packCache); err != nil {
		t.Errorf("pack not cached: %v", err)
	}
	if _, err := os.Stat(packCache + ".meta.json"); err != nil {
		t.Errorf("pack cache meta missing: %v", err)
	}
	if _, err := os.Stat(filepath.Join(cacheDir, "keys.json")); err == nil {
		t.Error("pinned-key pull should not have fetched /v1/keys")
	}

	// Pull without a pinned key fetches /v1/keys and caches them.
	cacheDir2 := t.TempDir()
	code, stdout, stderr = runCLI([]string{
		"policy", "pack", "pull", "--kind", "mcp-policy", "--digest", cmdDigestA,
		"--auditscan-url", srv.server.URL, "--cache-dir", cacheDir2,
	}, "")
	if code != 0 || stderr != "" {
		t.Fatalf("pull unpinned: code=%d stderr=%q", code, stderr)
	}
	if !strings.Contains(stdout, `"pack_id": "pack-mcp-1"`) {
		t.Errorf("unexpected unpinned pull output: %s", stdout)
	}
	if _, err := os.Stat(filepath.Join(cacheDir2, "keys.json")); err != nil {
		t.Errorf("fetched keys not cached: %v", err)
	}

	// Offline fallback (server 5xx) serves the cached, verified pack, including
	// in a fresh client that relies on persisted fetched keys.
	srv.set(func(s *cmdServer) { s.packStatus = http.StatusServiceUnavailable })
	code, stdout, stderr = runCLI([]string{
		"policy", "pack", "pull", "--kind", "mcp-policy", "--digest", cmdDigestA,
		"--auditscan-url", srv.server.URL, "--cache-dir", cacheDir2, "--public-key", pubPath,
	}, "")
	if code != 0 || stderr != "" || !strings.Contains(stdout, `"pack_id": "pack-mcp-1"`) {
		t.Fatalf("offline fallback pinned: code=%d stderr=%q stdout=%q", code, stderr, stdout)
	}
	code, stdout, stderr = runCLI([]string{
		"policy", "pack", "pull", "--kind", "mcp-policy", "--digest", cmdDigestA,
		"--auditscan-url", srv.server.URL, "--cache-dir", cacheDir2,
	}, "")
	if code != 0 || stderr != "" || !strings.Contains(stdout, `"pack_id": "pack-mcp-1"`) {
		t.Fatalf("offline fallback unpinned: code=%d stderr=%q stdout=%q", code, stderr, stdout)
	}

	// --out writes the pack and refuses overwrite without --force.
	outPath := filepath.Join(t.TempDir(), "pack.json")
	code, stdout, stderr = runCLI([]string{
		"policy", "pack", "pull", "--kind", "mcp-policy", "--digest", cmdDigestA,
		"--auditscan-url", srv.server.URL, "--cache-dir", cacheDir2, "--public-key", pubPath, "--out", outPath,
	}, "")
	if code != 0 || stderr != "" || !strings.Contains(stdout, "pulled policy pack pack-mcp-1 version 1.2.3") {
		t.Fatalf("pull --out: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	outRaw, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := policypack.DecodePack(outRaw); err != nil {
		t.Fatalf("--out pack invalid: %v", err)
	}
	code, _, stderr = runCLI([]string{
		"policy", "pack", "pull", "--kind", "mcp-policy", "--digest", cmdDigestA,
		"--auditscan-url", srv.server.URL, "--cache-dir", cacheDir2, "--public-key", pubPath, "--out", outPath,
	}, "")
	if code != 1 || !strings.Contains(stderr, "refusing to overwrite") {
		t.Fatalf("pull overwrite refusal: code=%d stderr=%q", code, stderr)
	}
	code, _, stderr = runCLI([]string{
		"policy", "pack", "pull", "--kind", "mcp-policy", "--digest", cmdDigestA,
		"--auditscan-url", srv.server.URL, "--cache-dir", cacheDir2, "--public-key", pubPath, "--out", outPath, "--force",
	}, "")
	if code != 0 || stderr != "" {
		t.Fatalf("pull --force: code=%d stderr=%q", code, stderr)
	}

	// 4xx does not fall back: unknown digest fails.
	srv.set(func(s *cmdServer) { s.packStatus = http.StatusNotFound })
	code, stdout, stderr = runCLI([]string{
		"policy", "pack", "pull", "--kind", "mcp-policy", "--digest", cmdDigestB,
		"--auditscan-url", srv.server.URL, "--cache-dir", t.TempDir(), "--public-key", pubPath,
	}, "")
	if code != 1 || stdout != "" || !strings.Contains(stderr, "HTTP 404") {
		t.Fatalf("pull 404: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}

	// Server returning a pack signed by an untrusted key is rejected.
	untrusted := cmdTestPack(t, "pack-evil", "1.0.0", policypack.KindMCPPolicy, cmdDigestA, "2026-12-01T00:00:00Z", "2099-01-01T00:00:00Z", otherPriv)
	srv.set(func(s *cmdServer) {
		s.packStatus = 0
		raw, _ := json.Marshal(untrusted)
		s.packBody = raw
	})
	code, stdout, stderr = runCLI([]string{
		"policy", "pack", "pull", "--kind", "mcp-policy", "--digest", cmdDigestA,
		"--auditscan-url", srv.server.URL, "--cache-dir", t.TempDir(), "--public-key", pubPath,
	}, "")
	if code != 1 || stdout != "" || !strings.Contains(stderr, "signature") {
		t.Fatalf("pull untrusted: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}

	// Missing URL configuration fails operationally.
	srv.set(func(s *cmdServer) { s.packBody = nil })
	t.Setenv(policypack.EnvAuditScanURL, "")
	code, _, stderr = runCLI([]string{
		"policy", "pack", "pull", "--kind", "mcp-policy", "--digest", cmdDigestA,
		"--cache-dir", t.TempDir(), "--public-key", pubPath,
	}, "")
	if code != 1 || !strings.Contains(stderr, "not configured") {
		t.Fatalf("pull not configured: code=%d stderr=%q", code, stderr)
	}

	// Skill pack pull decodes as a skill policy pack.
	skillPack := cmdTestPack(t, "pack-skill-1", "2.0.0", policypack.KindSkillPolicy, cmdDigestA, "2026-12-01T00:00:00Z", "", priv)
	skillSrv := newCmdServer(t, skillPack, nil, pub)
	defer skillSrv.Close()
	code, stdout, stderr = runCLI([]string{
		"policy", "pack", "pull", "--kind", "skill-policy", "--digest", cmdDigestA,
		"--auditscan-url", skillSrv.server.URL, "--cache-dir", t.TempDir(), "--public-key", pubPath,
	}, "")
	if code != 0 || stderr != "" {
		t.Fatalf("pull skill: code=%d stderr=%q", code, stderr)
	}
	sp, err := policypack.DecodePack([]byte(stdout))
	if err != nil || sp.Kind != policypack.KindSkillPolicy || sp.PackID != "pack-skill-1" {
		t.Fatalf("skill pack = %+v, %v", sp, err)
	}
	if err := policypack.VerifyPack(sp, pub, time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)); err != nil {
		t.Fatalf("skill pack verify: %v", err)
	}

	// --- verify ---
	packPath := cmdWritePackFile(t, t.TempDir(), "pack.json", pack)
	code, stdout, stderr = runCLI([]string{"policy", "pack", "verify", "--pack", packPath, "--public-key", pubPath}, "")
	if code != 0 || stderr != "" {
		t.Fatalf("verify: code=%d stderr=%q", code, stderr)
	}
	for _, want := range []string{"valid policy pack:", "id=pack-mcp-1", "version=1.2.3", "kind=mcp-policy", "target=" + cmdDigestA, "expires_at=2099-01-01T00:00:00Z"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("verify stdout missing %q: %q", want, stdout)
		}
	}
	code, stdout, stderr = runCLI([]string{"policy", "pack", "verify", "--pack", packPath, "--public-key", otherPubPath}, "")
	if code != 1 || stdout != "" || !strings.Contains(stderr, "signature") {
		t.Errorf("verify wrong key: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	// Tampered pack.
	var m map[string]any
	_ = json.Unmarshal(outRaw, &m)
	m["version"] = "9.9.9"
	tamperedRaw, _ := json.Marshal(m)
	tamperedPath := filepath.Join(t.TempDir(), "tampered.json")
	_ = os.WriteFile(tamperedPath, tamperedRaw, 0o600)
	code, _, stderr = runCLI([]string{"policy", "pack", "verify", "--pack", tamperedPath, "--public-key", pubPath}, "")
	if code != 1 || !strings.Contains(stderr, "signature") {
		t.Errorf("verify tampered: code=%d stderr=%q", code, stderr)
	}
	// Expired pack.
	expired := cmdTestPack(t, "pack-expired", "1.0.0", policypack.KindMCPPolicy, cmdDigestA, "2020-01-01T00:00:00Z", "2021-01-01T00:00:00Z", priv)
	expiredPath := cmdWritePackFile(t, t.TempDir(), "expired.json", expired)
	code, _, stderr = runCLI([]string{"policy", "pack", "verify", "--pack", expiredPath, "--public-key", pubPath}, "")
	if code != 1 || !strings.Contains(stderr, "expired") {
		t.Errorf("verify expired: code=%d stderr=%q", code, stderr)
	}
	// Allow-by-default policy is rejected even before signature verification.
	allowRaw := strings.Replace(string(outRaw), `"decision":"deny"`, `"decision":"allow"`, 1)
	if allowRaw == string(outRaw) {
		allowRaw = strings.Replace(string(outRaw), `"decision": "deny"`, `"decision": "allow"`, 1)
	}
	if allowRaw == string(outRaw) {
		t.Fatalf("could not rewrite policy decision in %s", outRaw)
	}
	allowPath := filepath.Join(t.TempDir(), "allow.json")
	_ = os.WriteFile(allowPath, []byte(allowRaw), 0o600)
	code, _, stderr = runCLI([]string{"policy", "pack", "verify", "--pack", allowPath, "--public-key", pubPath}, "")
	if code != 1 || !strings.Contains(stderr, "not conservative") {
		t.Errorf("verify allow-default: code=%d stderr=%q", code, stderr)
	}
	// Missing pack, bad key file.
	code, _, stderr = runCLI([]string{"policy", "pack", "verify", "--pack", filepath.Join(t.TempDir(), "missing.json"), "--public-key", pubPath}, "")
	if code != 1 || stderr == "" {
		t.Errorf("verify missing pack: code=%d stderr=%q", code, stderr)
	}
	code, _, stderr = runCLI([]string{"policy", "pack", "verify", "--pack", packPath, "--public-key", filepath.Join(t.TempDir(), "missing.pem")}, "")
	if code != 1 || stderr == "" {
		t.Errorf("verify missing key: code=%d stderr=%q", code, stderr)
	}

	// --- list ---
	listDir := t.TempDir()
	cmdWritePackFile(t, listDir, "a-mcp.json", pack)
	cmdWritePackFile(t, listDir, "b-skill.json", skillPack)
	cmdWritePackFile(t, listDir, "c-expired.json", expired)
	cmdWritePackFile(t, listDir, "d-tampered.json", func() *policypack.Pack {
		cp := *pack
		cp.PackID = "pack-tampered"
		cp.Version = "9.9.9"
		return &cp
	}())
	_ = os.WriteFile(filepath.Join(listDir, "ignored.txt"), []byte("ignore"), 0o600)
	code, stdout, stderr = runCLI([]string{"policy", "pack", "list", "--dir", listDir, "--public-key", pubPath}, "")
	if code != 0 {
		t.Fatalf("list: code=%d stderr=%q", code, stderr)
	}
	if !strings.Contains(stdout, "pack-mcp-1 version=1.2.3 kind=mcp-policy target="+cmdDigestA) {
		t.Errorf("list stdout missing mcp pack:\n%s", stdout)
	}
	if !strings.Contains(stdout, "pack-skill-1 version=2.0.0 kind=skill-policy") {
		t.Errorf("list stdout missing skill pack:\n%s", stdout)
	}
	if strings.Contains(stdout, "pack-expired") || strings.Contains(stdout, "pack-tampered") {
		t.Errorf("list stdout includes invalid packs:\n%s", stdout)
	}
	for _, want := range []string{"rejected c-expired.json", "rejected d-tampered.json"} {
		if !strings.Contains(stderr, want) {
			t.Errorf("list stderr missing %q:\n%s", want, stderr)
		}
	}
	code, _, stderr = runCLI([]string{"policy", "pack", "list", "--dir", filepath.Join(t.TempDir(), "missing"), "--public-key", pubPath}, "")
	if code != 1 || stderr == "" {
		t.Errorf("list missing dir: code=%d stderr=%q", code, stderr)
	}
}
