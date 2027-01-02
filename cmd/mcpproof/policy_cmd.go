package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/auditscan-sh/mcpproof/internal/policygen"
	"github.com/auditscan-sh/mcpproof/internal/policypack"
)

// runPolicy implements "mcpproof policy": starter policy generation and
// signed policy pack management (pull, verify, list).
func runPolicy(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		writePolicyUsage(stderr)
		return exitUsage
	}
	switch args[0] {
	case "init":
		return runPolicyInit(args[1:], stdout, stderr)
	case "validate":
		return runPolicyValidate(args[1:], stdout, stderr)
	case "test":
		return runPolicyTest(args[1:], stdout, stderr)
	case "suggest":
		return runPolicySuggest(args[1:], stdout, stderr)
	case "pack":
		return runPolicyPack(args[1:], stdout, stderr)
	case "help", "-h", "--help":
		writePolicyUsage(stdout)
		return exitSuccess
	default:
		fmt.Fprintf(stderr, "mcpproof: policy: unknown subcommand %q\n", args[0])
		writePolicyUsage(stderr)
		return exitUsage
	}
}

func runPolicyInit(args []string, stdout, stderr io.Writer) int {
	lockPath := defaultLockPath
	registryID := "local"
	var serverID, outPath string
	var force bool
	defs := map[string]flagDef{
		"--lock":        stringFlagTo(&lockPath, checkNonEmpty("--lock")),
		"--server":      stringFlagTo(&serverID, checkNonEmpty("--server")),
		"--registry-id": stringFlagTo(&registryID, checkNonEmpty("--registry-id")),
		"--out":         stringFlagTo(&outPath, checkNonEmpty("--out")),
		"--force":       boolFlagTo(&force),
	}
	parsed, err := parseFlags(args, defs, false)
	if err != nil {
		return usageError(stderr, "policy init", err, writePolicyInitUsage)
	}
	if parsed.help {
		writePolicyInitUsage(stdout)
		return exitSuccess
	}
	if strings.TrimSpace(serverID) == "" {
		return usageError(stderr, "policy init", errors.New("--server is required"), writePolicyInitUsage)
	}
	l, err := loadVerifiedLock(lockPath)
	if err != nil {
		fmt.Fprintf(stderr, "mcpproof: policy init: %v\n", err)
		return exitFailure
	}
	id, err := selectServer(l, serverID)
	if err != nil {
		fmt.Fprintf(stderr, "mcpproof: policy init: %v\n", err)
		return exitFailure
	}
	out, err := policygen.FromLock(l, id, registryID)
	if err != nil {
		fmt.Fprintf(stderr, "mcpproof: policy init: %v\n", err)
		return exitFailure
	}
	if outPath == "" {
		fmt.Fprint(stdout, out)
		return exitSuccess
	}
	if _, err := os.Lstat(outPath); err == nil {
		if !force {
			fmt.Fprintf(stderr, "mcpproof: policy init: refusing to overwrite %s (use --force)\n", outPath)
			return exitFailure
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		fmt.Fprintf(stderr, "mcpproof: policy init: %v\n", err)
		return exitFailure
	}
	if err := os.WriteFile(outPath, []byte(out), 0o644); err != nil {
		fmt.Fprintf(stderr, "mcpproof: policy init: write %s: %v\n", outPath, err)
		return exitFailure
	}
	fmt.Fprintf(stdout, "wrote starter policy to %s\n", outPath)
	return exitSuccess
}

func runPolicyPack(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		writePolicyPackUsage(stderr)
		return exitUsage
	}
	switch args[0] {
	case "pull":
		return runPolicyPackPull(args[1:], stdout, stderr)
	case "verify":
		return runPolicyPackVerify(args[1:], stdout, stderr)
	case "list":
		return runPolicyPackList(args[1:], stdout, stderr)
	case "policy":
		return runPolicyPackPolicy(args[1:], stdout, stderr)
	case "help", "-h", "--help":
		writePolicyPackUsage(stdout)
		return exitSuccess
	default:
		fmt.Fprintf(stderr, "mcpproof: policy pack: unknown subcommand %q\n", args[0])
		writePolicyPackUsage(stderr)
		return exitUsage
	}
}

const defaultPackCacheDir = ".mcpproof/cache"

func runPolicyPackPull(args []string, stdout, stderr io.Writer) int {
	var kind, digest, packID, version, auditURL, outPath, publicKey string
	cacheDir := defaultPackCacheDir
	var force bool
	defs := map[string]flagDef{
		"--kind":          stringFlagTo(&kind, checkNonEmpty("--kind")),
		"--digest":        stringFlagTo(&digest, checkNonEmpty("--digest")),
		"--pack-id":       stringFlagTo(&packID, checkNonEmpty("--pack-id")),
		"--version":       stringFlagTo(&version, checkNonEmpty("--version")),
		"--auditscan-url": stringFlagTo(&auditURL, nil),
		"--cache-dir":     stringFlagTo(&cacheDir, checkNonEmpty("--cache-dir")),
		"--public-key":    stringFlagTo(&publicKey, checkNonEmpty("--public-key")),
		"--out":           stringFlagTo(&outPath, checkNonEmpty("--out")),
		"--force":         boolFlagTo(&force),
	}
	parsed, err := parseFlags(args, defs, false)
	if err != nil {
		return usageError(stderr, "policy pack pull", err, writePolicyPackPullUsage)
	}
	if parsed.help {
		writePolicyPackPullUsage(stdout)
		return exitSuccess
	}
	exact := strings.TrimSpace(packID) != "" || strings.TrimSpace(version) != ""
	if exact {
		if strings.TrimSpace(packID) == "" {
			return usageError(stderr, "policy pack pull", errors.New("--pack-id is required with --version"), writePolicyPackPullUsage)
		}
		if strings.TrimSpace(version) == "" {
			return usageError(stderr, "policy pack pull", errors.New("--version is required with --pack-id"), writePolicyPackPullUsage)
		}
		if strings.TrimSpace(kind) != "" || strings.TrimSpace(digest) != "" {
			return usageError(stderr, "policy pack pull", errors.New("use either --pack-id/--version or --kind/--digest, not both"), writePolicyPackPullUsage)
		}
		if _, err := policypack.ParseVersion(version); err != nil {
			return usageError(stderr, "policy pack pull", fmt.Errorf("invalid --version %q", version), writePolicyPackPullUsage)
		}
	} else {
		if strings.TrimSpace(kind) == "" {
			return usageError(stderr, "policy pack pull", errors.New("--kind is required with --digest (or use --pack-id and --version)"), writePolicyPackPullUsage)
		}
		if strings.TrimSpace(digest) == "" {
			return usageError(stderr, "policy pack pull", errors.New("--digest is required with --kind (or use --pack-id and --version)"), writePolicyPackPullUsage)
		}
		if !policypack.ValidTargetKind(kind) {
			return usageError(stderr, "policy pack pull", fmt.Errorf("invalid --kind %q: want mcp-policy or skill-policy", kind), writePolicyPackPullUsage)
		}
		if err := policypack.ValidateDigest(digest); err != nil {
			return usageError(stderr, "policy pack pull", fmt.Errorf("invalid --digest %q: want sha256:<64 hex>", digest), writePolicyPackPullUsage)
		}
	}
	var keys *policypack.TrustedKeySet
	if publicKey != "" {
		keys, err = policypack.LoadTrustedKeySet(publicKey)
		if err != nil {
			fmt.Fprintf(stderr, "mcpproof: policy pack pull: %v\n", err)
			return exitFailure
		}
	}
	copts := []policypack.Option{policypack.WithNow(now), policypack.WithCacheDir(cacheDir)}
	if keys != nil {
		copts = append(copts, policypack.WithTrustedKeys(keys))
	}
	client, err := policypack.NewClient(auditURL, copts...)
	if err != nil {
		fmt.Fprintf(stderr, "mcpproof: policy pack pull: %v\n", err)
		return exitFailure
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	var pack *policypack.Pack
	if exact {
		pack, err = client.FetchPolicyPackExact(ctx, strings.TrimSpace(packID), strings.TrimSpace(version))
	} else {
		pack, err = client.FetchPolicyPack(ctx, kind, digest)
	}
	cancel()
	if err != nil {
		fmt.Fprintf(stderr, "mcpproof: policy pack pull: %v\n", err)
		return exitFailure
	}
	raw, err := marshalIndented(pack)
	if err != nil {
		fmt.Fprintf(stderr, "mcpproof: policy pack pull: %v\n", err)
		return exitFailure
	}
	if outPath == "" {
		if _, err := stdout.Write(raw); err != nil {
			fmt.Fprintf(stderr, "mcpproof: policy pack pull: %v\n", err)
			return exitFailure
		}
		return exitSuccess
	}
	if _, err := os.Lstat(outPath); err == nil {
		if !force {
			fmt.Fprintf(stderr, "mcpproof: policy pack pull: refusing to overwrite %s (use --force)\n", outPath)
			return exitFailure
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		fmt.Fprintf(stderr, "mcpproof: policy pack pull: %v\n", err)
		return exitFailure
	}
	if err := os.WriteFile(outPath, raw, 0o644); err != nil {
		fmt.Fprintf(stderr, "mcpproof: policy pack pull: write %s: %v\n", outPath, err)
		return exitFailure
	}
	fmt.Fprintf(stdout, "pulled policy pack %s version %s to %s\n", pack.PackID, pack.Version, outPath)
	return exitSuccess
}

func readPackFile(path string) (*policypack.Pack, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	if info.Size() > policypack.MaxPackBytes {
		return nil, fmt.Errorf("%s exceeds %d bytes", path, policypack.MaxPackBytes)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return policypack.DecodePack(data)
}

func runPolicyPackVerify(args []string, stdout, stderr io.Writer) int {
	var packPath, publicKey string
	defs := map[string]flagDef{
		"--pack":       stringFlagTo(&packPath, checkNonEmpty("--pack")),
		"--public-key": stringFlagTo(&publicKey, checkNonEmpty("--public-key")),
	}
	parsed, err := parseFlags(args, defs, false)
	if err != nil {
		return usageError(stderr, "policy pack verify", err, writePolicyPackVerifyUsage)
	}
	if parsed.help {
		writePolicyPackVerifyUsage(stdout)
		return exitSuccess
	}
	if strings.TrimSpace(packPath) == "" {
		return usageError(stderr, "policy pack verify", errors.New("--pack is required"), writePolicyPackVerifyUsage)
	}
	if strings.TrimSpace(publicKey) == "" {
		return usageError(stderr, "policy pack verify", errors.New("--public-key is required"), writePolicyPackVerifyUsage)
	}
	keys, err := policypack.LoadTrustedKeySet(publicKey)
	if err != nil {
		fmt.Fprintf(stderr, "mcpproof: policy pack verify: %v\n", err)
		return exitFailure
	}
	pack, err := readPackFile(packPath)
	if err != nil {
		fmt.Fprintf(stderr, "mcpproof: policy pack verify: %v\n", err)
		return exitFailure
	}
	if err := keys.VerifyPack(pack, now()); err != nil {
		fmt.Fprintf(stderr, "mcpproof: policy pack verify: %v\n", err)
		return exitFailure
	}
	fmt.Fprintf(stdout, "valid policy pack: id=%s version=%s kind=%s target=%s keyid=%s expires_at=%s\n",
		pack.PackID, pack.Version, pack.Kind, pack.Target.IdentityDigest, pack.EffectiveKeyID(), expiresLabel(pack.ExpiresAt))
	return exitSuccess
}

func expiresLabel(s string) string {
	if s == "" {
		return "never"
	}
	return s
}

func runPolicyPackList(args []string, stdout, stderr io.Writer) int {
	var dir, publicKey string
	defs := map[string]flagDef{
		"--dir":        stringFlagTo(&dir, checkNonEmpty("--dir")),
		"--public-key": stringFlagTo(&publicKey, checkNonEmpty("--public-key")),
	}
	parsed, err := parseFlags(args, defs, false)
	if err != nil {
		return usageError(stderr, "policy pack list", err, writePolicyPackListUsage)
	}
	if parsed.help {
		writePolicyPackListUsage(stdout)
		return exitSuccess
	}
	if strings.TrimSpace(dir) == "" {
		return usageError(stderr, "policy pack list", errors.New("--dir is required"), writePolicyPackListUsage)
	}
	if strings.TrimSpace(publicKey) == "" {
		return usageError(stderr, "policy pack list", errors.New("--public-key is required"), writePolicyPackListUsage)
	}
	keys, err := policypack.LoadTrustedKeySet(publicKey)
	if err != nil {
		fmt.Fprintf(stderr, "mcpproof: policy pack list: %v\n", err)
		return exitFailure
	}
	store := policypack.NewStore(dir, keys)
	store.Now = now()
	valid, rejected, err := store.LoadValid()
	if err != nil {
		fmt.Fprintf(stderr, "mcpproof: policy pack list: %v\n", err)
		return exitFailure
	}
	for _, pack := range valid {
		fmt.Fprintf(stdout, "%s version=%s kind=%s target=%s expires_at=%s\n",
			pack.PackID, pack.Version, pack.Kind, pack.Target.IdentityDigest, expiresLabel(pack.ExpiresAt))
	}
	for _, r := range rejected {
		fmt.Fprintf(stderr, "mcpproof: policy pack list: rejected %s: %s\n", r.File, r.Reason)
	}
	return exitSuccess
}

func writePolicyUsage(w io.Writer) {
	fmt.Fprint(w, `usage: mcpproof policy <subcommand> [args...]

Generate, validate and test policies, and manage signed policy packs.

Subcommands:
  init      Generate a starter mcpproof/policy/v1 policy from a lock file
  validate  Parse and validate a policy file
  test      Evaluate policy cases from a JSON/YAML fixture file
  suggest   Derive a conservative policy from observe-mode ledger facts
  pack      Pull, verify, or list signed policy packs

Run "mcpproof policy <subcommand> --help" for details.
`)
	writeHelpFooter(w)
}

func writePolicyInitUsage(w io.Writer) {
	fmt.Fprint(w, `usage: mcpproof policy init --lock FILE --server ID [--registry-id ID] [--out FILE] [--force]

Generate a conservative mcpproof/policy/v1 starter policy for one locked MCP
server. Read-like tools are allowed; write, delete, exec, and net tools are
privileged and require approval through generated CEL rules; unclassified
tools are omitted and denied by defaults.decision: deny.

Flags:
  --lock FILE         Lock file (default "mcp.lock")
  --server ID         Server entry in the lock (required)
  --registry-id ID    Secrets registry id written into the policy (default "local")
  --out FILE          Write policy YAML to FILE (default: stdout)
  --force             Overwrite --out if it exists
  -h, --help          Show this help
`)
	writeHelpFooter(w)
}

func writePolicyPackUsage(w io.Writer) {
	fmt.Fprint(w, `usage: mcpproof policy pack <pull|verify|list|policy> [args...]

Fetch and verify signed, target-bound policy packs (mcpproof/policy-pack/v1).

Subcommands:
  pull    Fetch, verify, and cache a signed pack from the AuditScan API
  verify  Verify a pack file offline with a trusted key
  list    List valid packs in a local pack directory
  policy  Verify a skill-policy pack and extract its policy document

Run "mcpproof policy pack <subcommand> --help" for details.
`)
	writeHelpFooter(w)
}

func writePolicyPackPullUsage(w io.Writer) {
	fmt.Fprintf(w, `usage: mcpproof policy pack pull --kind KIND --digest SHA256 [flags]
       mcpproof policy pack pull --pack-id ID --version VERSION [flags]

Fetch a signed policy pack and verify its Ed25519 signature with pinned keys
(--public-key) or keys published at GET /v1/keys. With --kind and --digest it
fetches GET /v1/policy-packs/by-target/{kind}/{digest} and caches the pack; if
the network fails, an unexpired verified cached pack is used. With --pack-id
and --version it fetches the exact immutable active pack from
GET /v1/policy-packs/{pack_id}/{version} (404 when missing or revoked; no
cache fallback).

Flags:
  --kind KIND          Target kind: mcp-policy or skill-policy
  --digest SHA256      Target identity digest "sha256:<64 hex>"
  --pack-id ID         Exact pack id (use with --version instead of --kind/--digest)
  --version VERSION    Exact pack version, e.g. 1
  --auditscan-url URL  AuditScan API base URL (default: MCPPROOF_AUDITSCAN_URL,
                       then AUDITSCAN_INSPECT_URL)
  --cache-dir DIR      Cache directory (default %q)
  --public-key PATH    Trusted Ed25519 public key file (PEM, base64, or hex)
  --out FILE           Write pack JSON to FILE (default: stdout)
  --force              Overwrite --out if it exists
  -h, --help           Show this help
`, defaultPackCacheDir)
	writeHelpFooter(w)
}

func runPolicyPackPolicy(args []string, stdout, stderr io.Writer) int {
	var packPath, publicKey, outPath string
	var force bool
	defs := map[string]flagDef{
		"--pack":       stringFlagTo(&packPath, checkNonEmpty("--pack")),
		"--public-key": stringFlagTo(&publicKey, checkNonEmpty("--public-key")),
		"--out":        stringFlagTo(&outPath, checkNonEmpty("--out")),
		"--force":      boolFlagTo(&force),
	}
	parsed, err := parseFlags(args, defs, false)
	if err != nil {
		return usageError(stderr, "policy pack policy", err, writePolicyPackPolicyUsage)
	}
	if parsed.help {
		writePolicyPackPolicyUsage(stdout)
		return exitSuccess
	}
	if strings.TrimSpace(packPath) == "" {
		return usageError(stderr, "policy pack policy", errors.New("--pack is required"), writePolicyPackPolicyUsage)
	}
	if strings.TrimSpace(publicKey) == "" {
		return usageError(stderr, "policy pack policy", errors.New("--public-key is required"), writePolicyPackPolicyUsage)
	}
	keys, err := policypack.LoadTrustedKeySet(publicKey)
	if err != nil {
		fmt.Fprintf(stderr, "mcpproof: policy pack policy: %v\n", err)
		return exitFailure
	}
	pack, err := readPackFile(packPath)
	if err != nil {
		fmt.Fprintf(stderr, "mcpproof: policy pack policy: %v\n", err)
		return exitFailure
	}
	if err := keys.VerifyPack(pack, now()); err != nil {
		fmt.Fprintf(stderr, "mcpproof: policy pack policy: %v\n", err)
		return exitFailure
	}
	if pack.Kind != policypack.KindSkillPolicy {
		fmt.Fprintf(stderr, "mcpproof: policy pack policy: pack %s is %s, not skill-policy\n", pack.PackID, pack.Kind)
		return exitFailure
	}
	var doc any
	if err := json.Unmarshal(pack.Policy, &doc); err != nil {
		fmt.Fprintf(stderr, "mcpproof: policy pack policy: decode policy: %v\n", err)
		return exitFailure
	}
	raw, err := marshalIndented(doc)
	if err != nil {
		fmt.Fprintf(stderr, "mcpproof: policy pack policy: %v\n", err)
		return exitFailure
	}
	if outPath == "" {
		if _, err := stdout.Write(raw); err != nil {
			fmt.Fprintf(stderr, "mcpproof: policy pack policy: %v\n", err)
			return exitFailure
		}
		return exitSuccess
	}
	if _, err := os.Lstat(outPath); err == nil {
		if !force {
			fmt.Fprintf(stderr, "mcpproof: policy pack policy: refusing to overwrite %s (use --force)\n", outPath)
			return exitFailure
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		fmt.Fprintf(stderr, "mcpproof: policy pack policy: %v\n", err)
		return exitFailure
	}
	if err := os.WriteFile(outPath, raw, 0o644); err != nil {
		fmt.Fprintf(stderr, "mcpproof: policy pack policy: write %s: %v\n", outPath, err)
		return exitFailure
	}
	fmt.Fprintf(stderr, "mcpproof: policy pack policy: wrote verified skill policy from %s to %s\n", pack.PackID, outPath)
	return exitSuccess
}

func writePolicyPackPolicyUsage(w io.Writer) {
	fmt.Fprint(w, `usage: mcpproof policy pack policy --pack FILE --public-key FILE [--out FILE] [--force]

Verify a signed skill-policy pack offline and extract its conservative
mcpproof/skill-policy/v1 policy document for local review or use with the
OpenCode guard plugin's skillPolicyFile option. Exits 1 if the pack is
invalid, expired, not a skill-policy pack, or not signed by the given key.

Flags:
  --pack FILE         Policy pack JSON file (required)
  --public-key FILE   Trusted Ed25519 public key file (PEM, base64, or hex; required)
  --out FILE          Write extracted policy JSON to FILE (default: stdout)
  --force             Overwrite --out if it exists
  -h, --help          Show this help
`)
	writeHelpFooter(w)
}

func writePolicyPackVerifyUsage(w io.Writer) {
	fmt.Fprint(w, `usage: mcpproof policy pack verify --pack FILE --public-key FILE

Verify a policy pack file offline: strict schema decode, conservative policy
check, expiry check, and Ed25519 signature verification with the trusted key.
Exits 1 if the pack is invalid, expired, or not signed by the given key.

Flags:
  --pack FILE         Policy pack JSON file (required)
  --public-key FILE   Trusted Ed25519 public key file (PEM, base64, or hex; required)
  -h, --help          Show this help
`)
	writeHelpFooter(w)
}

func writePolicyPackListUsage(w io.Writer) {
	fmt.Fprint(w, `usage: mcpproof policy pack list --dir DIR --public-key FILE

List valid, unexpired, trusted packs in a local directory of "*.json" packs.
Invalid, expired, or untrusted files are reported on stderr and skipped.

Flags:
  --dir DIR           Directory of policy pack JSON files (required)
  --public-key FILE   Trusted Ed25519 public key file (PEM, base64, or hex; required)
  -h, --help          Show this help
`)
	writeHelpFooter(w)
}
