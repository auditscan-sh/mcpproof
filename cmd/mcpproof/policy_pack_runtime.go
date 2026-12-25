package main

import (
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/auditscan-sh/mcpproof/internal/lockfile"
	"github.com/auditscan-sh/mcpproof/internal/policy"
	"github.com/auditscan-sh/mcpproof/internal/policypack"
)

func validatePackPolicyOptions(opts wrapOptions) error {
	if strings.TrimSpace(opts.policyPath) != "" || !packPolicyFlagsSet(opts) {
		return nil
	}
	path := strings.TrimSpace(opts.policyPackPath)
	dir := strings.TrimSpace(opts.policyPackDir)
	if path == "" && dir == "" {
		return errors.New("--policy-pack PATH or --policy-pack-dir DIR is required with policy pack flags")
	}
	if path != "" && dir != "" {
		return errors.New("--policy-pack and --policy-pack-dir are mutually exclusive")
	}
	if strings.TrimSpace(opts.policyPackKey) == "" {
		return errors.New("--policy-pack-key PATH is required to verify policy packs")
	}
	if digest := strings.TrimSpace(opts.policyPackDigest); digest != "" {
		if err := policypack.ValidateDigest(digest); err != nil {
			return fmt.Errorf("invalid --policy-pack-digest %q: want sha256:<64 lowercase hex>", digest)
		}
	}
	return nil
}

func packPolicyFlagsSet(opts wrapOptions) bool {
	return strings.TrimSpace(opts.policyPackPath) != "" ||
		strings.TrimSpace(opts.policyPackDir) != "" ||
		strings.TrimSpace(opts.policyPackKey) != "" ||
		strings.TrimSpace(opts.policyPackDigest) != ""
}

func lockedToolNames(srv lockfile.Server) []string {
	names := make([]string, 0, len(srv.Tools))
	for _, tool := range srv.Tools {
		names = append(names, tool.Name)
	}
	sort.Strings(names)
	return names
}

// resolveRuntimePolicy chooses the policy used by wrap. A local --policy file
// always wins. Otherwise --policy-pack or --policy-pack-dir is verified with
// --policy-pack-key against the locked server name/tool set and optional
// identity digest filter. Missing, expired, mismatched, or invalid packs fall
// back to the conservative deny-by-default baseline policy; a missing or
// unreadable trust key is a configuration error.
func resolveRuntimePolicy(opts wrapOptions, l *lockfile.Lock, serverID string, stderr io.Writer) (*policy.Policy, error) {
	if strings.TrimSpace(opts.policyPath) != "" {
		if packPolicyFlagsSet(opts) {
			fmt.Fprintf(stderr, "mcpproof: wrap: local policy %s overrides policy pack flags\n", opts.policyPath)
		}
		return policy.Load(opts.policyPath)
	}
	if !packPolicyFlagsSet(opts) {
		return nil, errors.New("wrap: --policy or policy pack flags are required")
	}
	keys, err := policypack.LoadTrustedKeySet(opts.policyPackKey)
	if err != nil {
		return nil, fmt.Errorf("policy pack key: %w", err)
	}
	srv, ok := l.Servers[serverID]
	if !ok {
		return nil, fmt.Errorf("server %q not found in lock", serverID)
	}
	fallback := func(format string, args ...any) (*policy.Policy, error) {
		fmt.Fprintf(stderr, "mcpproof: wrap: policy pack rejected (%s); using conservative deny-by-default baseline\n", fmt.Sprintf(format, args...))
		return policy.ConservativeBaseline("mcpproof-conservative-baseline"), nil
	}
	digestFilter := strings.TrimSpace(opts.policyPackDigest)
	var pack *policypack.Pack
	if path := strings.TrimSpace(opts.policyPackPath); path != "" {
		p, err := readPackFile(path)
		if err != nil {
			return fallback("read %s: %v", path, err)
		}
		if err := keys.VerifyPack(p, now()); err != nil {
			return fallback("verify %s: %v", path, err)
		}
		pack = p
	} else {
		store := policypack.NewStore(opts.policyPackDir, keys)
		store.Now = now()
		valid, rejected, err := store.LoadValid()
		if err != nil {
			return fallback("load %s: %v", opts.policyPackDir, err)
		}
		names := lockedToolNames(srv)
		var matching []*policypack.Pack
		for _, p := range valid {
			if err := p.MatchesMCPServer(srv.Identity.ServerName, names); err != nil {
				continue
			}
			if digestFilter != "" && p.Target.IdentityDigest != digestFilter {
				continue
			}
			matching = append(matching, p)
		}
		if len(matching) == 0 {
			return fallback("no verified mcp-policy pack in %s matches server %q (%d valid, %d rejected)", opts.policyPackDir, srv.Identity.ServerName, len(valid), len(rejected))
		}
		policypack.SortPacksNewestFirst(matching)
		pack = matching[0]
	}
	if err := pack.MatchesMCPServer(srv.Identity.ServerName, lockedToolNames(srv)); err != nil {
		return fallback("%v", err)
	}
	if digestFilter != "" && pack.Target.IdentityDigest != digestFilter {
		return fallback("pack target digest %s does not match required %s", pack.Target.IdentityDigest, digestFilter)
	}
	pol, err := policy.Parse(pack.Policy)
	if err != nil {
		return fallback("pack policy: %v", err)
	}
	fmt.Fprintf(stderr, "mcpproof: wrap: policy pack=%s version=%s target=%s\n", pack.PackID, pack.Version, pack.Target.IdentityDigest)
	return pol, nil
}
