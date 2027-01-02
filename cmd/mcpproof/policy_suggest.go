package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"

	"github.com/auditscan-sh/mcpproof/internal/policygen"
)

// runPolicySuggest derives a conservative policy from ledger receipts.
// Only tools/call decisions recorded as allow/redact contribute tools and
// egress hosts; denied attempts and unobserved tools are excluded so the
// default decision remains deny.
func runPolicySuggest(args []string, stdout, stderr io.Writer) int {
	stateDir, name, registryID, outPath := ".mcpproof", "observed", "local", ""
	var force bool
	defs := map[string]flagDef{
		"--state-dir":   stringFlagTo(&stateDir, checkNonEmpty("--state-dir")),
		"--name":        stringFlagTo(&name, checkNonEmpty("--name")),
		"--registry-id": stringFlagTo(&registryID, checkNonEmpty("--registry-id")),
		"--out":         stringFlagTo(&outPath, checkNonEmpty("--out")),
		"--force":       boolFlagTo(&force),
	}
	parsed, err := parseFlags(args, defs, false)
	if err != nil {
		return usageError(stderr, "policy suggest", err, writePolicySuggestUsage)
	}
	if parsed.help {
		writePolicySuggestUsage(stdout)
		return exitSuccess
	}
	entries, err := loadLedgerEntries(ledgerPaths(stateDir, ""))
	if err != nil {
		fmt.Fprintf(stderr, "mcpproof: policy suggest: %v\n", err)
		return exitFailure
	}
	toolSet := map[string]struct{}{}
	hostSet := map[string]struct{}{}
	for _, e := range entries {
		r := e.Receipt
		if r.Decision != "allow" && r.Decision != "redact" {
			continue
		}
		var fv struct {
			Operation string  `json:"operation"`
			ToolName  *string `json:"tool_name"`
		}
		if len(e.Facts) == 0 || json.Unmarshal(e.Facts, &fv) != nil {
			continue
		}
		if fv.Operation != "tools/call" || fv.ToolName == nil || *fv.ToolName == "" {
			continue
		}
		toolSet[*fv.ToolName] = struct{}{}
		for _, ex := range r.EgressExtractions {
			if h := strings.ToLower(strings.TrimSpace(ex.Host)); h != "" {
				hostSet[h] = struct{}{}
			}
		}
	}
	if len(toolSet) == 0 {
		fmt.Fprintln(stderr, "mcpproof: policy suggest: no allowed tools/call decisions found in ledger (run wrap --observe first)")
		return exitFailure
	}
	tools := make([]string, 0, len(toolSet))
	for t := range toolSet {
		tools = append(tools, t)
	}
	sort.Strings(tools)
	hosts := make([]string, 0, len(hostSet))
	for h := range hostSet {
		hosts = append(hosts, h)
	}
	sort.Strings(hosts)
	out, err := policygen.Suggest(name, registryID, tools, hosts)
	if err != nil {
		fmt.Fprintf(stderr, "mcpproof: policy suggest: %v\n", err)
		return exitFailure
	}
	if outPath == "" {
		if _, err := io.WriteString(stdout, out); err != nil {
			fmt.Fprintf(stderr, "mcpproof: policy suggest: %v\n", err)
			return exitFailure
		}
		return exitSuccess
	}
	if _, err := os.Lstat(outPath); err == nil {
		if !force {
			fmt.Fprintf(stderr, "mcpproof: policy suggest: refusing to overwrite %s (use --force)\n", outPath)
			return exitFailure
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		fmt.Fprintf(stderr, "mcpproof: policy suggest: %v\n", err)
		return exitFailure
	}
	if err := os.WriteFile(outPath, []byte(out), 0o644); err != nil {
		fmt.Fprintf(stderr, "mcpproof: policy suggest: write %s: %v\n", outPath, err)
		return exitFailure
	}
	fmt.Fprintf(stdout, "wrote suggested policy to %s (tools=%d hosts=%d; review before enforcing)\n", outPath, len(tools), len(hosts))
	return exitSuccess
}

func writePolicySuggestUsage(w io.Writer) {
	fmt.Fprint(w, `usage: mcpproof policy suggest [--state-dir DIR] [--name NAME] [--registry-id ID] [--out FILE] [--force]

Derive a conservative starter policy from observe-mode decision facts:
- only tools/call tools observed as allow/redact are included
- read-like tools stay allowed; write/delete/exec/net tools require approval
- observed allowed egress hosts become egress.allow_hosts
- denied attempts, unobserved tools and unknown tool names are omitted
  (defaults.decision: deny), so review and edit before enforcing.

This is a local suggestion; it does not enable enforcement or modify state.

Flags:
  --state-dir DIR    State directory (default ".mcpproof")
  --name NAME        Generated policy name / server label (default "observed")
  --registry-id ID   Secrets registry id written into policy (default "local")
  --out FILE         Write YAML to FILE (default: stdout)
  --force            Overwrite --out if it exists
  -h, --help         Show this help
`)
	writeHelpFooter(w)
}
