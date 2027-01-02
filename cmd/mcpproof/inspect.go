package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/auditscan-sh/mcpproof/internal/policygen"
	"github.com/auditscan-sh/mcpproof/internal/policypack"
	"github.com/auditscan-sh/mcpproof/internal/skillscan"
)

type inspectOptions struct {
	asJSON    bool
	outPath   string
	auditURL  string
	apiKey    string
	cacheDir  string
	publicKey string
	policyOut string
	kind      string
}

// runInspect implements "mcpproof inspect": a static local preflight scan of
// a skill or MCP directory, optionally enriched by a remote AuditScan
// /v1/inspect call. Remote failures fall back to the local report with an
// "auditscan_unavailable" limitation and still exit 0. An invalid target
// directory exits 1. No binary malicious/safe verdict is ever printed.
func runInspect(args []string, stdout, stderr io.Writer) int {
	var opts inspectOptions
	defs := map[string]flagDef{
		"--json":          boolFlagTo(&opts.asJSON),
		"--out":           stringFlagTo(&opts.outPath, checkNonEmpty("--out")),
		"--auditscan-url": stringFlagTo(&opts.auditURL, checkNonEmpty("--auditscan-url")),
		"--api-key":       stringFlagTo(&opts.apiKey, checkNonEmpty("--api-key")),
		"--cache-dir":     stringFlagTo(&opts.cacheDir, checkNonEmpty("--cache-dir")),
		"--public-key":    stringFlagTo(&opts.publicKey, checkNonEmpty("--public-key")),
		"--policy-out":    stringFlagTo(&opts.policyOut, checkNonEmpty("--policy-out")),
		"--kind":          stringFlagTo(&opts.kind, nil),
	}
	parsed, err := parseFlags(args, defs, true)
	if err != nil {
		return usageError(stderr, "inspect", err, writeInspectUsage)
	}
	if parsed.help {
		writeInspectUsage(stdout)
		return exitSuccess
	}
	if !parsed.commandSet || len(parsed.command) != 1 || strings.TrimSpace(parsed.command[0]) == "" {
		return usageError(stderr, "inspect", errors.New("exactly one skill or MCP directory is required"), writeInspectUsage)
	}
	dir := parsed.command[0]
	kind := strings.TrimSpace(opts.kind)
	if kind == "" {
		kind = "skill"
	}
	if kind != "skill" && kind != "mcp-server" {
		return usageError(stderr, "inspect", errors.New("--kind must be skill or mcp-server"), writeInspectUsage)
	}

	var keys *policypack.TrustedKeySet
	if opts.publicKey != "" {
		keys, err = policypack.LoadTrustedKeySet(opts.publicKey)
		if err != nil {
			fmt.Fprintf(stderr, "mcpproof: inspect: %v\n", err)
			return exitFailure
		}
	}

	report, err := skillscan.ScanDirAt(dir, now())
	if err != nil {
		fmt.Fprintf(stderr, "mcpproof: inspect: %v\n", err)
		return exitFailure
	}

	remoteURL := strings.TrimSpace(opts.auditURL)
	if remoteURL == "" {
		remoteURL = strings.TrimSpace(os.Getenv(policypack.EnvAuditScanURL))
	}
	if remoteURL == "" {
		remoteURL = strings.TrimSpace(os.Getenv(policypack.EnvInspectURL))
	}
	if remoteURL != "" {
		copts := []policypack.Option{policypack.WithNow(now)}
		if keys != nil {
			copts = append(copts, policypack.WithTrustedKeys(keys))
		}
		if opts.cacheDir != "" {
			copts = append(copts, policypack.WithCacheDir(opts.cacheDir))
		}
		if strings.TrimSpace(opts.apiKey) != "" {
			copts = append(copts, policypack.WithAPIKey(opts.apiKey))
		}
		client, cerr := policypack.NewClient(remoteURL, copts...)
		if cerr != nil {
			// Misconfiguration of the optional remote path degrades to the
			// local report instead of failing the preflight.
			report.Limitations = append(report.Limitations, "auditscan_unavailable")
			fmt.Fprintf(stderr, "mcpproof: inspect: %v; using local report\n", cerr)
		} else {
			abs, _ := filepath.Abs(dir)
			archive, aerr := zipDirectoryForInspect(abs)
			if aerr != nil {
				report.Limitations = append(report.Limitations, "auditscan_unavailable")
				fmt.Fprintf(stderr, "mcpproof: inspect: cannot archive directory (%v); using local report\n", aerr)
			} else {
				ctx, cancel := context.WithTimeout(context.Background(), policypack.MaxInspectJobWait+15*time.Second)
				remote, ierr := client.InspectArchive(ctx, policypack.InspectArchiveInfo{
					Kind: kind, Name: filepath.Base(abs),
					Filename: filepath.Base(abs) + "-artifact.zip", Archive: archive,
				})
				cancel()
				if ierr != nil {
					report.Limitations = append(report.Limitations, "auditscan_unavailable")
					fmt.Fprintf(stderr, "mcpproof: inspect: auditscan unavailable (%v); using local report\n", ierr)
				} else {
					report = *remote
				}
			}
		}
	}

	reportJSON, err := marshalIndented(report)
	if err != nil {
		fmt.Fprintf(stderr, "mcpproof: inspect: %v\n", err)
		return exitFailure
	}
	if opts.outPath != "" {
		if err := os.WriteFile(opts.outPath, reportJSON, 0o644); err != nil {
			fmt.Fprintf(stderr, "mcpproof: inspect: write report: %v\n", err)
			return exitFailure
		}
		fmt.Fprintf(stderr, "mcpproof: inspect: wrote report to %s\n", opts.outPath)
	}
	if opts.policyOut != "" {
		policyJSON, perr := policygen.SuggestSkillPolicyJSON(report)
		if perr != nil {
			fmt.Fprintf(stderr, "mcpproof: inspect: %v\n", perr)
			return exitFailure
		}
		if werr := os.WriteFile(opts.policyOut, policyJSON, 0o644); werr != nil {
			fmt.Fprintf(stderr, "mcpproof: inspect: write skill policy: %v\n", werr)
			return exitFailure
		}
		fmt.Fprintf(stderr, "mcpproof: inspect: wrote skill policy suggestion to %s\n", opts.policyOut)
	}

	if opts.asJSON {
		if _, err := stdout.Write(reportJSON); err != nil {
			fmt.Fprintf(stderr, "mcpproof: inspect: %v\n", err)
			return exitFailure
		}
		return exitSuccess
	}
	writeHumanInspect(stdout, report)
	return exitSuccess
}

// marshalIndented renders v as indented JSON with a trailing newline and
// without HTML escaping.
func marshalIndented(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func writeHumanInspect(w io.Writer, r policypack.Report) {
	fmt.Fprintf(w, "Risk: %s\n", r.Risk)
	fmt.Fprintf(w, "Target: %s (%s, %s)\n", r.Target.Name, r.Target.Kind, r.Target.EffectiveDigest())
	sig := "unsigned"
	if r.Signature != "" {
		sig = "signed"
	}
	fmt.Fprintf(w, "Report: %s (%s, scanner %s)\n", r.ReportID, sig, r.ScannerVersion)
	fmt.Fprintf(w, "Summary: %s\n", r.Summary)
	fmt.Fprintln(w, "Capabilities detected:")
	present := 0
	for _, c := range r.Capabilities {
		if !c.Present {
			continue
		}
		present++
		fmt.Fprintf(w, "  - %s [%s]: %s\n", c.ID, c.Severity, c.Summary)
	}
	if present == 0 {
		fmt.Fprintln(w, "  (none)")
	}
	fmt.Fprintf(w, "Findings: %d\n", len(r.Findings))
	for _, f := range r.Findings {
		fmt.Fprintf(w, "  %s:%d:%d [%s] %s (%s): %s\n", f.File, f.Line, f.Column, f.Severity, f.RuleID, f.Capability, f.Message)
		if f.EvidenceExcerpt != "" {
			fmt.Fprintf(w, "    evidence: %s\n", f.EvidenceExcerpt)
		}
	}
	fmt.Fprintln(w, "Limitations:")
	for _, l := range r.Limitations {
		fmt.Fprintf(w, "  - %s\n", l)
	}
}

func writeInspectUsage(w io.Writer) {
	fmt.Fprint(w, `usage: mcpproof inspect [flags] [--] <skill-or-mcp-dir>

Statically scan a local skill or MCP server directory without executing code
or contacting the network. The report (auditscan/skill-report/v1) lists
observed capabilities, findings with file:line:column evidence, a coarse risk
band, and limitations. It is an unsigned local report and never a binary
malicious/safe verdict.

If --auditscan-url (or MCPPROOF_AUDITSCAN_URL / AUDITSCAN_INSPECT_URL) is set,
a deterministic zip of the local directory is uploaded to POST /v1/inspect
(multipart fields schema, kind, name and file part archive). Production
inspection requires a Bearer API key via --api-key or AUDITSCAN_INSPECT_KEY;
the key is sent only to /v1/inspect and job status requests. Signed reports
are verified against --public-key or keys fetched from GET /v1/keys, and
asynchronous 202 jobs are polled to completion. A remote failure falls back
to the local report with an "auditscan_unavailable" limitation and exits 0.
An invalid target directory exits 1.

Flags:
  --json               Print the report as JSON
  --out PATH           Also write the JSON report to PATH
  --auditscan-url URL  AuditScan API base URL (default: MCPPROOF_AUDITSCAN_URL
                       or AUDITSCAN_INSPECT_URL)
  --api-key KEY        AuditScan inspection API key (default: AUDITSCAN_INSPECT_KEY)
  --cache-dir DIR      Cache directory for the AuditScan client
  --public-key PATH    Trusted Ed25519 public key file (PEM, base64, or hex)
  --policy-out PATH    Write a conservative skill policy suggestion (JSON)
  --kind KIND          Target kind for remote upload: skill (default) or mcp-server
  -h, --help           Show this help
`)
	writeHelpFooter(w)
}
