package main

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/auditscan-sh/mcpproof/internal/evidence"
	"github.com/auditscan-sh/mcpproof/internal/ledger"
	"github.com/auditscan-sh/mcpproof/internal/version"
)

type reportTool struct {
	Tool            string `json:"tool"`
	Calls           int    `json:"calls"`
	Allowed         int    `json:"allowed"`
	Denied          int    `json:"denied"`
	RequireApproval int    `json:"require_approval"`
}

type evidenceSummary struct {
	Entries            int            `json:"entries"`
	Sessions           int            `json:"sessions"`
	FirstTimestamp     string         `json:"first_timestamp,omitempty"`
	LastTimestamp      string         `json:"last_timestamp,omitempty"`
	Decisions          map[string]int `json:"decisions"`
	Tools              []reportTool   `json:"tools"`
	MatchedRules       map[string]int `json:"matched_rules"`
	Approved           int            `json:"approved_approvals"`
	RequireApproval    int            `json:"require_approval_prompts"`
	ApprovalRate       float64        `json:"approval_rate"`
	RegisteredValueHit int            `json:"entries_with_registered_values"`
	EgressHosts        map[string]int `json:"egress_hosts"`
}

func summarizeDecisions(entries []evidence.DecisionEntry) evidenceSummary {
	sum := evidenceSummary{
		Entries: len(entries), Decisions: map[string]int{}, MatchedRules: map[string]int{}, EgressHosts: map[string]int{},
	}
	sessions := map[string]struct{}{}
	tools := map[string]*reportTool{}
	dialogs := 0
	for _, e := range entries {
		r := e.Receipt
		sum.Decisions[r.Decision]++
		if r.SessionID != "" {
			sessions[r.SessionID] = struct{}{}
		}
		if sum.FirstTimestamp == "" || (r.Timestamp != "" && r.Timestamp < sum.FirstTimestamp) {
			if r.Timestamp != "" {
				sum.FirstTimestamp = r.Timestamp
			}
		}
		if r.Timestamp > sum.LastTimestamp {
			sum.LastTimestamp = r.Timestamp
		}
		for _, rule := range r.MatchedRules {
			sum.MatchedRules[rule]++
		}
		if len(r.ValueRefs) > 0 {
			sum.RegisteredValueHit++
		}
		for _, ex := range r.EgressExtractions {
			if ex.Host != "" {
				sum.EgressHosts[strings.ToLower(ex.Host)]++
			}
		}
		switch r.Decision {
		case "approve", "declassify":
			sum.Approved++
			dialogs++
		case "require_approval":
			sum.RequireApproval++
			dialogs++
		}
		if r.Decision == "approve" || r.Decision == "declassify" {
			continue
		}
		var fv struct {
			Operation string  `json:"operation"`
			ToolName  *string `json:"tool_name"`
		}
		if len(e.Facts) == 0 || json.Unmarshal(e.Facts, &fv) != nil || fv.ToolName == nil || *fv.ToolName == "" {
			continue
		}
		if fv.Operation != "" && fv.Operation != "tools/call" {
			continue
		}
		name := *fv.ToolName
		st := tools[name]
		if st == nil {
			st = &reportTool{Tool: name}
			tools[name] = st
		}
		st.Calls++
		switch r.Decision {
		case "allow", "redact":
			st.Allowed++
		case "deny":
			st.Denied++
		case "require_approval":
			st.RequireApproval++
		}
	}
	sum.Sessions = len(sessions)
	if dialogs > 0 {
		sum.ApprovalRate = float64(sum.Approved) / float64(dialogs)
	}
	for _, st := range tools {
		sum.Tools = append(sum.Tools, *st)
	}
	sort.Slice(sum.Tools, func(i, j int) bool {
		if sum.Tools[i].Calls != sum.Tools[j].Calls {
			return sum.Tools[i].Calls > sum.Tools[j].Calls
		}
		return sum.Tools[i].Tool < sum.Tools[j].Tool
	})
	return sum
}

func runReport(args []string, stdout, stderr io.Writer) int {
	stateDir, outPath := ".mcpproof", ""
	var jsonOut, force bool
	defs := map[string]flagDef{
		"--state-dir": stringFlagTo(&stateDir, checkNonEmpty("--state-dir")),
		"--out":       stringFlagTo(&outPath, checkNonEmpty("--out")),
		"--json":      boolFlagTo(&jsonOut),
		"--force":     boolFlagTo(&force),
	}
	parsed, err := parseFlags(args, defs, false)
	if err != nil {
		return usageError(stderr, "report", err, writeReportUsage)
	}
	if parsed.help {
		writeReportUsage(stdout)
		return exitSuccess
	}
	entries, err := loadLedgerEntries(ledgerPaths(stateDir, ""))
	if err != nil {
		fmt.Fprintf(stderr, "mcpproof: report: %v\n", err)
		return exitFailure
	}
	sum := summarizeDecisions(entries)
	raw, err := marshalIndented(sum)
	if err != nil {
		fmt.Fprintf(stderr, "mcpproof: report: %v\n", err)
		return exitFailure
	}
	if outPath != "" {
		if _, err := os.Lstat(outPath); err == nil && !force {
			fmt.Fprintf(stderr, "mcpproof: report: refusing to overwrite %s (use --force)\n", outPath)
			return exitFailure
		} else if err != nil && !errors.Is(err, os.ErrNotExist) {
			fmt.Fprintf(stderr, "mcpproof: report: %v\n", err)
			return exitFailure
		}
		if err := os.WriteFile(outPath, raw, 0o644); err != nil {
			fmt.Fprintf(stderr, "mcpproof: report: write %s: %v\n", outPath, err)
			return exitFailure
		}
	}
	if jsonOut {
		if _, err := stdout.Write(raw); err != nil {
			fmt.Fprintf(stderr, "mcpproof: report: %v\n", err)
			return exitFailure
		}
		return exitSuccess
	}
	fmt.Fprintf(stdout, "entries=%d sessions=%d approvals=%d require_approval=%d approval_rate=%.2f\n",
		sum.Entries, sum.Sessions, sum.Approved, sum.RequireApproval, sum.ApprovalRate)
	fmt.Fprintf(stdout, "decisions:")
	for _, k := range sortedStringKeys(sum.Decisions) {
		fmt.Fprintf(stdout, " %s=%d", k, sum.Decisions[k])
	}
	fmt.Fprintln(stdout)
	if len(sum.Tools) > 0 {
		fmt.Fprintln(stdout, "tools:")
		for _, t := range sum.Tools {
			fmt.Fprintf(stdout, "  %s calls=%d allow=%d deny=%d require_approval=%d\n", t.Tool, t.Calls, t.Allowed, t.Denied, t.RequireApproval)
		}
	}
	if len(sum.MatchedRules) > 0 {
		fmt.Fprintln(stdout, "matched_rules:")
		for _, k := range sortedStringKeys(sum.MatchedRules) {
			fmt.Fprintf(stdout, "  %s=%d\n", k, sum.MatchedRules[k])
		}
	}
	if len(sum.EgressHosts) > 0 {
		fmt.Fprintln(stdout, "egress_hosts:")
		for _, k := range sortedStringKeys(sum.EgressHosts) {
			fmt.Fprintf(stdout, "  %s=%d\n", k, sum.EgressHosts[k])
		}
	}
	fmt.Fprintf(stdout, "entries_with_registered_values=%d\n", sum.RegisteredValueHit)
	if outPath != "" {
		fmt.Fprintf(stdout, "wrote JSON report to %s\n", outPath)
	}
	return exitSuccess
}

func writeReportUsage(w io.Writer) {
	fmt.Fprint(w, `usage: mcpproof report [--state-dir DIR] [--json] [--out FILE] [--force]

Summarize the local decision ledger offline: counts by decision/tool/rule,
approval counts and rate ((approve+declassify)/(approve+declassify+require_approval)),
registered-value hits and egress hosts. The report contains no raw registered
values and does not verify signatures (run verify-ledger for that). --out writes
the JSON report to a file; --json prints it to stdout.

Flags:
  --state-dir DIR   State directory (default ".mcpproof")
  --json            Print JSON report
  --out FILE        Write JSON report to FILE
  --force           Overwrite --out if it exists
  -h, --help        Show this help
`)
	writeHelpFooter(w)
}

func runExportBundle(args []string, stdout, stderr io.Writer) int {
	stateDir, outPath, pinnedPath := ".mcpproof", "", ""
	var jsonOut, force bool
	defs := map[string]flagDef{
		"--state-dir":         stringFlagTo(&stateDir, checkNonEmpty("--state-dir")),
		"--out":               stringFlagTo(&outPath, checkNonEmpty("--out")),
		"--pinned-checkpoint": stringFlagTo(&pinnedPath, checkNonEmpty("--pinned-checkpoint")),
		"--json":              boolFlagTo(&jsonOut),
		"--force":             boolFlagTo(&force),
	}
	parsed, err := parseFlags(args, defs, false)
	if err != nil {
		return usageError(stderr, "export-bundle", err, writeExportBundleUsage)
	}
	if parsed.help {
		writeExportBundleUsage(stdout)
		return exitSuccess
	}
	if strings.TrimSpace(outPath) == "" {
		return usageError(stderr, "export-bundle", errors.New("--out is required"), writeExportBundleUsage)
	}
	if _, err := os.Lstat(outPath); err == nil && !force {
		fmt.Fprintf(stderr, "mcpproof: export-bundle: refusing to overwrite %s (use --force)\n", outPath)
		return exitFailure
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		fmt.Fprintf(stderr, "mcpproof: export-bundle: %v\n", err)
		return exitFailure
	}
	ledgerPath := ledgerPaths(stateDir, "")
	entries, err := loadLedgerEntries(ledgerPath)
	if err != nil {
		fmt.Fprintf(stderr, "mcpproof: export-bundle: %v\n", err)
		return exitFailure
	}
	pub, err := resolvePublicKey("", stateDir)
	if err != nil {
		fmt.Fprintf(stderr, "mcpproof: export-bundle: load public key: %v\n", err)
		return exitFailure
	}
	var pinned *ledger.Checkpoint
	if pinnedPath != "" {
		pinned, err = ledger.LoadCheckpoint(pinnedPath)
		if err != nil {
			fmt.Fprintf(stderr, "mcpproof: export-bundle: load pinned checkpoint: %v\n", err)
			return exitFailure
		}
	}
	report, err := ledger.Verify(entries, pub, pinned)
	if err != nil {
		fmt.Fprintf(stderr, "mcpproof: export-bundle: ledger verification failed: %v\n", err)
		return exitFailure
	}
	hashes, err := ledger.VerifyEntries(entries, pub)
	if err != nil {
		fmt.Fprintf(stderr, "mcpproof: export-bundle: %v\n", err)
		return exitFailure
	}
	signer, err := evidence.LoadSigner(stateDir)
	if err != nil {
		fmt.Fprintf(stderr, "mcpproof: export-bundle: load signer for checkpoint: %v\n", err)
		return exitFailure
	}
	nowText := time.Now().UTC().Format(time.RFC3339)
	var checkpoint *ledger.Checkpoint
	if pinned != nil {
		checkpoint = pinned
	} else {
		checkpoint, err = ledger.SignCheckpoint(signer, len(hashes), ledger.RootHex(hashes), nowText)
		if err != nil {
			fmt.Fprintf(stderr, "mcpproof: export-bundle: sign checkpoint: %v\n", err)
			return exitFailure
		}
	}
	checkpointJSON, err := json.MarshalIndent(checkpoint, "", "  ")
	if err != nil {
		fmt.Fprintf(stderr, "mcpproof: export-bundle: %v\n", err)
		return exitFailure
	}
	decisionsRaw, err := os.ReadFile(ledgerPath)
	if err != nil {
		fmt.Fprintf(stderr, "mcpproof: export-bundle: read ledger: %v\n", err)
		return exitFailure
	}
	pubRaw, err := os.ReadFile(filepath.Join(stateDir, evidence.SigningPubFile))
	if err != nil {
		fmt.Fprintf(stderr, "mcpproof: export-bundle: read public key: %v\n", err)
		return exitFailure
	}
	summary := summarizeDecisions(entries)
	reportJSON, err := json.MarshalIndent(summary, "", "  ")
	if err != nil {
		fmt.Fprintf(stderr, "mcpproof: export-bundle: %v\n", err)
		return exitFailure
	}
	files := map[string][]byte{
		"decisions.jsonl":     decisionsRaw,
		"signing.pub":         pubRaw,
		"checkpoint.pin.json": append(checkpointJSON, '\n'),
		"report.json":         append(reportJSON, '\n'),
	}
	readme := fmt.Sprintf(`MCPProof evidence bundle
Generated: %s
MCPProof: %s %s
Entries: %d
Root hash: %s

This bundle contains the signed decision ledger (decisions.jsonl), the Ed25519
public key (signing.pub), a signed Merkle checkpoint (checkpoint.pin.json) and
a redacted summary (report.json). It contains no private signing keys, no
transcript encryption keys, and no raw encrypted transcripts.

Verify offline with MCPProof on PATH:

  mcpproof verify-ledger --state-dir . --pinned-checkpoint checkpoint.pin.json
  mcpproof verify-receipt --state-dir . --json receipts/<receipt_id>.json

Without the pinned checkpoint, verify-ledger proves internal consistency but
cannot detect tail truncation. Receipts and replay prove decisions followed
from recorded facts under the recorded policy digests; they do not prove an
action was safe or that a policy was sound.
`, nowText, version.Name, version.Version, len(entries), report.RootHash)
	files["README.txt"] = []byte(readme)
	for _, e := range entries {
		raw, err := json.MarshalIndent(e.Receipt, "", "  ")
		if err != nil {
			fmt.Fprintf(stderr, "mcpproof: export-bundle: marshal receipt: %v\n", err)
			return exitFailure
		}
		name := strings.TrimSpace(e.Receipt.ReceiptID)
		if name == "" {
			name = fmt.Sprintf("seq-%d", e.Receipt.Seq)
		}
		if !safeBundleName(name) {
			fmt.Fprintf(stderr, "mcpproof: export-bundle: unsafe receipt_id %q in ledger\n", name)
			return exitFailure
		}
		files["receipts/"+name+".json"] = append(raw, '\n')
	}
	manifest := map[string]any{
		"schema": "mcpproof/evidence-bundle/v1", "generated_at": nowText,
		"mcpproof_version": version.Version, "entries": len(entries), "root_hash": report.RootHash,
		"files": map[string]string{},
	}
	fileHashes := map[string]string{}
	for name, data := range files {
		sum := sha256.Sum256(data)
		fileHashes[name] = hex.EncodeToString(sum[:])
	}
	manifest["files"] = fileHashes
	manifestJSON, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		fmt.Fprintf(stderr, "mcpproof: export-bundle: %v\n", err)
		return exitFailure
	}
	files["manifest.json"] = append(manifestJSON, '\n')
	if err := writeZip(outPath, files, nowText); err != nil {
		fmt.Fprintf(stderr, "mcpproof: export-bundle: write %s: %v\n", outPath, err)
		return exitFailure
	}
	result := struct {
		OK      bool   `json:"ok"`
		Out     string `json:"out"`
		Entries int    `json:"entries"`
		Root    string `json:"root_hash"`
		Files   int    `json:"files"`
	}{true, outPath, len(entries), report.RootHash, len(files)}
	if jsonOut {
		_ = writeJSON(stdout, result)
		return exitSuccess
	}
	fmt.Fprintf(stdout, "wrote evidence bundle %s (%d entries, root %s, %d files)\n", outPath, result.Entries, result.Root, result.Files)
	return exitSuccess
}

func writeExportBundleUsage(w io.Writer) {
	fmt.Fprint(w, `usage: mcpproof export-bundle --out FILE [--state-dir DIR] [--pinned-checkpoint FILE] [--json] [--force]

Verify the local ledger, then write a portable ZIP evidence bundle containing
decisions.jsonl, signing.pub, a signed Merkle checkpoint, a redacted report.json,
per-receipt JSON files, manifest.json and offline verification instructions.
No private keys or encrypted transcripts are included. Exits 1 if the ledger
does not verify or the bundle cannot be written.

Flags:
  --state-dir DIR            State directory (default ".mcpproof")
  --out FILE                 Output ZIP file (required)
  --pinned-checkpoint FILE   Use an externally pinned checkpoint instead of
                             signing a fresh one for this export
  --json                     Print a JSON result
  --force                    Overwrite --out if it exists
  -h, --help                 Show this help
`)
	writeHelpFooter(w)
}

func safeBundleName(name string) bool {
	if name == "" || name == "." || name == ".." || len(name) > 128 {
		return false
	}
	for _, r := range name {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-' || r == '.' {
			continue
		}
		return false
	}
	return !strings.Contains(name, "..")
}

func writeZip(outPath string, files map[string][]byte, modTime string) error {
	parsedTime, _ := time.Parse(time.RFC3339, modTime)
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		hdr := &zip.FileHeader{Name: name, Method: zip.Deflate}
		if !parsedTime.IsZero() {
			hdr.Modified = parsedTime
		}
		w, err := zw.CreateHeader(hdr)
		if err != nil {
			return err
		}
		if _, err := w.Write(files[name]); err != nil {
			return err
		}
	}
	if err := zw.Close(); err != nil {
		return err
	}
	return os.WriteFile(outPath, buf.Bytes(), 0o644)
}

func sortedStringKeys(m map[string]int) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
