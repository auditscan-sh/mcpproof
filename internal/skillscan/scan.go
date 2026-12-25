// Package skillscan is a static, local preflight scanner for skill and MCP
// server directories. It never executes scanned code, follows symlinks, or
// touches the network. It reads bounded text files and reports capability
// indicators and heuristic findings with file:line:column evidence.
//
// A report from this package is an auditscan/skill-report/v1 document with an
// empty signature. It never contains a binary verdict: risk is one of low,
// medium, high, or unknown, and findings are indicators for human review.
package skillscan

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/auditscan-sh/mcpproof/internal/policypack"
)

const (
	// ScannerVersion is recorded in every report.
	ScannerVersion = "mcpproof-skillscan/0.1"

	maxFiles      = 2000
	maxFileBytes  = 1 << 20
	maxTotalBytes = 32 << 20
	maxFindings   = 500
	maxExcerpt    = 160
)

// BaseLimitations are attached to every local scan report.
var BaseLimitations = []string{
	"static_pattern_scan_only",
	"no_code_execution_or_network_access",
	"findings_are_heuristic_require_review",
	"local_scan_not_remote_attestation",
}

var skipDirs = map[string]bool{
	".git":         true,
	"node_modules": true,
	"vendor":       true,
	"venv":         true,
	".venv":        true,
	"__pycache__":  true,
}

var (
	longTokenRE  = regexp.MustCompile(`[A-Za-z0-9_\-+/=]{24,}`)
	assignmentRE = regexp.MustCompile(`(?i)\b(password|passwd|pwd|api[_-]?key|secret|token|access[_-]?key|private[_-]?key|client[_-]?secret)\b(\s*[:=]\s*)(["']?)[^\s"',;]{6,}`)
)

type rawFinding struct {
	capability string
	severity   string
	ruleID     string
	message    string
	file       string
	line       int
	column     int
	excerpt    string
}

// ScanDirAt scans dir at the given clock time and returns a validated,
// unsigned report. It returns an error only when dir cannot be used as a
// scan root (missing, not a directory, unreadable).
func ScanDirAt(dir string, now time.Time) (policypack.Report, error) {
	if strings.TrimSpace(dir) == "" {
		return policypack.Report{}, errors.New("skillscan: path must not be empty")
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return policypack.Report{}, fmt.Errorf("skillscan: resolve path: %w", err)
	}
	rootInfo, err := os.Stat(abs)
	if err != nil {
		return policypack.Report{}, fmt.Errorf("skillscan: %w", err)
	}
	if !rootInfo.IsDir() {
		return policypack.Report{}, fmt.Errorf("skillscan: %s is not a directory", dir)
	}

	var (
		findings       []rawFinding
		seen           = map[string]struct{}{}
		filesRead      int
		textFiles      int
		totalRead      int64
		fileCap        bool
		totalCap       bool
		sizeTruncated  bool
		binarySkipped  int
		unreadableFile bool
		digest         = sha256.New()
	)

	addFinding := func(f rawFinding) {
		key := fmt.Sprintf("%s|%s|%d|%d", f.ruleID, f.file, f.line, f.column)
		if _, dup := seen[key]; dup {
			return
		}
		seen[key] = struct{}{}
		findings = append(findings, f)
	}

	walkErr := filepath.WalkDir(abs, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			if path == abs {
				return err
			}
			unreadableFile = true
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if path == abs {
			return nil
		}
		name := d.Name()
		if d.IsDir() {
			if skipDirs[name] {
				return fs.SkipDir
			}
			return nil
		}
		// Only regular files are scanned. Symlinks, sockets, and devices are
		// skipped and never followed.
		if !d.Type().IsRegular() {
			return nil
		}
		if filesRead >= maxFiles {
			fileCap = true
			return fs.SkipAll
		}
		info, err := d.Info()
		if err != nil {
			unreadableFile = true
			return nil
		}
		remaining := int64(maxTotalBytes) - totalRead
		if remaining <= 0 {
			totalCap = true
			return fs.SkipAll
		}
		limit := int64(maxFileBytes)
		if limit > remaining {
			limit = remaining
		}
		truncated := false
		if info.Size() > limit {
			truncated = true
			sizeTruncated = true
		}
		f, err := os.Open(path)
		if err != nil {
			unreadableFile = true
			return nil
		}
		data, readErr := io.ReadAll(io.LimitReader(f, limit))
		f.Close()
		if readErr != nil {
			unreadableFile = true
			return nil
		}
		if int64(len(data)) < info.Size() {
			truncated = true
			if info.Size() > limit {
				sizeTruncated = true
			}
		}
		filesRead++
		totalRead += int64(len(data))

		rel, err := filepath.Rel(abs, path)
		if err != nil {
			rel = name
		}
		rel = filepath.ToSlash(rel)
		digest.Write([]byte(rel))
		digest.Write([]byte{0})
		digest.Write(data)
		digest.Write([]byte{0})

		if len(data) == 0 {
			return nil
		}
		probe := data
		if len(probe) > 8192 {
			probe = probe[:8192]
		}
		if bytes.IndexByte(probe, 0) >= 0 {
			binarySkipped++
			return nil
		}
		if truncated {
			// The byte cap may split a UTF-8 rune; trim at most one partial rune.
			for i := 0; i < 3 && len(data) > 0 && !utf8.Valid(data); i++ {
				data = data[:len(data)-1]
			}
		}
		if !utf8.Valid(data) {
			binarySkipped++
			return nil
		}
		textFiles++
		scanText(rel, string(data), addFinding)
		return nil
	})
	if walkErr != nil {
		return policypack.Report{}, fmt.Errorf("skillscan: walk %s: %w", dir, walkErr)
	}

	sort.SliceStable(findings, func(i, j int) bool {
		a, b := findings[i], findings[j]
		if a.file != b.file {
			return a.file < b.file
		}
		if a.line != b.line {
			return a.line < b.line
		}
		if a.column != b.column {
			return a.column < b.column
		}
		if a.ruleID != b.ruleID {
			return a.ruleID < b.ruleID
		}
		return a.capability < b.capability
	})

	// Capabilities and risk reflect every finding, including those past the
	// finding cap, so truncating evidence never hides an observed capability.
	caps, presentCount := summarizeCapabilities(findings)
	risk := computeRisk(caps, textFiles)

	findingsTruncated := false
	if len(findings) > maxFindings {
		findings = findings[:maxFindings]
		findingsTruncated = true
	}

	out := make([]policypack.Finding, 0, len(findings))
	for i, f := range findings {
		out = append(out, policypack.Finding{
			ID:              fmt.Sprintf("f%04d", i+1),
			Capability:      f.capability,
			Severity:        f.severity,
			File:            f.file,
			Line:            f.line,
			Column:          f.column,
			RuleID:          f.ruleID,
			Message:         f.message,
			EvidenceExcerpt: f.excerpt,
		})
	}

	limitations := append([]string(nil), BaseLimitations...)
	if fileCap {
		limitations = append(limitations, "file_cap_reached")
	}
	if totalCap {
		limitations = append(limitations, "total_size_cap_reached")
	}
	if sizeTruncated {
		limitations = append(limitations, "file_size_truncated")
	}
	if binarySkipped > 0 {
		limitations = append(limitations, "binary_or_non_utf8_files_skipped")
	}
	if unreadableFile {
		limitations = append(limitations, "unreadable_files_skipped")
	}
	if findingsTruncated {
		limitations = append(limitations, "findings_truncated")
	}

	sumHex := hex.EncodeToString(digest.Sum(nil))
	summary := fmt.Sprintf(
		"Static preflight risk %s: %d of %d capabilities observed, %d finding(s) in %d text file(s). Heuristic indicators for human review only.",
		risk, presentCount, len(policypack.CapabilityIDs), len(out), textFiles,
	)
	report := policypack.Report{
		Schema:         policypack.ReportSchemaV1,
		ReportID:       "rep_" + sumHex[:16],
		GeneratedAt:    now.UTC().Format(time.RFC3339),
		ScannerVersion: ScannerVersion,
		Target: policypack.ReportTarget{
			Kind:   "local-directory",
			Name:   filepath.Base(abs),
			Digest: "sha256:" + sumHex,
		},
		Risk:         risk,
		Summary:      summary,
		Capabilities: caps,
		Findings:     out,
		Limitations:  limitations,
		Signature:    "",
	}
	if err := report.Validate(); err != nil {
		return policypack.Report{}, fmt.Errorf("skillscan: internal report validation failed: %w", err)
	}
	return report, nil
}

// InspectDir scans path and always returns a report. On an unusable path it
// returns a valid unsigned report with risk "unknown" and limitation
// "scan_failed". Use ScanDirAt (or ScanDir) when the error must be observed.
func InspectDir(path string) policypack.Report {
	r, err := ScanDirAt(path, time.Now())
	if err != nil {
		return errorReport(path, time.Now())
	}
	return r
}

// ScanDir is InspectDir with the scan error surfaced.
func ScanDir(path string) (policypack.Report, error) {
	return ScanDirAt(path, time.Now())
}

func errorReport(path string, now time.Time) policypack.Report {
	name := filepath.Base(path)
	if strings.TrimSpace(path) == "" {
		name = "."
	}
	caps := make([]policypack.Capability, 0, len(policypack.CapabilityIDs))
	for _, id := range policypack.CapabilityIDs {
		caps = append(caps, policypack.Capability{
			ID:       id,
			Present:  false,
			Severity: "low",
			Summary:  "not scanned",
		})
	}
	limitations := append([]string(nil), BaseLimitations...)
	limitations = append(limitations, "scan_failed")
	return policypack.Report{
		Schema:         policypack.ReportSchemaV1,
		ReportID:       "rep_scan_error",
		GeneratedAt:    now.UTC().Format(time.RFC3339),
		ScannerVersion: ScannerVersion,
		Target:         policypack.ReportTarget{Kind: "local-directory", Name: name},
		Risk:           "unknown",
		Summary:        "Static preflight could not scan the target path. Heuristic indicators for human review only.",
		Capabilities:   caps,
		Findings:       []policypack.Finding{},
		Limitations:    limitations,
		Signature:      "",
	}
}

func scanText(rel, text string, add func(rawFinding)) {
	rawLines := strings.Split(text, "\n")
	lines := make([]string, len(rawLines))
	for i, l := range rawLines {
		lines[i] = strings.TrimSuffix(l, "\r")
	}
	isSkill := strings.EqualFold(filepath.Base(rel), "SKILL.md")
	var frontmatter []bool
	if isSkill {
		frontmatter = frontmatterMask(lines)
	}

	for i, line := range lines {
		lineNo := i + 1
		if line == "" {
			continue
		}
		for _, r := range regexRules {
			if r.Frontmatter && (frontmatter == nil || !frontmatter[i]) {
				continue
			}
			loc := r.Regex.FindStringIndex(line)
			if loc == nil {
				continue
			}
			col := utf8.RuneCountInString(line[:loc[0]]) + 1
			add(rawFinding{
				capability: r.Capability,
				severity:   r.Severity,
				ruleID:     r.ID,
				message:    r.Message,
				file:       rel,
				line:       lineNo,
				column:     col,
				excerpt:    sanitizeExcerpt(line, maxLineExcerptSource),
			})
		}
		scanHiddenUnicode(rel, lineNo, line, add)
	}
}

// maxLineExcerptSource bounds how much of a very long line is sanitized and
// token-redacted so a pathological line cannot cause quadratic work.
const maxLineExcerptSource = 4000

// frontmatterMask returns which lines belong to a leading YAML frontmatter
// block delimited by "---" lines. It returns nil when there is no block.
func frontmatterMask(lines []string) []bool {
	if len(lines) < 3 || strings.TrimSpace(lines[0]) != "---" {
		return nil
	}
	for j := 1; j < len(lines); j++ {
		t := strings.TrimSpace(lines[j])
		if t == "---" || t == "..." {
			mask := make([]bool, len(lines))
			for k := 1; k < j; k++ {
				mask[k] = true
			}
			return mask
		}
	}
	return nil
}

func scanHiddenUnicode(rel string, lineNo int, line string, add func(rawFinding)) {
	seen := map[string]bool{}
	for idx, r := range line {
		if idx == 0 && lineNo == 1 && r == 0xFEFF {
			// A leading UTF-8 BOM is common and benign.
			continue
		}
		var ruleID, capID, sev, msg string
		switch {
		case isBidiControl(r):
			ruleID, capID, sev, msg = "hidden.unicode_bidi", "hidden_instructions", "high", "bidirectional control character can disguise instruction text"
		case isTagChar(r):
			ruleID, capID, sev, msg = "hidden.unicode_tag", "hidden_instructions", "high", "Unicode tag character can hide instructions"
		case isZeroWidthRune(r):
			ruleID, capID, sev, msg = "obf.zero_width_unicode", "obfuscated_content", "medium", "invisible zero-width or format character"
		default:
			continue
		}
		if seen[ruleID] {
			continue
		}
		seen[ruleID] = true
		col := utf8.RuneCountInString(line[:idx]) + 1
		add(rawFinding{
			capability: capID,
			severity:   sev,
			ruleID:     ruleID,
			message:    msg,
			file:       rel,
			line:       lineNo,
			column:     col,
			excerpt:    sanitizeExcerpt(line, maxLineExcerptSource),
		})
	}
}

func sanitizeExcerpt(line string, maxSource int) string {
	line = strings.TrimSpace(strings.TrimSuffix(line, "\r"))
	if runes := []rune(line); len(runes) > maxSource {
		line = string(runes[:maxSource])
	}
	var b strings.Builder
	for _, r := range line {
		switch {
		case r == '\t':
			b.WriteByte(' ')
		case r >= 0x20 && r <= 0x7e:
			b.WriteRune(r)
		case r > 0xFFFF:
			fmt.Fprintf(&b, "\\U%08X", r)
		case unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Zl, r) || unicode.Is(unicode.Zp, r) || r == 0x00AD || r == 0x034F || r == 0x180E || (r >= 0xFE00 && r <= 0xFE0F):
			fmt.Fprintf(&b, "\\u%04X", r)
		case r > 0x7e:
			fmt.Fprintf(&b, "\\u%04X", r)
		default:
			b.WriteRune(r)
		}
	}
	s := assignmentRE.ReplaceAllString(b.String(), "${1}${2}${3}[redacted]")
	s = longTokenRE.ReplaceAllStringFunc(s, func(tok string) string {
		var hasDigit, hasLower, hasUpper bool
		for _, r := range tok {
			switch {
			case r >= '0' && r <= '9':
				hasDigit = true
			case r >= 'a' && r <= 'z':
				hasLower = true
			case r >= 'A' && r <= 'Z':
				hasUpper = true
			}
		}
		if hasDigit || (hasLower && hasUpper) {
			return "[redacted]"
		}
		return tok
	})
	if r := []rune(s); len(r) > maxExcerpt {
		s = string(r[:maxExcerpt]) + "..."
	}
	return s
}

func severityRank(s string) int {
	switch s {
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	}
	return 0
}

func summarizeCapabilities(findings []rawFinding) ([]policypack.Capability, int) {
	type agg struct {
		count int
		sev   string
	}
	aggs := map[string]*agg{}
	for _, f := range findings {
		a := aggs[f.capability]
		if a == nil {
			a = &agg{}
			aggs[f.capability] = a
		}
		a.count++
		if severityRank(f.severity) > severityRank(a.sev) {
			a.sev = f.severity
		}
	}
	caps := make([]policypack.Capability, 0, len(policypack.CapabilityIDs))
	present := 0
	for _, id := range policypack.CapabilityIDs {
		if a := aggs[id]; a != nil && a.count > 0 {
			present++
			caps = append(caps, policypack.Capability{
				ID:       id,
				Present:  true,
				Severity: a.sev,
				Summary:  fmt.Sprintf("%d finding(s); highest severity %s", a.count, a.sev),
			})
			continue
		}
		caps = append(caps, policypack.Capability{
			ID:       id,
			Present:  false,
			Severity: "low",
			Summary:  "not detected",
		})
	}
	return caps, present
}

// computeRisk maps observed capabilities to a coarse risk band:
//
//	high:   credential file access; hidden instructions combined with shell,
//	        network, or environment access; obfuscated content combined with
//	        shell or network; shell combined with network; environment read
//	        combined with network egress.
//	medium: shell execution, process spawning, network egress, package
//	        installation, hidden instructions, or obfuscated content alone.
//	low:    any other observed capabilities.
//	unknown: no text files were scanned.
func computeRisk(caps []policypack.Capability, textFiles int) string {
	if textFiles == 0 {
		return "unknown"
	}
	present := map[string]bool{}
	for _, c := range caps {
		present[c.ID] = c.Present
	}
	shell := present["shell_exec"] || present["process_spawn"]
	net := present["network_egress"]
	cred := present["credential_file_access"]
	env := present["env_read"]
	hidden := present["hidden_instructions"]
	obf := present["obfuscated_content"]
	pkg := present["package_install"]

	if cred ||
		(hidden && (shell || net || env)) ||
		(obf && (shell || net)) ||
		(shell && net) ||
		(env && net) {
		return "high"
	}
	if shell || net || pkg || hidden || obf {
		return "medium"
	}
	return "low"
}
