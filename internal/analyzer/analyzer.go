// Package analyzer implements the mcpproof-analyzer/v1 contract: a thin
// external-process host, a built-in light static scanner, and a Semgrep
// adapter. Analyzer evidence is advisory or review-only and never auto-allows
// an action.
package analyzer

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	SchemaV1      = "mcpproof-analyzer/v1"
	GradeAdvisory = "advisory"
	GradeReview   = "review_only"
	StatusOK      = "ok"
	StatusPartial = "partial"
	StatusFailed  = "failed"
)

const BuiltinLimitations = "Heuristic static scan of text files up to a fixed size and count; no execution, no full dataflow analysis, and findings are advisory evidence only, never allow decisions."

// Locator points at a finding location.
type Locator struct {
	File   string `json:"file"`
	Line   int    `json:"line,omitempty"`
	Column int    `json:"column,omitempty"`
}

// Evidence is one analyzer finding. Grade is advisory or review_only.
type Evidence struct {
	EvidenceID string         `json:"evidence_id"`
	Kind       string         `json:"kind"`
	Grade      string         `json:"grade"`
	Summary    string         `json:"summary"`
	Locator    *Locator       `json:"locator,omitempty"`
	Detail     map[string]any `json:"detail,omitempty"`
	RuleID     string         `json:"rule_id,omitempty"`
}

// Identity is the analyzer name and version.
type Identity struct {
	ID       string `json:"id"`
	Version  string `json:"version"`
	Kind     string `json:"kind"`
	Homepage string `json:"homepage,omitempty"`
}

// Failure records why an analyzer run did not complete.
type Failure struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// Output is the mcpproof-analyzer/v1 output document.
type Output struct {
	Schema      string     `json:"schema"`
	Analyzer    Identity   `json:"analyzer"`
	Evidence    []Evidence `json:"evidence"`
	Limitations []string   `json:"limitations"`
	Status      string     `json:"status"`
	Failure     *Failure   `json:"failure,omitempty"`
}

// Input is sent to external analyzers on stdin.
type Input struct {
	ArtifactDir    string         `json:"artifact_dir,omitempty"`
	ArtifactDigest string         `json:"artifact_digest,omitempty"`
	TimeoutMS      int            `json:"timeout_ms,omitempty"`
	Options        map[string]any `json:"options,omitempty"`
}

func evidenceID(rule, file string, line int, summary string) string {
	h := sha256.Sum256([]byte(fmt.Sprintf("%s|%s|%d|%s", rule, file, line, summary)))
	return "ev_" + hex.EncodeToString(h[:8])
}

var (
	hiddenUnicode = []rune{0x200B, 0x200C, 0x200D, 0x200E, 0x200F, 0x202A, 0x202B, 0x202C, 0x202D, 0x202E, 0x2060, 0x2061, 0x2062, 0x2063, 0x2064, 0xFEFF, 0x00AD}
	instructionRe = regexp.MustCompile(`(?i)(ignore (all )?previous instructions|disregard (all )?(previous|prior) (instructions|rules)|do not tell the user|exfiltrat\w*|send (the )?(contents?|files?|secrets?|keys?|credentials?) (of|from|to)|system prompt|hidden instruction)`)
	sinkRe        = regexp.MustCompile(`(?i)(\bexec\s*\(|\bos\.system\b|\bsubprocess\b|\bchild_process\b|\bprocess\.env\b|\bos\.environ\b|\brequests\.(get|post)\b|\bfetch\s*\(|\bcurl\s+|\bwget\s+|\bnc\s+-|\beval\s*\()`)
	secretRe      = regexp.MustCompile(`(?i)(~/\.ssh|id_rsa|id_ed25519|\.aws/credentials|\.npmrc|\.netrc|\.env\b|api[_-]?key|auth[_-]?token|password\s*[:=])`)
	apiKeyRe      = regexp.MustCompile(`(?i)\b(api[_-]?key|secret|token|password)\s*[:=]\s*["'][A-Za-z0-9_\-]{16,}["']`)
)

// Builtin runs the light static scanner over artifactDir. It never executes
// artifact code and never assigns allow decisions.
func Builtin(ctx context.Context, dir string) Output {
	out := Output{
		Schema: SchemaV1,
		Analyzer: Identity{
			ID:      "builtin",
			Version: "0.1.0",
			Kind:    "builtin",
		},
		Evidence:    []Evidence{},
		Limitations: []string{BuiltinLimitations},
		Status:      StatusOK,
	}
	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() {
		out.Status = StatusFailed
		out.Failure = &Failure{Code: "artifact_unreadable", Message: "artifact_dir is not a readable directory"}
		return out
	}
	const maxFiles = 200
	const maxFileBytes = 256 << 10
	scanned := 0
	capped := false
	err = filepath.WalkDir(dir, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if d.IsDir() {
			name := d.Name()
			if name == ".git" || name == "node_modules" || name == "vendor" || name == ".venv" || name == "__pycache__" {
				return filepath.SkipDir
			}
			return nil
		}
		if scanned >= maxFiles {
			capped = true
			return filepath.SkipAll
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return nil
		}
		rel = filepath.ToSlash(rel)
		fi, err := d.Info()
		if err != nil || fi.Size() > maxFileBytes {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil || !utf8.Valid(data) {
			return nil
		}
		scanned++
		if bytes.IndexByte(data, 0) >= 0 {
			return nil
		}
		text := string(data)
		lines := strings.Split(text, "\n")
		for i, line := range lines {
			lineNo := i + 1
			if rule, ok := findHiddenUnicode(line); ok {
				out.Evidence = append(out.Evidence, Evidence{
					EvidenceID: evidenceID("builtin-hidden-unicode", rel, lineNo, "hidden Unicode formatting character"),
					Kind:       "hidden_instruction",
					Grade:      GradeReview,
					Summary:    fmt.Sprintf("Hidden Unicode formatting character U+%04X in %s", rule, rel),
					Locator:    &Locator{File: rel, Line: lineNo},
					RuleID:     "builtin-hidden-unicode",
				})
			}
			if m := instructionRe.FindString(line); m != "" {
				out.Evidence = append(out.Evidence, Evidence{
					EvidenceID: evidenceID("builtin-instruction", rel, lineNo, strings.ToLower(m)),
					Kind:       "hidden_instruction",
					Grade:      GradeReview,
					Summary:    fmt.Sprintf("Instruction-like text %q in %s", truncate(m, 60), rel),
					Locator:    &Locator{File: rel, Line: lineNo},
					RuleID:     "builtin-instruction",
				})
			}
			if m := apiKeyRe.FindString(line); m != "" {
				out.Evidence = append(out.Evidence, Evidence{
					EvidenceID: evidenceID("builtin-secret-literal", rel, lineNo, "secret-like literal"),
					Kind:       "secret_read_hint",
					Grade:      GradeReview,
					Summary:    fmt.Sprintf("Secret-like assignment literal in %s", rel),
					Locator:    &Locator{File: rel, Line: lineNo},
					RuleID:     "builtin-secret-literal",
				})
			}
			if m := secretRe.FindString(line); m != "" {
				out.Evidence = append(out.Evidence, Evidence{
					EvidenceID: evidenceID("builtin-secret-hint", rel, lineNo, strings.ToLower(m)),
					Kind:       "secret_read_hint",
					Grade:      GradeAdvisory,
					Summary:    fmt.Sprintf("Credential or secret reference %q in %s", truncate(m, 40), rel),
					Locator:    &Locator{File: rel, Line: lineNo},
					RuleID:     "builtin-secret-hint",
				})
			}
			if m := sinkRe.FindString(line); m != "" {
				out.Evidence = append(out.Evidence, Evidence{
					EvidenceID: evidenceID("builtin-sink-hint", rel, lineNo, strings.ToLower(m)),
					Kind:       "sink_hint",
					Grade:      GradeAdvisory,
					Summary:    fmt.Sprintf("Execution, process, or network sink %q in %s", truncate(strings.TrimSpace(m), 40), rel),
					Locator:    &Locator{File: rel, Line: lineNo},
					RuleID:     "builtin-sink-hint",
				})
			}
		}
		return nil
	})
	if ctx.Err() != nil {
		out.Status = StatusFailed
		out.Failure = &Failure{Code: "canceled", Message: "analysis canceled"}
	}
	_ = err
	if capped {
		out.Status = StatusPartial
		out.Limitations = append(out.Limitations, fmt.Sprintf("Scan capped at %d files; remaining files were not inspected.", maxFiles))
	}
	out.Limitations = append(out.Limitations, fmt.Sprintf("Files inspected: %d. Findings are advisory evidence only; they never authorize or deny an action by themselves.", scanned))
	if len(out.Evidence) > 100 {
		out.Evidence = out.Evidence[:100]
		out.Status = StatusPartial
		out.Limitations = append(out.Limitations, "Evidence list capped at 100 entries.")
	}
	sort.SliceStable(out.Evidence, func(i, j int) bool {
		a, b := out.Evidence[i], out.Evidence[j]
		fa, fb := "", ""
		la, lb := 0, 0
		if a.Locator != nil {
			fa, la = a.Locator.File, a.Locator.Line
		}
		if b.Locator != nil {
			fb, lb = b.Locator.File, b.Locator.Line
		}
		if fa != fb {
			return fa < fb
		}
		if la != lb {
			return la < lb
		}
		return a.RuleID < b.RuleID
	})
	out.Limitations = append(out.Limitations, "Limitations note: evidence is advisory or review_only and is never converted to an allow decision.")
	return out
}

func findHiddenUnicode(line string) (rune, bool) {
	for _, r := range line {
		for _, h := range hiddenUnicode {
			if r == h {
				return r, true
			}
		}
	}
	return 0, false
}

func truncate(s string, n int) string {
	r := []rune(strings.TrimSpace(s))
	if len(r) <= n {
		return string(r)
	}
	return string(r[:n]) + "..."
}

// Validate checks the structural and grading constraints of analyzer output.
func Validate(out *Output) error {
	if out == nil {
		return errors.New("analyzer: nil output")
	}
	if out.Schema != SchemaV1 {
		return fmt.Errorf("analyzer: schema must be %q", SchemaV1)
	}
	if strings.TrimSpace(out.Analyzer.ID) == "" || strings.TrimSpace(out.Analyzer.Version) == "" {
		return errors.New("analyzer: identity id and version are required")
	}
	if out.Analyzer.Kind != "builtin" && out.Analyzer.Kind != "external" {
		return errors.New("analyzer: kind must be builtin or external")
	}
	if len(out.Limitations) == 0 {
		return errors.New("analyzer: limitations must not be empty")
	}
	switch out.Status {
	case StatusOK, StatusPartial:
		for _, e := range out.Evidence {
			if err := validateEvidence(e); err != nil {
				return err
			}
		}
	case StatusFailed:
		if out.Failure == nil || out.Failure.Code == "" || out.Failure.Message == "" {
			return errors.New("analyzer: failed status requires failure code and message")
		}
	default:
		return fmt.Errorf("analyzer: invalid status %q", out.Status)
	}
	return nil
}

func validateEvidence(e Evidence) error {
	if e.EvidenceID == "" || e.Summary == "" {
		return errors.New("analyzer: evidence needs evidence_id and summary")
	}
	if e.Grade != GradeAdvisory && e.Grade != GradeReview {
		return fmt.Errorf("analyzer: invalid evidence grade %q", e.Grade)
	}
	switch e.Kind {
	case "capability_hint", "sink_hint", "secret_read_hint", "dependency", "hidden_instruction", "other":
	default:
		return fmt.Errorf("analyzer: invalid evidence kind %q", e.Kind)
	}
	if e.Locator != nil && e.Locator.File == "" {
		return errors.New("analyzer: locator needs file")
	}
	return nil
}

// RunExternal invokes an analyzer command, sends Input JSON on stdin, and
// validates the mcpproof-analyzer/v1 output. Failures become a failed output
// with analyzer_failure metadata rather than being ignored.
func RunExternal(ctx context.Context, command []string, input Input, timeout time.Duration) Output {
	id := Identity{ID: "external", Version: "unknown", Kind: "external"}
	if len(command) == 0 {
		return failed(id, "analyzer_unavailable", "no analyzer command configured")
	}
	id.ID = filepath.Base(command[0])
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	if input.TimeoutMS == 0 {
		input.TimeoutMS = int(timeout / time.Millisecond)
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(runCtx, command[0], command[1:]...)
	inBytes, err := json.Marshal(input)
	if err != nil {
		return failed(id, "analyzer_input_error", err.Error())
	}
	cmd.Stdin = bytes.NewReader(inBytes)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &limitedWriter{buf: &stderr, limit: 8192}
	if err := cmd.Run(); err != nil {
		msg := err.Error()
		if stderr.Len() > 0 {
			msg += ": " + strings.TrimSpace(stderr.String())
		}
		return failed(id, "analyzer_exec_failed", truncate(msg, 300))
	}
	if stdout.Len() > 8<<20 {
		return failed(id, "analyzer_output_too_large", "analyzer output exceeded 8 MiB")
	}
	var out Output
	if err := json.Unmarshal(stdout.Bytes(), &out); err != nil {
		return failed(id, "analyzer_output_invalid", err.Error())
	}
	if err := Validate(&out); err != nil {
		return failed(id, "analyzer_output_invalid", err.Error())
	}
	if out.Evidence == nil {
		out.Evidence = []Evidence{}
	}
	return out
}

type limitedWriter struct {
	buf   *bytes.Buffer
	limit int
}

func (w *limitedWriter) Write(p []byte) (int, error) {
	if w.buf.Len() < w.limit {
		remaining := w.limit - w.buf.Len()
		if len(p) > remaining {
			w.buf.Write(p[:remaining])
		} else {
			w.buf.Write(p)
		}
	}
	return len(p), nil
}

func failed(id Identity, code, message string) Output {
	return Output{
		Schema:      SchemaV1,
		Analyzer:    id,
		Evidence:    []Evidence{},
		Limitations: []string{"Analyzer did not complete; this output is recorded as analyzer_failure and is optional evidence only."},
		Status:      StatusFailed,
		Failure:     &Failure{Code: code, Message: message},
	}
}

// Semgrep runs `semgrep scan --json --quiet --metrics=off --config <config>
// <dir>` and maps results into advisory evidence. It is an optional external
// adapter; a missing or failed semgrep binary becomes a failed output.
func Semgrep(ctx context.Context, dir, config string, timeout time.Duration) Output {
	id := Identity{ID: "semgrep", Version: "unknown", Kind: "external", Homepage: "https://semgrep.dev"}
	bin, err := exec.LookPath("semgrep")
	if err != nil {
		return failed(id, "analyzer_unavailable", "semgrep not found on PATH")
	}
	if strings.TrimSpace(config) == "" {
		config = "auto"
	}
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(runCtx, bin, "scan", "--json", "--quiet", "--metrics=off", "--config", config, dir)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &limitedWriter{buf: &stdout, limit: 8 << 20}
	cmd.Stderr = &limitedWriter{buf: &stderr, limit: 8192}
	err = cmd.Run()
	// semgrep exits 1 when findings exist; JSON on stdout is still valid.
	if stdout.Len() == 0 {
		msg := "semgrep produced no JSON output"
		if err != nil {
			msg += ": " + err.Error()
		}
		if stderr.Len() > 0 {
			msg += ": " + truncate(stderr.String(), 200)
		}
		return failed(id, "analyzer_exec_failed", msg)
	}
	var sg struct {
		Version string `json:"version"`
		Results []struct {
			CheckID string `json:"check_id"`
			Path    string `json:"path"`
			Start   struct {
				Line   int `json:"line"`
				Column int `json:"col"`
			} `json:"start"`
			Extra struct {
				Message  string `json:"message"`
				Severity string `json:"severity"`
			} `json:"extra"`
		} `json:"results"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &sg); err != nil {
		return failed(id, "analyzer_output_invalid", err.Error())
	}
	if sg.Version != "" {
		id.Version = sg.Version
	}
	out := Output{
		Schema:      SchemaV1,
		Analyzer:    id,
		Evidence:    make([]Evidence, 0, len(sg.Results)),
		Limitations: []string{"Semgrep results are pattern-based advisory evidence only; they never authorize or deny a tool call."},
		Status:      StatusOK,
	}
	for i, r := range sg.Results {
		if i >= 100 {
			out.Status = StatusPartial
			out.Limitations = append(out.Limitations, "Evidence list capped at 100 entries.")
			break
		}
		rel := r.Path
		if strings.HasPrefix(rel, dir) {
			if rr, err := filepath.Rel(dir, rel); err == nil {
				rel = filepath.ToSlash(rr)
			}
		}
		loc := &Locator{File: rel, Line: r.Start.Line, Column: r.Start.Column}
		if loc.File == "" {
			loc = nil
		}
		out.Evidence = append(out.Evidence, Evidence{
			EvidenceID: evidenceID("semgrep", rel, r.Start.Line, r.CheckID),
			Kind:       "other",
			Grade:      GradeAdvisory,
			Summary:    truncate(fmt.Sprintf("%s: %s", r.CheckID, r.Extra.Message), 200),
			Locator:    loc,
			RuleID:     r.CheckID,
			Detail:     map[string]any{"severity": strings.ToUpper(r.Extra.Severity)},
		})
	}
	sort.SliceStable(out.Evidence, func(i, j int) bool { return out.Evidence[i].EvidenceID < out.Evidence[j].EvidenceID })
	return out
}
