package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/auditscan-sh/mcpproof/internal/facts"
	"github.com/auditscan-sh/mcpproof/internal/policy"
)

func runPolicyValidate(args []string, stdout, stderr io.Writer) int {
	var policyPath string
	var jsonOut bool
	defs := map[string]flagDef{
		"--policy": stringFlagTo(&policyPath, checkNonEmpty("--policy")),
		"--json":   boolFlagTo(&jsonOut),
	}
	// Accept flags before or after the positional FILE.
	var flagArgs, positional []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "--policy":
			if i+1 >= len(args) {
				return usageError(stderr, "policy validate", errors.New("--policy requires a value"), writePolicyValidateUsage)
			}
			flagArgs = append(flagArgs, arg, args[i+1])
			i++
		case strings.HasPrefix(arg, "--policy="):
			flagArgs = append(flagArgs, arg)
		case arg == "--json" || arg == "-h" || arg == "--help":
			flagArgs = append(flagArgs, arg)
		case strings.HasPrefix(arg, "-"):
			flagArgs = append(flagArgs, arg)
		default:
			positional = append(positional, arg)
		}
	}
	parsed, err := parseFlags(flagArgs, defs, false)
	if err != nil {
		return usageError(stderr, "policy validate", err, writePolicyValidateUsage)
	}
	if parsed.help {
		writePolicyValidateUsage(stdout)
		return exitSuccess
	}
	if len(positional) > 0 {
		if policyPath != "" {
			return usageError(stderr, "policy validate", errors.New("use either --policy or a positional FILE, not both"), writePolicyValidateUsage)
		}
		if len(positional) != 1 {
			return usageError(stderr, "policy validate", errors.New("exactly one policy file is required"), writePolicyValidateUsage)
		}
		policyPath = positional[0]
	}
	if strings.TrimSpace(policyPath) == "" {
		return usageError(stderr, "policy validate", errors.New("policy file is required"), writePolicyValidateUsage)
	}
	p, err := policy.Load(policyPath)
	if err != nil {
		fmt.Fprintf(stderr, "mcpproof: policy validate: %v\n", err)
		return exitFailure
	}
	digest, err := p.Digest()
	if err != nil {
		fmt.Fprintf(stderr, "mcpproof: policy validate: digest: %v\n", err)
		return exitFailure
	}
	if jsonOut {
		_ = writeJSON(stdout, struct {
			Valid         bool   `json:"valid"`
			Path          string `json:"path"`
			Name          string `json:"name"`
			Digest        string `json:"digest"`
			Rules         int    `json:"rules"`
			Limits        int    `json:"limits"`
			ArgumentFacts int    `json:"argument_facts"`
		}{true, policyPath, p.Name, digest, len(p.Rules), len(p.Limits), len(p.ArgumentFacts)})
		return exitSuccess
	}
	fmt.Fprintf(stdout, "policy valid: name=%s digest=%s rules=%d limits=%d argument_facts=%d\n",
		p.Name, digest, len(p.Rules), len(p.Limits), len(p.ArgumentFacts))
	return exitSuccess
}

func writePolicyValidateUsage(w io.Writer) {
	fmt.Fprint(w, `usage: mcpproof policy validate <FILE> [--json]
       mcpproof policy validate --policy FILE [--json]

Parse and validate a mcpproof/policy/v1 YAML or JSON policy, reporting its
digest and optional rule/limit/argument_facts counts. Exits 1 on any policy
error. Validation is offline and does not require a lock or registry.

Flags:
  --policy FILE   Policy file (alternative to positional FILE)
  --json          Print a JSON object
  -h, --help      Show this help
`)
	writeHelpFooter(w)
}

type policyTestCaseFile struct {
	Cases []policyTestCase `json:"cases"`
}

type policyTestCase struct {
	Name   string           `json:"name"`
	Facts  facts.Facts      `json:"facts"`
	Expect policyTestExpect `json:"expect"`
}

type policyTestExpect struct {
	Decision       string   `json:"decision"`
	MatchedRules   []string `json:"matched_rules"`
	ReasonContains string   `json:"reason_contains"`
}

func runPolicyTest(args []string, stdout, stderr io.Writer) int {
	var policyPath, casesPath string
	var jsonOut bool
	defs := map[string]flagDef{
		"--policy": stringFlagTo(&policyPath, checkNonEmpty("--policy")),
		"--cases":  stringFlagTo(&casesPath, checkNonEmpty("--cases")),
		"--json":   boolFlagTo(&jsonOut),
	}
	parsed, err := parseFlags(args, defs, false)
	if err != nil {
		return usageError(stderr, "policy test", err, writePolicyTestUsage)
	}
	if parsed.help {
		writePolicyTestUsage(stdout)
		return exitSuccess
	}
	if strings.TrimSpace(policyPath) == "" {
		return usageError(stderr, "policy test", errors.New("--policy is required"), writePolicyTestUsage)
	}
	if strings.TrimSpace(casesPath) == "" {
		return usageError(stderr, "policy test", errors.New("--cases is required"), writePolicyTestUsage)
	}
	p, err := policy.Load(policyPath)
	if err != nil {
		fmt.Fprintf(stderr, "mcpproof: policy test: %v\n", err)
		return exitFailure
	}
	data, err := os.ReadFile(casesPath)
	if err != nil {
		fmt.Fprintf(stderr, "mcpproof: policy test: read cases: %v\n", err)
		return exitFailure
	}
	var tf policyTestCaseFile
	if err := decodeYAMLOrJSONStrict(data, &tf); err != nil {
		fmt.Fprintf(stderr, "mcpproof: policy test: %v\n", err)
		return exitFailure
	}
	if len(tf.Cases) == 0 {
		fmt.Fprintln(stderr, "mcpproof: policy test: cases file contains no cases")
		return exitFailure
	}

	type caseResult struct {
		Name         string   `json:"name"`
		Passed       bool     `json:"passed"`
		GotDecision  string   `json:"got_decision"`
		WantDecision string   `json:"want_decision"`
		GotRules     []string `json:"got_rules"`
		WantRules    []string `json:"want_rules,omitempty"`
		Reason       string   `json:"reason,omitempty"`
		Error        string   `json:"error,omitempty"`
	}
	results := make([]caseResult, 0, len(tf.Cases))
	passed := 0
	for i, tc := range tf.Cases {
		name := strings.TrimSpace(tc.Name)
		if name == "" {
			name = fmt.Sprintf("case-%d", i+1)
		}
		cr := caseResult{Name: name, WantDecision: tc.Expect.Decision, WantRules: tc.Expect.MatchedRules}
		if tc.Expect.Decision == "" {
			cr.Error = "expect.decision is required"
			results = append(results, cr)
			continue
		}
		normalizePolicyTestFacts(&tc.Facts)
		out := policy.Evaluate(p, tc.Facts)
		cr.GotDecision = out.Decision
		cr.GotRules = append([]string(nil), out.MatchedRules...)
		cr.Reason = out.Reason
		ok := out.Decision == tc.Expect.Decision
		if ok && tc.Expect.MatchedRules != nil {
			ok = equalStrings(out.MatchedRules, tc.Expect.MatchedRules)
			if !ok {
				cr.Error = "matched_rules mismatch"
			}
		}
		if ok && tc.Expect.ReasonContains != "" && !strings.Contains(out.Reason, tc.Expect.ReasonContains) {
			ok = false
			cr.Error = "reason does not contain expected text"
		}
		cr.Passed = ok
		if ok {
			passed++
		}
		results = append(results, cr)
	}

	if jsonOut {
		_ = writeJSON(stdout, struct {
			Passed  int          `json:"passed"`
			Failed  int          `json:"failed"`
			Total   int          `json:"total"`
			Results []caseResult `json:"results"`
		}{passed, len(results) - passed, len(results), results})
	} else {
		for _, cr := range results {
			if cr.Passed {
				fmt.Fprintf(stdout, "PASS %s: %s\n", cr.Name, cr.GotDecision)
				continue
			}
			if cr.Error != "" {
				fmt.Fprintf(stdout, "FAIL %s: %s (got %s [%s], want %s)\n", cr.Name, cr.Error, cr.GotDecision, strings.Join(cr.GotRules, ","), cr.WantDecision)
			} else {
				fmt.Fprintf(stdout, "FAIL %s: got %s [%s], want %s [%s]\n", cr.Name, cr.GotDecision, strings.Join(cr.GotRules, ","), cr.WantDecision, strings.Join(cr.WantRules, ","))
			}
			if cr.Reason != "" {
				fmt.Fprintf(stdout, "     reason: %s\n", cr.Reason)
			}
		}
		fmt.Fprintf(stdout, "%d/%d policy cases passed\n", passed, len(results))
	}
	if passed != len(results) {
		return exitFailure
	}
	return exitSuccess
}

func writePolicyTestUsage(w io.Writer) {
	fmt.Fprint(w, `usage: mcpproof policy test --policy FILE --cases FILE [--json]

Evaluate policy test cases offline. Cases files may be YAML or JSON:

  cases:
    - name: allow workspace read
      facts:
        operation: tools/call
        tool_name: read_file
        drift: { status: none, kinds: [] }
        argument_facts: { path: /workspace/README.md }
      expect:
        decision: allow
        matched_rules: ["allow-workspace-read"]

Each case contains a facts document (mcpproof/facts/v1 fields; schema, mode,
operation, drift and empty arrays receive defaults) and expect.decision
(required), optional expect.matched_rules (exact order) and optional
expect.reason_contains. Exits 1 if any case fails.

Flags:
  --policy FILE   Policy YAML/JSON file (required)
  --cases FILE    Cases YAML/JSON file (required)
  --json          Print a JSON result
  -h, --help      Show this help
`)
	writeHelpFooter(w)
}

func normalizePolicyTestFacts(f *facts.Facts) {
	if f.Schema == "" {
		f.Schema = facts.SchemaV1
	}
	if f.Mode == "" {
		f.Mode = "enforce"
	}
	if f.Operation == "" {
		f.Operation = "tools/call"
	}
	if f.Drift.Status == "" {
		f.Drift = facts.Drift{Status: "none", Kinds: []string{}}
	} else if f.Drift.Kinds == nil {
		f.Drift.Kinds = []string{}
	}
	if f.SensitivityRefs == nil {
		f.SensitivityRefs = []string{}
	}
	if f.SensitivityClasses == nil {
		f.SensitivityClasses = []string{}
	}
	if f.EgressExtractions == nil {
		f.EgressExtractions = []facts.EgressExtraction{}
	}
	if f.ApprovalState.PriorApprovals == nil {
		f.ApprovalState.PriorApprovals = []facts.Approval{}
	}
	if f.Trust == "" {
		f.Trust = facts.TrustUser
	}
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// decodeYAMLOrJSONStrict converts YAML (or JSON) into JSON and decodes it with
// unknown-field rejection so typos in fixtures fail closed.
func decodeYAMLOrJSONStrict(data []byte, out any) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return errors.New("cases file is empty")
	}
	var jsonBytes []byte
	if trimmed[0] == '{' || trimmed[0] == '[' {
		jsonBytes = trimmed
	} else {
		var raw any
		if err := yaml.Unmarshal(trimmed, &raw); err != nil {
			return fmt.Errorf("parse YAML: %w", err)
		}
		encoded, err := json.Marshal(raw)
		if err != nil {
			return fmt.Errorf("convert YAML: %w", err)
		}
		jsonBytes = encoded
	}
	dec := json.NewDecoder(bytes.NewReader(jsonBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(out); err != nil {
		return fmt.Errorf("decode cases: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		if err == nil {
			return errors.New("decode cases: unexpected trailing data")
		}
		return fmt.Errorf("decode cases: %w", err)
	}
	return nil
}
