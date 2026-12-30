package main

import (
	"archive/zip"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/auditscan-sh/mcpproof/internal/evidence"
	"github.com/auditscan-sh/mcpproof/internal/facts"
	"github.com/auditscan-sh/mcpproof/internal/policy"
)

func appendTestDecision(t *testing.T, log *evidence.DecisionLog, signer *evidence.Signer, decision, receiptID, factsJSON string, rules []string, egress []facts.EgressExtraction) {
	t.Helper()
	seq, prev := log.NextState()
	r := evidence.Receipt{
		Schema: evidence.ReceiptSchema, ReceiptID: receiptID, SessionID: "sess_test", Seq: seq,
		Timestamp: "2026-12-29T10:00:00Z", EventHash: "sha256:" + strings.Repeat("a", 64),
		Decision: decision, MatchedRules: rules, PolicyDigest: "sha256:" + strings.Repeat("b", 64),
		RegistryDigest: "sha256:" + strings.Repeat("c", 64), LockDigest: "sha256:" + strings.Repeat("d", 64),
		ManifestDigest: "sha256:" + strings.Repeat("e", 64),
		LabelsSummary:  facts.LabelsSummary{Trust: facts.TrustUser, SensitivityClasses: []string{}},
		ValueRefs:      []string{}, EgressExtractions: egress, Enforcing: true, PrevHash: prev,
		Limitations: []string{"test"}, Mode: "enforce",
	}
	if err := r.Sign(signer); err != nil {
		t.Fatal(err)
	}
	if err := log.Append(evidence.DecisionEntry{Receipt: r, Facts: json.RawMessage(factsJSON)}); err != nil {
		t.Fatal(err)
	}
}

func TestReportExportAndPolicySuggestFromLedger(t *testing.T) {
	state := t.TempDir()
	signer, err := evidence.LoadOrCreateSigner(state)
	if err != nil {
		t.Fatal(err)
	}
	log, err := evidence.OpenDecisionLog(filepath.Join(state, evidence.DecisionLogFile))
	if err != nil {
		t.Fatal(err)
	}
	host := []facts.EgressExtraction{{Kind: "url", Host: "api.example.com", Scheme: "https", SourceField: "arguments.url"}}
	appendTestDecision(t, log, signer, "allow", "rcpt_allow", `{"operation":"tools/call","tool_name":"read_note"}`, []string{"policy.tool"}, host)
	appendTestDecision(t, log, signer, "deny", "rcpt_deny", `{"operation":"tools/call","tool_name":"write_note"}`, []string{"policy.tool"}, nil)
	appendTestDecision(t, log, signer, "require_approval", "rcpt_req", `{"operation":"tools/call","tool_name":"write_note"}`, []string{"approval.test"}, nil)

	code, stdout, stderr := runCLI([]string{"report", "--state-dir", state}, "")
	if code != 0 || stderr != "" || !strings.Contains(stdout, "entries=3") || !strings.Contains(stdout, "read_note calls=1 allow=1") || !strings.Contains(stdout, "write_note calls=2") {
		t.Fatalf("report: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	code, stdout, stderr = runCLI([]string{"report", "--state-dir", state, "--json"}, "")
	if code != 0 || stderr != "" || !strings.Contains(stdout, `"entries": 3`) || !strings.Contains(stdout, `"require_approval_prompts": 1`) {
		t.Fatalf("report json: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}

	bundle := filepath.Join(t.TempDir(), "evidence.zip")
	code, stdout, stderr = runCLI([]string{"export-bundle", "--state-dir", state, "--out", bundle, "--json"}, "")
	if code != 0 || stderr != "" || !strings.Contains(stdout, `"ok":true`) {
		t.Fatalf("export-bundle: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	zr, err := zip.OpenReader(bundle)
	if err != nil {
		t.Fatal(err)
	}
	defer zr.Close()
	names := map[string]bool{}
	for _, f := range zr.File {
		names[f.Name] = true
	}
	for _, want := range []string{"README.txt", "decisions.jsonl", "signing.pub", "checkpoint.pin.json", "report.json", "manifest.json", "receipts/rcpt_allow.json"} {
		if !names[want] {
			t.Errorf("bundle missing %s", want)
		}
	}
	// Extract and verify the exported ledger with the included checkpoint.
	extract := t.TempDir()
	for _, f := range zr.File {
		if strings.Contains(f.Name, "..") || strings.HasPrefix(f.Name, "/") {
			t.Fatalf("unsafe zip path %q", f.Name)
		}
		rc, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		data, _ := io.ReadAll(rc)
		rc.Close()
		dst := filepath.Join(extract, filepath.FromSlash(f.Name))
		if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dst, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	code, stdout, stderr = runCLI([]string{"verify-ledger", "--state-dir", extract, "--pinned-checkpoint", filepath.Join(extract, "checkpoint.pin.json"), "--json"}, "")
	if code != 0 || stderr != "" || !strings.Contains(stdout, `"ok":true`) {
		t.Fatalf("verify extracted bundle: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}

	outPolicy := filepath.Join(t.TempDir(), "suggested.yaml")
	code, stdout, stderr = runCLI([]string{"policy", "suggest", "--state-dir", state, "--name", "demo", "--out", outPolicy}, "")
	if code != 0 || stderr != "" || !strings.Contains(stdout, "wrote suggested policy") {
		t.Fatalf("policy suggest: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	p, err := policy.Load(outPolicy)
	if err != nil {
		t.Fatalf("load suggested policy: %v", err)
	}
	if _, ok := p.Tools["read_note"]; !ok {
		t.Error("suggested policy missing observed allowed tool read_note")
	}
	if _, ok := p.Tools["write_note"]; ok {
		t.Error("suggested policy should exclude never-allowed write_note")
	}
	if len(p.Egress.AllowHosts) != 1 || p.Egress.AllowHosts[0] != "api.example.com" {
		t.Errorf("suggested allow_hosts = %v", p.Egress.AllowHosts)
	}
}
