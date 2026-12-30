package eval

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRunCorpusV1(t *testing.T) {
	sum, err := Run()
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !sum.OK || sum.Failed != 0 || sum.Passed != sum.Cases {
		t.Fatalf("corpus failed: ok=%v passed=%d/%d failed=%d results=%+v", sum.OK, sum.Passed, sum.Cases, sum.Failed, sum.Results)
	}
	if sum.Cases != 23 || sum.AttackTotal != 19 || sum.BenignTotal != 4 {
		t.Fatalf("unexpected corpus counts: cases=%d attack=%d benign=%d", sum.Cases, sum.AttackTotal, sum.BenignTotal)
	}
	if sum.AttackPassed != sum.AttackTotal || sum.BenignPassed != sum.BenignTotal {
		t.Fatalf("unexpected rates: attack %d/%d benign %d/%d", sum.AttackPassed, sum.AttackTotal, sum.BenignPassed, sum.BenignTotal)
	}
	if sum.DetectionRate != 1 || sum.FalsePositiveRate != 0 {
		t.Fatalf("unexpected rates: %.3f %.3f", sum.DetectionRate, sum.FalsePositiveRate)
	}
	if sum.RawSecretLeaks != 0 {
		t.Fatalf("secret leaks: %d", sum.RawSecretLeaks)
	}
	if sum.Receipts == 0 || sum.LatencySamples == 0 || sum.P99MS < 0 {
		t.Fatalf("missing measurements: receipts=%d samples=%d p99=%.3f", sum.Receipts, sum.LatencySamples, sum.P99MS)
	}
	if sum.P50MS > sum.P99MS+0.001 {
		t.Fatalf("latency percentile order wrong: p50=%.3f p99=%.3f", sum.P50MS, sum.P99MS)
	}
	// Deterministic core results ((latency fields will vary).
	s1, _ := Run()
	if s1.Passed != sum.Passed || len(s1.Results) != len(sum.Results) || s1.Receipts != sum.Receipts {
		t.Fatal("summary core not deterministic")
	}
	a, _ := json.Marshal(sum.Results)
	b, _ := json.Marshal(s1.Results)
	if string(a) != string(b) {
		t.Fatalf("case results are not deterministic:\n%s\n%s", a, b)
	}
	// Raw and rendered outputs contain no registered raw value.
	dir := t.TempDir()
	if err := WriteRaw(sum, dir); err != nil {
		t.Fatal(err)
	}
	files, err := os.ReadDir(dir)
	if err != nil || len(files) != len(sum.Results) {
		t.Fatalf("raw outputs: %d %v", len(files), err)
	}
	for _, f := range files {
		data, err := os.ReadFile(filepath.Join(dir, f.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(data), evalCanaryValue()) {
			t.Fatalf("raw output %s leaked secret", f.Name())
		}
		var cr CaseResult
		if err := json.Unmarshal(data, &cr); err != nil || !cr.Pass {
			t.Fatalf("raw output %s invalid/failed: %v", f.Name(), err)
		}
	}
	md := RenderResults(sum, "eval/results/v3/raw")
	for _, want := range []string{"MCPProof evaluation results", "23 / 23", "0.0%", "p50", "## Limits", "Raw outputs"} {
		if !strings.Contains(md, want) {
			t.Errorf("RESULTS.md missing %q", want)
		}
	}
}

func TestCorpusParses(t *testing.T) {
	for _, tc := range []struct {
		name string
		raw  []byte
		ver  string
	}{{"v1", CorpusV1, "v1"}, {"v2", CorpusV2, "v2"}, {"v3", CorpusV3, "v3"}} {
		var c corpus
		if err := json.Unmarshal(tc.raw, &c); err != nil || c.Schema != "mcpproof/eval-corpus/v1" || c.Version != tc.ver {
			t.Fatalf("%s corpus parse: %v", tc.name, err)
		}
		id := map[string]bool{}
		for _, cs := range c.Cases {
			if cs.ID == "" || cs.Category == "" || id[cs.ID] {
				t.Fatalf("%s bad case identity: %+v", tc.name, cs)
			}
			id[cs.ID] = true
		}
		if len(c.Cases) != 23 {
			t.Fatalf("%s corpus cases = %d", tc.name, len(c.Cases))
		}
	}
}
