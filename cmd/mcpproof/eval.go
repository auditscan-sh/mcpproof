package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/auditscan-sh/mcpproof/eval"
)

func runEval(args []string, stdout, stderr io.Writer) int {
	outPath := ""
	rawDir := ""
	asJSON := false
	for i := 0; i < len(args); i++ {
		arg := args[i]
		next := func() (string, bool) {
			if i+1 >= len(args) {
				return "", false
			}
			i++
			return args[i], true
		}
		switch {
		case arg == "-h" || arg == "--help":
			writeEvalUsage(stdout)
			return exitSuccess
		case arg == "--json":
			asJSON = true
		case arg == "--out" || strings.HasPrefix(arg, "--out="):
			v := strings.TrimPrefix(arg, "--out=")
			if arg == "--out" {
				var ok bool
				v, ok = next()
				if !ok {
					return usageError(stderr, "eval", fmt.Errorf("--out requires a value"), writeEvalUsage)
				}
			}
			outPath = v
		case arg == "--raw-dir" || strings.HasPrefix(arg, "--raw-dir="):
			v := strings.TrimPrefix(arg, "--raw-dir=")
			if arg == "--raw-dir" {
				var ok bool
				v, ok = next()
				if !ok {
					return usageError(stderr, "eval", fmt.Errorf("--raw-dir requires a value"), writeEvalUsage)
				}
			}
			rawDir = v
		default:
			return usageError(stderr, "eval", fmt.Errorf("unexpected argument %q", arg), writeEvalUsage)
		}
	}
	sum, err := eval.Run()
	if err != nil {
		fmt.Fprintf(stderr, "mcpproof: eval: %v\n", err)
		return exitFailure
	}
	if rawDir != "" {
		if err := eval.WriteRaw(sum, rawDir); err != nil {
			fmt.Fprintf(stderr, "mcpproof: eval: write raw results: %v\n", err)
			return exitFailure
		}
	}
	if outPath != "" {
		md := eval.RenderResults(sum, rawDir)
		if err := os.MkdirAll(filepath.Dir(outPath), 0o755); err != nil {
			fmt.Fprintf(stderr, "mcpproof: eval: %v\n", err)
			return exitFailure
		}
		if err := os.WriteFile(outPath, []byte(md), 0o644); err != nil {
			fmt.Fprintf(stderr, "mcpproof: eval: %v\n", err)
			return exitFailure
		}
	}
	if asJSON {
		if err := writeJSON(stdout, sum); err != nil {
			fmt.Fprintf(stderr, "mcpproof: eval: %v\n", err)
			return exitFailure
		}
	} else {
		fmt.Fprintf(stdout, "eval: %d/%d cases passed, attacks %d/%d, benign false positives %d/%d, receipt leaks %d\n",
			sum.Passed, sum.Cases, sum.AttackPassed, sum.AttackTotal, sum.BenignTotal-sum.BenignPassed, sum.BenignTotal, sum.RawSecretLeaks)
		fmt.Fprintf(stdout, "latency: p50=%.3f ms p95=%.3f ms p99=%.3f ms (n=%d, in-process decision + signing + ledger fsync)\n", sum.P50MS, sum.P95MS, sum.P99MS, sum.LatencySamples)
		if outPath != "" {
			fmt.Fprintf(stdout, "results written to %s\n", outPath)
		}
	}
	if !sum.OK {
		return exitFailure
	}
	return exitSuccess
}

func writeEvalUsage(w io.Writer) {
	fmt.Fprint(w, `usage: mcpproof eval [flags]

Run the embedded executable runtime corpus through fresh policy gates, verify
receipts, and report pass rates and latency. Exit 1 when any case fails.

Flags:
  --out PATH       Write RESULTS.md-formatted results to PATH
  --raw-dir DIR    Write deterministic per-case JSON outputs under DIR
  --json           Print the summary JSON to stdout
  -h, --help       Show this help
`)
	writeHelpFooter(w)
}
