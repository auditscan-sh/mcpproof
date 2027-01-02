package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/auditscan-sh/mcpproof/internal/analyzer"
)

func runAnalyze(args []string, stdout, stderr io.Writer) int {
	which := "builtin"
	asJSON := false
	outPath := ""
	timeout := 30 * time.Second
	semgrepConfig := "auto"
	var external []string
	var dir string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			external = append(external, args[i+1:]...)
			break
		}
		switch arg {
		case "-h", "--help":
			writeAnalyzeUsage(stdout)
			return exitSuccess
		case "--json":
			asJSON = true
			continue
		}
		// Flags that take a value, in --flag value or --flag=value form.
		name, val, hasVal := arg, "", false
		if strings.HasPrefix(arg, "--") {
			if eq := strings.IndexByte(arg, '='); eq >= 0 {
				name, val, hasVal = arg[:eq], arg[eq+1:], true
			}
			switch name {
			case "--analyzer", "--out", "--timeout", "--semgrep-config":
				if !hasVal {
					if i+1 >= len(args) {
						return usageError(stderr, "analyze", fmt.Errorf("%s requires a value", name), writeAnalyzeUsage)
					}
					i++
					val = args[i]
				}
				switch name {
				case "--analyzer":
					which = val
				case "--out":
					outPath = val
				case "--timeout":
					d, err := time.ParseDuration(val)
					if err != nil || d <= 0 {
						return usageError(stderr, "analyze", fmt.Errorf("invalid --timeout %q", val), writeAnalyzeUsage)
					}
					timeout = d
				case "--semgrep-config":
					semgrepConfig = val
				}
				continue
			}
		}
		if strings.HasPrefix(arg, "-") {
			if which == "external" && dir != "" {
				external = append(external, args[i:]...)
				break
			}
			return usageError(stderr, "analyze", fmt.Errorf("unknown flag %q", arg), writeAnalyzeUsage)
		}
		if dir == "" {
			dir = arg
			continue
		}
		if which == "external" {
			external = append(external, args[i:]...)
			break
		}
		return usageError(stderr, "analyze", errors.New("expected exactly one artifact directory"), writeAnalyzeUsage)
	}
	if strings.TrimSpace(dir) == "" {
		return usageError(stderr, "analyze", errors.New("artifact directory is required"), writeAnalyzeUsage)
	}
	var out analyzer.Output
	switch which {
	case "builtin":
		out = analyzer.Builtin(context.Background(), dir)
	case "semgrep":
		out = analyzer.Semgrep(context.Background(), dir, semgrepConfig, timeout)
	case "external":
		if len(external) == 0 {
			// Everything after the artifact dir was consumed; recover trailing
			// arguments from the raw list only if --analyzer-cmd style wasn't used.
			return usageError(stderr, "analyze", errors.New("external analyzer needs a command via: analyze --analyzer external <dir> -- <command> [args...]"), writeAnalyzeUsage)
		}
		out = analyzer.RunExternal(context.Background(), external, analyzer.Input{ArtifactDir: dir, TimeoutMS: int(timeout / time.Millisecond)}, timeout)
	default:
		return usageError(stderr, "analyze", fmt.Errorf("unknown analyzer %q", which), writeAnalyzeUsage)
	}
	data, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		fmt.Fprintf(stderr, "mcpproof: analyze: %v\n", err)
		return exitFailure
	}
	data = append(data, '\n')
	if outPath != "" {
		if err := os.MkdirAll(filepath.Dir(outPath), 0o755); err != nil {
			fmt.Fprintf(stderr, "mcpproof: analyze: %v\n", err)
			return exitFailure
		}
		if err := os.WriteFile(outPath, data, 0o644); err != nil {
			fmt.Fprintf(stderr, "mcpproof: analyze: %v\n", err)
			return exitFailure
		}
	}
	if asJSON {
		_, _ = stdout.Write(data)
	} else {
		fmt.Fprintf(stdout, "analyzer=%s version=%s status=%s evidence=%d\n", out.Analyzer.ID, out.Analyzer.Version, out.Status, len(out.Evidence))
		for _, e := range out.Evidence {
			loc := ""
			if e.Locator != nil {
				loc = e.Locator.File
				if e.Locator.Line > 0 {
					loc += fmt.Sprintf(":%d", e.Locator.Line)
				}
				loc += " "
			}
			fmt.Fprintf(stdout, "  [%s/%s] %s%s\n", e.Grade, e.Kind, loc, e.Summary)
		}
		if out.Failure != nil {
			fmt.Fprintf(stdout, "failure: %s: %s\n", out.Failure.Code, out.Failure.Message)
		}
		fmt.Fprintln(stdout, "note: analyzer evidence is advisory or review_only and never auto-allows a tool call")
	}
	if out.Status == analyzer.StatusFailed {
		return exitFailure
	}
	return exitSuccess
}

func writeAnalyzeUsage(w io.Writer) {
	fmt.Fprint(w, `usage: mcpproof analyze [flags] <artifact-dir> [-- <external-command> [args...]]

Run an optional advisory analyzer over a server artifact. Evidence is
advisory or review_only and never authorizes a tool call. Analyzer failures
are emitted as status=failed with failure metadata (exit 1).

Flags:
  --analyzer NAME          builtin (default), semgrep, or external
  --out PATH               Write analyzer/v1 JSON output to PATH
  --timeout DURATION       Analyzer deadline (default 30s)
  --semgrep-config CONFIG  Semgrep rules config (default "auto")
  --json                   Print analyzer/v1 JSON to stdout
  -h, --help               Show this help
`)
	writeHelpFooter(w)
}
