// Command mcpproof pins MCP server manifests, relays MCP stdio traffic, and
// reports version information.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"runtime"
	"strconv"
	"strings"

	"github.com/auditscan-sh/mcpproof/internal/proxy"
	"github.com/auditscan-sh/mcpproof/internal/version"
	"github.com/auditscan-sh/mcpproof/internal/wire"
)

const (
	exitSuccess = 0
	exitFailure = 1
	exitUsage   = 2
)

func main() {
	os.Exit(runMain(os.Args[1:]))
}

// runMain keeps unexpected panics from printing Go tracebacks to users. The
// panic value is intentionally not printed because it may contain local data.
func runMain(args []string) (code int) {
	code = exitFailure
	defer func() {
		if recover() != nil {
			fmt.Fprintf(os.Stderr, "mcpproof: internal error; please report this at %s/issues\n", version.SourceURL)
		}
	}()
	return run(args, os.Stdin, os.Stdout, os.Stderr)
}

// run is the CLI entry point with injected streams so it can be tested without
// a subprocess. Exit codes are part of the CLI contract: 0 success, 1 relay or
// child failure, 2 usage error.
func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		writeUsage(stderr)
		return exitUsage
	}

	switch args[0] {
	case "lock":
		return runLock(args[1:], stdin, stdout, stderr)
	case "verify":
		return runVerify(args[1:], stdin, stdout, stderr)
	case "diff":
		return runDiff(args[1:], stdin, stdout, stderr)
	case "import":
		return runImport(args[1:], stdin, stdout, stderr)
	case "doctor":
		return runDoctor(args[1:], stdout, stderr)
	case "inventory":
		return runInventory(args[1:], stdout, stderr)
	case "adopt":
		return runAdopt(args[1:], stdout, stderr)
	case "wrap":
		return runWrap(args[1:], stdin, stdout, stderr)
	case "approve-helper":
		return runApproveHelper(args[1:], stdin, stdout, stderr)
	case "verify-receipt":
		return runVerifyReceipt(args[1:], stdout, stderr)
	case "verify-ledger":
		return runVerifyLedger(args[1:], stdout, stderr)
	case "checkpoint":
		return runCheckpoint(args[1:], stdout, stderr)
	case "replay":
		return runReplay(args[1:], stdout, stderr)
	case "report":
		return runReport(args[1:], stdout, stderr)
	case "export-bundle":
		return runExportBundle(args[1:], stdout, stderr)
	case "analyze":
		return runAnalyze(args[1:], stdout, stderr)
	case "eval":
		return runEval(args[1:], stdout, stderr)
	case "inspect":
		return runInspect(args[1:], stdout, stderr)
	case "policy":
		return runPolicy(args[1:], stdout, stderr)
	case "about":
		return runAbout(args[1:], stdout, stderr)
	case "version", "-v", "--version":
		return runVersion(args[1:], stdout, stderr)
	case "help", "-h", "--help":
		return runHelp(args[1:], stdout, stderr)
	default:
		if strings.HasPrefix(args[0], "-") {
			fmt.Fprintf(stderr, "mcpproof: unknown option %q\n", args[0])
		} else {
			fmt.Fprintf(stderr, "mcpproof: unknown command %q\n", args[0])
			if suggestion := suggestCommand(args[0]); suggestion != "" {
				fmt.Fprintf(stderr, "Did you mean %q?\n", suggestion)
			}
		}
		writeUsage(stderr)
		return exitUsage
	}
}

func suggestCommand(input string) string {
	if strings.TrimSpace(input) == "" {
		return ""
	}
	commands := []string{
		"doctor", "inventory", "adopt", "wrap", "lock", "verify", "diff", "import",
		"policy", "inspect", "analyze", "approve-helper", "report", "verify-receipt",
		"verify-ledger", "checkpoint", "replay", "export-bundle", "eval", "version", "about", "help",
	}
	best, bestDist := "", 3
	for _, cmd := range commands {
		if d := editDistance(input, cmd); d < bestDist {
			best, bestDist = cmd, d
		}
	}
	return best
}

func editDistance(a, b string) int {
	ar, br := []rune(strings.ToLower(a)), []rune(strings.ToLower(b))
	prev := make([]int, len(br)+1)
	cur := make([]int, len(br)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(ar); i++ {
		cur[0] = i
		for j := 1; j <= len(br); j++ {
			cost := 1
			if ar[i-1] == br[j-1] {
				cost = 0
			}
			m := prev[j] + 1
			if cur[j-1]+1 < m {
				m = cur[j-1] + 1
			}
			if prev[j-1]+cost < m {
				m = prev[j-1] + cost
			}
			cur[j] = m
		}
		prev, cur = cur, prev
	}
	return prev[len(br)]
}

func runVersion(args []string, stdout, stderr io.Writer) int {
	asJSON := false
	for _, arg := range args {
		switch arg {
		case "--json":
			asJSON = true
		case "-h", "--help":
			writeVersionUsage(stdout)
			return exitSuccess
		default:
			fmt.Fprintf(stderr, "mcpproof: version: unexpected argument %q\n", arg)
			writeVersionUsage(stderr)
			return exitUsage
		}
	}

	if !asJSON {
		fmt.Fprintf(stdout, "%s %s\n", version.Name, version.Version)
		fmt.Fprintf(stdout, "Created by %s\n", version.Author)
		fmt.Fprintf(stdout, "Website: %s\n", version.URL)
		fmt.Fprintf(stdout, "License: %s (%s)\n", version.License, version.LicenseURL)
		fmt.Fprintf(stdout, "Source:  %s\n", version.SourceURL)
		return exitSuccess
	}

	info := struct {
		Name        string `json:"name"`
		Version     string `json:"version"`
		Go          string `json:"go"`
		OS          string `json:"os"`
		Arch        string `json:"arch"`
		Product     string `json:"product"`
		Description string `json:"description"`
		Author      string `json:"author"`
		URL         string `json:"url"`
		Source      string `json:"source"`
		License     string `json:"license"`
		LicenseURL  string `json:"license_url"`
		Copyright   string `json:"copyright"`
	}{
		Name:        version.Name,
		Version:     version.Version,
		Go:          runtime.Version(),
		OS:          runtime.GOOS,
		Arch:        runtime.GOARCH,
		Product:     version.Product,
		Description: version.Description,
		Author:      version.Author,
		URL:         version.URL,
		Source:      version.SourceURL,
		License:     version.License,
		LicenseURL:  version.LicenseURL,
		Copyright:   version.Copyright,
	}
	enc := json.NewEncoder(stdout)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(info); err != nil {
		fmt.Fprintf(stderr, "mcpproof: %v\n", err)
		return exitFailure
	}
	return exitSuccess
}

func runHelp(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		writeUsage(stdout)
		return exitSuccess
	}
	if len(args) > 1 {
		fmt.Fprintf(stderr, "mcpproof: help: unexpected argument %q\n", args[1])
		writeUsage(stderr)
		return exitUsage
	}
	if args[0] == "-h" || args[0] == "--help" {
		writeUsage(stdout)
		return exitSuccess
	}
	switch args[0] {
	case "lock":
		writeLockUsage(stdout)
	case "verify":
		writeVerifyUsage(stdout)
	case "diff":
		writeDiffUsage(stdout)
	case "import":
		writeImportUsage(stdout)
	case "doctor":
		writeDoctorUsage(stdout)
	case "inventory":
		writeInventoryUsage(stdout)
	case "adopt":
		writeAdoptUsage(stdout)
	case "wrap":
		writeWrapUsage(stdout)
	case "approve-helper":
		writeApproveHelperUsage(stdout)
	case "verify-receipt":
		writeVerifyReceiptUsage(stdout)
	case "verify-ledger":
		writeVerifyLedgerUsage(stdout)
	case "checkpoint":
		writeCheckpointUsage(stdout)
	case "replay":
		writeReplayUsage(stdout)
	case "report":
		writeReportUsage(stdout)
	case "export-bundle":
		writeExportBundleUsage(stdout)
	case "analyze":
		writeAnalyzeUsage(stdout)
	case "eval":
		writeEvalUsage(stdout)
	case "inspect":
		writeInspectUsage(stdout)
	case "policy":
		writePolicyUsage(stdout)
	case "about":
		writeAboutUsage(stdout)
	case "version":
		writeVersionUsage(stdout)
	case "help":
		writeUsage(stdout)
	default:
		fmt.Fprintf(stderr, "mcpproof: unknown help topic %q\n", args[0])
		writeUsage(stderr)
		return exitUsage
	}
	return exitSuccess
}

func runWrap(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	opts := wrapOptions{
		maxBytes: wire.DefaultMaxMessageBytes,
		lockPath: "mcp.lock",
		stateDir: ".mcpproof",
	}
	var command []string

	// Flags are only recognised before the server command. Once the command
	// starts, every remaining argument belongs to it, including ones that look
	// like flags.
parse:
	for i := 0; i < len(args); i++ {
		arg := args[i]
		value := func(name string) (string, bool) {
			if arg == name {
				if i+1 >= len(args) {
					fmt.Fprintf(stderr, "mcpproof: wrap: %s requires a value\n", name)
					writeWrapUsage(stderr)
					return "", false
				}
				i++
				return args[i], true
			}
			if strings.HasPrefix(arg, name+"=") {
				return strings.TrimPrefix(arg, name+"="), true
			}
			return "", false
		}
		switch {
		case arg == "--":
			command = args[i+1:]
			break parse
		case !strings.HasPrefix(arg, "-"):
			command = args[i:]
			break parse
		case arg == "-h" || arg == "--help":
			writeWrapUsage(stdout)
			return exitSuccess
		case arg == "--observe":
			opts.observe = true
			opts.gateFlag = true
		case arg == "--max-message-bytes" || strings.HasPrefix(arg, "--max-message-bytes="):
			v, ok := value("--max-message-bytes")
			if !ok {
				return exitUsage
			}
			n, err := parseMaxMessageBytes(v)
			if err != nil {
				fmt.Fprintf(stderr, "mcpproof: wrap: %v\n", err)
				writeWrapUsage(stderr)
				return exitUsage
			}
			opts.maxBytes = n
		case arg == "--policy" || strings.HasPrefix(arg, "--policy="):
			v, ok := value("--policy")
			if !ok {
				return exitUsage
			}
			opts.policyPath, opts.gateFlag = v, true
		case arg == "--policy-pack" || strings.HasPrefix(arg, "--policy-pack="):
			v, ok := value("--policy-pack")
			if !ok {
				return exitUsage
			}
			opts.policyPackPath, opts.gateFlag = v, true
		case arg == "--policy-pack-dir" || strings.HasPrefix(arg, "--policy-pack-dir="):
			v, ok := value("--policy-pack-dir")
			if !ok {
				return exitUsage
			}
			opts.policyPackDir, opts.gateFlag = v, true
		case arg == "--policy-pack-key" || strings.HasPrefix(arg, "--policy-pack-key="):
			v, ok := value("--policy-pack-key")
			if !ok {
				return exitUsage
			}
			opts.policyPackKey, opts.gateFlag = v, true
		case arg == "--policy-pack-digest" || strings.HasPrefix(arg, "--policy-pack-digest="):
			v, ok := value("--policy-pack-digest")
			if !ok {
				return exitUsage
			}
			opts.policyPackDigest, opts.gateFlag = v, true
		case arg == "--registry" || strings.HasPrefix(arg, "--registry="):
			v, ok := value("--registry")
			if !ok {
				return exitUsage
			}
			opts.registryPath, opts.gateFlag = v, true
		case arg == "--lock" || strings.HasPrefix(arg, "--lock="):
			v, ok := value("--lock")
			if !ok {
				return exitUsage
			}
			opts.lockPath, opts.gateFlag = v, true
		case arg == "--server" || strings.HasPrefix(arg, "--server="):
			v, ok := value("--server")
			if !ok {
				return exitUsage
			}
			opts.serverID, opts.gateFlag = v, true
		case arg == "--state-dir" || strings.HasPrefix(arg, "--state-dir="):
			v, ok := value("--state-dir")
			if !ok {
				return exitUsage
			}
			opts.stateDir, opts.gateFlag = v, true
		case arg == "--transcript-store" || strings.HasPrefix(arg, "--transcript-store="):
			v, ok := value("--transcript-store")
			if !ok {
				return exitUsage
			}
			if strings.TrimSpace(v) == "" {
				fmt.Fprintln(stderr, "mcpproof: wrap: --transcript-store requires a file path")
				writeWrapUsage(stderr)
				return exitUsage
			}
			opts.transcriptStore, opts.gateFlag = v, true
		case arg == "--transcript-key" || strings.HasPrefix(arg, "--transcript-key="):
			v, ok := value("--transcript-key")
			if !ok {
				return exitUsage
			}
			opts.transcriptKey, opts.gateFlag = v, true
		case arg == "--http-listen" || strings.HasPrefix(arg, "--http-listen="):
			v, ok := value("--http-listen")
			if !ok {
				return exitUsage
			}
			opts.httpListen, opts.gateFlag = v, true
		case arg == "--upstream" || strings.HasPrefix(arg, "--upstream="):
			v, ok := value("--upstream")
			if !ok {
				return exitUsage
			}
			opts.upstreamURL, opts.gateFlag = v, true
		case arg == "--http-allow-remote":
			opts.httpAllowRemote, opts.gateFlag = true, true
		case arg == "--http-token" || strings.HasPrefix(arg, "--http-token="):
			v, ok := value("--http-token")
			if !ok {
				return exitUsage
			}
			opts.httpToken, opts.gateFlag = v, true
		case arg == "--upstream-bearer-env" || strings.HasPrefix(arg, "--upstream-bearer-env="):
			v, ok := value("--upstream-bearer-env")
			if !ok {
				return exitUsage
			}
			if strings.TrimSpace(v) == "" {
				fmt.Fprintln(stderr, "mcpproof: wrap: --upstream-bearer-env requires an environment variable name")
				writeWrapUsage(stderr)
				return exitUsage
			}
			opts.upstreamBearerEnv, opts.gateFlag = strings.TrimSpace(v), true
		case arg == "--sandbox" || strings.HasPrefix(arg, "--sandbox="):
			v, ok := value("--sandbox")
			if !ok {
				return exitUsage
			}
			opts.sandboxBackend, opts.gateFlag = v, true
		case arg == "--sandbox-image" || strings.HasPrefix(arg, "--sandbox-image="):
			v, ok := value("--sandbox-image")
			if !ok {
				return exitUsage
			}
			opts.sandboxImage, opts.gateFlag = v, true
		case arg == "--sandbox-network" || strings.HasPrefix(arg, "--sandbox-network="):
			v, ok := value("--sandbox-network")
			if !ok {
				return exitUsage
			}
			opts.sandboxNetwork, opts.gateFlag = v, true
		case arg == "--sandbox-mount" || strings.HasPrefix(arg, "--sandbox-mount="):
			v, ok := value("--sandbox-mount")
			if !ok {
				return exitUsage
			}
			opts.sandboxMounts, opts.gateFlag = append(opts.sandboxMounts, v), true
		case arg == "--sandbox-env" || strings.HasPrefix(arg, "--sandbox-env="):
			v, ok := value("--sandbox-env")
			if !ok {
				return exitUsage
			}
			opts.sandboxEnv, opts.gateFlag = append(opts.sandboxEnv, v), true
		case arg == "--sandbox-memory" || strings.HasPrefix(arg, "--sandbox-memory="):
			v, ok := value("--sandbox-memory")
			if !ok {
				return exitUsage
			}
			opts.sandboxMemory, opts.gateFlag = v, true
		case arg == "--sandbox-cpus" || strings.HasPrefix(arg, "--sandbox-cpus="):
			v, ok := value("--sandbox-cpus")
			if !ok {
				return exitUsage
			}
			opts.sandboxCPUs, opts.gateFlag = v, true
		case arg == "--sandbox-pids" || strings.HasPrefix(arg, "--sandbox-pids="):
			v, ok := value("--sandbox-pids")
			if !ok {
				return exitUsage
			}
			n, err := strconv.Atoi(v)
			if err != nil || n <= 0 {
				fmt.Fprintf(stderr, "mcpproof: wrap: invalid --sandbox-pids %q\n", v)
				writeWrapUsage(stderr)
				return exitUsage
			}
			opts.sandboxPids, opts.gateFlag = n, true
		default:
			fmt.Fprintf(stderr, "mcpproof: wrap: unknown flag %q\n", arg)
			writeWrapUsage(stderr)
			return exitUsage
		}
	}

	if err := validatePackPolicyOptions(opts); err != nil {
		fmt.Fprintf(stderr, "mcpproof: wrap: %v\n", err)
		writeWrapUsage(stderr)
		return exitUsage
	}
	hasGatePolicy := strings.TrimSpace(opts.policyPath) != "" || packPolicyFlagsSet(opts)
	sandboxRequested := opts.sandboxBackend != "" || opts.sandboxImage != "" || opts.sandboxNetwork != "" ||
		len(opts.sandboxMounts) > 0 || len(opts.sandboxEnv) > 0 || opts.sandboxMemory != "" || opts.sandboxCPUs != "" || opts.sandboxPids > 0
	httpMode := opts.httpListen != "" || opts.upstreamURL != "" || opts.httpAllowRemote || opts.httpToken != "" || opts.upstreamBearerEnv != ""
	if httpMode {
		if sandboxRequested {
			fmt.Fprintln(stderr, "mcpproof: wrap: sandbox flags apply only to stdio servers")
			writeWrapUsage(stderr)
			return exitUsage
		}
		if !hasGatePolicy {
			fmt.Fprintln(stderr, "mcpproof: wrap: --policy or policy pack flags are required for HTTP mode")
			writeWrapUsage(stderr)
			return exitUsage
		}
		if strings.TrimSpace(opts.httpListen) == "" || strings.TrimSpace(opts.upstreamURL) == "" {
			fmt.Fprintln(stderr, "mcpproof: wrap: HTTP mode requires both --http-listen ADDR and --upstream URL")
			writeWrapUsage(stderr)
			return exitUsage
		}
		if len(command) > 0 {
			fmt.Fprintln(stderr, "mcpproof: wrap: HTTP mode cannot be combined with a server command")
			writeWrapUsage(stderr)
			return exitUsage
		}
		if opts.transcriptKey != "" && opts.transcriptStore == "" {
			fmt.Fprintln(stderr, "mcpproof: wrap: --transcript-key requires --transcript-store")
			writeWrapUsage(stderr)
			return exitUsage
		}
		return runGateHTTP(opts, stdout, stderr)
	}

	if len(command) == 0 || command[0] == "" {
		fmt.Fprintln(stderr, "mcpproof: wrap: missing server command")
		writeWrapUsage(stderr)
		return exitUsage
	}

	if opts.gateFlag {
		if strings.TrimSpace(opts.policyPath) == "" && !packPolicyFlagsSet(opts) {
			fmt.Fprintln(stderr, "mcpproof: wrap: --policy or policy pack flags are required for observe or enforce mode")
			writeWrapUsage(stderr)
			return exitUsage
		}
		if opts.transcriptKey != "" && opts.transcriptStore == "" {
			fmt.Fprintln(stderr, "mcpproof: wrap: --transcript-key requires --transcript-store")
			writeWrapUsage(stderr)
			return exitUsage
		}
		return runGateWrap(opts, command, stdin, stdout, stderr)
	}

	code, err := proxy.Run(context.Background(), proxy.Options{
		Command:         command,
		Stdin:           stdin,
		Stdout:          stdout,
		Stderr:          stderr,
		MaxMessageBytes: opts.maxBytes,
	})
	if err != nil {
		fmt.Fprintf(stderr, "mcpproof: %v\n", err)
		return exitFailure
	}

	// Status goes to stderr so stdout carries only the server's protocol
	// frames.
	fmt.Fprintf(stderr, "mcpproof: exit=%d\n", code)
	if code != 0 {
		return exitFailure
	}
	return exitSuccess
}

func parseMaxMessageBytes(value string) (int, error) {
	n, err := strconv.Atoi(value)
	if err != nil {
		return 0, fmt.Errorf("invalid --max-message-bytes %q: want a positive integer", value)
	}
	if n <= 0 {
		return 0, fmt.Errorf("invalid --max-message-bytes %q: must be greater than zero", value)
	}
	return n, nil
}

func writeUsage(w io.Writer) {
	fmt.Fprint(w, `usage: mcpproof <command> [args...]

MCPProof is a local policy gateway for MCP. It sits between an MCP client and
its servers, checks tool calls, and records signed receipts you can verify offline.

Start here
  doctor          Check local client configs, project state and next steps
  inventory       Discover local MCP client configs and flag risky entries (read-only)
  adopt           Rewrite local client config entries to run through mcpproof wrap
  wrap            Relay an MCP server, with optional policy enforcement

Pin and verify servers
  lock            Pin a live server's manifest in the lock file with approval
  verify          Check lock integrity and compare a locked server with a live one
  diff            Report drift between a locked server and a live one
  import          Import a server entry from a supported snapshot

Policy and inspection
  policy          Generate starter policies and manage signed policy packs
  inspect         Scan a skill or MCP directory statically for capabilities
  analyze         Run an optional advisory analyzer over a server artifact
  approve-helper  Show a local approval prompt for MCPPROOF_APPROVER_CMD

Evidence
  report          Summarize the local decision ledger
  verify-receipt  Verify a signed receipt offline
  verify-ledger   Verify the receipt chain and Merkle checkpoint
  checkpoint      Create a signed Merkle checkpoint (pin)
  replay          Recompute decisions from recorded facts
  export-bundle   Write a portable offline-verifiable evidence ZIP

Utilities
  eval            Run the executable evaluation corpus
  version         Print version information
  about           Print project, author, website and license information
  help            Show help for a command

Common flows
  # see what MCP clients and servers exist on this machine
  mcpproof doctor

  # preview, then wrap client entries in observe mode
  mcpproof adopt --client claude-desktop
  mcpproof adopt --client claude-desktop --apply

  # gate a stdio server directly
  mcpproof lock --id my-server --yes -- <server command>
  mcpproof policy init --lock mcp.lock --server my-server --out policy.yaml
  mcpproof wrap --policy policy.yaml --lock mcp.lock --server my-server -- <server command>

  # summarize and verify the resulting evidence
  mcpproof report --state-dir .mcpproof
  mcpproof verify-ledger --state-dir .mcpproof

Run "mcpproof help <command>" for flags and details.
`)
	writeHelpFooter(w)
}

func writeWrapUsage(w io.Writer) {
	fmt.Fprintf(w, `usage: mcpproof wrap [flags] [--] <command> [args...]

Run an MCP stdio server with MCPProof between the client and the server.
Without policy flags, traffic is relayed unchanged (pass-through). With
--policy, the gate evaluates every tools/call and records signed receipts.
--observe records decisions without blocking. In enforce mode, invariant
denials and unapproved calls are returned to the client as JSON-RPC errors.

Flags:
  --max-message-bytes N   Largest accepted message in bytes, excluding the
                          trailing newline (default %d)
  --policy PATH           Policy file (YAML or JSON, mcpproof/policy/v1)
  --policy-pack FILE      Verified mcp-policy pack used when --policy is absent
  --policy-pack-dir DIR   Directory of verified packs; selects the newest pack
                          matching the locked server name and tool set
  --policy-pack-key PATH  Trusted Ed25519 public key (PEM/base64/hex) required
                          to verify --policy-pack or --policy-pack-dir packs
  --policy-pack-digest D  Optional sha256:<64 hex> target identity digest
                          filter for pack selection
  --registry PATH         Registered values file (secrets/canaries)
  --lock PATH             Lock file (default "mcp.lock")
  --server ID             Server entry in the lock (default: the only entry)
  --state-dir DIR         Signing key, approvals, transcript key, and
                          decision log directory (default ".mcpproof")
  --transcript-store PATH Opt-in encrypted raw-transcript store file
                          (AES-256-GCM; separate from receipts and facts)
  --transcript-key PATH   Transcript encryption key file
                          (default "<state-dir>/transcript.key", created 0600)
  --http-listen ADDR      Streamable HTTP mode: local listen address
                          (e.g. 127.0.0.1:8765; loopback required by default)
  --upstream URL          Streamable HTTP mode: upstream MCP endpoint URL
  --http-allow-remote     Permit binding a non-loopback HTTP listen address
  --http-token TOKEN      Require Authorization: Bearer TOKEN on local HTTP
                          requests (or set MCPPROOF_HTTP_TOKEN; prefer the env
                          var so the token is not visible in process args);
                          the matched header is not forwarded upstream
  --upstream-bearer-env NAME
                          HTTP mode: read a Bearer token from env var NAME and
                          set Authorization upstream (replacing any client
                          Authorization header); the token is never logged
  --sandbox BACKEND       Run the stdio server in a container: docker, podman,
                          or none (opt-in isolation; default off)
  --sandbox-image IMAGE   Container image for --sandbox (required for docker/podman)
  --sandbox-mount SRC=DST[:ro]
                          Repeatable bind mount (target :ro is read-only)
  --sandbox-env NAME      Repeatable env var name passed to the container
                          (value is inherited, never placed on argv)
  --sandbox-network MODE  Container network mode (default "none")
  --sandbox-memory SIZE   Optional container memory limit (e.g. 512m)
  --sandbox-cpus N        Optional container CPU limit (e.g. 1.0)
  --sandbox-pids N        Optional container pids limit
  --observe               Evaluate and record without blocking
  -h, --help              Show this help

HTTP mode: use --http-listen and --upstream instead of a server command. The
local /mcp endpoint relays JSON and SSE responses through the same gate,
receipts, and ledger as stdio mode. JSON-RPC batches are rejected.
Sandbox mode wraps a stdio server command in docker/podman and is optional;
it does not pull or pin images and is not a substitute for policy.

`, wire.DefaultMaxMessageBytes)
	writeHelpFooter(w)
}

func writeVersionUsage(w io.Writer) {
	fmt.Fprint(w, `usage: mcpproof version [--json]

Print the program version and project attribution.

Flags:
  --json      Print one JSON object with version, build, author, URL, and license metadata
  -h, --help  Show this help
`)
	writeHelpFooter(w)
}
