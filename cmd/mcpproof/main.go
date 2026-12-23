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
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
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
	case "wrap":
		return runWrap(args[1:], stdin, stdout, stderr)
	case "version":
		return runVersion(args[1:], stdout, stderr)
	case "help", "-h", "--help":
		return runHelp(args[1:], stdout, stderr)
	default:
		if strings.HasPrefix(args[0], "-") {
			fmt.Fprintf(stderr, "mcpproof: unknown option %q\n", args[0])
		} else {
			fmt.Fprintf(stderr, "mcpproof: unknown command %q\n", args[0])
		}
		writeUsage(stderr)
		return exitUsage
	}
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
		return exitSuccess
	}

	info := struct {
		Name    string `json:"name"`
		Version string `json:"version"`
		Go      string `json:"go"`
		OS      string `json:"os"`
		Arch    string `json:"arch"`
	}{
		Name:    version.Name,
		Version: version.Version,
		Go:      runtime.Version(),
		OS:      runtime.GOOS,
		Arch:    runtime.GOARCH,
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
	switch args[0] {
	case "lock":
		writeLockUsage(stdout)
	case "verify":
		writeVerifyUsage(stdout)
	case "diff":
		writeDiffUsage(stdout)
	case "import":
		writeImportUsage(stdout)
	case "wrap":
		writeWrapUsage(stdout)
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
	maxBytes := wire.DefaultMaxMessageBytes
	var command []string

	// Flags are only recognised before the server command. Once the command
	// starts, every remaining argument belongs to it, including ones that look
	// like flags.
parse:
	for i := 0; i < len(args); i++ {
		arg := args[i]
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
		case arg == "--max-message-bytes":
			if i+1 >= len(args) {
				fmt.Fprintln(stderr, "mcpproof: wrap: --max-message-bytes requires a value")
				writeWrapUsage(stderr)
				return exitUsage
			}
			i++
			n, err := parseMaxMessageBytes(args[i])
			if err != nil {
				fmt.Fprintf(stderr, "mcpproof: wrap: %v\n", err)
				writeWrapUsage(stderr)
				return exitUsage
			}
			maxBytes = n
		case strings.HasPrefix(arg, "--max-message-bytes="):
			n, err := parseMaxMessageBytes(strings.TrimPrefix(arg, "--max-message-bytes="))
			if err != nil {
				fmt.Fprintf(stderr, "mcpproof: wrap: %v\n", err)
				writeWrapUsage(stderr)
				return exitUsage
			}
			maxBytes = n
		default:
			fmt.Fprintf(stderr, "mcpproof: wrap: unknown flag %q\n", arg)
			writeWrapUsage(stderr)
			return exitUsage
		}
	}

	if len(command) == 0 || command[0] == "" {
		fmt.Fprintln(stderr, "mcpproof: wrap: missing server command")
		writeWrapUsage(stderr)
		return exitUsage
	}

	code, err := proxy.Run(context.Background(), proxy.Options{
		Command:         command,
		Stdin:           stdin,
		Stdout:          stdout,
		Stderr:          stderr,
		MaxMessageBytes: maxBytes,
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

Commands:
  lock      Pin a live server's manifest in the lock file with approval
  verify    Check lock integrity and compare a locked server with a live one
  diff      Report drift between a locked server and a live one
  import    Import a server entry from a supported snapshot
  wrap      Relay an MCP stdio server
  version   Print version information
  help      Show help for a command

Run "mcpproof help <command>" for details on a command.
`)
}

func writeWrapUsage(w io.Writer) {
	fmt.Fprintf(w, `usage: mcpproof wrap [flags] [--] <command> [args...]

Run an MCP stdio server with MCPProof between the client and the server.
Messages are newline-delimited JSON-RPC 2.0 frames; traffic is forwarded
unchanged in both directions.

Flags:
  --max-message-bytes N   Largest accepted message in bytes, excluding the
                          trailing newline (default %d)
  -h, --help              Show this help
`, wire.DefaultMaxMessageBytes)
}

func writeVersionUsage(w io.Writer) {
	fmt.Fprint(w, `usage: mcpproof version [--json]

Print the program version.

Flags:
  --json      Print one JSON object with name, version, Go toolchain, OS, and architecture
  -h, --help  Show this help
`)
}
