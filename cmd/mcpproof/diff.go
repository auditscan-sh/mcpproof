package main

import (
	"errors"
	"fmt"
	"io"

	"github.com/auditscan-sh/mcpproof/internal/mcpclient"
)

func runDiff(args []string, _ io.Reader, stdout, stderr io.Writer) int {
	lockPath := defaultLockPath
	var server, protocolVersion string
	var headerParts []string
	var asJSON bool
	timeout := mcpclient.DefaultTimeout

	defs := map[string]flagDef{
		"--lock":             stringFlagTo(&lockPath, checkNonEmpty("--lock")),
		"--server":           stringFlagTo(&server, nil),
		"--timeout":          durationFlagTo(&timeout),
		"--protocol-version": stringFlagTo(&protocolVersion, checkNonEmpty("--protocol-version")),
		"--header":           appendFlagTo(&headerParts, nil),
		"--json":             boolFlagTo(&asJSON),
	}
	parsed, err := parseFlags(args, defs, true)
	if err != nil {
		return usageError(stderr, "diff", err, writeDiffUsage)
	}
	if parsed.help {
		writeDiffUsage(stdout)
		return exitSuccess
	}
	var command []string
	if parsed.commandSet {
		if len(parsed.command) == 0 || parsed.command[0] == "" {
			return usageError(stderr, "diff", errors.New("missing server command"), writeDiffUsage)
		}
		command = parsed.command
	}

	serverID := server
	fail := func(err error) int {
		fmt.Fprintf(stderr, "mcpproof: diff: %v\n", err)
		if asJSON {
			if encErr := writeJSON(stdout, errorResult{OK: false, Lock: lockPath, Server: serverID, Error: err.Error()}); encErr != nil {
				fmt.Fprintf(stderr, "mcpproof: %v\n", encErr)
			}
		}
		return exitFailure
	}

	l, err := loadVerifiedLock(lockPath)
	if err != nil {
		return fail(err)
	}
	resolved, err := selectServer(l, server)
	if err != nil {
		if errors.Is(err, errAmbiguousServer) {
			return usageError(stderr, "diff", err, writeDiffUsage)
		}
		serverID = server
		return fail(err)
	}
	serverID = resolved

	headers, err := parseHeaderFlags(headerParts)
	if err != nil {
		return usageError(stderr, "diff", err, writeDiffUsage)
	}
	drifts, err := liveDrift(l.Servers[serverID], serverID, command, timeout, protocolVersion, headers, stderr)
	if err != nil {
		return fail(err)
	}
	drifts = nonNilDrifts(drifts)

	if asJSON {
		if err := writeJSON(stdout, diffResult{
			Lock:       lockPath,
			Server:     serverID,
			Integrity:  "ok",
			DriftCount: len(drifts),
			Drifts:     drifts,
		}); err != nil {
			fmt.Fprintf(stderr, "mcpproof: diff: %v\n", err)
			return exitFailure
		}
		return exitSuccess
	}
	if len(drifts) == 0 {
		fmt.Fprintf(stdout, "no drift: %s matches %s (integrity ok)\n", serverID, lockPath)
		return exitSuccess
	}
	writeDrifts(stdout, drifts)
	fmt.Fprintf(stdout, "drift: %s differs from %s (%d %s; integrity ok)\n", serverID, lockPath, len(drifts), pluralFindings(len(drifts)))
	return exitSuccess
}

func writeDiffUsage(w io.Writer) {
	fmt.Fprintf(w, `usage: mcpproof diff [flags] [-- <command> [args...]]

Check the lock file's self-integrity, run the selected server, and report the
drift between its live manifest and the locked entry. Exits 0 whenever the
comparison completes, even when drift is found, and 1 on an operational error.

Flags:
  --lock PATH                 Lock file to compare against (default %q)
  --server ID                 Server entry to compare (required if several exist)
  --timeout DURATION          Live fetch deadline (default %s)
  --protocol-version VERSION  Protocol revision to offer in initialize
  --json                      Print one JSON result object to stdout
  -h, --help                  Show this help

Without -- <command>, the stored stdio command of the selected entry is used.
`, defaultLockPath, mcpclient.DefaultTimeout)
	writeHelpFooter(w)
}
