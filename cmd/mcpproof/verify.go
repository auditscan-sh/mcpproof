package main

import (
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/auditscan-sh/mcpproof/internal/mcpclient"
)

func runVerify(args []string, _ io.Reader, stdout, stderr io.Writer) int {
	lockPath := defaultLockPath
	var server, protocolVersion string
	var headerParts []string
	var noLive, asJSON bool
	timeout := mcpclient.DefaultTimeout

	defs := map[string]flagDef{
		"--lock":             stringFlagTo(&lockPath, checkNonEmpty("--lock")),
		"--server":           stringFlagTo(&server, nil),
		"--no-live":          boolFlagTo(&noLive),
		"--timeout":          durationFlagTo(&timeout),
		"--protocol-version": stringFlagTo(&protocolVersion, checkNonEmpty("--protocol-version")),
		"--header":           appendFlagTo(&headerParts, nil),
		"--json":             boolFlagTo(&asJSON),
	}
	parsed, err := parseFlags(args, defs, true)
	if err != nil {
		return usageError(stderr, "verify", err, writeVerifyUsage)
	}
	if parsed.help {
		writeVerifyUsage(stdout)
		return exitSuccess
	}
	var command []string
	if parsed.commandSet {
		if len(parsed.command) == 0 || parsed.command[0] == "" {
			return usageError(stderr, "verify", errors.New("missing server command"), writeVerifyUsage)
		}
		command = parsed.command
	}
	if noLive && parsed.commandSet {
		return usageError(stderr, "verify", errors.New("--no-live cannot be combined with a server command"), writeVerifyUsage)
	}
	headers, err := parseHeaderFlags(headerParts)
	if err != nil {
		return usageError(stderr, "verify", err, writeVerifyUsage)
	}

	serverID := server
	fail := func(err error) int {
		fmt.Fprintf(stderr, "mcpproof: verify: %v\n", err)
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

	if noLive {
		serverID = ""
		switch {
		case server != "":
			if _, ok := l.Servers[server]; !ok {
				return fail(fmt.Errorf("server %q not found in lock (available: %s)", server, strings.Join(l.ServerIDs(), ", ")))
			}
			serverID = server
		case len(l.Servers) == 1:
			serverID = l.ServerIDs()[0]
		}
		if asJSON {
			if err := writeJSON(stdout, verifyIntegrityResult{
				OK: true, Lock: lockPath, Server: serverID, Live: false, Integrity: "ok",
			}); err != nil {
				fmt.Fprintf(stderr, "mcpproof: verify: %v\n", err)
				return exitFailure
			}
			return exitSuccess
		}
		if serverID != "" {
			fmt.Fprintf(stdout, "integrity ok: %s (server %s, live check skipped)\n", lockPath, serverID)
		} else {
			fmt.Fprintf(stdout, "integrity ok: %s (live check skipped)\n", lockPath)
		}
		return exitSuccess
	}

	resolved, err := selectServer(l, server)
	if err != nil {
		if errors.Is(err, errAmbiguousServer) {
			return usageError(stderr, "verify", err, writeVerifyUsage)
		}
		serverID = server
		return fail(err)
	}
	serverID = resolved

	drifts, err := liveDrift(l.Servers[serverID], serverID, command, timeout, protocolVersion, headers, stderr)
	if err != nil {
		return fail(err)
	}
	drifts = nonNilDrifts(drifts)
	ok := len(drifts) == 0

	if asJSON {
		if err := writeJSON(stdout, verifyLiveResult{
			OK: ok, Lock: lockPath, Server: serverID, Live: true, Integrity: "ok", Drifts: drifts,
		}); err != nil {
			fmt.Fprintf(stderr, "mcpproof: verify: %v\n", err)
			return exitFailure
		}
	} else if ok {
		fmt.Fprintf(stdout, "ok: %s has no drift from %s (integrity ok)\n", serverID, lockPath)
	} else {
		writeDrifts(stdout, drifts)
		fmt.Fprintf(stdout, "drift detected: %s differs from %s (%d %s)\n", serverID, lockPath, len(drifts), pluralFindings(len(drifts)))
	}
	if !ok {
		fmt.Fprintf(stderr, "mcpproof: verify: drift detected for server %q\n", serverID)
		return exitFailure
	}
	return exitSuccess
}

func writeVerifyUsage(w io.Writer) {
	fmt.Fprintf(w, `usage: mcpproof verify [flags] [-- <command> [args...]]

Check the lock file's self-integrity, then run the selected server and compare
its live manifest with the locked entry. Exits 0 when the lock is intact and
nothing drifted, 1 on drift or a failed check, and 2 on a usage error.

Flags:
  --lock PATH                 Lock file to check (default %q)
  --server ID                 Server entry to check (required if several exist)
  --no-live                   Check self-integrity only; do not run a server
  --timeout DURATION          Live fetch deadline (default %s)
  --protocol-version VERSION  Protocol revision to offer in initialize
  --json                      Print one JSON result object to stdout
  -h, --help                  Show this help

Without -- <command>, the stored stdio command of the selected entry is used.
`, defaultLockPath, mcpclient.DefaultTimeout)
	writeHelpFooter(w)
}
