package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/auditscan-sh/mcpproof/internal/lock"
	"github.com/auditscan-sh/mcpproof/internal/lockfile"
	"github.com/auditscan-sh/mcpproof/internal/mcpclient"
)

func runLock(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	lockPath := defaultLockPath
	var id string
	var yes, update, asJSON bool
	timeout := mcpclient.DefaultTimeout
	var protocolVersion string
	var serverURL string
	var headerParts []string

	defs := map[string]flagDef{
		"--lock":             stringFlagTo(&lockPath, checkNonEmpty("--lock")),
		"--id":               stringFlagTo(&id, nil),
		"--yes":              boolFlagTo(&yes),
		"--update":           boolFlagTo(&update),
		"--timeout":          durationFlagTo(&timeout),
		"--protocol-version": stringFlagTo(&protocolVersion, checkNonEmpty("--protocol-version")),
		"--url":              stringFlagTo(&serverURL, nil),
		"--header":           appendFlagTo(&headerParts, nil),
		"--json":             boolFlagTo(&asJSON),
	}
	parsed, err := parseFlags(args, defs, true)
	if err != nil {
		return usageError(stderr, "lock", err, writeLockUsage)
	}
	if parsed.help {
		writeLockUsage(stdout)
		return exitSuccess
	}
	serverURL = strings.TrimSpace(serverURL)
	if serverURL != "" && len(parsed.command) > 0 {
		return usageError(stderr, "lock", errors.New("use either --url or a server command, not both"), writeLockUsage)
	}
	if serverURL == "" && (len(parsed.command) == 0 || parsed.command[0] == "") {
		return usageError(stderr, "lock", errors.New("missing server command or --url"), writeLockUsage)
	}
	var command []string
	if serverURL == "" {
		command = parsed.command
	}
	var headers map[string]string
	if len(headerParts) > 0 {
		headers = map[string]string{}
		for _, part := range headerParts {
			name, value, ok := strings.Cut(part, ":")
			name, value = strings.TrimSpace(name), strings.TrimSpace(value)
			if !ok || name == "" || value == "" || strings.ContainsAny(name, "\r\n") || strings.ContainsAny(value, "\r\n") {
				return usageError(stderr, "lock", errors.New("--header must be Name: Value"), writeLockUsage)
			}
			headers[name] = value
		}
	}

	serverID := strings.TrimSpace(id)
	fail := func(err error) int {
		fmt.Fprintf(stderr, "mcpproof: lock: %v\n", err)
		if asJSON {
			if encErr := writeJSON(stdout, lockResult{OK: false, Lock: lockPath, Server: serverID, Error: err.Error()}); encErr != nil {
				fmt.Fprintf(stderr, "mcpproof: %v\n", encErr)
			}
		}
		return exitFailure
	}

	at := now()
	l, existed, err := loadLockForUpdate(lockPath)
	if err != nil {
		return fail(err)
	}
	if !existed {
		l = lockfile.New(generatedBy(), at)
	}

	manifest, err := mcpclient.Fetch(context.Background(), mcpclient.Options{
		Command:         command,
		URL:             serverURL,
		Headers:         headers,
		Timeout:         timeout,
		ProtocolVersion: protocolVersion,
		Stderr:          stderr,
	})
	if err != nil {
		return fail(fmt.Errorf("fetch manifest: %w", err))
	}
	if len(manifest.Tools) == 0 {
		return fail(errors.New("server reported no tools"))
	}
	hashes, err := lock.HashTools(manifest.Tools)
	if err != nil {
		return fail(fmt.Errorf("hash tools: %w", err))
	}

	resolvedID := id
	if resolvedID == "" {
		resolvedID = manifest.ServerName
	}
	resolvedID = strings.TrimSpace(resolvedID)
	if resolvedID == "" {
		return fail(errors.New("server id must not be empty"))
	}
	serverID = resolvedID

	newEntry := lockfile.Server{
		Identity: lock.Identity{
			ServerName:       manifest.ServerName,
			ServerVersion:    manifest.ServerVersion,
			ProtocolVersions: manifestVersions(manifest),
		},
		Tools: hashes,
	}
	if serverURL != "" {
		newEntry.Transport = "http_streamable"
		newEntry.URL = serverURL
	} else {
		newEntry.Transport = "stdio"
		newEntry.Command = command[0]
		if len(command) > 1 {
			newEntry.Args = append([]string(nil), command[1:]...)
		}
	}

	toolCount := len(hashes)
	var drifts []lock.ClassifiedDrift
	action := "created"
	if oldEntry, exists := l.Servers[serverID]; exists {
		oldSnap, err := oldEntry.Snapshot()
		if err != nil {
			return fail(fmt.Errorf("server %q: %w", serverID, err))
		}
		newSnap, err := newEntry.Snapshot()
		if err != nil {
			return fail(fmt.Errorf("server %q: %w", serverID, err))
		}
		drifts = lock.Classify(oldSnap, newSnap)
		if len(drifts) == 0 {
			return writeLockOutcome(stdout, stderr, asJSON, lockPath, serverID, "unchanged", toolCount, nil)
		}
		if !update {
			const message = "manifest drifted; rerun with --update to review and re-approve"
			if asJSON {
				if encErr := writeJSON(stdout, lockResult{
					OK:     false,
					Lock:   lockPath,
					Server: serverID,
					Tools:  toolCount,
					Drifts: driftPtr(drifts),
					Error:  message,
				}); encErr != nil {
					fmt.Fprintf(stderr, "mcpproof: %v\n", encErr)
				}
			} else {
				writeDrifts(stderr, drifts)
			}
			fmt.Fprintf(stderr, "mcpproof: lock: %s\n", message)
			return exitFailure
		}
		action = "updated"
	}

	approved, err := checkApproval(yes, stdin, stderr, approvalSummary(serverID, newEntry, drifts), at)
	if err != nil {
		return fail(err)
	}
	newEntry.Approved = approved
	l.Servers[serverID] = newEntry
	l.GeneratedBy = generatedBy()
	l.GeneratedAt = formatTime(at)
	if err := l.Save(lockPath); err != nil {
		return fail(err)
	}
	if action == "updated" && !asJSON {
		writeDrifts(stdout, drifts)
	}
	return writeLockOutcome(stdout, stderr, asJSON, lockPath, serverID, action, toolCount, drifts)
}

func writeLockOutcome(stdout, stderr io.Writer, asJSON bool, lockPath, serverID, action string, tools int, drifts []lock.ClassifiedDrift) int {
	if asJSON {
		if err := writeJSON(stdout, lockResult{
			OK:     true,
			Lock:   lockPath,
			Server: serverID,
			Action: action,
			Tools:  tools,
			Drifts: driftPtr(drifts),
		}); err != nil {
			fmt.Fprintf(stderr, "mcpproof: lock: %v\n", err)
			return exitFailure
		}
		return exitSuccess
	}
	switch action {
	case "created":
		fmt.Fprintf(stdout, "locked %s (%s) -> %s\n", serverID, pluralTools(tools), lockPath)
	case "unchanged":
		fmt.Fprintf(stdout, "unchanged %s (%s) -> %s\n", serverID, pluralTools(tools), lockPath)
	case "updated":
		fmt.Fprintf(stdout, "updated %s (%s) -> %s\n", serverID, pluralTools(tools), lockPath)
	}
	return exitSuccess
}

func approvalSummary(serverID string, srv lockfile.Server, drifts []lock.ClassifiedDrift) string {
	var b strings.Builder
	fmt.Fprintf(&b, "server %s\n", serverID)
	fmt.Fprintf(&b, "  identity: %s %s (protocol %s)\n", srv.Identity.ServerName, srv.Identity.ServerVersion, strings.Join(srv.Identity.ProtocolVersions, ", "))
	fmt.Fprintf(&b, "  command: %s\n", commandLine(srv))
	fmt.Fprintf(&b, "  tools: %d\n", len(srv.Tools))
	if len(drifts) > 0 {
		b.WriteString("  drifts:\n")
		writeDrifts(&b, drifts)
	}
	return b.String()
}

func writeLockUsage(w io.Writer) {
	fmt.Fprintf(w, `usage: mcpproof lock [flags] -- <command> [args...]
       mcpproof lock --url URL [flags]

Run an MCP stdio server or connect to a Streamable HTTP MCP endpoint, pin
its identity and tool hashes in the lock file, and record approval. An
existing entry is only replaced when --update is given and the live manifest
differs from the locked one.

Flags:
  --lock PATH                 Lock file to update (default %q)
  --id ID                     Server id to record (default: manifest server name)
  --url URL                   Streamable HTTP MCP endpoint instead of a command
  --header "Name: Value"      Repeatable HTTP header for --url
  --yes                       Approve without prompting
  --update                    Re-approve and replace a changed server entry
  --timeout DURATION          Live fetch deadline (default %s)
  --protocol-version VERSION  Protocol revision to offer in initialize
  --json                      Print one JSON result object to stdout
  -h, --help                  Show this help

Without --yes, approval is read from an interactive terminal.
`, defaultLockPath, mcpclient.DefaultTimeout)
	writeHelpFooter(w)
}
