package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/auditscan-sh/mcpproof/internal/lockfile"
)

const (
	importFormatYash = "yash-snapshot"
	maxImportBytes   = 16 << 20
	importNote       = "identity placeholders: server_version=" + lockfile.ImportedServerVersion +
		", protocol_versions=[" + lockfile.ImportedProtocolVersion + "]; re-lock live before enforcing"
)

func runImport(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	lockPath := defaultLockPath
	var format, input, id string
	var yes, asJSON bool

	defs := map[string]flagDef{
		"--format": stringFlagTo(&format, nil),
		"--input":  stringFlagTo(&input, nil),
		"--lock":   stringFlagTo(&lockPath, checkNonEmpty("--lock")),
		"--id":     stringFlagTo(&id, nil),
		"--yes":    boolFlagTo(&yes),
		"--json":   boolFlagTo(&asJSON),
	}
	parsed, err := parseFlags(args, defs, false)
	if err != nil {
		return usageError(stderr, "import", err, writeImportUsage)
	}
	if parsed.help {
		writeImportUsage(stdout)
		return exitSuccess
	}
	switch {
	case strings.TrimSpace(format) == "":
		return usageError(stderr, "import", errors.New("--format is required"), writeImportUsage)
	case format != importFormatYash:
		return usageError(stderr, "import", fmt.Errorf("unsupported format %q (supported: %s)", format, importFormatYash), writeImportUsage)
	case strings.TrimSpace(input) == "":
		return usageError(stderr, "import", errors.New("--input is required"), writeImportUsage)
	}

	serverID := strings.TrimSpace(id)
	fail := func(err error) int {
		fmt.Fprintf(stderr, "mcpproof: import: %v\n", err)
		if asJSON {
			if encErr := writeJSON(stdout, errorResult{OK: false, Lock: lockPath, Server: serverID, Error: err.Error()}); encErr != nil {
				fmt.Fprintf(stderr, "mcpproof: %v\n", encErr)
			}
		}
		return exitFailure
	}

	raw, err := readInputFile(input)
	if err != nil {
		return fail(err)
	}
	at := now()
	importedID, srv, err := lockfile.FromYashSnapshot(raw, id, at)
	if err != nil {
		return fail(fmt.Errorf("import %s: %w", input, err))
	}
	serverID = importedID

	l, existed, err := loadLockForUpdate(lockPath)
	if err != nil {
		return fail(err)
	}
	if !existed {
		l = lockfile.New(generatedBy(), at)
	} else if _, exists := l.Servers[importedID]; exists {
		return fail(fmt.Errorf("server %q already exists in lock; remove it or use a different --id", importedID))
	}

	if _, err := checkApproval(yes, stdin, stderr, importSummary(importedID, srv), at); err != nil {
		return fail(err)
	}

	l.Servers[importedID] = srv
	l.GeneratedBy = generatedBy()
	l.GeneratedAt = formatTime(at)
	if err := l.Save(lockPath); err != nil {
		return fail(err)
	}

	if asJSON {
		if err := writeJSON(stdout, importResult{
			OK: true, Imported: true, Lock: lockPath, Server: importedID, Tools: len(srv.Tools), Note: importNote,
		}); err != nil {
			fmt.Fprintf(stderr, "mcpproof: import: %v\n", err)
			return exitFailure
		}
		return exitSuccess
	}
	fmt.Fprintf(stdout, "imported %s (%s) -> %s\n", importedID, pluralTools(len(srv.Tools)), lockPath)
	fmt.Fprintf(stdout, "note: %s\n", importNote)
	return exitSuccess
}

func readInputFile(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("read input: %w", err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxImportBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read input: %w", err)
	}
	if len(data) > maxImportBytes {
		return nil, fmt.Errorf("input %s exceeds %d bytes", path, maxImportBytes)
	}
	return data, nil
}

func importSummary(serverID string, srv lockfile.Server) string {
	var b strings.Builder
	fmt.Fprintf(&b, "import server %s from %s\n", serverID, importFormatYash)
	fmt.Fprintf(&b, "  command: %s\n", commandLine(srv))
	fmt.Fprintf(&b, "  tools: %d\n", len(srv.Tools))
	fmt.Fprintf(&b, "  %s\n", importNote)
	return b.String()
}

func writeImportUsage(w io.Writer) {
	fmt.Fprint(w, `usage: mcpproof import [flags] --format yash-snapshot --input PATH

Import a server entry from a snapshot into the lock file and record approval.
The snapshot records neither server version nor protocol revisions, so the
entry carries identity placeholders until it is locked live.

Flags:
  --format FORMAT  Snapshot format (supported: yash-snapshot)
  --input PATH     Snapshot file to import
  --lock PATH      Lock file to update (default "mcp.lock")
  --id ID          Override the server id from the snapshot
  --yes            Approve without prompting
  --json           Print one JSON result object to stdout
  -h, --help       Show this help

Without --yes, approval is read from an interactive terminal.
`)
	writeHelpFooter(w)
}
