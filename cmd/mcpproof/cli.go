package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"
	"time"

	"github.com/auditscan-sh/mcpproof/internal/lock"
	"github.com/auditscan-sh/mcpproof/internal/lockfile"
	"github.com/auditscan-sh/mcpproof/internal/mcpclient"
	"github.com/auditscan-sh/mcpproof/internal/version"
)

const (
	defaultLockPath = "mcp.lock"
	approvalBy      = "local-operator"
)

// now is swapped by tests that need a fixed clock.
var now = time.Now

// isTerminal reports whether r is an interactive terminal. It is a variable
// so tests can exercise the prompt path without a console.
var isTerminal = func(r io.Reader) bool {
	f, ok := r.(*os.File)
	if !ok {
		return false
	}
	info, err := f.Stat()
	if err != nil {
		return false
	}
	return info.Mode()&os.ModeCharDevice != 0
}

func formatTime(t time.Time) string {
	return t.UTC().Format(time.RFC3339)
}

func generatedBy() string {
	return version.Name + "/" + version.Version
}

// checkApproval returns the approval record for a lock mutation. With yes it
// succeeds without reading stdin. Otherwise an interactive terminal is asked
// to confirm; non-interactive use without --yes is refused.
func checkApproval(yes bool, stdin io.Reader, stderr io.Writer, summary string, at time.Time) (lockfile.Approved, error) {
	if yes {
		return lockfile.Approved{By: approvalBy, At: formatTime(at), Method: "flag:yes"}, nil
	}
	if !isTerminal(stdin) {
		return lockfile.Approved{}, errors.New("approval required: run interactively or pass --yes")
	}
	if summary != "" {
		if !strings.HasSuffix(summary, "\n") {
			summary += "\n"
		}
		fmt.Fprint(stderr, summary)
	}
	fmt.Fprint(stderr, "Approve this manifest? [y/N] ")
	line, _ := bufio.NewReader(stdin).ReadString('\n')
	switch strings.ToLower(strings.TrimSpace(line)) {
	case "y", "yes":
		return lockfile.Approved{By: approvalBy, At: formatTime(at), Method: "tty-confirm"}, nil
	default:
		return lockfile.Approved{}, errors.New("approval declined")
	}
}

type flagKind int

const (
	boolFlag flagKind = iota
	stringFlag
)

type flagDef struct {
	kind flagKind
	set  func(string) error
}

func boolFlagTo(dst *bool) flagDef {
	return flagDef{kind: boolFlag, set: func(string) error {
		*dst = true
		return nil
	}}
}

func stringFlagTo(dst *string, check func(string) error) flagDef {
	return flagDef{kind: stringFlag, set: func(value string) error {
		if check != nil {
			if err := check(value); err != nil {
				return err
			}
		}
		*dst = value
		return nil
	}}
}

func durationFlagTo(dst *time.Duration) flagDef {
	return flagDef{kind: stringFlag, set: func(value string) error {
		d, err := parseTimeout(value)
		if err != nil {
			return err
		}
		*dst = d
		return nil
	}}
}

func checkNonEmpty(name string) func(string) error {
	return func(value string) error {
		if strings.TrimSpace(value) == "" {
			return fmt.Errorf("invalid %s %q: must not be empty", name, value)
		}
		return nil
	}
}

// appendFlagTo collects repeated string flags in order.
func appendFlagTo(dst *[]string, check func(string) error) flagDef {
	return flagDef{kind: stringFlag, set: func(value string) error {
		if check != nil {
			if err := check(value); err != nil {
				return err
			}
		}
		*dst = append(*dst, value)
		return nil
	}}
}

func parseTimeout(value string) (time.Duration, error) {
	d, err := time.ParseDuration(value)
	if err != nil {
		return 0, fmt.Errorf("invalid --timeout %q: want a positive duration", value)
	}
	if d <= 0 {
		return 0, fmt.Errorf("invalid --timeout %q: must be greater than zero", value)
	}
	return d, nil
}

type parsedFlags struct {
	command    []string
	commandSet bool
	help       bool
}

// parseFlags reads command flags up to "--" or the first non-flag argument.
// When allowCommand is true, the remaining arguments become the server
// command, including any that look like flags.
func parseFlags(args []string, defs map[string]flagDef, allowCommand bool) (parsedFlags, error) {
	var out parsedFlags
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "--":
			if !allowCommand {
				return out, fmt.Errorf("unexpected argument %q", arg)
			}
			out.command = args[i+1:]
			out.commandSet = true
			return out, nil
		case arg == "-h" || arg == "--help":
			out.help = true
			return out, nil
		case strings.HasPrefix(arg, "--"):
			name, value, hasValue := strings.Cut(arg, "=")
			def, ok := defs[name]
			if !ok {
				return out, fmt.Errorf("unknown flag %q", arg)
			}
			switch def.kind {
			case boolFlag:
				if hasValue {
					return out, fmt.Errorf("flag %s does not take a value", name)
				}
				if err := def.set(""); err != nil {
					return out, err
				}
			case stringFlag:
				if !hasValue {
					if i+1 >= len(args) {
						return out, fmt.Errorf("%s requires a value", name)
					}
					i++
					value = args[i]
				}
				if err := def.set(value); err != nil {
					return out, err
				}
			}
		case strings.HasPrefix(arg, "-"):
			return out, fmt.Errorf("unknown flag %q", arg)
		default:
			if !allowCommand {
				return out, fmt.Errorf("unexpected argument %q", arg)
			}
			out.command = args[i:]
			out.commandSet = true
			return out, nil
		}
	}
	return out, nil
}

func usageError(stderr io.Writer, cmd string, err error, usage func(io.Writer)) int {
	fmt.Fprintf(stderr, "mcpproof: %s: %v\n", cmd, err)
	usage(stderr)
	return exitUsage
}

func writeJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	return enc.Encode(v)
}

type errorResult struct {
	OK     bool   `json:"ok"`
	Lock   string `json:"lock,omitempty"`
	Server string `json:"server,omitempty"`
	Error  string `json:"error"`
}

type lockResult struct {
	OK     bool                    `json:"ok"`
	Lock   string                  `json:"lock"`
	Server string                  `json:"server,omitempty"`
	Action string                  `json:"action,omitempty"`
	Tools  int                     `json:"tools,omitempty"`
	Drifts *[]lock.ClassifiedDrift `json:"drifts,omitempty"`
	Error  string                  `json:"error,omitempty"`
}

type verifyIntegrityResult struct {
	OK        bool   `json:"ok"`
	Lock      string `json:"lock"`
	Server    string `json:"server,omitempty"`
	Live      bool   `json:"live"`
	Integrity string `json:"integrity"`
}

type verifyLiveResult struct {
	OK        bool                   `json:"ok"`
	Lock      string                 `json:"lock"`
	Server    string                 `json:"server"`
	Live      bool                   `json:"live"`
	Integrity string                 `json:"integrity"`
	Drifts    []lock.ClassifiedDrift `json:"drifts"`
}

type diffResult struct {
	Lock       string                 `json:"lock"`
	Server     string                 `json:"server"`
	Integrity  string                 `json:"integrity"`
	DriftCount int                    `json:"drift_count"`
	Drifts     []lock.ClassifiedDrift `json:"drifts"`
}

type importResult struct {
	OK       bool   `json:"ok"`
	Imported bool   `json:"imported"`
	Lock     string `json:"lock"`
	Server   string `json:"server"`
	Tools    int    `json:"tools"`
	Note     string `json:"note"`
}

func nonNilDrifts(drifts []lock.ClassifiedDrift) []lock.ClassifiedDrift {
	if drifts == nil {
		return []lock.ClassifiedDrift{}
	}
	return drifts
}

func driftPtr(drifts []lock.ClassifiedDrift) *[]lock.ClassifiedDrift {
	out := nonNilDrifts(drifts)
	return &out
}

func writeDrifts(w io.Writer, drifts []lock.ClassifiedDrift) {
	for _, d := range drifts {
		line := fmt.Sprintf("  %-8s %s: %s", d.Severity, d.Kind, d.Summary)
		if d.Tool != "" {
			line += fmt.Sprintf(" (tool %s)", d.Tool)
		}
		fmt.Fprintln(w, line)
	}
}

func pluralTools(n int) string {
	if n == 1 {
		return "1 tool"
	}
	return fmt.Sprintf("%d tools", n)
}

func pluralFindings(n int) string {
	if n == 1 {
		return "finding"
	}
	return "findings"
}

func commandLine(srv lockfile.Server) string {
	if srv.URL != "" {
		return srv.URL
	}
	parts := make([]string, 0, 1+len(srv.Args))
	parts = append(parts, srv.Command)
	parts = append(parts, srv.Args...)
	return strings.Join(parts, " ")
}

// loadLockForUpdate loads an existing lock and verifies its self-integrity.
// A missing file is not an error: existed is false so the caller starts fresh.
func loadLockForUpdate(path string) (l *lockfile.Lock, existed bool, err error) {
	l, err = lockfile.Load(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, err
	}
	if err := l.VerifyIntegrity(); err != nil {
		return nil, true, fmt.Errorf("refusing to modify %s: integrity check failed: %w", path, err)
	}
	return l, true, nil
}

func loadVerifiedLock(path string) (*lockfile.Lock, error) {
	l, err := lockfile.Load(path)
	if err != nil {
		return nil, err
	}
	if err := l.VerifyIntegrity(); err != nil {
		return nil, fmt.Errorf("lock integrity check failed: %w", err)
	}
	return l, nil
}

var errAmbiguousServer = errors.New("multiple servers in lock; specify --server")

func selectServer(l *lockfile.Lock, id string) (string, error) {
	if id != "" {
		if _, ok := l.Servers[id]; !ok {
			return "", fmt.Errorf("server %q not found in lock (available: %s)", id, strings.Join(l.ServerIDs(), ", "))
		}
		return id, nil
	}
	if len(l.Servers) == 1 {
		return l.ServerIDs()[0], nil
	}
	return "", fmt.Errorf("%w (available: %s)", errAmbiguousServer, strings.Join(l.ServerIDs(), ", "))
}

// liveDrift runs the server, hashes what it advertises, and classifies the
// difference from the locked entry. A nil command uses the stored stdio
// command; otherwise the supplied command overrides it.
func parseHeaderFlags(parts []string) (map[string]string, error) {
	if len(parts) == 0 {
		return nil, nil
	}
	headers := map[string]string{}
	for _, part := range parts {
		name, value, ok := strings.Cut(part, ":")
		name, value = strings.TrimSpace(name), strings.TrimSpace(value)
		if !ok || name == "" || value == "" || strings.ContainsAny(name, "\r\n") || strings.ContainsAny(value, "\r\n") {
			return nil, errors.New("--header must be Name: Value")
		}
		headers[name] = value
	}
	return headers, nil
}

func manifestVersions(m *mcpclient.Manifest) []string {
	if m == nil {
		return nil
	}
	if len(m.ProtocolVersions) > 0 {
		return append([]string(nil), m.ProtocolVersions...)
	}
	if m.ProtocolVersion != "" {
		return []string{m.ProtocolVersion}
	}
	return nil
}

func liveDrift(entry lockfile.Server, serverID string, command []string, timeout time.Duration, protocolVersion string, headers map[string]string, stderr io.Writer) ([]lock.ClassifiedDrift, error) {
	var manifest *mcpclient.Manifest
	var err error
	switch entry.Transport {
	case "http_streamable":
		if command != nil {
			return nil, fmt.Errorf("server %q uses http_streamable; a command override is not supported", serverID)
		}
		if strings.TrimSpace(entry.URL) == "" {
			return nil, fmt.Errorf("server %q has no stored URL", serverID)
		}
		manifest, err = mcpclient.Fetch(context.Background(), mcpclient.Options{
			URL: entry.URL, Headers: headers, Timeout: timeout,
			ProtocolVersion: protocolVersion, Stderr: stderr,
		})
	default:
		if command == nil {
			if entry.Transport != "stdio" || strings.TrimSpace(entry.Command) == "" {
				return nil, fmt.Errorf("server %q has no stored stdio command; pass -- <command>", serverID)
			}
			command = make([]string, 0, 1+len(entry.Args))
			command = append(command, entry.Command)
			command = append(command, entry.Args...)
		}
		manifest, err = mcpclient.Fetch(context.Background(), mcpclient.Options{
			Command: command, Timeout: timeout,
			ProtocolVersion: protocolVersion, Stderr: stderr,
		})
	}
	if err != nil {
		return nil, fmt.Errorf("live check failed: %w", err)
	}
	if len(manifest.Tools) == 0 {
		return nil, errors.New("live check failed: server reported no tools")
	}
	hashes, err := lock.HashTools(manifest.Tools)
	if err != nil {
		return nil, fmt.Errorf("live check failed: %w", err)
	}

	liveEntry := lockfile.Server{
		Transport: entry.Transport,
		URL:       entry.URL,
		Identity: lock.Identity{
			ServerName:       manifest.ServerName,
			ServerVersion:    manifest.ServerVersion,
			ProtocolVersions: manifestVersions(manifest),
		},
		Tools: hashes,
	}
	liveSnap, err := liveEntry.Snapshot()
	if err != nil {
		return nil, fmt.Errorf("live manifest: %w", err)
	}
	lockedSnap, err := entry.Snapshot()
	if err != nil {
		return nil, fmt.Errorf("locked entry %q: %w", serverID, err)
	}
	return lock.Classify(lockedSnap, liveSnap), nil
}
