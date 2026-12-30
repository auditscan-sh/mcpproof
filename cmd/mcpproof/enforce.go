package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/auditscan-sh/mcpproof/internal/approvals"
	"github.com/auditscan-sh/mcpproof/internal/approvalui"
	"github.com/auditscan-sh/mcpproof/internal/evidence"
	"github.com/auditscan-sh/mcpproof/internal/gate"
	"github.com/auditscan-sh/mcpproof/internal/lockfile"
	"github.com/auditscan-sh/mcpproof/internal/registry"
	"github.com/auditscan-sh/mcpproof/internal/statelock"
	"github.com/auditscan-sh/mcpproof/internal/transcript"
)

type wrapOptions struct {
	maxBytes          int
	policyPath        string
	policyPackPath    string
	policyPackDir     string
	policyPackKey     string
	policyPackDigest  string
	registryPath      string
	lockPath          string
	serverID          string
	stateDir          string
	transcriptStore   string
	transcriptKey     string
	httpListen        string
	upstreamURL       string
	httpAllowRemote   bool
	httpToken         string
	upstreamBearerEnv string
	sandboxBackend    string
	sandboxImage      string
	sandboxNetwork    string
	sandboxMounts     []string
	sandboxEnv        []string
	sandboxMemory     string
	sandboxCPUs       string
	sandboxPids       int
	observe           bool
	gateFlag          bool
}

type gateRuntime struct {
	gate     *gate.Gate
	errOut   *lockedWriter
	mode     string
	serverID string
	state    *statelock.Lock
}

// Close releases the state-directory lock held by this runtime.
func (rt *gateRuntime) Close() error {
	if rt == nil || rt.state == nil {
		return nil
	}
	return rt.state.Release()
}

func buildGateRuntime(opts wrapOptions, stderr io.Writer) (*gateRuntime, int) {
	l, err := lockfile.Load(opts.lockPath)
	if err != nil {
		fmt.Fprintf(stderr, "mcpproof: wrap: %v\n", err)
		return nil, exitFailure
	}
	if err := l.VerifyIntegrity(); err != nil {
		fmt.Fprintf(stderr, "mcpproof: wrap: lock integrity check failed: %v\n", err)
		return nil, exitFailure
	}
	serverID := strings.TrimSpace(opts.serverID)
	ids := l.ServerIDs()
	if serverID == "" {
		if len(ids) != 1 {
			fmt.Fprintf(stderr, "mcpproof: wrap: lock has %d servers; pass --server (available: %s)\n", len(ids), strings.Join(ids, ", "))
			return nil, exitUsage
		}
		serverID = ids[0]
	}
	if _, ok := l.Servers[serverID]; !ok {
		fmt.Fprintf(stderr, "mcpproof: wrap: server %q not found in lock (available: %s)\n", serverID, strings.Join(ids, ", "))
		return nil, exitFailure
	}

	pol, err := resolveRuntimePolicy(opts, l, serverID, stderr)
	if err != nil {
		fmt.Fprintf(stderr, "mcpproof: wrap: %v\n", err)
		return nil, exitFailure
	}
	stateLock, err := statelock.Acquire(opts.stateDir)
	if err != nil {
		fmt.Fprintf(stderr, "mcpproof: wrap: %v\n", err)
		return nil, exitFailure
	}
	releaseLock := true
	defer func() {
		if releaseLock {
			_ = stateLock.Release()
		}
	}()
	commitKey, err := evidence.LoadOrCreateCommitmentKey(opts.stateDir)
	if err != nil {
		fmt.Fprintf(stderr, "mcpproof: wrap: %v\n", err)
		return nil, exitFailure
	}
	var reg *registry.Registry
	if strings.TrimSpace(opts.registryPath) != "" {
		reg, err = registry.Load(opts.registryPath, commitKey)
	} else {
		reg, err = registry.Empty(pol.Secrets.RegistryID, commitKey)
	}
	if err != nil {
		fmt.Fprintf(stderr, "mcpproof: wrap: %v\n", err)
		return nil, exitFailure
	}
	if err := pol.BindRegistry(reg.RegistryID, reg.Digest()); err != nil {
		fmt.Fprintf(stderr, "mcpproof: wrap: %v\n", err)
		return nil, exitFailure
	}
	signer, err := evidence.LoadOrCreateSigner(opts.stateDir)
	if err != nil {
		fmt.Fprintf(stderr, "mcpproof: wrap: %v\n", err)
		return nil, exitFailure
	}
	log, err := evidence.OpenDecisionLog(filepath.Join(opts.stateDir, evidence.DecisionLogFile))
	if err != nil {
		fmt.Fprintf(stderr, "mcpproof: wrap: %v\n", err)
		return nil, exitFailure
	}
	approvalStore, err := approvals.Open(filepath.Join(opts.stateDir, "approvals.jsonl"))
	if err != nil {
		fmt.Fprintf(stderr, "mcpproof: wrap: %v\n", err)
		return nil, exitFailure
	}
	var transcriptStore *transcript.Store
	if strings.TrimSpace(opts.transcriptStore) != "" {
		keyPath := opts.transcriptKey
		if keyPath == "" {
			keyPath = filepath.Join(opts.stateDir, transcript.KeyFile)
		}
		key, err := transcript.LoadOrCreateKey(keyPath)
		if err != nil {
			fmt.Fprintf(stderr, "mcpproof: wrap: %v\n", err)
			return nil, exitFailure
		}
		transcriptStore, err = transcript.Open(opts.transcriptStore, key)
		if err != nil {
			fmt.Fprintf(stderr, "mcpproof: wrap: %v\n", err)
			return nil, exitFailure
		}
		fmt.Fprintf(stderr, "mcpproof: raw transcript store enabled (AES-256-GCM): %s\n", opts.transcriptStore)
	}
	mode := gate.ModeEnforce
	if opts.observe {
		mode = gate.ModeObserve
	}
	approver := makeApprover(stderr)
	errOut := &lockedWriter{w: stderr}
	httpMode := opts.httpListen != "" || opts.upstreamURL != "" || opts.httpAllowRemote
	g, err := gate.New(gate.Config{
		Lock:       l,
		ServerID:   serverID,
		Policy:     pol,
		Registry:   reg,
		Mode:       mode,
		Log:        log,
		Signer:     signer,
		Approver:   approver,
		Approvals:  approvalStore,
		Transcript: transcriptStore,
		HTTP:       httpMode,
		Stderr:     errOut,
	})
	if err != nil {
		fmt.Fprintf(stderr, "mcpproof: wrap: %v\n", err)
		return nil, exitFailure
	}
	releaseLock = false
	return &gateRuntime{gate: g, errOut: errOut, mode: mode, serverID: serverID, state: stateLock}, exitSuccess
}

func runGateWrap(opts wrapOptions, command []string, stdin io.Reader, stdout, stderr io.Writer) int {
	rt, code := buildGateRuntime(opts, stderr)
	if code != exitSuccess {
		return code
	}
	defer rt.Close()
	fmt.Fprintf(stderr, "mcpproof: mode=%s server=%s state=%s\n", rt.mode, rt.serverID, opts.stateDir)
	runCommand, err := buildSandboxedCommand(opts, command)
	if err != nil {
		fmt.Fprintf(stderr, "mcpproof: wrap: %v\n", err)
		return exitFailure
	}
	if strings.TrimSpace(opts.sandboxBackend) != "" {
		fmt.Fprintf(stderr, "mcpproof: sandbox backend=%s image=%s network=%s\n", opts.sandboxBackend, opts.sandboxImage, opts.sandboxNetwork)
	}
	runCode, err := gate.Run(context.Background(), gate.RunOptions{
		Gate:            rt.gate,
		Command:         runCommand,
		Stdin:           stdin,
		Stdout:          stdout,
		Stderr:          rt.errOut,
		MaxMessageBytes: opts.maxBytes,
	})
	if err != nil {
		fmt.Fprintf(stderr, "mcpproof: %v\n", err)
		return exitFailure
	}
	fmt.Fprintf(stderr, "mcpproof: exit=%d\n", runCode)
	if runCode != 0 {
		return exitFailure
	}
	return exitSuccess
}

// lockedWriter serializes stderr writes from the relay logger, the gate, and
// the child process.
type lockedWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

// makeApprover is swapped by tests to avoid a real terminal prompt.
var makeApprover = ttyApprover

// ttyApprover prompts on the controlling terminal, never on the protocol
// stdin/stdout streams. If no terminal is available (for example when a GUI
// MCP client spawns the proxy), an optional local approver executable from
// MCPPROOF_APPROVER_CMD is invoked instead. Without either, the call is not
// approved.
func ttyApprover(stderr io.Writer) gate.Approver {
	return func(req gate.ApprovalRequest) (gate.ApprovalResponse, error) {
		tty, err := approvalui.OpenTerminal()
		if err == nil {
			defer tty.Close()
			fmt.Fprintf(stderr, "mcpproof: approval required: %s\n", req.Summary)
			ok, _ := approvalui.Prompt(tty, approvalui.Format(req))
			if ok {
				return gate.ApprovalResponse{Approved: true, Method: "tty:local-user"}, nil
			}
			return gate.ApprovalResponse{Approved: false}, nil
		}
		if helper := strings.TrimSpace(os.Getenv("MCPPROOF_APPROVER_CMD")); helper != "" {
			resp, err := runApproverCommand(helper, req)
			if err != nil && stderr != nil {
				fmt.Fprintf(stderr, "mcpproof: approver helper failed: %v\n", err)
			}
			return resp, err
		}
		return gate.ApprovalResponse{}, fmt.Errorf("no approval terminal: %w", err)
	}
}

// splitCommandLine splits a trusted local helper command into argv, honoring
// single/double quotes so paths with spaces and subcommands such as
// "mcpproof.exe approve-helper" work without an external wrapper script.
func splitCommandLine(line string) ([]string, error) {
	var out []string
	var cur strings.Builder
	var quote rune
	inToken := false
	for _, r := range line {
		switch {
		case quote != 0:
			if r == quote {
				quote = 0
			} else {
				cur.WriteRune(r)
			}
			inToken = true
		case r == '"' || r == '\'':
			quote = r
			inToken = true
		case r == ' ' || r == '\t' || r == '\r' || r == '\n':
			if inToken {
				out = append(out, cur.String())
				cur.Reset()
				inToken = false
			}
		default:
			cur.WriteRune(r)
			inToken = true
		}
	}
	if quote != 0 {
		return nil, errors.New("unterminated quote in approver command")
	}
	if inToken {
		out = append(out, cur.String())
	}
	return out, nil
}

// approverArgv resolves a trusted local helper command. A value that names an
// existing executable file is kept as one argument even when the path contains
// spaces; otherwise the value is split shell-style so a command with arguments
// such as "mcpproof.exe approve-helper" works. A path with both spaces and
// arguments still needs quotes.
func approverArgv(helper string) ([]string, error) {
	trimmed := strings.TrimSpace(helper)
	if trimmed == "" {
		return nil, errors.New("approver command is empty")
	}
	if info, err := os.Stat(trimmed); err == nil && !info.IsDir() {
		return []string{trimmed}, nil
	}
	argv, err := splitCommandLine(trimmed)
	if err != nil {
		return nil, err
	}
	if len(argv) == 0 {
		return nil, errors.New("approver command is empty")
	}
	return argv, nil
}

// runApproverCommand sends the approval request as JSON on stdin to a local
// helper executable and reads {"approved":bool,"method":"..."} from stdout.
// The helper is trusted local configuration; the gate still validates the
// returned method against policy approvals.require_local_method. Callers log
// failures to diagnostic stderr.
func runApproverCommand(helper string, req gate.ApprovalRequest) (gate.ApprovalResponse, error) {
	argv, err := approverArgv(helper)
	if err != nil {
		return gate.ApprovalResponse{}, fmt.Errorf("approver command: %w", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	payload, err := json.Marshal(req)
	if err != nil {
		return gate.ApprovalResponse{}, err
	}
	cmd.Stdin = strings.NewReader(string(payload))
	var out, errb strings.Builder
	cmd.Stdout = &limitedStringWriter{b: &out, limit: 8192}
	cmd.Stderr = &limitedStringWriter{b: &errb, limit: 8192}
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(errb.String())
		if msg != "" {
			return gate.ApprovalResponse{}, fmt.Errorf("approver command failed: %v: %s", err, msg)
		}
		return gate.ApprovalResponse{}, fmt.Errorf("approver command failed: %w", err)
	}
	var resp gate.ApprovalResponse
	if err := json.Unmarshal([]byte(strings.TrimSpace(out.String())), &resp); err != nil {
		return gate.ApprovalResponse{}, fmt.Errorf("approver command returned invalid JSON: %w", err)
	}
	return resp, nil
}

type limitedStringWriter struct {
	b     *strings.Builder
	limit int
}

func (w *limitedStringWriter) Write(p []byte) (int, error) {
	if w.b.Len() < w.limit {
		remaining := w.limit - w.b.Len()
		if len(p) > remaining {
			w.b.Write(p[:remaining])
		} else {
			w.b.Write(p)
		}
	}
	return len(p), nil
}
