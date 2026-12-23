package main

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"

	"github.com/auditscan-sh/mcpproof/internal/approvals"
	"github.com/auditscan-sh/mcpproof/internal/evidence"
	"github.com/auditscan-sh/mcpproof/internal/gate"
	"github.com/auditscan-sh/mcpproof/internal/lockfile"
	"github.com/auditscan-sh/mcpproof/internal/policy"
	"github.com/auditscan-sh/mcpproof/internal/registry"
	"github.com/auditscan-sh/mcpproof/internal/transcript"
)

type wrapOptions struct {
	maxBytes        int
	policyPath      string
	registryPath    string
	lockPath        string
	serverID        string
	stateDir        string
	transcriptStore string
	transcriptKey   string
	httpListen      string
	upstreamURL     string
	httpAllowRemote bool
	observe         bool
	gateFlag        bool
}

type gateRuntime struct {
	gate     *gate.Gate
	errOut   *lockedWriter
	mode     string
	serverID string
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

	pol, err := policy.Load(opts.policyPath)
	if err != nil {
		fmt.Fprintf(stderr, "mcpproof: wrap: %v\n", err)
		return nil, exitFailure
	}
	if err := os.MkdirAll(opts.stateDir, 0o700); err != nil {
		fmt.Fprintf(stderr, "mcpproof: wrap: state dir: %v\n", err)
		return nil, exitFailure
	}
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
		Stderr:     errOut,
	})
	if err != nil {
		fmt.Fprintf(stderr, "mcpproof: wrap: %v\n", err)
		return nil, exitFailure
	}
	return &gateRuntime{gate: g, errOut: errOut, mode: mode, serverID: serverID}, exitSuccess
}

func runGateWrap(opts wrapOptions, command []string, stdin io.Reader, stdout, stderr io.Writer) int {
	rt, code := buildGateRuntime(opts, stderr)
	if code != exitSuccess {
		return code
	}
	fmt.Fprintf(stderr, "mcpproof: mode=%s server=%s state=%s\n", rt.mode, rt.serverID, opts.stateDir)
	runCode, err := gate.Run(context.Background(), gate.RunOptions{
		Gate:            rt.gate,
		Command:         command,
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
// stdin/stdout streams. If no terminal is available the call is not approved.
func ttyApprover(stderr io.Writer) gate.Approver {
	return func(req gate.ApprovalRequest) (gate.ApprovalResponse, error) {
		dev := "/dev/tty"
		if runtime.GOOS == "windows" {
			dev = "CONIN$"
		}
		tty, err := os.OpenFile(dev, os.O_RDWR, 0)
		if err != nil {
			return gate.ApprovalResponse{}, fmt.Errorf("no approval terminal: %w", err)
		}
		defer tty.Close()
		fmt.Fprintf(stderr, "mcpproof: approval required: %s\n", req.Summary)
		fmt.Fprint(tty, "Approve this tool call? [y/N] ")
		line, _ := bufio.NewReader(tty).ReadString('\n')
		switch strings.ToLower(strings.TrimSpace(line)) {
		case "y", "yes":
			return gate.ApprovalResponse{Approved: true, Method: "tty:local-user"}, nil
		default:
			return gate.ApprovalResponse{Approved: false}, nil
		}
	}
}
