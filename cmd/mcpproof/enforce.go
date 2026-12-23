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

	"github.com/auditscan-sh/mcpproof/internal/evidence"
	"github.com/auditscan-sh/mcpproof/internal/gate"
	"github.com/auditscan-sh/mcpproof/internal/lockfile"
	"github.com/auditscan-sh/mcpproof/internal/policy"
	"github.com/auditscan-sh/mcpproof/internal/registry"
)

type wrapOptions struct {
	maxBytes     int
	policyPath   string
	registryPath string
	lockPath     string
	serverID     string
	stateDir     string
	observe      bool
	gateFlag     bool
}

func runGateWrap(opts wrapOptions, command []string, stdin io.Reader, stdout, stderr io.Writer) int {
	l, err := lockfile.Load(opts.lockPath)
	if err != nil {
		fmt.Fprintf(stderr, "mcpproof: wrap: %v\n", err)
		return exitFailure
	}
	if err := l.VerifyIntegrity(); err != nil {
		fmt.Fprintf(stderr, "mcpproof: wrap: lock integrity check failed: %v\n", err)
		return exitFailure
	}
	serverID := strings.TrimSpace(opts.serverID)
	ids := l.ServerIDs()
	if serverID == "" {
		if len(ids) != 1 {
			fmt.Fprintf(stderr, "mcpproof: wrap: lock has %d servers; pass --server (available: %s)\n", len(ids), strings.Join(ids, ", "))
			return exitUsage
		}
		serverID = ids[0]
	}
	if _, ok := l.Servers[serverID]; !ok {
		fmt.Fprintf(stderr, "mcpproof: wrap: server %q not found in lock (available: %s)\n", serverID, strings.Join(ids, ", "))
		return exitFailure
	}

	pol, err := policy.Load(opts.policyPath)
	if err != nil {
		fmt.Fprintf(stderr, "mcpproof: wrap: %v\n", err)
		return exitFailure
	}
	if err := os.MkdirAll(opts.stateDir, 0o700); err != nil {
		fmt.Fprintf(stderr, "mcpproof: wrap: state dir: %v\n", err)
		return exitFailure
	}
	commitKey, err := evidence.LoadOrCreateCommitmentKey(opts.stateDir)
	if err != nil {
		fmt.Fprintf(stderr, "mcpproof: wrap: %v\n", err)
		return exitFailure
	}
	var reg *registry.Registry
	if strings.TrimSpace(opts.registryPath) != "" {
		reg, err = registry.Load(opts.registryPath, commitKey)
	} else {
		reg, err = registry.Empty(pol.Secrets.RegistryID, commitKey)
	}
	if err != nil {
		fmt.Fprintf(stderr, "mcpproof: wrap: %v\n", err)
		return exitFailure
	}
	if err := pol.BindRegistry(reg.RegistryID, reg.Digest()); err != nil {
		fmt.Fprintf(stderr, "mcpproof: wrap: %v\n", err)
		return exitFailure
	}
	signer, err := evidence.LoadOrCreateSigner(opts.stateDir)
	if err != nil {
		fmt.Fprintf(stderr, "mcpproof: wrap: %v\n", err)
		return exitFailure
	}
	log, err := evidence.OpenDecisionLog(filepath.Join(opts.stateDir, evidence.DecisionLogFile))
	if err != nil {
		fmt.Fprintf(stderr, "mcpproof: wrap: %v\n", err)
		return exitFailure
	}
	mode := gate.ModeEnforce
	if opts.observe {
		mode = gate.ModeObserve
	}
	approver := makeApprover(stderr)
	errOut := &lockedWriter{w: stderr}
	g, err := gate.New(gate.Config{
		Lock:     l,
		ServerID: serverID,
		Policy:   pol,
		Registry: reg,
		Mode:     mode,
		Log:      log,
		Signer:   signer,
		Approver: approver,
		Stderr:   errOut,
	})
	if err != nil {
		fmt.Fprintf(stderr, "mcpproof: wrap: %v\n", err)
		return exitFailure
	}
	fmt.Fprintf(stderr, "mcpproof: mode=%s server=%s state=%s\n", mode, serverID, opts.stateDir)
	code, err := gate.Run(context.Background(), gate.RunOptions{
		Gate:            g,
		Command:         command,
		Stdin:           stdin,
		Stdout:          stdout,
		Stderr:          errOut,
		MaxMessageBytes: opts.maxBytes,
	})
	if err != nil {
		fmt.Fprintf(stderr, "mcpproof: %v\n", err)
		return exitFailure
	}
	fmt.Fprintf(stderr, "mcpproof: exit=%d\n", code)
	if code != 0 {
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
