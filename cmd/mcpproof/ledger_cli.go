package main

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/auditscan-sh/mcpproof/internal/evidence"
	"github.com/auditscan-sh/mcpproof/internal/ledger"
	"github.com/auditscan-sh/mcpproof/internal/lockfile"
	"github.com/auditscan-sh/mcpproof/internal/policy"
	"github.com/auditscan-sh/mcpproof/internal/recompute"
	"github.com/auditscan-sh/mcpproof/internal/registry"
	"github.com/auditscan-sh/mcpproof/internal/replay"
	"github.com/auditscan-sh/mcpproof/internal/transcript"
)

func loadLedgerEntries(path string) ([]evidence.DecisionEntry, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open ledger: %w", err)
	}
	defer f.Close()
	const maxLedgerBytes = 64 << 20
	data, err := io.ReadAll(io.LimitReader(f, maxLedgerBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read ledger: %w", err)
	}
	if len(data) > maxLedgerBytes {
		return nil, fmt.Errorf("ledger exceeds %d bytes", maxLedgerBytes)
	}
	entries, err := evidence.ReadDecisionLog(strings.NewReader(string(data)))
	if err != nil {
		return nil, fmt.Errorf("parse ledger: %w", err)
	}
	return entries, nil
}

func resolvePublicKey(publicKeyPath, stateDir string) (ed25519.PublicKey, error) {
	if publicKeyPath == "" {
		publicKeyPath = filepath.Join(stateDir, evidence.SigningPubFile)
	}
	return evidence.LoadPublicKeyFile(publicKeyPath)
}

func ledgerPaths(stateDir, ledgerPath string) string {
	if ledgerPath != "" {
		return ledgerPath
	}
	return filepath.Join(stateDir, evidence.DecisionLogFile)
}

type verifyLedgerResult struct {
	OK          bool     `json:"ok"`
	Entries     int      `json:"entries"`
	RootHash    string   `json:"root_hash,omitempty"`
	Pinned      bool     `json:"pinned"`
	PinnedSize  int      `json:"pinned_size,omitempty"`
	PinnedRoot  string   `json:"pinned_root,omitempty"`
	Truncated   bool     `json:"truncated,omitempty"`
	Rollback    bool     `json:"rollback,omitempty"`
	Limitations []string `json:"limitations,omitempty"`
	Error       string   `json:"error,omitempty"`
}

func runVerifyLedger(args []string, stdout, stderr io.Writer) int {
	stateDir := ".mcpproof"
	ledgerPath := ""
	publicKeyPath := ""
	pinnedPath := ""
	asJSON := false
	for i := 0; i < len(args); i++ {
		arg := args[i]
		next := func(name string) (string, bool) {
			if arg == name {
				if i+1 >= len(args) {
					fmt.Fprintf(stderr, "mcpproof: verify-ledger: %s requires a value\n", name)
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
		case arg == "-h" || arg == "--help":
			writeVerifyLedgerUsage(stdout)
			return exitSuccess
		case arg == "--json":
			asJSON = true
		case arg == "--state-dir" || strings.HasPrefix(arg, "--state-dir="):
			v, ok := next("--state-dir")
			if !ok {
				return exitUsage
			}
			stateDir = v
		case arg == "--ledger" || strings.HasPrefix(arg, "--ledger="):
			v, ok := next("--ledger")
			if !ok {
				return exitUsage
			}
			ledgerPath = v
		case arg == "--public-key" || strings.HasPrefix(arg, "--public-key="):
			v, ok := next("--public-key")
			if !ok {
				return exitUsage
			}
			publicKeyPath = v
		case arg == "--pinned-checkpoint" || strings.HasPrefix(arg, "--pinned-checkpoint="):
			v, ok := next("--pinned-checkpoint")
			if !ok {
				return exitUsage
			}
			pinnedPath = v
		default:
			return usageError(stderr, "verify-ledger", fmt.Errorf("unexpected argument %q", arg), writeVerifyLedgerUsage)
		}
	}
	check := func() (verifyLedgerResult, error) {
		entries, err := loadLedgerEntries(ledgerPaths(stateDir, ledgerPath))
		if err != nil {
			return verifyLedgerResult{}, err
		}
		pub, err := resolvePublicKey(publicKeyPath, stateDir)
		if err != nil {
			return verifyLedgerResult{}, fmt.Errorf("load public key: %w", err)
		}
		var pinned *ledger.Checkpoint
		if pinnedPath != "" {
			pinned, err = ledger.LoadCheckpoint(pinnedPath)
			if err != nil {
				return verifyLedgerResult{}, fmt.Errorf("load pinned checkpoint: %w", err)
			}
		}
		report, err := ledger.Verify(entries, pub, pinned)
		res := verifyLedgerResult{
			OK:          err == nil,
			Entries:     report.Entries,
			RootHash:    report.RootHash,
			Pinned:      report.Pinned,
			PinnedSize:  report.PinnedSize,
			PinnedRoot:  report.PinnedRoot,
			Truncated:   report.Truncated,
			Rollback:    report.Rollback,
			Limitations: report.Limitations,
		}
		if err != nil {
			res.Error = err.Error()
			return res, err
		}
		return res, nil
	}
	res, err := check()
	if asJSON {
		_ = writeJSON(stdout, res)
	} else if err == nil {
		fmt.Fprintf(stdout, "ok: ledger verified (%d entries, root %s)\n", res.Entries, res.RootHash)
		if res.Pinned {
			fmt.Fprintf(stdout, "pinned checkpoint: size=%d root=%s\n", res.PinnedSize, res.PinnedRoot)
		} else {
			fmt.Fprintln(stdout, "limitations: no_anti_truncation_without_pinned_checkpoint")
		}
	} else {
		fmt.Fprintf(stdout, "ledger verification failed: %v\n", err)
	}
	if err != nil {
		fmt.Fprintf(stderr, "mcpproof: verify-ledger: %v\n", err)
		return exitFailure
	}
	return exitSuccess
}

func writeVerifyLedgerUsage(w io.Writer) {
	fmt.Fprint(w, `usage: mcpproof verify-ledger [flags]

Verify receipt signatures, sequence and prev_hash chain, compute the Merkle
root of the decision log, and compare it with a pinned checkpoint when given.

Flags:
  --state-dir DIR           State directory (default ".mcpproof")
  --ledger PATH             Decision log path (default <state-dir>/decisions.jsonl)
  --public-key PATH         Ed25519 public key PEM (default <state-dir>/signing.pub)
  --pinned-checkpoint PATH  Signed checkpoint to check against
  --json                    Print one JSON result object
  -h, --help                Show this help

Without a pinned checkpoint, integrity and order are checked but truncation
cannot be detected (no_anti_truncation_without_pinned_checkpoint).
`)
	writeHelpFooter(w)
}

type checkpointPinResult struct {
	OK        bool   `json:"ok"`
	Size      int    `json:"size"`
	RootHash  string `json:"root_hash"`
	KeyID     string `json:"keyid"`
	Timestamp string `json:"timestamp"`
	Out       string `json:"out"`
	Error     string `json:"error,omitempty"`
}

func runCheckpoint(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		writeCheckpointUsage(stderr)
		return exitUsage
	}
	if args[0] == "-h" || args[0] == "--help" {
		writeCheckpointUsage(stdout)
		return exitSuccess
	}
	if args[0] != "pin" {
		return usageError(stderr, "checkpoint", fmt.Errorf("unknown subcommand %q", args[0]), writeCheckpointUsage)
	}
	stateDir := ".mcpproof"
	ledgerPath := ""
	outPath := ""
	asJSON := false
	rest := args[1:]
	for i := 0; i < len(rest); i++ {
		arg := rest[i]
		next := func(name string) (string, bool) {
			if arg == name {
				if i+1 >= len(rest) {
					fmt.Fprintf(stderr, "mcpproof: checkpoint: %s requires a value\n", name)
					return "", false
				}
				i++
				return rest[i], true
			}
			if strings.HasPrefix(arg, name+"=") {
				return strings.TrimPrefix(arg, name+"="), true
			}
			return "", false
		}
		switch {
		case arg == "-h" || arg == "--help":
			writeCheckpointUsage(stdout)
			return exitSuccess
		case arg == "--json":
			asJSON = true
		case arg == "--state-dir" || strings.HasPrefix(arg, "--state-dir="):
			v, ok := next("--state-dir")
			if !ok {
				return exitUsage
			}
			stateDir = v
		case arg == "--ledger" || strings.HasPrefix(arg, "--ledger="):
			v, ok := next("--ledger")
			if !ok {
				return exitUsage
			}
			ledgerPath = v
		case arg == "--out" || strings.HasPrefix(arg, "--out="):
			v, ok := next("--out")
			if !ok {
				return exitUsage
			}
			outPath = v
		default:
			return usageError(stderr, "checkpoint", fmt.Errorf("unexpected argument %q", arg), writeCheckpointUsage)
		}
	}
	fail := func(err error) int {
		fmt.Fprintf(stderr, "mcpproof: checkpoint: %v\n", err)
		if asJSON {
			_ = writeJSON(stdout, checkpointPinResult{OK: false, Out: outPath, Error: err.Error()})
		}
		return exitFailure
	}
	if outPath == "" {
		return usageError(stderr, "checkpoint", errors.New("--out is required (store the pin outside the ledger write scope)"), writeCheckpointUsage)
	}
	entries, err := loadLedgerEntries(ledgerPaths(stateDir, ledgerPath))
	if err != nil {
		return fail(err)
	}
	signer, err := evidence.LoadSigner(stateDir)
	if err != nil {
		return fail(err)
	}
	hashes, err := ledger.VerifyEntries(entries, signer.Public)
	if err != nil {
		return fail(err)
	}
	nowText := now().UTC().Format(time.RFC3339)
	cp, err := ledger.SignCheckpoint(signer, len(hashes), ledger.RootHex(hashes), nowText)
	if err != nil {
		return fail(err)
	}
	if err := ledger.SaveCheckpoint(outPath, cp); err != nil {
		return fail(err)
	}
	res := checkpointPinResult{OK: true, Size: cp.Size, RootHash: cp.RootHash, KeyID: cp.KeyID, Timestamp: cp.Timestamp, Out: outPath}
	if asJSON {
		if err := writeJSON(stdout, res); err != nil {
			fmt.Fprintf(stderr, "mcpproof: checkpoint: %v\n", err)
			return exitFailure
		}
		return exitSuccess
	}
	fmt.Fprintf(stdout, "checkpoint pinned: size=%d root=%s -> %s\n", cp.Size, cp.RootHash, outPath)
	fmt.Fprintln(stderr, "mcpproof: keep the pinned checkpoint outside the ledger's write scope")
	return exitSuccess
}

func writeCheckpointUsage(w io.Writer) {
	fmt.Fprint(w, `usage: mcpproof checkpoint pin [flags]

Sign a Merkle checkpoint for the current decision log. Store the resulting
checkpoint outside the ledger's write scope and pass it to verify-ledger.

Flags:
  --state-dir DIR  State directory (default ".mcpproof")
  --ledger PATH    Decision log path (default <state-dir>/decisions.jsonl)
  --out PATH       Checkpoint output file (required)
  --json           Print one JSON result object
  -h, --help       Show this help
`)
	writeHelpFooter(w)
}

func runReplay(args []string, stdout, stderr io.Writer) int {
	stateDir := ".mcpproof"
	ledgerPath := ""
	policyPath := ""
	registryPath := ""
	publicKeyPath := ""
	lockPath := "mcp.lock"
	serverID := ""
	recomputeFacts := false
	transcriptStore := ""
	transcriptKey := ""
	asJSON := false
	for i := 0; i < len(args); i++ {
		arg := args[i]
		next := func(name string) (string, bool) {
			if arg == name {
				if i+1 >= len(args) {
					fmt.Fprintf(stderr, "mcpproof: replay: %s requires a value\n", name)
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
		case arg == "-h" || arg == "--help":
			writeReplayUsage(stdout)
			return exitSuccess
		case arg == "--json":
			asJSON = true
		case arg == "--state-dir" || strings.HasPrefix(arg, "--state-dir="):
			v, ok := next("--state-dir")
			if !ok {
				return exitUsage
			}
			stateDir = v
		case arg == "--ledger" || strings.HasPrefix(arg, "--ledger="):
			v, ok := next("--ledger")
			if !ok {
				return exitUsage
			}
			ledgerPath = v
		case arg == "--policy" || strings.HasPrefix(arg, "--policy="):
			v, ok := next("--policy")
			if !ok {
				return exitUsage
			}
			policyPath = v
		case arg == "--registry" || strings.HasPrefix(arg, "--registry="):
			v, ok := next("--registry")
			if !ok {
				return exitUsage
			}
			registryPath = v
		case arg == "--public-key" || strings.HasPrefix(arg, "--public-key="):
			v, ok := next("--public-key")
			if !ok {
				return exitUsage
			}
			publicKeyPath = v
		case arg == "--lock" || strings.HasPrefix(arg, "--lock="):
			v, ok := next("--lock")
			if !ok {
				return exitUsage
			}
			lockPath = v
		case arg == "--server" || strings.HasPrefix(arg, "--server="):
			v, ok := next("--server")
			if !ok {
				return exitUsage
			}
			serverID = v
		case arg == "--recompute-facts":
			recomputeFacts = true
		case arg == "--transcript-store" || strings.HasPrefix(arg, "--transcript-store="):
			v, ok := next("--transcript-store")
			if !ok {
				return exitUsage
			}
			transcriptStore = v
		case arg == "--transcript-key" || strings.HasPrefix(arg, "--transcript-key="):
			v, ok := next("--transcript-key")
			if !ok {
				return exitUsage
			}
			transcriptKey = v
		default:
			return usageError(stderr, "replay", fmt.Errorf("unexpected argument %q", arg), writeReplayUsage)
		}
	}
	if strings.TrimSpace(policyPath) == "" {
		return usageError(stderr, "replay", errors.New("--policy is required"), writeReplayUsage)
	}
	if !recomputeFacts && (transcriptStore != "" || transcriptKey != "") {
		return usageError(stderr, "replay", errors.New("--transcript-store and --transcript-key require --recompute-facts"), writeReplayUsage)
	}
	fail := func(err error) int {
		fmt.Fprintf(stderr, "mcpproof: replay: %v\n", err)
		if asJSON {
			_ = writeJSON(stdout, map[string]any{"ok": false, "error": err.Error()})
		}
		return exitFailure
	}
	pol, err := policy.Load(policyPath)
	if err != nil {
		return fail(err)
	}
	commitKey, err := evidence.LoadCommitmentKey(stateDir)
	if err != nil {
		return fail(err)
	}
	var reg *registry.Registry
	if strings.TrimSpace(registryPath) != "" {
		reg, err = registry.Load(registryPath, commitKey)
	} else {
		reg, err = registry.Empty(pol.Secrets.RegistryID, commitKey)
	}
	if err != nil {
		return fail(err)
	}
	if err := pol.BindRegistry(reg.RegistryID, reg.Digest()); err != nil {
		return fail(err)
	}
	policyDigest, err := pol.Digest()
	if err != nil {
		return fail(err)
	}
	pub, err := resolvePublicKey(publicKeyPath, stateDir)
	if err != nil {
		return fail(fmt.Errorf("load public key: %w", err))
	}
	entries, err := loadLedgerEntries(ledgerPaths(stateDir, ledgerPath))
	if err != nil {
		return fail(err)
	}
	var recSummary *recompute.Summary
	if recomputeFacts {
		l, lerr := lockfile.Load(lockPath)
		if lerr != nil {
			return fail(fmt.Errorf("load lock: %w", lerr))
		}
		if lerr := l.VerifyIntegrity(); lerr != nil {
			return fail(fmt.Errorf("lock integrity: %w", lerr))
		}
		srvID := strings.TrimSpace(serverID)
		ids := l.ServerIDs()
		if srvID == "" {
			if len(ids) != 1 {
				return fail(fmt.Errorf("lock has %d servers; pass --server (available: %s)", len(ids), strings.Join(ids, ", ")))
			}
			srvID = ids[0]
		}
		if _, ok := l.Servers[srvID]; !ok {
			return fail(fmt.Errorf("server %q not found in lock", srvID))
		}
		storePath := transcriptStore
		if storePath == "" {
			storePath = filepath.Join(stateDir, "transcripts.enc")
		}
		keyPath := transcriptKey
		if keyPath == "" {
			keyPath = filepath.Join(stateDir, transcript.KeyFile)
		}
		key, kerr := transcript.LoadKey(keyPath)
		if kerr != nil {
			return fail(kerr)
		}
		records, rerr := transcript.ReadAll(storePath, key)
		if rerr != nil {
			return fail(rerr)
		}
		bySeq, rerr := transcript.BySeq(records)
		if rerr != nil {
			return fail(rerr)
		}
		rs, replayEntries, rerr := recompute.Recompute(recompute.Options{
			Entries: entries, Policy: pol, Registry: reg, Lock: l, ServerID: srvID,
			PolicyDigest: policyDigest, RegistryDigest: reg.Digest(), Records: bySeq,
			PublicKey: pub,
		})
		if rerr != nil {
			return fail(rerr)
		}
		recSummary = &rs
		entries = replayEntries
	}
	sum, err := replay.Replay(replay.Options{
		Entries:        entries,
		Policy:         pol,
		PolicyDigest:   policyDigest,
		RegistryDigest: reg.Digest(),
		PublicKey:      pub,
	})
	if err != nil {
		return fail(err)
	}
	if asJSON {
		out := struct {
			replay.Summary
			Recompute *recompute.Summary `json:"recompute,omitempty"`
		}{Summary: sum, Recompute: recSummary}
		if err := writeJSON(stdout, out); err != nil {
			fmt.Fprintf(stderr, "mcpproof: replay: %v\n", err)
			return exitFailure
		}
	} else {
		if recSummary != nil {
			for _, rr := range recSummary.Results {
				if rr.Status != recompute.StatusMatch {
					fmt.Fprintf(stdout, "recompute %-8s seq=%d: %s\n", strings.ToUpper(rr.Status), rr.Seq, rr.Error)
				}
			}
			fmt.Fprintf(stdout, "recompute: %d entries, %d matched, %d mismatched, %d missing, %d errors\n",
				recSummary.Entries, recSummary.Matched, recSummary.Mismatched, recSummary.Missing, recSummary.Errors)
		}
		for _, r := range sum.Results {
			switch r.Status {
			case replay.StatusMatch:
				fmt.Fprintf(stdout, "match  seq=%d decision=%s (%s)\n", r.Seq, r.Decision, r.ReceiptID)
			case replay.StatusEvent:
				fmt.Fprintf(stdout, "event  seq=%d decision=%s\n", r.Seq, r.Decision)
			default:
				fmt.Fprintf(stdout, "%-8s seq=%d recorded=%s expected=%s: %s\n", strings.ToUpper(r.Status), r.Seq, r.Decision, r.Expected, r.Reason)
			}
		}
		fmt.Fprintf(stdout, "replay: %d entries, %d matched, %d events, %d mismatched, %d unverifiable\n",
			sum.Entries, sum.Matched, sum.Events, sum.Mismatched, sum.Unverifiable)
	}
	if !sum.OK || (recSummary != nil && !recSummary.OK) {
		return exitFailure
	}
	return exitSuccess
}

func writeReplayUsage(w io.Writer) {
	fmt.Fprint(w, `usage: mcpproof replay [flags]

Re-evaluate recorded decision facts under a policy and registry, verify the
receipt chain, and compare outcomes with the signed receipts. Fully offline.

Flags:
  --state-dir DIR   State directory with commit.key and ledger (default ".mcpproof")
  --ledger PATH     Decision log path (default <state-dir>/decisions.jsonl)
  --policy PATH     Policy file (required; must match recorded policy_digest)
  --registry PATH   Registered values file (default: empty registry)
  --public-key PATH Ed25519 public key PEM (default <state-dir>/signing.pub)
  --recompute-facts Re-extract facts from encrypted raw transcripts before replay
  --transcript-store PATH  Encrypted transcript store (default <state-dir>/transcripts.enc)
  --transcript-key PATH    Transcript key file (default <state-dir>/transcript.key)
  --lock PATH       Lock file used for recompute-facts (default "mcp.lock")
  --server ID       Server entry in lock used for recompute-facts
  --json            Print one JSON result object
  -h, --help        Show this help
`)
	writeHelpFooter(w)
}
