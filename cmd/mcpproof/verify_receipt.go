package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/auditscan-sh/mcpproof/internal/evidence"
)

const maxReceiptFileBytes = 16 << 20

type verifyReceiptResult struct {
	OK        bool   `json:"ok"`
	ReceiptID string `json:"receipt_id,omitempty"`
	SessionID string `json:"session_id,omitempty"`
	Seq       int64  `json:"seq,omitempty"`
	Decision  string `json:"decision,omitempty"`
	KeyID     string `json:"keyid,omitempty"`
	Error     string `json:"error,omitempty"`
}

func runVerifyReceipt(args []string, stdout, stderr io.Writer) int {
	publicKeyPath := ""
	stateDir := ".mcpproof"
	asJSON := false
	var positional []string

	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "--":
			positional = append(positional, args[i+1:]...)
			i = len(args)
		case arg == "-h" || arg == "--help":
			writeVerifyReceiptUsage(stdout)
			return exitSuccess
		case arg == "--json":
			asJSON = true
		case arg == "--public-key" || arg == "--state-dir":
			if i+1 >= len(args) {
				return usageError(stderr, "verify-receipt", fmt.Errorf("%s requires a value", arg), writeVerifyReceiptUsage)
			}
			i++
			if arg == "--public-key" {
				publicKeyPath = args[i]
			} else {
				stateDir = args[i]
			}
		case len(arg) > len("--public-key=") && arg[:len("--public-key=")] == "--public-key=":
			publicKeyPath = arg[len("--public-key="):]
		case len(arg) > len("--state-dir=") && arg[:len("--state-dir=")] == "--state-dir=":
			stateDir = arg[len("--state-dir="):]
		case len(arg) > 0 && arg[0] == '-':
			return usageError(stderr, "verify-receipt", fmt.Errorf("unknown flag %q", arg), writeVerifyReceiptUsage)
		default:
			positional = append(positional, arg)
		}
	}
	if len(positional) != 1 {
		return usageError(stderr, "verify-receipt", errors.New("expected exactly one receipt file"), writeVerifyReceiptUsage)
	}
	fail := func(err error) int {
		fmt.Fprintf(stderr, "mcpproof: verify-receipt: %v\n", err)
		if asJSON {
			_ = writeJSON(stdout, verifyReceiptResult{OK: false, Error: err.Error()})
		}
		return exitFailure
	}
	if publicKeyPath == "" {
		publicKeyPath = filepath.Join(stateDir, evidence.SigningPubFile)
	}
	pub, err := evidence.LoadPublicKeyFile(publicKeyPath)
	if err != nil {
		return fail(fmt.Errorf("load public key: %w", err))
	}
	f, err := os.Open(positional[0])
	if err != nil {
		return fail(err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxReceiptFileBytes+1))
	if err != nil {
		return fail(err)
	}
	if len(data) > maxReceiptFileBytes {
		return fail(fmt.Errorf("receipt file exceeds %d bytes", maxReceiptFileBytes))
	}
	r, err := evidence.VerifyReceiptData(data, pub)
	if err != nil {
		return fail(err)
	}
	res := verifyReceiptResult{
		OK:        true,
		ReceiptID: r.ReceiptID,
		SessionID: r.SessionID,
		Seq:       r.Seq,
		Decision:  r.Decision,
		KeyID:     r.Signatures[0].KeyID,
	}
	if asJSON {
		if err := writeJSON(stdout, res); err != nil {
			fmt.Fprintf(stderr, "mcpproof: verify-receipt: %v\n", err)
			return exitFailure
		}
		return exitSuccess
	}
	fmt.Fprintf(stdout, "ok: receipt %s decision=%s seq=%d keyid=%s\n", r.ReceiptID, r.Decision, r.Seq, res.KeyID)
	return exitSuccess
}

func writeVerifyReceiptUsage(w io.Writer) {
	fmt.Fprint(w, `usage: mcpproof verify-receipt [flags] <receipt-file>

Verify a signed receipt or a decision-log line offline. The file may be a
standalone receipt JSON object or one entry from decisions.jsonl.

Flags:
  --public-key PATH  Ed25519 public key PEM (default: <state-dir>/signing.pub)
  --state-dir DIR    State directory (default ".mcpproof")
  --json             Print one JSON result object to stdout
  -h, --help         Show this help
`)
	writeHelpFooter(w)
}
