package main

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/auditscan-sh/mcpproof/internal/approvalui"
	"github.com/auditscan-sh/mcpproof/internal/gate"
)

// runApproveHelper implements "mcpproof approve-helper", a trusted local
// approval helper intended for MCPPROOF_APPROVER_CMD when a GUI MCP client has
// no controlling terminal. It reads one redacted ApprovalRequest JSON object on
// stdin and writes {"approved":bool,"method":"..."} on stdout. Anything other
// than an explicit approval (including no available UI) fails closed.
func runApproveHelper(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	var method string
	var noDialog, noTTY bool
	defs := map[string]flagDef{
		"--method":    stringFlagTo(&method, checkNonEmpty("--method")),
		"--no-dialog": boolFlagTo(&noDialog),
		"--no-tty":    boolFlagTo(&noTTY),
	}
	parsed, err := parseFlags(args, defs, false)
	if err != nil {
		return usageError(stderr, "approve-helper", err, writeApproveHelperUsage)
	}
	if parsed.help {
		writeApproveHelperUsage(stdout)
		return exitSuccess
	}
	data, err := io.ReadAll(io.LimitReader(stdin, (1<<20)+1))
	if err != nil {
		fmt.Fprintf(stderr, "mcpproof: approve-helper: read request: %v\n", err)
		return exitFailure
	}
	if len(data) > 1<<20 {
		fmt.Fprintln(stderr, "mcpproof: approve-helper: request exceeds 1 MiB")
		return exitFailure
	}
	var req gate.ApprovalRequest
	if err := json.Unmarshal(data, &req); err != nil {
		fmt.Fprintf(stderr, "mcpproof: approve-helper: invalid request JSON: %v\n", err)
		return exitFailure
	}
	if strings.TrimSpace(req.Tool) == "" && strings.TrimSpace(req.Summary) == "" {
		fmt.Fprintln(stderr, "mcpproof: approve-helper: request is missing tool/summary")
		return exitFailure
	}
	text := approvalui.Format(req)
	approved := false
	ui := ""
	if !noTTY {
		if tty, terr := approvalui.OpenTerminal(); terr == nil {
			ok, perr := approvalui.Prompt(tty, text)
			_ = tty.Close()
			if perr == nil {
				approved = ok
				ui = "tty"
			}
		}
	}
	if ui == "" && !noDialog && approvalui.DialogAvailable() {
		ok, derr := approvalui.PromptDialog(text)
		if derr != nil {
			fmt.Fprintf(stderr, "mcpproof: approve-helper: %v\n", derr)
			return exitFailure
		}
		approved = ok
		ui = "dialog"
	}
	if ui == "" {
		fmt.Fprintln(stderr, "mcpproof: approve-helper: no approval UI available (no controlling terminal and no native dialog); request remains unapproved")
		return exitFailure
	}
	resp := gate.ApprovalResponse{Approved: approved}
	if approved {
		switch {
		case method != "":
			resp.Method = method
		case req.RequiredMethod != "":
			resp.Method = req.RequiredMethod
		default:
			resp.Method = "tty:local-user"
		}
	}
	enc := json.NewEncoder(stdout)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(resp); err != nil {
		fmt.Fprintf(stderr, "mcpproof: approve-helper: write response: %v\n", err)
		return exitFailure
	}
	return exitSuccess
}

func writeApproveHelperUsage(w io.Writer) {
	fmt.Fprint(w, `usage: mcpproof approve-helper [--method METHOD] [--no-dialog] [--no-tty]

Read one gate.ApprovalRequest JSON object on stdin (as sent by
MCPPROOF_APPROVER_CMD), show the redacted arguments, destinations and call
digest to a local human, and print {"approved":bool,"method":"..."} on stdout.
It prompts on the controlling terminal first, then falls back to a native
message box (Windows MessageBox, macOS dialog, or zenity on Linux). If neither
is available it fails closed and exits 1, leaving the call unapproved.

The helper is trusted local configuration. On approval it returns --method,
else the request's required_method, else "tty:local-user"; the gate still
validates the method against policy approvals.require_local_method.

Example (PowerShell):
  $env:MCPPROOF_APPROVER_CMD = "C:\path\to\mcpproof.exe approve-helper"

Flags:
  --method METHOD   Approval method to attest on approval
  --no-dialog       Do not fall back to a native message box
  --no-tty          Do not prompt on the controlling terminal
  -h, --help        Show this help
`)
	writeHelpFooter(w)
}
