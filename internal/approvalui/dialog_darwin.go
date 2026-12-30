//go:build darwin

package approvalui

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
)

// DialogAvailable reports whether osascript is available for a native dialog.
func DialogAvailable() bool {
	_, err := exec.LookPath("osascript")
	return err == nil
}

// PromptDialog shows a native macOS dialog. The prompt text travels through a
// temporary file path in an environment variable so arbitrary JSON cannot be
// interpreted as AppleScript source.
func PromptDialog(text string) (bool, error) {
	osa, err := exec.LookPath("osascript")
	if err != nil {
		return false, errors.New("approval dialog unavailable: osascript not found")
	}
	f, err := os.CreateTemp("", "mcpproof-approval-*.txt")
	if err != nil {
		return false, fmt.Errorf("create approval prompt file: %w", err)
	}
	path := f.Name()
	defer os.Remove(path)
	if _, err := f.WriteString(text); err != nil {
		f.Close()
		return false, err
	}
	if err := f.Close(); err != nil {
		return false, err
	}
	const script = `set p to (system attribute "MCPPROOF_APPROVAL_TEXT_FILE")
set t to read POSIX file p as «class utf8»
display dialog t buttons {"Deny", "Approve"} default button "Deny" with title "MCPProof approval" with icon caution`
	cmd := exec.Command(osa, "-e", script)
	cmd.Env = append(os.Environ(), "MCPPROOF_APPROVAL_TEXT_FILE="+path)
	var out, errb bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errb
	if err := cmd.Run(); err != nil {
		// User cancellation (button Deny / window closed) exits non-zero.
		if strings.Contains(strings.ToLower(errb.String()), "user canceled") {
			return false, nil
		}
		msg := strings.TrimSpace(errb.String())
		if msg == "" {
			msg = err.Error()
		}
		return false, fmt.Errorf("approval dialog failed: %s", msg)
	}
	return strings.Contains(out.String(), "button returned:Approve"), nil
}
