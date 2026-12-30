//go:build !windows && !darwin

package approvalui

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
)

// DialogAvailable reports whether zenity is installed for a native dialog.
func DialogAvailable() bool {
	_, err := exec.LookPath("zenity")
	return err == nil
}

// PromptDialog shows a zenity text-info dialog with Approve/Deny buttons.
func PromptDialog(text string) (bool, error) {
	zen, err := exec.LookPath("zenity")
	if err != nil {
		return false, errors.New("approval dialog unavailable: zenity not found")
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
	cmd := exec.Command(zen, "--text-info", "--filename="+path, "--title=MCPProof approval",
		"--ok-label=Approve", "--cancel-label=Deny", "--width=720", "--height=520")
	var errb bytes.Buffer
	cmd.Stderr = &errb
	if err := cmd.Run(); err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) && exitErr.ExitCode() == 1 {
			return false, nil
		}
		msg := strings.TrimSpace(errb.String())
		if msg == "" {
			msg = err.Error()
		}
		return false, fmt.Errorf("approval dialog failed: %s", msg)
	}
	return true, nil
}
