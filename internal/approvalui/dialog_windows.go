//go:build windows

package approvalui

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
)

// DialogAvailable reports whether a local native prompt can be shown.
func DialogAvailable() bool {
	_, err := exec.LookPath("powershell.exe")
	return err == nil
}

// PromptDialog shows a Windows MessageBox with Yes/No buttons. User text is
// passed through a temporary UTF-8 file path in the environment, never through
// the PowerShell command line, so arguments cannot inject script text.
func PromptDialog(text string) (bool, error) {
	ps, err := exec.LookPath("powershell.exe")
	if err != nil {
		return false, errors.New("approval dialog unavailable: powershell.exe not found")
	}
	path, err := writeTextTemp(text)
	if err != nil {
		return false, err
	}
	defer os.Remove(path)

	const script = `Add-Type -AssemblyName PresentationFramework
$t = Get-Content -Raw -Encoding UTF8 $env:MCPPROOF_APPROVAL_TEXT_FILE
$r = [System.Windows.MessageBox]::Show($t, 'MCPProof approval', [System.Windows.MessageBoxButton]::YesNo, [System.Windows.MessageBoxImage]::Warning)
if ($r -eq [System.Windows.MessageBoxResult]::Yes) { exit 0 } else { exit 1 }`
	cmd := exec.Command(ps, "-NoProfile", "-NonInteractive", "-STA", "-Command", script)
	cmd.Env = append(os.Environ(), "MCPPROOF_APPROVAL_TEXT_FILE="+path)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	var out, errb bytes.Buffer
	cmd.Stdout = &out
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

func writeTextTemp(text string) (string, error) {
	f, err := os.CreateTemp("", "mcpproof-approval-*.txt")
	if err != nil {
		return "", fmt.Errorf("create approval prompt file: %w", err)
	}
	name := f.Name()
	if _, err := f.WriteString(text); err != nil {
		f.Close()
		os.Remove(name)
		return "", fmt.Errorf("write approval prompt file: %w", err)
	}
	if err := f.Close(); err != nil {
		os.Remove(name)
		return "", fmt.Errorf("close approval prompt file: %w", err)
	}
	return name, nil
}
