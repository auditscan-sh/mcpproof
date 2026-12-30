package approvalui

import (
	"bufio"
	"io"
	"os"
	"runtime"
	"strings"
)

// OpenTerminal opens the controlling terminal device, never protocol
// stdin/stdout, so prompts cannot corrupt an MCP stdio stream.
func OpenTerminal() (*os.File, error) {
	dev := "/dev/tty"
	if runtime.GOOS == "windows" {
		dev = "CONIN$"
	}
	return os.OpenFile(dev, os.O_RDWR, 0)
}

// Prompt asks a yes/no question over the provided terminal streams. Anything
// other than an explicit yes (including EOF and errors) is treated as denial.
func Prompt(tty io.ReadWriter, text string) (bool, error) {
	if _, err := io.WriteString(tty, text); err != nil {
		return false, err
	}
	if _, err := io.WriteString(tty, "\nApprove this tool call? [y/N] "); err != nil {
		return false, err
	}
	line, err := bufio.NewReader(tty).ReadString('\n')
	if err != nil && len(line) == 0 {
		return false, err
	}
	switch strings.ToLower(strings.TrimSpace(line)) {
	case "y", "yes":
		return true, nil
	default:
		return false, nil
	}
}
