package approvalui

import (
	"errors"
	"io"
	"strings"
	"testing"
	"testing/iotest"
)

type testTerminal struct {
	io.Reader
	io.Writer
}

func TestPrompt(t *testing.T) {
	const prompt = "Review request\nApprove this tool call? [y/N] "
	for _, tc := range []struct {
		name, input string
		approve     bool
	}{
		{"short yes", "y\n", true},
		{"mixed case and whitespace", "  YeS\t\r\n", true},
		{"no", "n\n", false},
		{"blank", "\n", false},
		{"not an explicit yes", "yes please\n", false},
		{"first line only", "no\nyes\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out strings.Builder
			tty := testTerminal{strings.NewReader(tc.input), &out}
			got, err := Prompt(tty, "Review request")
			if err != nil || got != tc.approve {
				t.Errorf("Prompt() = (%t, %v), want (%t, nil)", got, err, tc.approve)
			}
			if out.String() != prompt {
				t.Errorf("output = %q, want %q", out.String(), prompt)
			}
		})
	}
}

type failingWriter struct{ writesLeft int }

func (w *failingWriter) Write(p []byte) (int, error) {
	if w.writesLeft == 0 {
		return 0, io.ErrClosedPipe
	}
	w.writesLeft--
	return len(p), nil
}

func TestPromptDeniesOnError(t *testing.T) {
	for _, tc := range []struct {
		name string
		tty  testTerminal
		want error
	}{
		{"empty input", testTerminal{strings.NewReader(""), io.Discard}, io.EOF},
		{"read failure", testTerminal{iotest.ErrReader(io.ErrUnexpectedEOF), io.Discard}, io.ErrUnexpectedEOF},
		{"request write failure", testTerminal{strings.NewReader("yes\n"), &failingWriter{}}, io.ErrClosedPipe},
		{"question write failure", testTerminal{strings.NewReader("yes\n"), &failingWriter{writesLeft: 1}}, io.ErrClosedPipe},
	} {
		t.Run(tc.name, func(t *testing.T) {
			approved, err := Prompt(tc.tty, "Review request")
			if approved || !errors.Is(err, tc.want) {
				t.Errorf("Prompt() = (%t, %v), want (false, %v)", approved, err, tc.want)
			}
		})
	}
}
