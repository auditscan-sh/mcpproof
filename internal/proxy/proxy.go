// Package proxy relays MCP stdio traffic between a client and a child server
// without altering frame bytes.
package proxy

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"sync"

	"github.com/auditscan-sh/mcpproof/internal/wire"
)

// ioBufferBytes is the read buffer for each direction. It is large enough to
// hold ordinary MCP messages in one read while staying small and fixed.
const ioBufferBytes = 64 << 10

// oversizedMessage is the error text returned to a peer whose frame exceeded
// the relay's limit.
const oversizedMessage = "message exceeds maximum size"

// Options configures Run. Nil streams fall back to the process's standard
// streams, and a non-positive MaxMessageBytes uses wire.DefaultMaxMessageBytes.
type Options struct {
	Command []string
	Stdin   io.Reader
	Stdout  io.Writer
	// Stderr receives the child's standard error and the relay's own
	// diagnostics, so it should be safe for concurrent use, as os.Stderr is.
	Stderr          io.Writer
	MaxMessageBytes int
}

// Run starts the wrapped command and relays newline-delimited frames in both
// directions until the child exits or ctx is cancelled.
//
// Oversized frames are not forwarded: the relay consumes the rest of the line
// and answers that direction with a JSON-RPC error, so a single bad message
// cannot desynchronise framing or exhaust memory. Other than that, frames are
// copied byte for byte.
//
// The returned code is the child's exit code (1 when it was terminated by a
// signal or when ctx was cancelled). A non-nil error means the relay itself
// could not start or continue, not that the child exited non-zero. A non-zero
// child exit is reported only through the code.
func Run(ctx context.Context, opts Options) (int, error) {
	if len(opts.Command) == 0 || opts.Command[0] == "" {
		return 0, errors.New("proxy: a server command is required")
	}

	stdin := opts.Stdin
	if stdin == nil {
		stdin = os.Stdin
	}
	stdout := opts.Stdout
	if stdout == nil {
		stdout = os.Stdout
	}
	stderr := opts.Stderr
	if stderr == nil {
		stderr = os.Stderr
	}

	// Cancelling runCtx kills the child. Relay failures use it to tear the
	// child down instead of leaving it running without a usable peer.
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	cmd := exec.CommandContext(runCtx, opts.Command[0], opts.Command[1:]...)
	childIn, err := cmd.StdinPipe()
	if err != nil {
		return 0, fmt.Errorf("proxy: stdin pipe: %w", err)
	}
	childOut, err := cmd.StdoutPipe()
	if err != nil {
		_ = childIn.Close()
		return 0, fmt.Errorf("proxy: stdout pipe: %w", err)
	}
	cmd.Stderr = stderr
	cmd.Env = os.Environ()

	if err := cmd.Start(); err != nil {
		_ = childIn.Close()
		_ = childOut.Close()
		// A context that was already cancelled is reported like cancellation
		// during the run rather than as a start failure.
		if ctxErr := ctx.Err(); ctxErr != nil {
			return 1, ctxErr
		}
		return 0, fmt.Errorf("proxy: start %s: %w", opts.Command[0], err)
	}

	logger := log.New(stderr, "", 0)

	// Client stdout is shared by both pumps and by synthesized error frames.
	// stopped is set once the child has been reaped so the stdin pump, which
	// may still be blocked on the client, cannot emit frames after Run returns.
	var outMu sync.Mutex
	var outErr error
	var stopped bool
	errRelayStopped := errors.New("proxy: relay stopped")
	writeClient := func(frame []byte) error {
		outMu.Lock()
		defer outMu.Unlock()
		if stopped {
			return errRelayStopped
		}
		if outErr != nil {
			return outErr
		}
		if err := wire.WriteFrame(stdout, frame); err != nil {
			outErr = err
			return err
		}
		return nil
	}

	// stdoutPumpErr is written by the stdout pump before outDone is closed and
	// read by Run only after receiving from outDone.
	var stdoutPumpErr error
	outDone := make(chan struct{})
	go func() {
		defer close(outDone)
		r := bufio.NewReaderSize(childOut, ioBufferBytes)
		for {
			frame, err := wire.ReadFrame(r, opts.MaxMessageBytes)
			if errors.Is(err, wire.ErrMessageTooLarge) {
				// ReadFrame has already skipped the rest of the line, so the
				// next read starts at the next server frame.
				if werr := writeClient(wire.ErrorResponse(nil, wire.CodeMessageTooLarge, oversizedMessage)); werr != nil {
					cancel()
					return
				}
				logger.Print("mcpproof: dropped oversized message from server")
				continue
			}
			if err != nil {
				if !errors.Is(err, io.EOF) {
					stdoutPumpErr = fmt.Errorf("proxy: read server stdout: %w", err)
					cancel()
				}
				return
			}
			if err := writeClient(frame); err != nil {
				cancel()
				return
			}
		}
	}()

	// The stdin pump is deliberately not awaited: a real client stdin can stay
	// blocked in Read long after the child has exited. Closing childIn on every
	// exit path lets the child observe EOF.
	go func() {
		defer childIn.Close()
		r := bufio.NewReaderSize(stdin, ioBufferBytes)
		for {
			frame, err := wire.ReadFrame(r, opts.MaxMessageBytes)
			if errors.Is(err, wire.ErrMessageTooLarge) {
				if werr := writeClient(wire.ErrorResponse(nil, wire.CodeMessageTooLarge, oversizedMessage)); werr != nil {
					cancel()
					return
				}
				logger.Print("mcpproof: dropped oversized message from client")
				continue
			}
			if err != nil {
				// EOF or a broken client stream: closing childIn signals the
				// child to finish. Writes to a child that already exited fail
				// the same way and are equally unremarkable.
				return
			}
			if err := wire.WriteFrame(childIn, frame); err != nil {
				return
			}
		}
	}()

	// Wait closes the pipes it handed out, so the stdout pump must reach EOF
	// before cmd.Wait runs or buffered server output could be discarded.
	<-outDone
	waitErr := cmd.Wait()
	_ = childIn.Close()

	outMu.Lock()
	stopped = true
	writeErr := outErr
	outMu.Unlock()

	if err := ctx.Err(); err != nil {
		return 1, err
	}
	if writeErr != nil {
		return 1, fmt.Errorf("proxy: write client stdout: %w", writeErr)
	}
	if stdoutPumpErr != nil {
		return 1, stdoutPumpErr
	}

	if waitErr == nil {
		return 0, nil
	}
	var exitErr *exec.ExitError
	if errors.As(waitErr, &exitErr) {
		if code := exitErr.ExitCode(); code > 0 {
			return code, nil
		}
		// A negative code means the child was terminated by a signal without
		// this relay's context being cancelled.
		return 1, nil
	}
	return 1, fmt.Errorf("proxy: wait for server: %w", waitErr)
}
