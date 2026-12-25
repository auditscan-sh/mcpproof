package gate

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

const relayBufferBytes = 64 << 10

var errRelayStopped = errors.New("gate: relay stopped")

// RunOptions configures the enforcing stdio relay.
type RunOptions struct {
	Gate            *Gate
	Command         []string
	Stdin           io.Reader
	Stdout          io.Writer
	Stderr          io.Writer
	MaxMessageBytes int
}

// Run starts the wrapped MCP server and relays frames through the gate.
// Oversized frames are never forwarded and receive JSON-RPC error -32010.
// The returned code is the child's exit code (1 on signal/cancel).
func Run(ctx context.Context, opts RunOptions) (int, error) {
	if opts.Gate == nil {
		return 0, errors.New("gate: nil gate")
	}
	if len(opts.Command) == 0 || opts.Command[0] == "" {
		return 0, errors.New("gate: a server command is required")
	}
	stdin, stdout, stderr := opts.Stdin, opts.Stdout, opts.Stderr
	if stdin == nil {
		stdin = os.Stdin
	}
	if stdout == nil {
		stdout = os.Stdout
	}
	if stderr == nil {
		stderr = os.Stderr
	}

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	cmd := exec.CommandContext(runCtx, opts.Command[0], opts.Command[1:]...)
	childIn, err := cmd.StdinPipe()
	if err != nil {
		return 0, fmt.Errorf("gate: stdin pipe: %w", err)
	}
	childOut, err := cmd.StdoutPipe()
	if err != nil {
		_ = childIn.Close()
		return 0, fmt.Errorf("gate: stdout pipe: %w", err)
	}
	cmd.Stderr = stderr
	cmd.Env = os.Environ()
	if err := cmd.Start(); err != nil {
		_ = childIn.Close()
		_ = childOut.Close()
		if ctxErr := ctx.Err(); ctxErr != nil {
			return 1, ctxErr
		}
		return 0, fmt.Errorf("gate: start %s: %w", opts.Command[0], err)
	}

	logger := log.New(stderr, "", 0)
	var outMu sync.Mutex
	var outErr error
	var stopped bool
	var serverWriteMu sync.Mutex
	writeServerFrames := func(frames [][]byte) error {
		if len(frames) == 0 {
			return nil
		}
		serverWriteMu.Lock()
		defer serverWriteMu.Unlock()
		for _, f := range frames {
			if err := wire.WriteFrame(childIn, f); err != nil {
				return err
			}
		}
		return nil
	}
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
	writeReplies := func(replies [][]byte) error {
		for _, r := range replies {
			if err := writeClient(r); err != nil {
				return err
			}
		}
		return nil
	}

	fatalCh := make(chan error, 1)
	reportFatal := func(err error) {
		select {
		case fatalCh <- err:
		default:
		}
		cancel()
	}

	outDone := make(chan struct{})
	go func() {
		defer close(outDone)
		r := bufio.NewReaderSize(childOut, relayBufferBytes)
		for {
			frame, err := wire.ReadFrame(r, opts.MaxMessageBytes)
			if errors.Is(err, wire.ErrMessageTooLarge) {
				if werr := writeClient(wire.ErrorResponse(nil, wire.CodeMessageTooLarge, "message exceeds maximum size")); werr != nil {
					cancel()
					return
				}
				logger.Print("mcpproof: dropped oversized message from server")
				continue
			}
			if err != nil {
				if !errors.Is(err, io.EOF) {
					reportFatal(fmt.Errorf("gate: read server stdout: %w", err))
				}
				return
			}
			act, herr := opts.Gate.HandleServer(frame)
			if herr != nil {
				logger.Printf("mcpproof: %v", herr)
				if len(act.ClientReplies) == 0 && len(act.ServerReplies) == 0 && act.Forward == nil {
					reportFatal(herr)
					return
				}
			}
			if werr := writeServerFrames(act.ServerReplies); werr != nil {
				return
			}
			if werr := writeReplies(act.ClientReplies); werr != nil {
				reportFatal(fmt.Errorf("gate: write client stdout: %w", werr))
				return
			}
			if act.Forward != nil {
				if werr := writeClient(act.Forward); werr != nil {
					reportFatal(fmt.Errorf("gate: write client stdout: %w", werr))
					return
				}
			}
		}
	}()

	go func() {
		defer childIn.Close()
		r := bufio.NewReaderSize(stdin, relayBufferBytes)
		for {
			frame, err := wire.ReadFrame(r, opts.MaxMessageBytes)
			if errors.Is(err, wire.ErrMessageTooLarge) {
				if werr := writeClient(wire.ErrorResponse(nil, wire.CodeMessageTooLarge, "message exceeds maximum size")); werr != nil {
					reportFatal(fmt.Errorf("gate: write client stdout: %w", werr))
					return
				}
				logger.Print("mcpproof: dropped oversized message from client")
				continue
			}
			if err != nil {
				return
			}
			act, herr := opts.Gate.HandleClient(frame)
			if herr != nil {
				logger.Printf("mcpproof: %v", herr)
				if len(act.ClientReplies) == 0 && len(act.ServerReplies) == 0 && act.Forward == nil {
					reportFatal(herr)
					return
				}
			}
			if werr := writeReplies(act.ClientReplies); werr != nil {
				reportFatal(fmt.Errorf("gate: write client stdout: %w", werr))
				return
			}
			if werr := writeServerFrames(act.ServerReplies); werr != nil {
				// Child already exited; nothing more to forward.
				return
			}
			if act.Forward != nil {
				if werr := writeServerFrames([][]byte{act.Forward}); werr != nil {
					// Child already exited; nothing more to forward.
					return
				}
			}
		}
	}()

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
	select {
	case ferr := <-fatalCh:
		if ferr != nil {
			return 1, ferr
		}
	default:
	}
	if writeErr != nil {
		return 1, fmt.Errorf("gate: write client stdout: %w", writeErr)
	}
	if waitErr == nil {
		return 0, nil
	}
	var exitErr *exec.ExitError
	if errors.As(waitErr, &exitErr) {
		if code := exitErr.ExitCode(); code > 0 {
			return code, nil
		}
		return 1, nil
	}
	return 1, fmt.Errorf("gate: wait for server: %w", waitErr)
}
