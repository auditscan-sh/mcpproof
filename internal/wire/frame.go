// Package wire implements the newline-delimited JSON-RPC 2.0 framing used by
// MCP stdio transports.
package wire

import (
	"bufio"
	"errors"
	"io"
)

// DefaultMaxMessageBytes is the default limit on the content of a single
// frame, excluding its line terminator.
const DefaultMaxMessageBytes = 4 << 20

// ErrMessageTooLarge reports that a frame exceeded the configured limit. The
// oversized line has already been consumed, so the next read starts on a fresh
// frame.
var ErrMessageTooLarge = errors.New("wire: message exceeds maximum size")

// ReadFrame reads one newline-delimited frame and returns its bytes exactly as
// read, including a trailing "\n" when present and any "\r" before it. The
// limit applies to the content without the trailing "\r\n" or "\n".
//
// At EOF with buffered bytes but no terminator, ReadFrame returns those bytes
// with a nil error; the following call returns io.EOF. A frame whose content
// exceeds max is discarded through the next "\n" or EOF and reported as
// ErrMessageTooLarge with no data, so callers never see a partial frame and
// memory stays bounded by max regardless of how long the line is.
func ReadFrame(r *bufio.Reader, max int) ([]byte, error) {
	if max <= 0 {
		max = DefaultMaxMessageBytes
	}

	var frame []byte
	content := 0
	// A trailing "\r" may be the first half of a CRLF terminator, so it counts
	// toward the limit only once another byte follows it. Holding back at most
	// one byte keeps the returned frame bounded by max+2.
	pendingCR := false

	for {
		chunk, err := r.ReadSlice('\n')
		if len(chunk) > 0 {
			oversize := false
			for _, b := range chunk {
				switch b {
				case '\n':
					// The delimiter ends the frame; a pending CR was part of CRLF.
					pendingCR = false
				case '\r':
					if pendingCR {
						content++
					}
					pendingCR = true
					if content > max {
						oversize = true
					}
				default:
					content++
					if pendingCR {
						content++
						pendingCR = false
					}
					if content > max {
						oversize = true
					}
				}
				if oversize {
					break
				}
			}
			if oversize {
				// ReadSlice has consumed the whole chunk. If it stopped at a
				// buffer boundary rather than at the newline, the rest of the
				// line is still unread and must be drained before the next
				// frame can be located.
				if errors.Is(err, bufio.ErrBufferFull) {
					drainLine(r)
				}
				return nil, ErrMessageTooLarge
			}
			frame = append(frame, chunk...)
		}

		switch {
		case err == nil:
			return frame, nil
		case errors.Is(err, bufio.ErrBufferFull):
			continue
		case errors.Is(err, io.EOF):
			if len(frame) == 0 {
				return nil, io.EOF
			}
			return frame, nil
		default:
			if len(frame) == 0 {
				return nil, err
			}
			return frame, err
		}
	}
}

// drainLine discards buffered input through the next newline or EOF.
func drainLine(r *bufio.Reader) {
	for {
		_, err := r.ReadSlice('\n')
		if err == nil || errors.Is(err, io.EOF) {
			return
		}
		if !errors.Is(err, bufio.ErrBufferFull) {
			// The stream is broken; the next ReadFrame surfaces the error.
			return
		}
	}
}

// WriteFrame writes frame to w without altering its bytes. Synthesized
// messages must already include their trailing newline.
func WriteFrame(w io.Writer, frame []byte) error {
	for len(frame) > 0 {
		n, err := w.Write(frame)
		if n > 0 {
			frame = frame[n:]
		}
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
	}
	return nil
}
