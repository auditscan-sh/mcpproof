package wire

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
)

type frameResult struct {
	frame []byte
	err   error
}

// readFrames drains r until a non-oversize error (normally io.EOF) occurs.
func readFrames(t *testing.T, r *bufio.Reader, max int, limit int) []frameResult {
	t.Helper()
	var out []frameResult
	for i := 0; i < limit; i++ {
		frame, err := ReadFrame(r, max)
		out = append(out, frameResult{frame: frame, err: err})
		if err != nil && !errors.Is(err, ErrMessageTooLarge) {
			return out
		}
	}
	t.Fatalf("ReadFrame did not terminate after %d calls", limit)
	return nil
}

func describeResults(results []frameResult) string {
	var b strings.Builder
	for i, r := range results {
		fmt.Fprintf(&b, "[%d] frame=%q err=%v\n", i, r.frame, r.err)
	}
	return b.String()
}

func checkFrames(t *testing.T, got []frameResult, want ...frameResult) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("got %d results, want %d:\n%s", len(got), len(want), describeResults(got))
	}
	for i := range want {
		if !bytes.Equal(got[i].frame, want[i].frame) {
			t.Errorf("result %d frame = %q, want %q", i, got[i].frame, want[i].frame)
		}
		if !errors.Is(got[i].err, want[i].err) {
			t.Errorf("result %d err = %v, want %v", i, got[i].err, want[i].err)
		}
	}
}

func TestReadFrameLineEndingsAndEOF(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  []frameResult
	}{
		{
			name:  "lf frames",
			input: "{\"a\":1}\n{\"b\":2}\n",
			want: []frameResult{
				{frame: []byte("{\"a\":1}\n")},
				{frame: []byte("{\"b\":2}\n")},
				{err: io.EOF},
			},
		},
		{
			name:  "crlf preserved byte for byte",
			input: "{\"a\":1}\r\n{\"b\":2}\r\n",
			want: []frameResult{
				{frame: []byte("{\"a\":1}\r\n")},
				{frame: []byte("{\"b\":2}\r\n")},
				{err: io.EOF},
			},
		},
		{
			name:  "empty input",
			input: "",
			want:  []frameResult{{err: io.EOF}},
		},
		{
			name:  "empty lines are frames",
			input: "\n\r\n\n",
			want: []frameResult{
				{frame: []byte("\n")},
				{frame: []byte("\r\n")},
				{frame: []byte("\n")},
				{err: io.EOF},
			},
		},
		{
			name:  "partial frame at eof is returned then eof",
			input: "{\"a\":",
			want: []frameResult{
				{frame: []byte("{\"a\":")},
				{err: io.EOF},
			},
		},
		{
			name:  "partial frame ending in cr at eof",
			input: "abc\r",
			want: []frameResult{
				{frame: []byte("abc\r")},
				{err: io.EOF},
			},
		},
		{
			name:  "frames with no trailing newline at eof",
			input: "one\ntwo",
			want: []frameResult{
				{frame: []byte("one\n")},
				{frame: []byte("two")},
				{err: io.EOF},
			},
		},
		{
			name:  "trailing empty line is its own frame",
			input: "one\n\n",
			want: []frameResult{
				{frame: []byte("one\n")},
				{frame: []byte("\n")},
				{err: io.EOF},
			},
		},
	}

	for _, tc := range tests {
		for _, bufSize := range []int{0, 8, 64} {
			t.Run(fmt.Sprintf("%s/buf=%d", tc.name, bufSize), func(t *testing.T) {
				var r *bufio.Reader
				if bufSize == 0 {
					r = bufio.NewReader(strings.NewReader(tc.input))
				} else {
					r = bufio.NewReaderSize(strings.NewReader(tc.input), bufSize)
				}
				got := readFrames(t, r, 0, len(tc.input)+8)
				checkFrames(t, got, tc.want...)
			})
		}
	}
}

func TestReadFrameLimitBoundaries(t *testing.T) {
	tests := []struct {
		name  string
		input string
		max   int
		want  []frameResult
	}{
		{"exact limit lf", "abcd\n", 4, []frameResult{{frame: []byte("abcd\n")}, {err: io.EOF}}},
		{"exact limit crlf", "abcd\r\n", 4, []frameResult{{frame: []byte("abcd\r\n")}, {err: io.EOF}}},
		{"exact limit at eof no newline", "abcd", 4, []frameResult{{frame: []byte("abcd")}, {err: io.EOF}}},
		{"exact limit trailing cr at eof", "abcd\r", 4, []frameResult{{frame: []byte("abcd\r")}, {err: io.EOF}}},
		{"one over limit lf", "abcde\n", 4, []frameResult{{err: ErrMessageTooLarge}, {err: io.EOF}}},
		{"one over limit crlf", "abcde\r\n", 4, []frameResult{{err: ErrMessageTooLarge}, {err: io.EOF}}},
		{"one over limit at eof", "abcde", 4, []frameResult{{err: ErrMessageTooLarge}, {err: io.EOF}}},
		{"one over limit trailing cr at eof", "abcde\r", 4, []frameResult{{err: ErrMessageTooLarge}, {err: io.EOF}}},
		{"cr not part of crlf counts toward content", "abcd\rX\n", 4, []frameResult{{err: ErrMessageTooLarge}, {err: io.EOF}}},
		{"second cr makes first cr content", "abcd\r\r\n", 4, []frameResult{{err: ErrMessageTooLarge}, {err: io.EOF}}},
		{"two trailing crs after three bytes fit", "abc\r\r\n", 4, []frameResult{{frame: []byte("abc\r\r\n")}, {err: io.EOF}}},
		{"crlf only line is empty content", "\r\n", 4, []frameResult{{frame: []byte("\r\n")}, {err: io.EOF}}},
		{"single byte limit accepts one byte", "a\n", 1, []frameResult{{frame: []byte("a\n")}, {err: io.EOF}}},
		{"single byte limit rejects two bytes", "ab\n", 1, []frameResult{{err: ErrMessageTooLarge}, {err: io.EOF}}},
	}

	for _, tc := range tests {
		for _, bufSize := range []int{0, 2, 16} {
			t.Run(fmt.Sprintf("%s/buf=%d", tc.name, bufSize), func(t *testing.T) {
				var r *bufio.Reader
				if bufSize == 0 {
					r = bufio.NewReader(strings.NewReader(tc.input))
				} else {
					r = bufio.NewReaderSize(strings.NewReader(tc.input), bufSize)
				}
				got := readFrames(t, r, tc.max, len(tc.input)+8)
				checkFrames(t, got, tc.want...)
			})
		}
	}
}

func TestReadFrameOversizeRealigns(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		max     int
		bufSize int
		want    []frameResult
	}{
		{
			name:  "oversize then valid then partial",
			input: "abcdefgh\nok\nrest",
			max:   4,
			want: []frameResult{
				{err: ErrMessageTooLarge},
				{frame: []byte("ok\n")},
				{frame: []byte("rest")},
				{err: io.EOF},
			},
		},
		{
			name:  "oversize crlf then empty line then object",
			input: "abcdefgh\r\n\n{}\n",
			max:   4,
			want: []frameResult{
				{err: ErrMessageTooLarge},
				{frame: []byte("\n")},
				{frame: []byte("{}\n")},
				{err: io.EOF},
			},
		},
		{
			name:  "oversize line wholly inside one buffer read",
			input: "abcdef\nok\n",
			max:   3,
			want: []frameResult{
				{err: ErrMessageTooLarge},
				{frame: []byte("ok\n")},
				{err: io.EOF},
			},
		},
		{
			name:  "oversize crlf line then crlf frame",
			input: "abcdef\r\nok\r\n",
			max:   3,
			want: []frameResult{
				{err: ErrMessageTooLarge},
				{frame: []byte("ok\r\n")},
				{err: io.EOF},
			},
		},
		{
			name:  "two oversize lines in a row",
			input: "toolong-one\ntoolong-two\nhi\n",
			max:   5,
			want: []frameResult{
				{err: ErrMessageTooLarge},
				{err: ErrMessageTooLarge},
				{frame: []byte("hi\n")},
				{err: io.EOF},
			},
		},
		{
			name:  "oversize line longer than default buffer",
			input: strings.Repeat("x", 10000) + "\nnext\n",
			max:   64,
			want: []frameResult{
				{err: ErrMessageTooLarge},
				{frame: []byte("next\n")},
				{err: io.EOF},
			},
		},
		{
			name:    "many buffer refills while draining",
			input:   strings.Repeat("y", 300) + "\n" + strings.Repeat("z", 300) + "\r\n" + "ok\n",
			max:     32,
			bufSize: 8,
			want: []frameResult{
				{err: ErrMessageTooLarge},
				{err: ErrMessageTooLarge},
				{frame: []byte("ok\n")},
				{err: io.EOF},
			},
		},
		{
			name:  "oversize only line then eof",
			input: "abcdefgh",
			max:   4,
			want: []frameResult{
				{err: ErrMessageTooLarge},
				{err: io.EOF},
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var r *bufio.Reader
			if tc.bufSize == 0 {
				r = bufio.NewReader(strings.NewReader(tc.input))
			} else {
				r = bufio.NewReaderSize(strings.NewReader(tc.input), tc.bufSize)
			}
			got := readFrames(t, r, tc.max, len(tc.input)+8)
			checkFrames(t, got, tc.want...)
		})
	}
}

func TestReadFrameDefaultLimit(t *testing.T) {
	if DefaultMaxMessageBytes != 4<<20 {
		t.Fatalf("DefaultMaxMessageBytes = %d, want %d", DefaultMaxMessageBytes, 4<<20)
	}

	tests := []struct {
		name    string
		size    int
		max     int
		wantErr error
	}{
		{"zero selects default and accepts exact limit", DefaultMaxMessageBytes, 0, nil},
		{"negative selects default and rejects one over", DefaultMaxMessageBytes + 1, -10, ErrMessageTooLarge},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			line := strings.Repeat("a", tc.size) + "\n"
			r := bufio.NewReader(strings.NewReader(line))
			frame, err := ReadFrame(r, tc.max)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) || frame != nil {
					t.Fatalf("ReadFrame = (%d bytes, %v), want (nil, %v)", len(frame), err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("ReadFrame error = %v, want nil", err)
			}
			if len(frame) != tc.size+1 {
				t.Fatalf("frame length = %d, want %d", len(frame), tc.size+1)
			}
		})
	}
}

type chunkWriter struct {
	buf   bytes.Buffer
	chunk int
	calls int
}

func (w *chunkWriter) Write(p []byte) (int, error) {
	w.calls++
	if len(p) > w.chunk {
		p = p[:w.chunk]
	}
	return w.buf.Write(p)
}

type zeroWriter struct {
	calls int
}

func (w *zeroWriter) Write([]byte) (int, error) {
	w.calls++
	return 0, nil
}

type failWriter struct {
	err  error
	n    int
	call int
}

func (w *failWriter) Write(p []byte) (int, error) {
	w.call++
	if len(p) > w.n {
		p = p[:w.n]
	}
	return len(p), w.err
}

func TestWriteFrame(t *testing.T) {
	payload := []byte("{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}\n")

	t.Run("single write", func(t *testing.T) {
		var buf bytes.Buffer
		if err := WriteFrame(&buf, payload); err != nil {
			t.Fatalf("WriteFrame error = %v", err)
		}
		if !bytes.Equal(buf.Bytes(), payload) {
			t.Fatalf("wrote %q, want %q", buf.Bytes(), payload)
		}
	})

	t.Run("empty frame performs no write", func(t *testing.T) {
		w := &zeroWriter{}
		for _, frame := range [][]byte{nil, {}} {
			if err := WriteFrame(w, frame); err != nil {
				t.Fatalf("WriteFrame(%q) error = %v", frame, err)
			}
		}
		if w.calls != 0 {
			t.Fatalf("underlying Write called %d times for empty frames, want 0", w.calls)
		}
	})

	t.Run("short writes are completed", func(t *testing.T) {
		w := &chunkWriter{chunk: 3}
		if err := WriteFrame(w, payload); err != nil {
			t.Fatalf("WriteFrame error = %v", err)
		}
		if !bytes.Equal(w.buf.Bytes(), payload) {
			t.Fatalf("wrote %q, want %q", w.buf.Bytes(), payload)
		}
		if want := (len(payload) + 2) / 3; w.calls != want {
			t.Fatalf("Write called %d times, want %d", w.calls, want)
		}
	})

	t.Run("zero progress reports short write", func(t *testing.T) {
		w := &zeroWriter{}
		err := WriteFrame(w, payload)
		if !errors.Is(err, io.ErrShortWrite) {
			t.Fatalf("WriteFrame error = %v, want io.ErrShortWrite", err)
		}
		if w.calls != 1 {
			t.Fatalf("Write called %d times, want 1", w.calls)
		}
	})

	t.Run("write error stops and is returned", func(t *testing.T) {
		boom := errors.New("boom")
		w := &failWriter{err: boom, n: 4}
		if err := WriteFrame(w, payload); !errors.Is(err, boom) {
			t.Fatalf("WriteFrame error = %v, want %v", err, boom)
		}
		if w.call != 1 {
			t.Fatalf("Write called %d times, want 1", w.call)
		}
	})
}

func FuzzReadFrame(f *testing.F) {
	seeds := []struct {
		data  string
		limit uint8
	}{
		{"", 0},
		{"\n", 1},
		{"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\n", 64},
		{"{\"a\":1}\r\n", 8},
		{strings.Repeat("x", 100) + "\nok\n", 16},
		{"abcdefgh", 4},
		{"abc\r\r\nabc\r\r", 4},
		{strings.Repeat("a", 300) + "\r\n" + strings.Repeat("b", 300) + "\n", 31},
	}
	for _, s := range seeds {
		f.Add([]byte(s.data), s.limit)
	}

	f.Fuzz(func(t *testing.T, data []byte, limit uint8) {
		// Values above 63 are folded down so small limits are exercised often.
		// Zero selects the default limit.
		max := int(limit) % 64
		effective := max
		if effective <= 0 {
			effective = DefaultMaxMessageBytes
		}

		for _, bufSize := range []int{16, 64} {
			r := bufio.NewReaderSize(bytes.NewReader(data), bufSize)
			reachedEOF := false
			for i := 0; i < len(data)+4; i++ {
				frame, err := ReadFrame(r, max)
				if err != nil {
					if frame != nil {
						t.Fatalf("bufSize=%d: ReadFrame returned %d bytes alongside error %v", bufSize, len(frame), err)
					}
					if errors.Is(err, ErrMessageTooLarge) {
						continue
					}
					if !errors.Is(err, io.EOF) {
						t.Fatalf("bufSize=%d: unexpected error: %v", bufSize, err)
					}
					reachedEOF = true
					break
				}
				if len(frame) == 0 {
					t.Fatalf("bufSize=%d: ReadFrame returned an empty frame with nil error", bufSize)
				}
				if len(frame) > effective+2 {
					t.Fatalf("bufSize=%d: frame of %d bytes exceeds limit %d plus CRLF", bufSize, len(frame), effective)
				}
			}
			if !reachedEOF {
				t.Fatalf("bufSize=%d: ReadFrame did not reach EOF within %d calls", bufSize, len(data)+4)
			}
			if frame, err := ReadFrame(r, max); frame != nil || !errors.Is(err, io.EOF) {
				t.Fatalf("bufSize=%d: ReadFrame after EOF = (%q, %v), want (nil, io.EOF)", bufSize, frame, err)
			}
		}
	})
}
