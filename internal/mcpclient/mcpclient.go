// Package mcpclient drives a live MCP stdio server through the initialize
// handshake and tools/list pagination so MCPProof can capture the identity
// and tools a server actually advertises.
package mcpclient

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/auditscan-sh/mcpproof/internal/protocol"
	"github.com/auditscan-sh/mcpproof/internal/version"
	"github.com/auditscan-sh/mcpproof/internal/wire"
)

const (
	DefaultTimeout  = 15 * time.Second
	DefaultMaxPages = 50
	DefaultMaxTools = 1000
	// ClientName identifies mcpproof in clientInfo.
	ClientName = "mcpproof"
)

const (
	// readBufferBytes matches the relay's buffer: large enough for ordinary
	// MCP messages in one read without growing with message size.
	readBufferBytes = 64 << 10
	// exitGrace bounds how long a server may take to exit after its stdin
	// closes before it is killed.
	exitGrace = 2 * time.Second
)

// Options configures Fetch.
type Options struct {
	// Command is the server executable followed by its arguments.
	Command []string
	// URL selects a Streamable HTTP MCP endpoint instead of a stdio command.
	URL string
	// Headers are optional HTTP request headers for URL mode.
	Headers map[string]string
	// Env holds extra "KEY=VALUE" entries merged over the inherited process
	// environment for stdio servers. Duplicate keys override inherited values.
	Env             []string
	ProtocolVersion string        // offered in initialize; empty means protocol.DefaultVersion
	Timeout         time.Duration // overall handshake and listing deadline; <=0 means DefaultTimeout
	MaxMessageBytes int           // <=0 means wire.DefaultMaxMessageBytes
	MaxPages        int           // <=0 means DefaultMaxPages
	MaxTools        int           // <=0 means DefaultMaxTools
	Stderr          io.Writer     // receives the child's stderr; nil discards it
}

// Manifest is what one successful Fetch observed from the server.
type Manifest struct {
	ServerName    string
	ServerVersion string
	// ProtocolVersion is the revision the server answered with in initialize.
	// It may differ from the offered revision, and a newer server may name a
	// revision this build does not know; the value is recorded verbatim and
	// only required to be non-empty.
	ProtocolVersion string
	// ProtocolVersions lists the revisions the server advertised (initialize
	// echo for legacy servers; supportedVersions for server/discover).
	ProtocolVersions []string
	// Tools holds each tool object exactly as the server sent it, in listing
	// order across every page.
	Tools []json.RawMessage
	Pages int
}

// RPCError is a JSON-RPC error object returned by the server.
type RPCError struct {
	Code    int
	Message string
}

func (e RPCError) Error() string {
	return fmt.Sprintf("mcpclient: server returned error %d: %s", e.Code, e.Message)
}

type client struct {
	ctx      context.Context
	timeout  time.Duration
	r        *bufio.Reader
	w        io.Writer
	maxBytes int
	nextID   int
	modern   bool
}

type initializeParams struct {
	ProtocolVersion string         `json:"protocolVersion"`
	Capabilities    map[string]any `json:"capabilities"`
	ClientInfo      struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	} `json:"clientInfo"`
}

// Fetch starts the server, performs initialize and the initialized
// notification, then reads every tools/list page. The returned Manifest is
// non-nil only when the whole exchange succeeded.
func Fetch(ctx context.Context, opts Options) (*Manifest, error) {
	if strings.TrimSpace(opts.URL) != "" {
		return FetchURL(ctx, opts)
	}
	if len(opts.Command) == 0 || opts.Command[0] == "" {
		return nil, errors.New("mcpclient: a server command is required")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	offered := opts.ProtocolVersion
	if offered == "" {
		offered = protocol.DefaultVersion
	}
	maxBytes := opts.MaxMessageBytes
	if maxBytes <= 0 {
		maxBytes = wire.DefaultMaxMessageBytes
	}
	maxPages := opts.MaxPages
	if maxPages <= 0 {
		maxPages = DefaultMaxPages
	}
	maxTools := opts.MaxTools
	if maxTools <= 0 {
		maxTools = DefaultMaxTools
	}
	stderr := opts.Stderr
	if stderr == nil {
		stderr = io.Discard
	}

	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(runCtx, opts.Command[0], opts.Command[1:]...)
	cmd.Env = os.Environ()
	if len(opts.Env) > 0 {
		cmd.Env = append(cmd.Env, opts.Env...)
	}
	cmd.Stderr = stderr
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, fmt.Errorf("mcpclient: stdin pipe: %w", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		_ = stdin.Close()
		return nil, fmt.Errorf("mcpclient: stdout pipe: %w", err)
	}
	if err := cmd.Start(); err != nil {
		_ = stdin.Close()
		_ = stdout.Close()
		if ctxErr := runCtx.Err(); ctxErr != nil {
			return nil, fmt.Errorf("mcpclient: start server: %w", ctxErr)
		}
		return nil, fmt.Errorf("mcpclient: start %s: %w", opts.Command[0], err)
	}

	completed := false
	// Wait is deliberately deferred until here: cmd.Wait closes the read end
	// of StdoutPipe, so starting it while the child still has buffered output
	// could discard a response from a server that exits right after writing.
	// On timeout CommandContext kills the child, which closes the pipe and
	// unblocks the read on its own.
	defer func() {
		_ = stdin.Close()
		done := make(chan error, 1)
		go func() { done <- cmd.Wait() }()

		if completed {
			// Stdin EOF asks a well-behaved server to exit on its own; the
			// grace never outlives the overall deadline.
			grace := exitGrace
			if deadline, ok := runCtx.Deadline(); ok {
				if remaining := time.Until(deadline); remaining < grace {
					grace = remaining
				}
			}
			if grace > 0 {
				timer := time.NewTimer(grace)
				select {
				case <-done:
					timer.Stop()
					return
				case <-timer.C:
				case <-runCtx.Done():
					timer.Stop()
				}
			}
		} else {
			select {
			case <-done:
				return
			default:
			}
		}
		_ = cmd.Process.Kill()
		<-done
	}()

	c := &client{
		ctx:      runCtx,
		timeout:  timeout,
		r:        bufio.NewReaderSize(stdout, readBufferBytes),
		w:        stdin,
		maxBytes: maxBytes,
	}

	initParams := initializeParams{
		ProtocolVersion: offered,
		Capabilities:    map[string]any{},
	}
	initParams.ClientInfo.Name = ClientName
	initParams.ClientInfo.Version = version.Version

	initID, err := c.writeRequest("initialize", initParams)
	if err != nil {
		return nil, err
	}
	rawInit, initErr := c.readResponse(initID, "initialize")
	var manifest *Manifest
	if initErr != nil {
		// A modern stateless server rejects the legacy initialize handshake.
		// Fall back to server/discover and per-request _meta; legacy servers
		// keep their original initialize error if discover also fails.
		if opts.ProtocolVersion != "" && !protocol.IsModern(opts.ProtocolVersion) {
			return nil, initErr
		}
		rawDiscover, discoverErr := c.readModernDiscover()
		if discoverErr != nil {
			return nil, initErr
		}
		modernManifest, manifestErr := manifestFromDiscover(rawDiscover, protocol.Version2026_07_28)
		if manifestErr != nil {
			return nil, fmt.Errorf("mcpclient: initialize failed (%v); server/discover failed: %w", initErr, manifestErr)
		}
		manifest = modernManifest
		c.modern = true
	} else {
		var initResult struct {
			ProtocolVersion string `json:"protocolVersion"`
			ServerInfo      struct {
				Name    string `json:"name"`
				Version string `json:"version"`
			} `json:"serverInfo"`
		}
		if err := json.Unmarshal(rawInit, &initResult); err != nil {
			return nil, fmt.Errorf("mcpclient: invalid initialize result: %w", err)
		}
		switch {
		case initResult.ProtocolVersion == "":
			return nil, errors.New("mcpclient: initialize result is missing protocolVersion")
		case initResult.ServerInfo.Name == "":
			return nil, errors.New("mcpclient: initialize result is missing serverInfo.name")
		case initResult.ServerInfo.Version == "":
			return nil, errors.New("mcpclient: initialize result is missing serverInfo.version")
		}
		if err := c.writeNotification("notifications/initialized"); err != nil {
			return nil, err
		}
		manifest = &Manifest{
			ServerName:       initResult.ServerInfo.Name,
			ServerVersion:    initResult.ServerInfo.Version,
			ProtocolVersion:  initResult.ProtocolVersion,
			ProtocolVersions: []string{initResult.ProtocolVersion},
			Tools:            make([]json.RawMessage, 0),
		}
	}

	cursor := ""
	seenCursors := make(map[string]struct{})
	for {
		if manifest.Pages >= maxPages {
			return nil, fmt.Errorf("mcpclient: tools/list exceeded the limit of %d pages", maxPages)
		}

		var params any = struct {
			Cursor string `json:"cursor,omitempty"`
		}{Cursor: cursor}
		if c.modern {
			base := map[string]any{}
			if cursor != "" {
				base["cursor"] = cursor
			}
			params = modernParams(base)
		}
		id, err := c.writeRequest("tools/list", params)
		if err != nil {
			return nil, err
		}
		rawPage, err := c.readResponse(id, "tools/list")
		if err != nil {
			return nil, err
		}

		var page struct {
			Tools      json.RawMessage `json:"tools"`
			NextCursor json.RawMessage `json:"nextCursor"`
		}
		if err := json.Unmarshal(rawPage, &page); err != nil {
			return nil, fmt.Errorf("mcpclient: invalid tools/list result: %w", err)
		}
		if len(page.Tools) == 0 {
			return nil, errors.New("mcpclient: tools/list result is missing the tools field")
		}
		if trimmed := bytes.TrimSpace(page.Tools); len(trimmed) == 0 || trimmed[0] != '[' {
			return nil, errors.New("mcpclient: tools/list result field tools must be an array")
		}
		var pageTools []json.RawMessage
		if err := json.Unmarshal(page.Tools, &pageTools); err != nil {
			return nil, fmt.Errorf("mcpclient: tools/list result field tools must be an array: %w", err)
		}

		manifest.Pages++
		if len(manifest.Tools)+len(pageTools) > maxTools {
			return nil, fmt.Errorf("mcpclient: tools/list returned more than %d tools", maxTools)
		}
		for _, tool := range pageTools {
			manifest.Tools = append(manifest.Tools, bytes.Clone(tool))
		}

		var next *string
		if trimmed := bytes.TrimSpace(page.NextCursor); len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("null")) {
			if err := json.Unmarshal(trimmed, &next); err != nil {
				return nil, fmt.Errorf("mcpclient: invalid tools/list nextCursor: %w", err)
			}
		}
		if next == nil || *next == "" {
			break
		}
		if _, dup := seenCursors[*next]; dup {
			return nil, fmt.Errorf("mcpclient: tools/list cursor loop at %q", *next)
		}
		seenCursors[*next] = struct{}{}
		cursor = *next
	}

	completed = true
	return manifest, nil
}

// wrapIO reports a transport failure, preferring the context's outcome so a
// deadline or cancellation is not masked as a pipe error.
func (c *client) wrapIO(op string, err error) error {
	switch ctxErr := c.ctx.Err(); {
	case errors.Is(ctxErr, context.DeadlineExceeded):
		return fmt.Errorf("mcpclient: timed out after %s waiting for server: %w", c.timeout, ctxErr)
	case ctxErr != nil:
		return fmt.Errorf("mcpclient: cancelled waiting for server: %w", ctxErr)
	}
	return fmt.Errorf("mcpclient: %s: %w", op, err)
}

func (c *client) writeMessage(v any) error {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	// Server-facing strings are not HTML; escaping <, > or & would alter them.
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return fmt.Errorf("mcpclient: encode request: %w", err)
	}
	if err := wire.WriteFrame(c.w, buf.Bytes()); err != nil {
		return c.wrapIO("write to server", err)
	}
	return nil
}

func (c *client) writeRequest(method string, params any) (int, error) {
	c.nextID++
	id := c.nextID
	body := struct {
		JSONRPC string `json:"jsonrpc"`
		ID      int    `json:"id"`
		Method  string `json:"method"`
		Params  any    `json:"params,omitempty"`
	}{
		JSONRPC: "2.0",
		ID:      id,
		Method:  method,
		Params:  params,
	}
	if err := c.writeMessage(body); err != nil {
		return 0, err
	}
	return id, nil
}

// readModernDiscover sends server/discover with 2026-07-28 _meta over stdio.
func (c *client) readModernDiscover() (json.RawMessage, error) {
	id, err := c.writeRequest("server/discover", modernParams(nil))
	if err != nil {
		return nil, err
	}
	return c.readResponse(id, "server/discover")
}

func (c *client) writeNotification(method string) error {
	body := struct {
		JSONRPC string `json:"jsonrpc"`
		Method  string `json:"method"`
	}{
		JSONRPC: "2.0",
		Method:  method,
	}
	return c.writeMessage(body)
}

// readResponse reads frames until the response whose numeric id matches
// expected. Notifications are ignored and server-initiated requests are
// answered with method-not-found, since mcpproof declares no client
// capabilities that could serve them.
func (c *client) readResponse(expected int, method string) (json.RawMessage, error) {
	for {
		if err := c.ctx.Err(); err != nil {
			return nil, c.wrapIO("", err)
		}
		frame, err := wire.ReadFrame(c.r, c.maxBytes)
		if err != nil {
			if errors.Is(err, wire.ErrMessageTooLarge) {
				return nil, fmt.Errorf("mcpclient: server message exceeds %d bytes", c.maxBytes)
			}
			if ctxErr := c.ctx.Err(); ctxErr != nil {
				return nil, c.wrapIO("", ctxErr)
			}
			if errors.Is(err, io.EOF) {
				return nil, fmt.Errorf("mcpclient: server closed stdout before responding to %s", method)
			}
			return nil, fmt.Errorf("mcpclient: read server stdout: %w", err)
		}

		msg, err := wire.Parse(frame)
		if err != nil {
			return nil, fmt.Errorf("mcpclient: invalid JSON-RPC from server: %w", err)
		}

		switch {
		case msg.IsNotification():
			continue
		case msg.IsRequest():
			reply := wire.ErrorResponse(msg.ID, wire.CodeMethodNotFound, "method not supported by mcpproof client")
			if err := wire.WriteFrame(c.w, reply); err != nil {
				return nil, c.wrapIO("write to server", err)
			}
			continue
		}

		var gotID int
		if err := json.Unmarshal(msg.ID, &gotID); err != nil || gotID != expected {
			// Only the reply to the in-flight request matters; late output
			// from an earlier step is skipped.
			continue
		}

		if len(msg.Error) > 0 {
			trimmed := bytes.TrimSpace(msg.Error)
			var obj struct {
				Code    int    `json:"code"`
				Message string `json:"message"`
			}
			if len(trimmed) == 0 || trimmed[0] != '{' || json.Unmarshal(trimmed, &obj) != nil {
				return nil, fmt.Errorf("mcpclient: malformed error object in response to %s", method)
			}
			return nil, &RPCError{Code: obj.Code, Message: obj.Message}
		}
		return bytes.Clone(msg.Result), nil
	}
}
