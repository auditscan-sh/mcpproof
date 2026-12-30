package mcpclient

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/auditscan-sh/mcpproof/internal/protocol"
	"github.com/auditscan-sh/mcpproof/internal/version"
	"github.com/auditscan-sh/mcpproof/internal/wire"
)

// FetchURL connects to a Streamable HTTP MCP endpoint, performs initialize
// and notifications/initialized, and collects every tools/list page. It
// supports JSON responses and text/event-stream responses.
func FetchURL(ctx context.Context, opts Options) (*Manifest, error) {
	rawURL := strings.TrimSpace(opts.URL)
	if rawURL == "" {
		return nil, errors.New("mcpclient: URL is required")
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, fmt.Errorf("mcpclient: invalid URL %q", rawURL)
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

	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	client := &http.Client{Timeout: timeout}
	c := &httpMCPClient{
		ctx: runCtx, http: client, url: rawURL, headers: opts.Headers,
		maxBytes: maxBytes, timeout: timeout,
	}

	initParams := initializeParams{
		ProtocolVersion: offered,
		Capabilities:    map[string]any{},
	}
	initParams.ClientInfo.Name = ClientName
	initParams.ClientInfo.Version = version.Version
	rawInit, initErr := c.call("initialize", initParams)
	var manifest *Manifest
	if initErr != nil {
		if opts.ProtocolVersion != "" && !protocol.IsModern(opts.ProtocolVersion) {
			return nil, initErr
		}
		c.modern = true
		c.protocolVersion = protocol.Version2026_07_28
		rawDiscover, discoverErr := c.call("server/discover", modernParams(nil))
		if discoverErr != nil {
			return nil, initErr
		}
		modernManifest, manifestErr := manifestFromDiscover(rawDiscover, protocol.Version2026_07_28)
		if manifestErr != nil {
			return nil, fmt.Errorf("mcpclient: initialize failed (%v); server/discover failed: %w", initErr, manifestErr)
		}
		manifest = modernManifest
		c.protocolVersion = manifest.ProtocolVersion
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
		c.protocolVersion = initResult.ProtocolVersion
		if err := c.notify("notifications/initialized", nil); err != nil {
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
	seenCursors := map[string]struct{}{}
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
		rawPage, err := c.call("tools/list", params)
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
		trimmedTools := bytes.TrimSpace(page.Tools)
		if len(trimmedTools) == 0 || trimmedTools[0] != '[' {
			return nil, errors.New("mcpclient: tools/list result field tools must be an array")
		}
		var pageTools []json.RawMessage
		if err := json.Unmarshal(trimmedTools, &pageTools); err != nil {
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
	return manifest, nil
}

type httpMCPClient struct {
	ctx             context.Context
	http            *http.Client
	url             string
	headers         map[string]string
	sessionID       string
	protocolVersion string
	modern          bool
	maxBytes        int
	timeout         time.Duration
	nextID          int
}

func (c *httpMCPClient) newRequest(body []byte) (*http.Request, error) {
	req, err := http.NewRequestWithContext(c.ctx, http.MethodPost, c.url, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	for k, v := range c.headers {
		if strings.TrimSpace(k) != "" {
			req.Header.Set(k, v)
		}
	}
	if req.Header.Get("Content-Type") == "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if req.Header.Get("Accept") == "" {
		req.Header.Set("Accept", "application/json, text/event-stream")
	}
	if c.sessionID != "" && req.Header.Get("Mcp-Session-Id") == "" {
		req.Header.Set("Mcp-Session-Id", c.sessionID)
	}
	if c.protocolVersion != "" && req.Header.Get("MCP-Protocol-Version") == "" {
		req.Header.Set("MCP-Protocol-Version", c.protocolVersion)
	}
	if c.modern {
		method, name := httpBodyMethodName(body)
		if method != "" && req.Header.Get("Mcp-Method") == "" {
			req.Header.Set("Mcp-Method", mcpHeaderValue(method))
		}
		if name != "" && req.Header.Get("Mcp-Name") == "" {
			req.Header.Set("Mcp-Name", mcpHeaderValue(name))
		}
	}
	return req, nil
}

func (c *httpMCPClient) do(req *http.Request) (*http.Response, error) {
	resp, err := c.http.Do(req)
	if err != nil {
		if ctxErr := c.ctx.Err(); ctxErr != nil {
			if errors.Is(ctxErr, context.DeadlineExceeded) {
				return nil, fmt.Errorf("mcpclient: timed out after %s waiting for server: %w", c.timeout, ctxErr)
			}
			return nil, fmt.Errorf("mcpclient: cancelled waiting for server: %w", ctxErr)
		}
		return nil, fmt.Errorf("mcpclient: HTTP request failed: %w", err)
	}
	if sid := resp.Header.Get("Mcp-Session-Id"); sid != "" && c.sessionID == "" {
		c.sessionID = sid
	}
	return resp, nil
}

func (c *httpMCPClient) notify(method string, params any) error {
	body := struct {
		JSONRPC string `json:"jsonrpc"`
		Method  string `json:"method"`
		Params  any    `json:"params,omitempty"`
	}{JSONRPC: "2.0", Method: method, Params: params}
	raw, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := c.newRequest(raw)
	if err != nil {
		return err
	}
	resp, err := c.do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("mcpclient: notification %s returned HTTP %d", method, resp.StatusCode)
	}
	return nil
}

func (c *httpMCPClient) call(method string, params any) (json.RawMessage, error) {
	c.nextID++
	id := c.nextID
	body := struct {
		JSONRPC string `json:"jsonrpc"`
		ID      int    `json:"id"`
		Method  string `json:"method"`
		Params  any    `json:"params,omitempty"`
	}{JSONRPC: "2.0", ID: id, Method: method, Params: params}
	raw, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	req, err := c.newRequest(raw)
	if err != nil {
		return nil, err
	}
	resp, err := c.do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		snippet, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		msg := strings.TrimSpace(string(snippet))
		if msg == "" {
			msg = http.StatusText(resp.StatusCode)
		}
		return nil, fmt.Errorf("mcpclient: %s returned HTTP %d: %s", method, resp.StatusCode, msg)
	}
	mediaType, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	switch {
	case strings.EqualFold(mediaType, "text/event-stream"):
		return c.readSSE(resp.Body, id, method)
	default:
		return c.readJSON(resp.Body, id, method)
	}
}

func (c *httpMCPClient) readJSON(body io.Reader, expected int, method string) (json.RawMessage, error) {
	data, err := io.ReadAll(io.LimitReader(body, int64(c.maxBytes)+1))
	if err != nil {
		return nil, fmt.Errorf("mcpclient: read response: %w", err)
	}
	if len(data) > c.maxBytes {
		return nil, fmt.Errorf("mcpclient: server message exceeds %d bytes", c.maxBytes)
	}
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("mcpclient: empty response to %s", method)
	}
	msg, err := wire.Parse(trimmed)
	if err != nil {
		return nil, fmt.Errorf("mcpclient: invalid JSON-RPC from server: %w", err)
	}
	return c.resultFromMessage(msg, expected, method)
}

func (c *httpMCPClient) resultFromMessage(msg *wire.Message, expected int, method string) (json.RawMessage, error) {
	if msg == nil {
		return nil, fmt.Errorf("mcpclient: empty JSON-RPC from server")
	}
	if msg.IsNotification() {
		return nil, fmt.Errorf("mcpclient: unexpected notification while waiting for %s", method)
	}
	if msg.IsRequest() {
		// Answer server-initiated requests with method-not-found.
		reply := wire.ErrorResponse(msg.ID, wire.CodeMethodNotFound, "method not supported by mcpproof client")
		body := bytes.TrimSpace(reply)
		req, err := c.newRequest(body)
		if err == nil {
			if resp, derr := c.do(req); derr == nil {
				_ = resp.Body.Close()
			}
		}
		return nil, fmt.Errorf("mcpclient: unexpected server request while waiting for %s", method)
	}
	var gotID int
	if err := json.Unmarshal(msg.ID, &gotID); err != nil || gotID != expected {
		return nil, fmt.Errorf("mcpclient: response id does not match %s request", method)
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
	if len(bytes.TrimSpace(msg.Result)) == 0 {
		return nil, fmt.Errorf("mcpclient: response to %s is missing result", method)
	}
	return bytes.Clone(msg.Result), nil
}

func readBoundedLine(r *bufio.Reader, limit int) ([]byte, error) {
	var out []byte
	for {
		chunk, err := r.ReadSlice('\n')
		if len(out)+len(chunk) > limit {
			return nil, errors.New("server SSE line exceeds maximum message size")
		}
		out = append(out, chunk...)
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		return out, err
	}
}

func (c *httpMCPClient) readSSE(body io.Reader, expected int, method string) (json.RawMessage, error) {
	reader := bufio.NewReaderSize(body, 64<<10)
	var dataLines []string
	total := 0
	processEvent := func() (json.RawMessage, bool, error) {
		if len(dataLines) == 0 {
			return nil, false, nil
		}
		payload := strings.Join(dataLines, "\n")
		dataLines = dataLines[:0]
		trimmed := strings.TrimSpace(payload)
		if trimmed == "" {
			return nil, false, nil
		}
		msg, err := wire.Parse([]byte(trimmed))
		if err != nil {
			return nil, false, nil
		}
		if msg.IsNotification() {
			return nil, false, nil
		}
		if msg.IsRequest() {
			reply := wire.ErrorResponse(msg.ID, wire.CodeMethodNotFound, "method not supported by mcpproof client")
			req, rerr := c.newRequest(bytes.TrimSpace(reply))
			if rerr == nil {
				if resp, derr := c.do(req); derr == nil {
					_ = resp.Body.Close()
				}
			}
			return nil, false, nil
		}
		res, rerr := c.resultFromMessage(msg, expected, method)
		return res, true, rerr
	}
	flush := func() (json.RawMessage, bool, error) {
		return processEvent()
	}
	for {
		lineBytes, err := readBoundedLine(reader, c.maxBytes+(64<<10))
		line := string(lineBytes)
		if len(line) > 0 {
			total += len(line)
			if total > c.maxBytes+(64<<10) {
				return nil, fmt.Errorf("mcpclient: server message exceeds %d bytes", c.maxBytes)
			}
			trimmed := strings.TrimRight(line, "\r\n")
			if trimmed == "" {
				if res, done, perr := flush(); done || perr != nil {
					return res, perr
				}
			} else if strings.HasPrefix(trimmed, "data:") {
				d := strings.TrimPrefix(trimmed, "data:")
				d = strings.TrimPrefix(d, " ")
				dataLines = append(dataLines, d)
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				if res, done, perr := flush(); done || perr != nil {
					return res, perr
				}
				return nil, fmt.Errorf("mcpclient: SSE stream ended before a response to %s", method)
			}
			return nil, fmt.Errorf("mcpclient: read SSE: %w", err)
		}
	}
}
