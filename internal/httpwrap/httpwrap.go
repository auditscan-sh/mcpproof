// Package httpwrap proxies MCP Streamable HTTP (JSON and SSE responses)
// through the same policy gate used for stdio. Each client JSON-RPC message
// is passed through Gate.HandleClient before forwarding; each server JSON-RPC
// message (JSON response or SSE event data) is passed through Gate.HandleServer
// before it reaches the client.
package httpwrap

import (
	"bufio"
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/auditscan-sh/mcpproof/internal/gate"
	"github.com/auditscan-sh/mcpproof/internal/wire"
)

// Config assembles an HTTP proxy server.
type Config struct {
	Gate             *gate.Gate
	Upstream         *url.URL
	ListenAddr       string
	MaxMessageBytes  int
	Logger           io.Writer
	Client           *http.Client
	AllowNonLoopback bool
	// Token optionally requires every request to carry Authorization: Bearer
	// <token>. The matching header is consumed by the proxy and not forwarded
	// upstream.
	Token string
	// UpstreamBearerToken, when non-empty, is added as Authorization: Bearer
	// <token> on requests sent upstream (replacing any client Authorization
	// header that survived local authentication). Useful for remote MCP
	// endpoints that require a static service token while the local proxy uses
	// its own --http-token.
	UpstreamBearerToken string
	// GateFactory, when set, creates an independent gate state for each
	// Streamable HTTP session. Sessions are keyed by the upstream-issued
	// Mcp-Session-Id header bound during initialize. A nil factory preserves
	// the single shared gate behavior.
	GateFactory func() (*gate.Gate, error)
}

const maxHTTPSessions = 1024

// Server is an HTTP handler and listener that wraps one upstream MCP endpoint.
type Server struct {
	gate          *gate.Gate
	upstream      *url.URL
	listenAddr    string
	maxBytes      int
	logger        io.Writer
	client        *http.Client
	token         string
	upstreamToken string
	gateFactory   func() (*gate.Gate, error)

	mu   sync.Mutex
	addr string
	// sessionsMu guards sessions, a map from upstream-issued Mcp-Session-Id to
	// a per-session gate when gateFactory is configured.
	sessionsMu  sync.Mutex
	sessions    map[string]*gate.Gate
	sessionSeen map[string]time.Time
}

const maxSessionIdle = 30 * time.Minute

var hopHeaders = map[string]bool{
	"Connection":          true,
	"Keep-Alive":          true,
	"Proxy-Authenticate":  true,
	"Proxy-Authorization": true,
	"Te":                  true,
	"Trailer":             true,
	"Transfer-Encoding":   true,
	"Upgrade":             true,
	"Content-Length":      true,
	"Accept-Encoding":     true,
}

// New validates config and builds a Server without binding a socket.
func New(cfg Config) (*Server, error) {
	if cfg.Gate == nil {
		return nil, errors.New("httpwrap: gate is required")
	}
	if cfg.Upstream == nil || cfg.Upstream.Host == "" || (cfg.Upstream.Scheme != "http" && cfg.Upstream.Scheme != "https") {
		return nil, errors.New("httpwrap: upstream must be an http:// or https:// URL")
	}
	addr := strings.TrimSpace(cfg.ListenAddr)
	if addr == "" {
		addr = "127.0.0.1:0"
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("httpwrap: invalid listen address %q: %w", addr, err)
	}
	if host == "" {
		host = "127.0.0.1"
	}
	if !cfg.AllowNonLoopback && !isLoopbackHost(host) {
		return nil, fmt.Errorf("httpwrap: listen host %q is not loopback; pass --http-allow-remote to bind a non-loopback address", host)
	}
	if port == "" {
		port = "0"
	}
	maxBytes := cfg.MaxMessageBytes
	if maxBytes <= 0 {
		maxBytes = wire.DefaultMaxMessageBytes
	}
	client := cfg.Client
	if client == nil {
		client = &http.Client{
			Transport: &http.Transport{
				Proxy:                 http.ProxyFromEnvironment,
				DialContext:           (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
				TLSHandshakeTimeout:   10 * time.Second,
				ResponseHeaderTimeout: 60 * time.Second,
				IdleConnTimeout:       90 * time.Second,
				MaxIdleConns:          16,
			},
		}
	}
	logger := cfg.Logger
	if logger == nil {
		logger = io.Discard
	}
	return &Server{
		gate:          cfg.Gate,
		upstream:      cfg.Upstream,
		listenAddr:    net.JoinHostPort(host, port),
		maxBytes:      maxBytes,
		logger:        logger,
		client:        client,
		token:         strings.TrimSpace(cfg.Token),
		upstreamToken: strings.TrimSpace(cfg.UpstreamBearerToken),
		gateFactory:   cfg.GateFactory,
		sessions:      make(map[string]*gate.Gate),
		sessionSeen:   make(map[string]time.Time),
	}, nil
}

// selectedGate resolves the gate for an HTTP session. When no factory is
// configured every request shares the configured gate. Unknown non-empty
// session ids are rejected rather than silently resetting trust state.
func (s *Server) selectedGate(sessionID string) (*gate.Gate, error) {
	if s.gateFactory == nil {
		return s.gate, nil
	}
	sessionID = strings.TrimSpace(sessionID)
	if sessionID == "" {
		return s.gate, nil
	}
	if strings.HasPrefix(sessionID, "modern:") {
		return nil, errUnknownSession
	}
	s.sessionsMu.Lock()
	defer s.sessionsMu.Unlock()
	if g, ok := s.sessions[sessionID]; ok {
		s.sessionSeen[sessionID] = time.Now()
		return g, nil
	}
	return nil, errUnknownSession
}

var errUnknownSession = errors.New("unknown MCP session")

// newInitializeGate returns a fresh per-session gate for an initialize
// request when a factory is configured. It is bound to the upstream-issued
// session id after the initialize response headers arrive.
func (s *Server) newInitializeGate() (*gate.Gate, error) {
	if s.gateFactory == nil {
		return s.gate, nil
	}
	return s.gateFactory()
}

func (s *Server) bindSession(sessionID string, g *gate.Gate) {
	sessionID = strings.TrimSpace(sessionID)
	if s.gateFactory == nil || sessionID == "" || g == nil || strings.HasPrefix(sessionID, "modern:") {
		return
	}
	s.sessionsMu.Lock()
	defer s.sessionsMu.Unlock()
	if _, exists := s.sessions[sessionID]; exists {
		return
	}
	s.evictSessionsLocked()
	if len(s.sessions) >= maxHTTPSessions {
		return
	}
	s.sessions[sessionID] = g
	s.sessionSeen[sessionID] = time.Now()
}

func (s *Server) deleteSession(sessionID string) {
	sessionID = strings.TrimSpace(sessionID)
	if sessionID == "" || strings.HasPrefix(sessionID, "modern:") {
		return
	}
	s.sessionsMu.Lock()
	delete(s.sessions, sessionID)
	delete(s.sessionSeen, sessionID)
	s.sessionsMu.Unlock()
}

// evictSessionsLocked drops idle gates and, if still at capacity, the oldest
// gate so one client cannot exhaust the session table forever. Caller holds
// sessionsMu.
func (s *Server) evictSessionsLocked() {
	now := time.Now()
	for id, seen := range s.sessionSeen {
		if now.Sub(seen) > maxSessionIdle {
			delete(s.sessions, id)
			delete(s.sessionSeen, id)
		}
	}
	if len(s.sessions) < maxHTTPSessions {
		return
	}
	oldestID, oldest := "", time.Time{}
	for id, seen := range s.sessionSeen {
		if oldestID == "" || seen.Before(oldest) {
			oldestID, oldest = id, seen
		}
	}
	if oldestID != "" {
		delete(s.sessions, oldestID)
		delete(s.sessionSeen, oldestID)
	}
}

// authorized checks the optional Bearer proxy token in constant time.
func (s *Server) authorized(r *http.Request) bool {
	const prefix = "Bearer "
	header := r.Header.Get("Authorization")
	if len(header) <= len(prefix) || !strings.EqualFold(header[:len(prefix)], prefix) {
		return false
	}
	got := strings.TrimSpace(header[len(prefix):])
	return subtle.ConstantTimeCompare([]byte(got), []byte(s.token)) == 1
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	return ip != nil && ip.IsLoopback()
}

// Listen binds the configured local address.
func (s *Server) Listen() (net.Listener, error) {
	ln, err := net.Listen("tcp", s.listenAddr)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	s.addr = ln.Addr().String()
	s.mu.Unlock()
	return ln, nil
}

// Addr returns the bound address once Listen has succeeded.
func (s *Server) Addr() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.addr != "" {
		return s.addr
	}
	return s.listenAddr
}

// Serve runs the HTTP server on ln until ctx is canceled.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	srv := &http.Server{
		Handler:           s,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
	}
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = srv.Shutdown(shutdownCtx)
		case <-done:
		}
	}()
	err := srv.Serve(ln)
	close(done)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// ServeHTTP handles the local Streamable HTTP endpoint at /mcp.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/mcp" {
		http.NotFound(w, r)
		return
	}
	if origin := r.Header.Get("Origin"); !allowedOrigin(origin) {
		writeRPCError(w, http.StatusForbidden, -32600, "origin not allowed")
		return
	}
	if s.token != "" {
		if !s.authorized(r) {
			w.Header().Set("WWW-Authenticate", "Bearer")
			writeRPCError(w, http.StatusUnauthorized, -32001, "authentication required")
			return
		}
		// The proxy consumed its Bearer credential; never relay it upstream.
		r.Header.Del("Authorization")
	}
	switch r.Method {
	case http.MethodPost:
		s.handlePost(w, r)
	case http.MethodGet:
		s.handleGet(w, r)
	case http.MethodDelete:
		s.handleDelete(w, r)
	default:
		w.Header().Set("Allow", "GET, POST, DELETE")
		writeRPCError(w, http.StatusMethodNotAllowed, -32600, "method not allowed; use GET, POST, or DELETE on /mcp")
	}
}

func writeRPCError(w http.ResponseWriter, status, code int, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"jsonrpc": "2.0",
		"id":      nil,
		"error":   map[string]any{"code": code, "message": message},
	})
}

func writeJSONRPCReply(w http.ResponseWriter, replies [][]byte) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	if len(replies) == 0 {
		return
	}
	body := bytes.TrimSpace(replies[0])
	_, _ = w.Write(append(body, '\n'))
}

func copyHeaders(dst, src http.Header) {
	connectionTokens := map[string]bool{}
	for _, v := range src.Values("Connection") {
		for _, tok := range strings.Split(v, ",") {
			if name := http.CanonicalHeaderKey(strings.TrimSpace(tok)); name != "" {
				connectionTokens[name] = true
			}
		}
	}
	for k, vv := range src {
		ck := http.CanonicalHeaderKey(k)
		if hopHeaders[ck] || connectionTokens[ck] {
			continue
		}
		for _, v := range vv {
			dst.Add(k, v)
		}
	}
}

func (s *Server) upstreamRequest(ctx context.Context, method string, body []byte, src http.Header) (*http.Request, error) {
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, s.upstream.String(), reader)
	if err != nil {
		return nil, err
	}
	copyHeaders(req.Header, src)
	if s.upstreamToken != "" {
		req.Header.Set("Authorization", "Bearer "+s.upstreamToken)
	}
	if method == http.MethodPost {
		req.Header.Set("Content-Type", "application/json")
		if req.Header.Get("Accept") == "" {
			req.Header.Set("Accept", "application/json, text/event-stream")
		}
	}
	return req, nil
}

func firstReplyOrNil(act gate.Action) [][]byte {
	if len(act.ClientReplies) > 0 {
		return act.ClientReplies
	}
	return nil
}

func allowedOrigin(origin string) bool {
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "http" || u.Host == "" {
		return false
	}
	host := u.Hostname()
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	return ip != nil && ip.IsLoopback()
}

func (s *Server) handlePost(w http.ResponseWriter, r *http.Request) {
	mediaType, _, merr := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if merr != nil || !strings.EqualFold(mediaType, "application/json") {
		writeRPCError(w, http.StatusUnsupportedMediaType, -32600, "Content-Type must be application/json")
		return
	}
	limit := int64(s.maxBytes)
	body, err := io.ReadAll(io.LimitReader(r.Body, limit+1))
	if err != nil {
		writeRPCError(w, http.StatusBadRequest, -32700, "cannot read request body")
		return
	}
	if int64(len(body)) > limit {
		writeRPCError(w, http.StatusRequestEntityTooLarge, -32600, fmt.Sprintf("message exceeds %d bytes", s.maxBytes))
		return
	}
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		writeRPCError(w, http.StatusBadRequest, -32700, "empty request body")
		return
	}
	if trimmed[0] == '[' {
		writeRPCError(w, http.StatusBadRequest, -32600, "JSON-RPC batch requests are not supported by the HTTP proxy")
		return
	}
	msg, perr := wire.Parse(trimmed)
	if perr != nil || msg == nil || msg.JSONRPC != "2.0" || (msg.Method == "" && len(msg.Result) == 0 && len(msg.Error) == 0) {
		writeRPCError(w, http.StatusBadRequest, -32600, "body is not a single JSON-RPC 2.0 message")
		return
	}
	frame := append(append([]byte(nil), trimmed...), '\n')
	sessionID := strings.TrimSpace(r.Header.Get("Mcp-Session-Id"))
	reqGate := s.gate
	bindInitialize := false
	if s.gateFactory != nil {
		if sessionID != "" {
			g, gerr := s.selectedGate(sessionID)
			if gerr != nil {
				writeRPCError(w, http.StatusNotFound, -32001, "unknown MCP session")
				return
			}
			reqGate = g
		} else if msg.Method == "initialize" {
			g, gerr := s.newInitializeGate()
			if gerr != nil {
				writeRPCError(w, http.StatusInternalServerError, -32603, "cannot create session gate")
				return
			}
			reqGate = g
			bindInitialize = true
		} else if key, ok := modernRequestGateKey(msg, r.Header.Get("MCP-Protocol-Version")); ok {
			g, gerr := s.modernGate(key)
			if gerr != nil {
				writeRPCError(w, http.StatusInternalServerError, -32603, "cannot create modern session gate")
				return
			}
			reqGate = g
		}
	}
	act, gerr := reqGate.HandleClient(frame)
	if len(act.ServerReplies) > 0 {
		if act.Forward == nil {
			for _, reply := range act.ServerReplies {
				s.postUpstreamReply(r.Context(), r.Header, reply)
			}
			w.WriteHeader(http.StatusAccepted)
			return
		}
		if gerr != nil {
			fmt.Fprintf(s.logger, "mcpproof: http gate error: %v\n", gerr)
			writeRPCError(w, http.StatusBadGateway, -32603, "gate error")
			return
		}
	}
	if replies := firstReplyOrNil(act); len(replies) > 0 {
		writeJSONRPCReply(w, replies)
		return
	}
	if gerr != nil {
		fmt.Fprintf(s.logger, "mcpproof: http gate error: %v\n", gerr)
		writeRPCError(w, http.StatusBadGateway, -32603, "gate error")
		return
	}
	if act.Forward == nil {
		writeRPCError(w, http.StatusBadGateway, -32603, "gate produced no action")
		return
	}
	upReq, err := s.upstreamRequest(r.Context(), http.MethodPost, act.Forward, r.Header)
	if err != nil {
		writeRPCError(w, http.StatusBadGateway, -32603, "cannot build upstream request")
		return
	}
	resp, err := s.client.Do(upReq)
	if err != nil {
		writeRPCError(w, http.StatusBadGateway, -32603, "upstream request failed")
		return
	}
	defer resp.Body.Close()
	if bindInitialize {
		s.bindSession(resp.Header.Get("Mcp-Session-Id"), reqGate)
	}
	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	if resp.StatusCode == http.StatusOK && strings.Contains(ct, "text/event-stream") {
		copyHeaders(w.Header(), resp.Header)
		w.Header().Set("Cache-Control", "no-cache")
		w.WriteHeader(http.StatusOK)
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		if err := s.relaySSE(w, resp.Body, r.Context(), r.Header, reqGate); err != nil {
			fmt.Fprintf(s.logger, "mcpproof: http SSE relay error: %v\n", err)
		}
		return
	}
	if resp.StatusCode == http.StatusOK && strings.Contains(ct, "application/json") {
		s.relayJSONResponse(w, resp, reqGate)
		return
	}
	s.relayRawResponse(w, resp)
}

func (s *Server) relayJSONResponse(w http.ResponseWriter, resp *http.Response, g *gate.Gate) {
	body, err := io.ReadAll(io.LimitReader(resp.Body, int64(s.maxBytes)+1))
	if err != nil {
		writeRPCError(w, http.StatusBadGateway, -32603, "cannot read upstream response")
		return
	}
	if len(body) > s.maxBytes {
		writeRPCError(w, http.StatusBadGateway, -32603, fmt.Sprintf("upstream message exceeds %d bytes", s.maxBytes))
		return
	}
	trimmed := bytes.TrimSpace(body)
	// Always preserve upstream headers (including Mcp-Session-Id) first.
	copyHeaders(w.Header(), resp.Header)
	if len(trimmed) == 0 {
		w.WriteHeader(resp.StatusCode)
		return
	}
	msg, perr := wire.Parse(trimmed)
	if perr != nil || msg == nil {
		writeRPCError(w, http.StatusBadGateway, -32603, "upstream returned invalid JSON-RPC")
		return
	}
	act, gerr := g.HandleServer(append(append([]byte(nil), trimmed...), '\n'))
	if gerr != nil && len(act.ClientReplies) == 0 {
		fmt.Fprintf(s.logger, "mcpproof: http server gate error: %v\n", gerr)
		writeRPCError(w, http.StatusBadGateway, -32603, "gate error")
		return
	}
	if len(act.ClientReplies) > 0 {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(append(bytes.TrimSpace(act.ClientReplies[0]), '\n'))
		return
	}
	if act.Forward == nil {
		writeRPCError(w, http.StatusBadGateway, -32603, "gate produced no action")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(bytes.TrimRight(act.Forward, "\r\n"))
}

func (s *Server) relayRawResponse(w http.ResponseWriter, resp *http.Response) {
	copyHeaders(w.Header(), resp.Header)
	w.WriteHeader(resp.StatusCode)
	if resp.StatusCode == http.StatusNoContent || resp.StatusCode == http.StatusNotModified {
		return
	}
	_, _ = io.Copy(w, io.LimitReader(resp.Body, 4<<20))
}

func (s *Server) handleGet(w http.ResponseWriter, r *http.Request) {
	sessionID := strings.TrimSpace(r.Header.Get("Mcp-Session-Id"))
	reqGate, gerr := s.selectedGate(sessionID)
	if gerr != nil {
		writeRPCError(w, http.StatusNotFound, -32001, "unknown MCP session")
		return
	}
	upReq, err := s.upstreamRequest(r.Context(), http.MethodGet, nil, r.Header)
	if err != nil {
		writeRPCError(w, http.StatusBadGateway, -32603, "cannot build upstream request")
		return
	}
	resp, err := s.client.Do(upReq)
	if err != nil {
		writeRPCError(w, http.StatusBadGateway, -32603, "upstream request failed")
		return
	}
	defer resp.Body.Close()
	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	if resp.StatusCode == http.StatusOK && strings.Contains(ct, "text/event-stream") {
		copyHeaders(w.Header(), resp.Header)
		w.Header().Set("Cache-Control", "no-cache")
		w.WriteHeader(http.StatusOK)
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		if err := s.relaySSE(w, resp.Body, r.Context(), r.Header, reqGate); err != nil {
			fmt.Fprintf(s.logger, "mcpproof: http GET SSE relay error: %v\n", err)
		}
		return
	}
	s.relayRawResponse(w, resp)
}

// postUpstreamReply sends a proxy-generated JSON-RPC frame (for example an
// error response to a denied server-initiated request) back to the upstream
// server using the original request headers (including session id).
func (s *Server) postUpstreamReply(ctx context.Context, src http.Header, frame []byte) {
	upReq, err := s.upstreamRequest(ctx, http.MethodPost, frame, src)
	if err != nil {
		return
	}
	resp, err := s.client.Do(upReq)
	if err != nil {
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
}

func (s *Server) handleDelete(w http.ResponseWriter, r *http.Request) {
	sessionID := strings.TrimSpace(r.Header.Get("Mcp-Session-Id"))
	if _, gerr := s.selectedGate(sessionID); gerr != nil {
		writeRPCError(w, http.StatusNotFound, -32001, "unknown MCP session")
		return
	}
	upReq, err := s.upstreamRequest(r.Context(), http.MethodDelete, nil, r.Header)
	if err != nil {
		writeRPCError(w, http.StatusBadGateway, -32603, "cannot build upstream request")
		return
	}
	resp, err := s.client.Do(upReq)
	if err != nil {
		writeRPCError(w, http.StatusBadGateway, -32603, "upstream request failed")
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		s.deleteSession(sessionID)
	}
	s.relayRawResponse(w, resp)
}

// relaySSE forwards Server-Sent Events one event at a time, passing each
// JSON-RPC event data payload through Gate.HandleServer. Gate error replies
// replace the upstream event; non-JSON or comment-only events are relayed
// unchanged.
// readBoundedLine reads one line without letting a missing newline grow an
// in-memory string past limit.
func readBoundedLine(r *bufio.Reader, limit int) ([]byte, error) {
	var out []byte
	for {
		chunk, err := r.ReadSlice('\n')
		if len(out)+len(chunk) > limit {
			return nil, errors.New("upstream SSE line exceeds maximum message size")
		}
		out = append(out, chunk...)
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		return out, err
	}
}

func (s *Server) relaySSE(w http.ResponseWriter, body io.Reader, ctx context.Context, src http.Header, g *gate.Gate) error {
	flusher, _ := w.(http.Flusher)
	reader := bufio.NewReaderSize(body, 64<<10)
	var eventLines []string
	var dataLines []string
	eventBytes := 0
	maxEventBytes := s.maxBytes + (64 << 10)

	writeOriginal := func() error {
		if len(eventLines) == 0 {
			return nil
		}
		var b strings.Builder
		for _, line := range eventLines {
			b.WriteString(line)
			if !strings.HasSuffix(line, "\n") {
				b.WriteByte('\n')
			}
		}
		b.WriteByte('\n')
		_, err := io.WriteString(w, b.String())
		if flusher != nil {
			flusher.Flush()
		}
		return err
	}

	flushEvent := func() error {
		if len(eventLines) == 0 {
			return nil
		}
		payload := strings.TrimSpace(strings.Join(dataLines, "\n"))
		if payload == "" {
			if err := writeOriginal(); err != nil {
				return err
			}
		} else if msg, perr := wire.Parse([]byte(payload)); perr != nil || msg == nil {
			trimmed := strings.TrimSpace(payload)
			if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
				// JSON-like upstream events must be valid single JSON-RPC
				// messages; never forward malformed batches or objects.
				if _, err := io.WriteString(w, "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32603,\"message\":\"upstream returned invalid JSON-RPC\"}}\n\n"); err != nil {
					return err
				}
				if flusher != nil {
					flusher.Flush()
				}
			} else if err := writeOriginal(); err != nil {
				return err
			}
		} else {
			frame := append([]byte(payload), '\n')
			act, gerr := g.HandleServer(frame)
			if gerr != nil && len(act.ClientReplies) == 0 && len(act.ServerReplies) == 0 {
				return gerr
			}
			for _, reply := range act.ServerReplies {
				s.postUpstreamReply(ctx, src, reply)
			}
			if len(act.ClientReplies) > 0 {
				for _, reply := range act.ClientReplies {
					if _, err := io.WriteString(w, "event: message\ndata: "+string(bytes.TrimSpace(reply))+"\n\n"); err != nil {
						return err
					}
				}
				if flusher != nil {
					flusher.Flush()
				}
			} else if act.Forward != nil {
				if err := writeOriginal(); err != nil {
					return err
				}
			} else if err := writeOriginal(); err != nil {
				return err
			}
		}
		eventLines = eventLines[:0]
		dataLines = dataLines[:0]
		eventBytes = 0
		return nil
	}

	for {
		lineBytes, err := readBoundedLine(reader, maxEventBytes)
		line := string(lineBytes)
		if len(line) > 0 {
			eventBytes += len(line)
			if eventBytes > maxEventBytes {
				return errors.New("upstream SSE event exceeds maximum message size")
			}
			if line == "\n" || line == "\r\n" || line == "\r" {
				if ferr := flushEvent(); ferr != nil {
					return ferr
				}
			} else {
				eventLines = append(eventLines, line)
				if strings.HasPrefix(line, "data:") {
					d := strings.TrimPrefix(line, "data:")
					d = strings.TrimPrefix(d, " ")
					d = strings.TrimRight(d, "\r\n")
					dataLines = append(dataLines, d)
				}
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return flushEvent()
			}
			return err
		}
	}
}
