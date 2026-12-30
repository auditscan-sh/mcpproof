package httpwrap

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/auditscan-sh/mcpproof/internal/gate"
	"github.com/auditscan-sh/mcpproof/internal/protocol"
	"github.com/auditscan-sh/mcpproof/internal/wire"
)

// modernRequestGateKey returns a session-gate key for stateless (2026-07-28
// style) requests. There is no protocol session header, so the key is derived
// from the per-request protocol version and clientInfo. Requests without any
// modern marker stay on the shared base gate for legacy compatibility.
func modernRequestGateKey(msg *wire.Message, headerVersion string) (string, bool) {
	headerVersion = strings.TrimSpace(headerVersion)
	var meta map[string]any
	if msg != nil && len(msg.Params) > 0 {
		trimmed := bytes.TrimSpace(msg.Params)
		if len(trimmed) > 0 && trimmed[0] == '{' {
			var params struct {
				Meta map[string]any `json:"_meta"`
			}
			if err := json.Unmarshal(trimmed, &params); err == nil {
				meta = params.Meta
			}
		}
	}
	version := ""
	if meta != nil {
		if v, ok := meta[protocol.MetaProtocolVersion].(string); ok {
			version = strings.TrimSpace(v)
		}
	}
	if version == "" {
		version = headerVersion
	}
	// Only 2026-07-28-style requests get a modern gate; ordinary legacy _meta
	// (for example progressToken) stays on the base gate.
	if version != protocol.Version2026_07_28 {
		return "", false
	}
	name, clientVersion := "unknown", ""
	if meta != nil {
		if info, ok := meta[protocol.MetaClientInfo].(map[string]any); ok {
			if n, ok := info["name"].(string); ok && n != "" {
				name = n
			}
			if v, ok := info["version"].(string); ok {
				clientVersion = v
			}
		}
	}
	return modernGateKey(version, name, clientVersion), true
}

func modernGateKey(version, name, clientVersion string) string {
	h := sha256.New()
	for _, part := range []string{version, name, clientVersion} {
		if len(part) > 256 {
			part = part[:256]
		}
		fmt.Fprintf(h, "%d:%s|", len(part), part)
	}
	return "modern:" + hex.EncodeToString(h.Sum(nil))
}

// modernGate returns (or creates) the per-client gate for a stateless request.
// Gate operations still serialize through gateMu so the shared decision log
// sequence stays atomic.
func (s *Server) modernGate(key string) (*gate.Gate, error) {
	if s.gateFactory == nil {
		return s.gate, nil
	}
	s.sessionsMu.Lock()
	defer s.sessionsMu.Unlock()
	if g, ok := s.sessions[key]; ok {
		s.sessionSeen[key] = time.Now()
		return g, nil
	}
	s.evictSessionsLocked()
	if len(s.sessions) >= maxHTTPSessions {
		return nil, errors.New("too many MCP sessions")
	}
	g, err := s.gateFactory()
	if err != nil {
		return nil, err
	}
	s.sessions[key] = g
	s.sessionSeen[key] = time.Now()
	return g, nil
}
