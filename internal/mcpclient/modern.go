package mcpclient

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/auditscan-sh/mcpproof/internal/protocol"
	"github.com/auditscan-sh/mcpproof/internal/version"
)

// modernParams merges the 2026-07-28 per-request _meta fields into params.
func modernParams(base map[string]any) map[string]any {
	out := make(map[string]any, len(base)+1)
	for k, v := range base {
		out[k] = v
	}
	out["_meta"] = protocol.ModernMeta(protocol.Version2026_07_28, ClientName, version.Version, nil)
	return out
}

// manifestFromDiscover parses a server/discover result. It accepts only the
// 2026-07-28 revision this build implements and requires server identity in
// _meta["io.modelcontextprotocol/serverInfo"].
func manifestFromDiscover(raw json.RawMessage, offered string) (*Manifest, error) {
	var result struct {
		ResultType        string   `json:"resultType"`
		SupportedVersions []string `json:"supportedVersions"`
		Meta              struct {
			ServerInfo struct {
				Name    string `json:"name"`
				Version string `json:"version"`
			} `json:"io.modelcontextprotocol/serverInfo"`
		} `json:"_meta"`
	}
	if err := json.Unmarshal(raw, &result); err != nil {
		return nil, fmt.Errorf("mcpclient: invalid server/discover result: %w", err)
	}
	if offered == "" {
		offered = protocol.Version2026_07_28
	}
	chosen := ""
	for _, v := range result.SupportedVersions {
		if v == offered {
			chosen = v
			break
		}
	}
	if chosen == "" {
		return nil, fmt.Errorf("mcpclient: server/discover does not support protocol version %s (supported: %s)",
			offered, strings.Join(result.SupportedVersions, ", "))
	}
	switch {
	case result.Meta.ServerInfo.Name == "":
		return nil, fmt.Errorf("mcpclient: server/discover result is missing _meta serverInfo.name")
	case result.Meta.ServerInfo.Version == "":
		return nil, fmt.Errorf("mcpclient: server/discover result is missing _meta serverInfo.version")
	}
	versions := append([]string(nil), result.SupportedVersions...)
	if len(versions) == 0 {
		versions = []string{chosen}
	}
	return &Manifest{
		ServerName:       result.Meta.ServerInfo.Name,
		ServerVersion:    result.Meta.ServerInfo.Version,
		ProtocolVersion:  chosen,
		ProtocolVersions: versions,
		Tools:            make([]json.RawMessage, 0),
	}, nil
}

// mcpHeaderValue encodes an MCP header value using the 2026-07-28 Base64
// sentinel when the value is not safe plain HTTP field content.
func mcpHeaderValue(s string) string {
	safe := s != ""
	if strings.HasPrefix(s, "=?base64?") && strings.HasSuffix(s, "?=") {
		safe = false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x20 || c > 0x7e || c == 0x7f {
			safe = false
			break
		}
	}
	if safe && strings.TrimSpace(s) == s {
		return s
	}
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "")
	}
	return "=?base64?" + base64.StdEncoding.EncodeToString([]byte(s)) + "?="
}

// httpBodyMethodName extracts the JSON-RPC method and Mcp-Name source from a
// modern request body for mirrored HTTP headers.
func httpBodyMethodName(body []byte) (method, name string) {
	var env struct {
		Method string `json:"method"`
		Params struct {
			Name string `json:"name"`
			URI  string `json:"uri"`
		} `json:"params"`
	}
	if err := json.Unmarshal(body, &env); err != nil {
		return "", ""
	}
	name = env.Params.Name
	if name == "" {
		name = env.Params.URI
	}
	return env.Method, name
}
