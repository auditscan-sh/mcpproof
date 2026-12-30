package protocol

// Meta-field keys defined by MCP 2026-07-28 for per-request metadata.
const (
	MetaProtocolVersion    = "io.modelcontextprotocol/protocolVersion"
	MetaClientInfo         = "io.modelcontextprotocol/clientInfo"
	MetaClientCapabilities = "io.modelcontextprotocol/clientCapabilities"
	MetaServerInfo         = "io.modelcontextprotocol/serverInfo"
)

// ModernMeta builds the _meta object carried by every 2026-07-28 request.
func ModernMeta(version, clientName, clientVersion string, capabilities map[string]any) map[string]any {
	if version == "" {
		version = Version2026_07_28
	}
	if capabilities == nil {
		capabilities = map[string]any{}
	}
	meta := map[string]any{
		MetaProtocolVersion:    version,
		MetaClientCapabilities: capabilities,
	}
	if clientName != "" {
		meta[MetaClientInfo] = map[string]any{"name": clientName, "version": clientVersion}
	}
	return meta
}
