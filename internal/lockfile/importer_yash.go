package lockfile

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/auditscan-sh/mcpproof/internal/lock"
)

// Snapshots written by yash161004/mcplock (MIT) are imported from that
// project's flat-JSON baseline format: schema_version 1, hash_model_version 1,
// and raw description, inputSchema, and annotations kept per tool. Its four
// hashes cover different inputs, so only the raw fields are read and every
// hash is recomputed with this module's hash model.

const (
	// ImportedServerVersion stands in for the server version, which mcplock
	// snapshots do not record.
	ImportedServerVersion = "imported"
	// ImportedProtocolVersion stands in for the negotiated protocol revisions,
	// which mcplock snapshots do not record.
	ImportedProtocolVersion = "unknown"

	yashApprovedBy     = "local-operator"
	yashApprovedMethod = "import:mcplock-yash-v1"
)

// FromYashSnapshot converts a mcplock snapshot into a mcp.lock server entry.
// The returned serverID is the snapshot's server_id unless idOverride is
// non-empty, in which case the override replaces both the id and
// identity.server_name.
//
// The conversion is lossy. The snapshot records neither the server version nor
// protocol revisions, so identity holds ImportedServerVersion and
// ImportedProtocolVersion placeholders. It also keeps only raw description,
// inputSchema, and annotations, dropping title and outputSchema, so hashes are
// recomputed from the reconstructed tool and should be refreshed by locking a
// live server after review. Unknown top-level and per-tool fields are ignored
// so newer snapshot writers remain importable; only stdio snapshots are
// accepted.
func FromYashSnapshot(raw []byte, idOverride string, now time.Time) (serverID string, srv Server, err error) {
	top, err := decodeObject(raw, "snapshot")
	if err != nil {
		return "", Server{}, err
	}
	if err := requireVersion(top, "schema_version", 1); err != nil {
		return "", Server{}, err
	}
	if err := requireVersion(top, "hash_model_version", 1); err != nil {
		return "", Server{}, err
	}

	id := idOverride
	if rawID, ok := top["server_id"]; ok {
		parsed, err := decodeString(rawID)
		if err != nil {
			return "", Server{}, errors.New("server_id must be a string")
		}
		if id == "" {
			id = parsed
		}
	}
	if strings.TrimSpace(id) == "" {
		return "", Server{}, errors.New("server_id must not be empty")
	}

	transport, err := requiredString(top, "transport")
	if err != nil {
		return "", Server{}, err
	}
	if transport != transportStdio {
		return "", Server{}, fmt.Errorf("transport %q is not supported: only stdio snapshots can be imported", transport)
	}

	connection, err := requiredString(top, "connection")
	if err != nil {
		return "", Server{}, err
	}
	if strings.TrimSpace(connection) == "" {
		return "", Server{}, errors.New("connection must not be empty")
	}
	parts, err := splitCommandLine(connection)
	if err != nil {
		return "", Server{}, fmt.Errorf("connection: %w", err)
	}

	rawTools, ok := top["tools"]
	if !ok {
		return "", Server{}, errors.New("missing tools")
	}
	entries, err := decodeObject(rawTools, "tools")
	if err != nil {
		return "", Server{}, err
	}
	if len(entries) == 0 {
		return "", Server{}, errors.New("tools must not be empty")
	}
	names := make([]string, 0, len(entries))
	for name := range entries {
		names = append(names, name)
	}
	slices.Sort(names)

	tools := make([]lock.ToolHashes, 0, len(names))
	for _, name := range names {
		hashes, err := importYashTool(name, entries[name])
		if err != nil {
			return "", Server{}, fmt.Errorf("tool %q: %w", name, err)
		}
		tools = append(tools, hashes)
	}

	srv = Server{
		Transport: transportStdio,
		Command:   parts[0],
		Identity: lock.Identity{
			ServerName:       id,
			ServerVersion:    ImportedServerVersion,
			ProtocolVersions: []string{ImportedProtocolVersion},
		},
		Approved: Approved{
			By:     yashApprovedBy,
			At:     now.UTC().Format(time.RFC3339),
			Method: yashApprovedMethod,
		},
		Tools: tools,
	}
	if len(parts) > 1 {
		srv.Args = parts[1:]
	}
	if err := srv.validate(); err != nil {
		return "", Server{}, fmt.Errorf("imported snapshot is not a valid server: %w", err)
	}
	return id, srv, nil
}

func importYashTool(name string, raw json.RawMessage) (lock.ToolHashes, error) {
	if strings.TrimSpace(name) == "" {
		return lock.ToolHashes{}, errors.New("tool name must not be empty")
	}
	fields, err := decodeObject(raw, "tool entry")
	if err != nil {
		return lock.ToolHashes{}, err
	}
	toolName, err := requiredString(fields, "tool_name")
	if err != nil {
		return lock.ToolHashes{}, err
	}
	if toolName != name {
		return lock.ToolHashes{}, fmt.Errorf("tool_name %q does not match entry key %q", toolName, name)
	}

	description, hasDescription := fields["raw_description"]
	schema, hasSchema := fields["raw_schema"]
	annotations, hasAnnotations := fields["raw_annotations"]
	for _, field := range []struct {
		present bool
		name    string
	}{
		{hasDescription, "raw_description"},
		{hasSchema, "raw_schema"},
		{hasAnnotations, "raw_annotations"},
	} {
		if !field.present {
			return lock.ToolHashes{}, fmt.Errorf("snapshot lacks raw fields: missing %s", field.name)
		}
	}

	reconstructed := make(map[string]json.RawMessage, 4)
	nameJSON, err := json.Marshal(name)
	if err != nil {
		return lock.ToolHashes{}, fmt.Errorf("encode tool name: %w", err)
	}
	reconstructed["name"] = nameJSON
	if !isJSONNull(description) {
		if _, err := decodeString(description); err != nil {
			return lock.ToolHashes{}, errors.New("raw_description must be a string or null")
		}
		reconstructed["description"] = bytes.TrimSpace(description)
	}
	reconstructed["inputSchema"] = bytes.TrimSpace(schema)
	if !isJSONNull(annotations) {
		trimmed := bytes.TrimSpace(annotations)
		if len(trimmed) == 0 || trimmed[0] != '{' {
			return lock.ToolHashes{}, errors.New("raw_annotations must be a JSON object or null")
		}
		reconstructed["annotations"] = trimmed
	}

	rawTool, err := json.Marshal(reconstructed)
	if err != nil {
		return lock.ToolHashes{}, fmt.Errorf("reconstruct tool: %w", err)
	}
	hashes, err := lock.HashTool(rawTool)
	if err != nil {
		return lock.ToolHashes{}, err
	}
	return hashes, nil
}

func decodeObject(raw json.RawMessage, what string) (map[string]json.RawMessage, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, fmt.Errorf("%s must be a JSON object", what)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &fields); err != nil {
		return nil, fmt.Errorf("%s: %w", what, err)
	}
	return fields, nil
}

func decodeString(raw json.RawMessage) (string, error) {
	var s *string
	if err := json.Unmarshal(raw, &s); err != nil || s == nil {
		return "", errors.New("must be a string")
	}
	return *s, nil
}

func requiredString(fields map[string]json.RawMessage, key string) (string, error) {
	raw, ok := fields[key]
	if !ok {
		return "", fmt.Errorf("missing %s", key)
	}
	s, err := decodeString(raw)
	if err != nil {
		return "", fmt.Errorf("%s %w", key, err)
	}
	return s, nil
}

func requireVersion(fields map[string]json.RawMessage, key string, want int) error {
	raw, ok := fields[key]
	if !ok {
		return fmt.Errorf("missing %s (want %d)", key, want)
	}
	var got int
	if err := json.Unmarshal(raw, &got); err != nil {
		return fmt.Errorf("%s must be %d", key, want)
	}
	if got != want {
		return fmt.Errorf("%s must be %d, got %d", key, want, got)
	}
	return nil
}

func isJSONNull(raw json.RawMessage) bool {
	return bytes.Equal(bytes.TrimSpace(raw), []byte("null"))
}

// splitCommandLine parses a stdio connection string into command and arguments.
// Whitespace separates arguments, single and double quotes group, and a
// backslash escapes the next character outside quotes. Inside double quotes a
// backslash only escapes '"' and '\', so quoted Windows paths keep their
// separators.
func splitCommandLine(line string) ([]string, error) {
	var (
		args    []string
		current strings.Builder
		state   byte
		started bool
	)
	flush := func() {
		if started {
			args = append(args, current.String())
			current.Reset()
			started = false
		}
	}

	for i := 0; i < len(line); i++ {
		c := line[i]
		switch state {
		case '\'':
			if c == '\'' {
				state = 0
			} else {
				current.WriteByte(c)
			}
		case '"':
			switch c {
			case '"':
				state = 0
			case '\\':
				if i+1 < len(line) && (line[i+1] == '"' || line[i+1] == '\\') {
					i++
					current.WriteByte(line[i])
				} else {
					current.WriteByte(c)
				}
			default:
				current.WriteByte(c)
			}
		default:
			switch {
			case isASCIISpace(c):
				flush()
			case c == '\'' || c == '"':
				state = c
				started = true
			case c == '\\':
				if i+1 >= len(line) {
					return nil, errors.New("trailing backslash")
				}
				i++
				current.WriteByte(line[i])
				started = true
			default:
				current.WriteByte(c)
				started = true
			}
		}
	}
	switch state {
	case '\'':
		return nil, errors.New("unterminated single quote")
	case '"':
		return nil, errors.New("unterminated double quote")
	}
	flush()
	if len(args) == 0 {
		return nil, errors.New("empty command")
	}
	if args[0] == "" {
		return nil, errors.New("command must not be empty")
	}
	return args, nil
}

func isASCIISpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\v' || c == '\f'
}
