package main

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"
)

// codexServerConfig is the subset of a Codex [mcp_servers.<name>] table that
// the read-only inventory needs.
type codexServerConfig struct {
	Command string
	Args    []string
	URL     string
	Env     map[string]string
	Headers map[string]string
}

func (s *codexServerConfig) setEnv(key, value string) {
	if s.Env == nil {
		s.Env = map[string]string{}
	}
	s.Env[key] = value
}

func (s *codexServerConfig) setHeader(key, value string) {
	if s.Headers == nil {
		s.Headers = map[string]string{}
	}
	s.Headers[key] = value
}

func ensureCodexServer(servers map[string]*codexServerConfig, name string) *codexServerConfig {
	srv, ok := servers[name]
	if !ok {
		srv = &codexServerConfig{}
		servers[name] = srv
	}
	return srv
}

// parseCodexConfig extracts [mcp_servers.<name>] entries from a Codex
// config.toml document. It implements only the TOML subset Codex uses for MCP
// server definitions (tables, basic/literal strings, string arrays and inline
// tables) and ignores all other tables. It never writes TOML.
func parseCodexConfig(data []byte) (map[string]*codexServerConfig, error) {
	text := strings.TrimPrefix(string(data), "\ufeff")
	if !utf8.ValidString(text) {
		return nil, errors.New("not valid UTF-8")
	}
	statements, err := splitTOMLStatements(text)
	if err != nil {
		return nil, err
	}
	servers := map[string]*codexServerConfig{}
	var table []string
	for _, stmt := range statements {
		stmt = strings.TrimSpace(stmt)
		if stmt == "" {
			continue
		}
		if strings.HasPrefix(stmt, "[[") {
			if !strings.HasSuffix(stmt, "]]") {
				return nil, fmt.Errorf("malformed table header %q", stmt)
			}
			if _, err := parseTOMLKeyPath(stmt[2 : len(stmt)-2]); err != nil {
				return nil, err
			}
			// Arrays of tables are not part of the Codex MCP server shape.
			table = nil
			continue
		}
		if strings.HasPrefix(stmt, "[") {
			if !strings.HasSuffix(stmt, "]") {
				return nil, fmt.Errorf("malformed table header %q", stmt)
			}
			name, err := parseTOMLKeyPath(stmt[1 : len(stmt)-1])
			if err != nil {
				return nil, err
			}
			table = name
			continue
		}
		keyText, valueText, ok := splitTOMLKeyValue(stmt)
		if !ok {
			return nil, fmt.Errorf("expected key = value, got %q", stmt)
		}
		keyPath, err := parseTOMLKeyPath(keyText)
		if err != nil {
			return nil, err
		}
		full := append(append([]string(nil), table...), keyPath...)
		if len(full) < 2 || full[0] != "mcp_servers" {
			continue
		}
		name := full[1]
		switch {
		case len(full) == 2:
			v, err := parseTOMLValue(valueText)
			if err != nil {
				return nil, fmt.Errorf("mcp_servers.%s: %w", name, err)
			}
			obj, ok := v.(map[string]any)
			if !ok {
				return nil, fmt.Errorf("mcp_servers.%s must be an inline table", name)
			}
			if err := applyCodexServerFields(ensureCodexServer(servers, name), obj); err != nil {
				return nil, fmt.Errorf("mcp_servers.%s: %w", name, err)
			}
		case len(full) == 3:
			srv := ensureCodexServer(servers, name)
			switch full[2] {
			case "command":
				s, err := tomlStringFromValue(valueText)
				if err != nil {
					return nil, fmt.Errorf("mcp_servers.%s.command: %w", name, err)
				}
				srv.Command = s
			case "url":
				s, err := tomlStringFromValue(valueText)
				if err != nil {
					return nil, fmt.Errorf("mcp_servers.%s.url: %w", name, err)
				}
				srv.URL = s
			case "args":
				v, err := parseTOMLValue(valueText)
				if err != nil {
					return nil, fmt.Errorf("mcp_servers.%s.args: %w", name, err)
				}
				args, err := tomlStringArray(v)
				if err != nil {
					return nil, fmt.Errorf("mcp_servers.%s.args: %w", name, err)
				}
				srv.Args = args
			case "env":
				v, err := parseTOMLValue(valueText)
				if err != nil {
					return nil, fmt.Errorf("mcp_servers.%s.env: %w", name, err)
				}
				m, err := tomlStringMap(v)
				if err != nil {
					return nil, fmt.Errorf("mcp_servers.%s.env: %w", name, err)
				}
				for k, val := range m {
					srv.setEnv(k, val)
				}
			case "http_headers", "headers":
				v, err := parseTOMLValue(valueText)
				if err != nil {
					return nil, fmt.Errorf("mcp_servers.%s.%s: %w", name, full[2], err)
				}
				m, err := tomlStringMap(v)
				if err != nil {
					return nil, fmt.Errorf("mcp_servers.%s.%s: %w", name, full[2], err)
				}
				for k, val := range m {
					srv.setHeader(k, val)
				}
			}
		case len(full) == 4 && full[2] == "env":
			s, err := tomlStringFromValue(valueText)
			if err != nil {
				return nil, fmt.Errorf("mcp_servers.%s.env.%s: %w", name, full[3], err)
			}
			ensureCodexServer(servers, name).setEnv(full[3], s)
		case len(full) == 4 && (full[2] == "http_headers" || full[2] == "headers"):
			s, err := tomlStringFromValue(valueText)
			if err != nil {
				return nil, fmt.Errorf("mcp_servers.%s.%s.%s: %w", name, full[2], full[3], err)
			}
			ensureCodexServer(servers, name).setHeader(full[3], s)
		}
	}
	return servers, nil
}

func applyCodexServerFields(srv *codexServerConfig, fields map[string]any) error {
	for key, raw := range fields {
		switch key {
		case "command":
			s, ok := tomlScalarString(raw)
			if !ok {
				return errors.New("command must be a string")
			}
			srv.Command = s
		case "url":
			s, ok := tomlScalarString(raw)
			if !ok {
				return errors.New("url must be a string")
			}
			srv.URL = s
		case "args":
			args, err := tomlStringArray(raw)
			if err != nil {
				return fmt.Errorf("args: %w", err)
			}
			srv.Args = args
		case "env":
			m, err := tomlStringMap(raw)
			if err != nil {
				return fmt.Errorf("env: %w", err)
			}
			for k, v := range m {
				srv.setEnv(k, v)
			}
		case "http_headers", "headers":
			m, err := tomlStringMap(raw)
			if err != nil {
				return fmt.Errorf("%s: %w", key, err)
			}
			for k, v := range m {
				srv.setHeader(k, v)
			}
		}
	}
	return nil
}

func tomlStringFromValue(valueText string) (string, error) {
	v, err := parseTOMLValue(valueText)
	if err != nil {
		return "", err
	}
	s, ok := tomlScalarString(v)
	if !ok {
		return "", errors.New("must be a string")
	}
	return s, nil
}

func tomlScalarString(v any) (string, bool) {
	switch t := v.(type) {
	case string:
		return t, true
	case bool:
		return strconv.FormatBool(t), true
	default:
		return "", false
	}
}

func tomlStringArray(v any) ([]string, error) {
	arr, ok := v.([]any)
	if !ok {
		return nil, errors.New("must be an array of strings")
	}
	out := make([]string, 0, len(arr))
	for i, item := range arr {
		s, ok := tomlScalarString(item)
		if !ok {
			return nil, fmt.Errorf("element %d must be a string", i)
		}
		out = append(out, s)
	}
	return out, nil
}

func tomlStringMap(v any) (map[string]string, error) {
	obj, ok := v.(map[string]any)
	if !ok {
		return nil, errors.New("must be a table")
	}
	out := make(map[string]string, len(obj))
	for k, raw := range obj {
		s, ok := tomlScalarString(raw)
		if !ok {
			return nil, fmt.Errorf("key %q must be a string", k)
		}
		out[k] = s
	}
	return out, nil
}

// splitTOMLStatements splits a TOML document into table headers and key/value
// statements. Comments are removed and newlines inside arrays/inline tables or
// multiline strings do not terminate a statement.
func splitTOMLStatements(text string) ([]string, error) {
	var stmts []string
	var cur strings.Builder
	depth := 0
	inBasic, inLiteral, inMLBasic, inMLLiteral := false, false, false, false
	finishLine := func() {
		if depth == 0 {
			if s := strings.TrimSpace(cur.String()); s != "" {
				stmts = append(stmts, s)
			}
			cur.Reset()
			return
		}
		cur.WriteByte('\n')
	}
	for i := 0; i < len(text); i++ {
		c := text[i]
		switch {
		case inMLBasic:
			if c == '\\' && i+1 < len(text) {
				cur.WriteByte(c)
				i++
				cur.WriteByte(text[i])
				continue
			}
			if strings.HasPrefix(text[i:], `"""`) {
				cur.WriteString(`"""`)
				i += 2
				inMLBasic = false
				continue
			}
			cur.WriteByte(c)
		case inMLLiteral:
			if strings.HasPrefix(text[i:], `'''`) {
				cur.WriteString(`'''`)
				i += 2
				inMLLiteral = false
				continue
			}
			cur.WriteByte(c)
		case inBasic:
			if c == '\n' || c == '\r' {
				return nil, errors.New("unterminated TOML string")
			}
			cur.WriteByte(c)
			if c == '\\' && i+1 < len(text) {
				i++
				cur.WriteByte(text[i])
				continue
			}
			if c == '"' {
				inBasic = false
			}
		case inLiteral:
			if c == '\n' || c == '\r' {
				return nil, errors.New("unterminated TOML string")
			}
			cur.WriteByte(c)
			if c == '\'' {
				inLiteral = false
			}
		case c == '#':
			for i < len(text) && text[i] != '\n' {
				i++
			}
			if i < len(text) {
				finishLine()
			}
		case strings.HasPrefix(text[i:], `"""`):
			inMLBasic = true
			cur.WriteString(`"""`)
			i += 2
		case strings.HasPrefix(text[i:], `'''`):
			inMLLiteral = true
			cur.WriteString(`'''`)
			i += 2
		case c == '"':
			inBasic = true
			cur.WriteByte(c)
		case c == '\'':
			inLiteral = true
			cur.WriteByte(c)
		case c == '[' || c == '{':
			depth++
			cur.WriteByte(c)
		case c == ']' || c == '}':
			depth--
			if depth < 0 {
				return nil, errors.New("unbalanced TOML brackets")
			}
			cur.WriteByte(c)
		case c == '\n':
			finishLine()
		case c == '\r':
			// Carriage returns are dropped; the following newline ends the line.
		default:
			cur.WriteByte(c)
		}
	}
	if inBasic || inLiteral || inMLBasic || inMLLiteral {
		return nil, errors.New("unterminated TOML string")
	}
	if depth != 0 {
		return nil, errors.New("unbalanced TOML brackets")
	}
	if s := strings.TrimSpace(cur.String()); s != "" {
		stmts = append(stmts, s)
	}
	return stmts, nil
}

// splitTOMLKeyValue splits "key = value" at the first '=' outside quotes.
func splitTOMLKeyValue(stmt string) (string, string, bool) {
	inBasic, inLiteral := false, false
	for i := 0; i < len(stmt); i++ {
		c := stmt[i]
		switch {
		case inBasic:
			if c == '\\' {
				i++
			} else if c == '"' {
				inBasic = false
			}
		case inLiteral:
			if c == '\'' {
				inLiteral = false
			}
		case c == '"':
			inBasic = true
		case c == '\'':
			inLiteral = true
		case c == '=':
			return strings.TrimSpace(stmt[:i]), strings.TrimSpace(stmt[i+1:]), true
		}
	}
	return "", "", false
}

// parseTOMLKeyPath parses a dotted TOML key or table name, unquoting quoted
// segments.
func parseTOMLKeyPath(s string) ([]string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, errors.New("empty TOML key")
	}
	var parts []string
	i := 0
	for {
		for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
			i++
		}
		if i >= len(s) {
			return nil, fmt.Errorf("invalid TOML key %q", s)
		}
		var part string
		switch s[i] {
		case '"':
			val, next, err := scanTOMLBasicString(s, i)
			if err != nil {
				return nil, err
			}
			part, i = val, next
		case '\'':
			val, next, err := scanTOMLLiteralString(s, i)
			if err != nil {
				return nil, err
			}
			part, i = val, next
		default:
			start := i
			for i < len(s) && s[i] != '.' && s[i] != ' ' && s[i] != '\t' {
				i++
			}
			part = s[start:i]
			if part == "" {
				return nil, fmt.Errorf("invalid TOML key %q", s)
			}
		}
		parts = append(parts, part)
		for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
			i++
		}
		if i >= len(s) {
			return parts, nil
		}
		if s[i] != '.' {
			return nil, fmt.Errorf("invalid TOML key %q", s)
		}
		i++
	}
}

type tomlParser struct {
	src string
	pos int
}

func parseTOMLValue(s string) (any, error) {
	p := &tomlParser{src: s}
	v, err := p.value()
	if err != nil {
		return nil, err
	}
	p.skipSpace()
	if p.pos != len(p.src) {
		return nil, fmt.Errorf("unexpected trailing characters %q", p.src[p.pos:])
	}
	return v, nil
}

func (p *tomlParser) skipSpace() {
	for p.pos < len(p.src) {
		switch p.src[p.pos] {
		case ' ', '\t', '\n', '\r':
			p.pos++
		default:
			return
		}
	}
}

func (p *tomlParser) value() (any, error) {
	p.skipSpace()
	if p.pos >= len(p.src) {
		return nil, errors.New("missing TOML value")
	}
	switch {
	case strings.HasPrefix(p.src[p.pos:], `"""`):
		return p.multilineString(`"""`)
	case strings.HasPrefix(p.src[p.pos:], `'''`):
		return p.multilineString(`'''`)
	case p.src[p.pos] == '"':
		val, next, err := scanTOMLBasicString(p.src, p.pos)
		if err != nil {
			return nil, err
		}
		p.pos = next
		return val, nil
	case p.src[p.pos] == '\'':
		val, next, err := scanTOMLLiteralString(p.src, p.pos)
		if err != nil {
			return nil, err
		}
		p.pos = next
		return val, nil
	case p.src[p.pos] == '[':
		return p.array()
	case p.src[p.pos] == '{':
		return p.inlineTable()
	default:
		start := p.pos
		for p.pos < len(p.src) && !strings.ContainsRune(",]}\n\r", rune(p.src[p.pos])) {
			p.pos++
		}
		raw := strings.TrimSpace(p.src[start:p.pos])
		if raw == "" {
			return nil, errors.New("missing TOML value")
		}
		switch raw {
		case "true":
			return true, nil
		case "false":
			return false, nil
		}
		return raw, nil
	}
}

func (p *tomlParser) multilineString(delim string) (string, error) {
	rest := p.src[p.pos+3:]
	idx := strings.Index(rest, delim)
	if idx < 0 {
		return "", errors.New("unterminated TOML multiline string")
	}
	content := rest[:idx]
	p.pos += 3 + idx + 3
	content = strings.TrimPrefix(content, "\r\n")
	content = strings.TrimPrefix(content, "\n")
	return content, nil
}

func (p *tomlParser) array() ([]any, error) {
	p.pos++ // '['
	out := []any{}
	for {
		p.skipSpace()
		if p.pos >= len(p.src) {
			return nil, errors.New("unterminated TOML array")
		}
		if p.src[p.pos] == ']' {
			p.pos++
			return out, nil
		}
		v, err := p.value()
		if err != nil {
			return nil, err
		}
		out = append(out, v)
		p.skipSpace()
		if p.pos >= len(p.src) {
			return nil, errors.New("unterminated TOML array")
		}
		switch p.src[p.pos] {
		case ',':
			p.pos++
		case ']':
			p.pos++
			return out, nil
		default:
			return nil, fmt.Errorf("expected ',' or ']' in TOML array, got %q", p.src[p.pos:])
		}
	}
}

func (p *tomlParser) inlineTable() (map[string]any, error) {
	p.pos++ // '{'
	out := map[string]any{}
	for {
		p.skipSpace()
		if p.pos >= len(p.src) {
			return nil, errors.New("unterminated TOML inline table")
		}
		if p.src[p.pos] == '}' {
			p.pos++
			return out, nil
		}
		keyText, next, err := scanInlineTableKey(p.src, p.pos)
		if err != nil {
			return nil, err
		}
		keyPath, err := parseTOMLKeyPath(keyText)
		if err != nil {
			return nil, err
		}
		p.pos = next
		v, err := p.value()
		if err != nil {
			return nil, err
		}
		out[strings.Join(keyPath, ".")] = v
		p.skipSpace()
		if p.pos >= len(p.src) {
			return nil, errors.New("unterminated TOML inline table")
		}
		switch p.src[p.pos] {
		case ',':
			p.pos++
		case '}':
			p.pos++
			return out, nil
		default:
			return nil, fmt.Errorf("expected ',' or '}' in TOML inline table, got %q", p.src[p.pos:])
		}
	}
}

func scanInlineTableKey(s string, pos int) (string, int, error) {
	start := pos
	inBasic, inLiteral := false, false
	for i := pos; i < len(s); i++ {
		c := s[i]
		switch {
		case inBasic:
			if c == '\\' {
				i++
			} else if c == '"' {
				inBasic = false
			}
		case inLiteral:
			if c == '\'' {
				inLiteral = false
			}
		case c == '"':
			inBasic = true
		case c == '\'':
			inLiteral = true
		case c == '=':
			return strings.TrimSpace(s[start:i]), i + 1, nil
		case c == '{' || c == '}' || c == ',':
			return "", pos, fmt.Errorf("invalid inline table key near %q", s[i:])
		}
	}
	return "", pos, errors.New("missing '=' in inline table")
}

func scanTOMLBasicString(s string, start int) (string, int, error) {
	for i := start + 1; i < len(s); i++ {
		c := s[i]
		if c == '\n' || c == '\r' {
			return "", start, errors.New("unterminated TOML string")
		}
		if c == '\\' {
			i++
			continue
		}
		if c == '"' {
			raw := s[start : i+1]
			val, err := strconv.Unquote(raw)
			if err != nil {
				return "", start, fmt.Errorf("invalid TOML string %s: %w", raw, err)
			}
			return val, i + 1, nil
		}
	}
	return "", start, errors.New("unterminated TOML string")
}

func scanTOMLLiteralString(s string, start int) (string, int, error) {
	end := strings.IndexByte(s[start+1:], '\'')
	if end < 0 {
		return "", start, errors.New("unterminated TOML string")
	}
	val := s[start+1 : start+1+end]
	if strings.ContainsAny(val, "\n\r") {
		return "", start, errors.New("unterminated TOML string")
	}
	return val, start + 1 + end + 1, nil
}
