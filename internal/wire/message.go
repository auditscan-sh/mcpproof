package wire

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/auditscan-sh/mcpproof/internal/jcs"
)

// Kind classifies a parsed JSON-RPC 2.0 message.
type Kind string

const (
	KindRequest      Kind = "request"
	KindNotification Kind = "notification"
	KindResponse     Kind = "response"
)

// Message is a parsed JSON-RPC 2.0 frame. The Raw slices keep the exact bytes
// the peer sent so callers can forward or inspect fields without re-encoding.
type Message struct {
	JSONRPC string
	ID      json.RawMessage
	HasID   bool
	Method  string
	Params  json.RawMessage
	Result  json.RawMessage
	Error   json.RawMessage
	Unknown map[string]json.RawMessage
	Raw     []byte

	kind Kind
}

// rejectDuplicateMembers walks the already-validated JSON value with a byte
// scanner and rejects duplicate object member names at any depth. RFC 8259
// leaves duplicates undefined; allowing them lets different parsers disagree
// on which method/params were inspected. A hand scanner avoids json.Decoder
// token allocations on every scalar in large frames.
func rejectDuplicateMembers(raw []byte) error {
	s := jsonMemberScanner{data: raw}
	if err := s.value(0); err != nil {
		return err
	}
	return nil
}

type jsonMemberScanner struct {
	data []byte
	i    int
}

const maxJSONScanDepth = 10000

func (s *jsonMemberScanner) ws() {
	for s.i < len(s.data) {
		switch s.data[s.i] {
		case ' ', '\t', '\r', '\n':
			s.i++
		default:
			return
		}
	}
}

func (s *jsonMemberScanner) stringToken() (start, end int, err error) {
	if s.i >= len(s.data) || s.data[s.i] != '"' {
		return 0, 0, errors.New("object member name is not a string")
	}
	start = s.i
	s.i++
	for s.i < len(s.data) {
		switch s.data[s.i] {
		case '\\':
			s.i += 2
		case '"':
			s.i++
			return start, s.i, nil
		default:
			s.i++
		}
	}
	return 0, 0, errors.New("unterminated string while scanning JSON")
}

func (s *jsonMemberScanner) value(depth int) error {
	if depth > maxJSONScanDepth {
		return errors.New("JSON nesting too deep")
	}
	s.ws()
	if s.i >= len(s.data) {
		return errors.New("unexpected end of JSON")
	}
	switch s.data[s.i] {
	case '{':
		s.i++
		s.ws()
		if s.i < len(s.data) && s.data[s.i] == '}' {
			s.i++
			return nil
		}
		seen := map[string]struct{}{}
		for {
			s.ws()
			start, end, err := s.stringToken()
			if err != nil {
				return err
			}
			rawKey := s.data[start:end]
			var key string
			if bytes.IndexByte(rawKey, '\\') >= 0 {
				if err := json.Unmarshal(rawKey, &key); err != nil {
					return err
				}
			} else {
				key = string(rawKey[1 : len(rawKey)-1])
			}
			if _, dup := seen[key]; dup {
				return fmt.Errorf("duplicate object member %q", key)
			}
			seen[key] = struct{}{}
			s.ws()
			if s.i >= len(s.data) || s.data[s.i] != ':' {
				return errors.New("missing colon in JSON object")
			}
			s.i++
			if err := s.value(depth + 1); err != nil {
				return err
			}
			s.ws()
			if s.i >= len(s.data) {
				return errors.New("unterminated JSON object")
			}
			switch s.data[s.i] {
			case ',':
				s.i++
			case '}':
				s.i++
				return nil
			default:
				return errors.New("expected comma or closing brace in JSON object")
			}
		}
	case '[':
		s.i++
		s.ws()
		if s.i < len(s.data) && s.data[s.i] == ']' {
			s.i++
			return nil
		}
		for {
			if err := s.value(depth + 1); err != nil {
				return err
			}
			s.ws()
			if s.i >= len(s.data) {
				return errors.New("unterminated JSON array")
			}
			switch s.data[s.i] {
			case ',':
				s.i++
			case ']':
				s.i++
				return nil
			default:
				return errors.New("expected comma or closing bracket in JSON array")
			}
		}
	case '"':
		_, _, err := s.stringToken()
		return err
	default:
		for s.i < len(s.data) {
			switch s.data[s.i] {
			case ' ', '\t', '\r', '\n', ',', ']', '}':
				return nil
			default:
				s.i++
			}
		}
		return nil
	}
}

// Parse validates a single JSON-RPC 2.0 message. Trailing CR/LF framing is
// trimmed from Raw; all other bytes, including whitespace, are preserved.
// Top-level members outside the standard set are collected in Unknown so a
// relay can carry or inspect extensions without losing them.
func Parse(frame []byte) (*Message, error) {
	raw := bytes.Clone(bytes.TrimRight(frame, "\r\n"))

	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return nil, fmt.Errorf("wire: invalid JSON: %w", err)
	}
	// "null" unmarshals into a nil map without error, so nil means either null
	// or a non-object.
	if fields == nil {
		return nil, errors.New("wire: message must be a JSON object")
	}
	if err := rejectDuplicateMembers(raw); err != nil {
		return nil, fmt.Errorf("wire: %w", err)
	}

	m := &Message{Raw: raw}

	rawRPC, ok := fields["jsonrpc"]
	if !ok {
		return nil, errors.New("wire: missing jsonrpc version")
	}
	if err := json.Unmarshal(rawRPC, &m.JSONRPC); err != nil || m.JSONRPC != "2.0" {
		return nil, errors.New(`wire: jsonrpc must be "2.0"`)
	}

	if rawID, ok := fields["id"]; ok {
		m.HasID = true
		m.ID = rawID
	}

	if rawMethod, ok := fields["method"]; ok {
		trimmed := bytes.TrimSpace(rawMethod)
		if len(trimmed) == 0 || trimmed[0] != '"' {
			return nil, errors.New("wire: method must be a string")
		}
		if err := json.Unmarshal(trimmed, &m.Method); err != nil {
			return nil, errors.New("wire: method must be a string")
		}
		if m.Method == "" {
			return nil, errors.New("wire: method must not be empty")
		}
		// A request or notification cannot also carry a response member, and
		// result and error are mutually exclusive even when method is present.
		_, hasResult := fields["result"]
		_, hasError := fields["error"]
		if hasResult || hasError {
			return nil, errors.New("wire: message with method must not have result or error")
		}
		// Presence of the id member is what separates a request from a
		// notification, even when its value is null.
		if m.HasID {
			m.kind = KindRequest
		} else {
			m.kind = KindNotification
		}
	} else {
		_, hasResult := fields["result"]
		_, hasError := fields["error"]
		if !m.HasID {
			return nil, errors.New("wire: response is missing id")
		}
		if hasResult == hasError {
			return nil, errors.New("wire: response must have exactly one of result or error")
		}
		m.kind = KindResponse
	}

	m.Params = fields["params"]
	m.Result = fields["result"]
	m.Error = fields["error"]

	for key, value := range fields {
		switch key {
		case "jsonrpc", "id", "method", "params", "result", "error":
			continue
		}
		if m.Unknown == nil {
			m.Unknown = make(map[string]json.RawMessage)
		}
		m.Unknown[key] = value
	}

	return m, nil
}

// Kind returns the classification assigned by Parse.
func (m *Message) Kind() Kind {
	if m == nil {
		return ""
	}
	return m.kind
}

// IsRequest reports whether m is a request: a method with an id member.
func (m *Message) IsRequest() bool {
	return m != nil && m.kind == KindRequest
}

// IsNotification reports whether m is a notification: a method with no id.
func (m *Message) IsNotification() bool {
	return m != nil && m.kind == KindNotification
}

// IsResponse reports whether m is a response: an id and exactly one of result
// or error, with no method.
func (m *Message) IsResponse() bool {
	return m != nil && m.kind == KindResponse
}

// IDKey returns the raw JSON text of id, or "" when id is absent. It exists so
// callers and tests can key messages without re-encoding the id.
func (m *Message) IDKey() string {
	if m == nil || !m.HasID {
		return ""
	}
	return string(m.ID)
}

// CanonicalIDKey returns the RFC 8785 canonical JSON key for id, or "" when id
// is absent. Equivalent numeric forms (2, 2.0, 2e0) and equivalent string
// escapes normalize to the same key. It returns an error when the id cannot be
// canonicalized (for example an out-of-range number), so callers can fail
// closed rather than falling back to raw text.
func (m *Message) CanonicalIDKey() (string, error) {
	if m == nil || !m.HasID {
		return "", nil
	}
	canonical, err := jcs.CanonicalizeJSON(m.ID)
	if err != nil {
		return "", fmt.Errorf("wire: canonicalize id: %w", err)
	}
	return string(canonical), nil
}
