package wire

import (
	"bytes"
	"encoding/json"
	"fmt"
)

// JSON-RPC 2.0 error codes. CodeMessageTooLarge sits in the implementation-
// defined server error range (-32000 to -32099), which the specification
// reserves for transport concerns like this one.
const (
	CodeParseError      = -32700
	CodeInvalidRequest  = -32600
	CodeMethodNotFound  = -32601
	CodeInvalidParams   = -32602
	CodeInternalError   = -32603
	CodeMessageTooLarge = -32010
)

type errorObject struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// ErrorResponse builds a compact JSON-RPC error response terminated by a
// newline. An absent or invalid id is reported as null, as JSON-RPC requires
// when the request id cannot be determined.
func ErrorResponse(id json.RawMessage, code int, message string) []byte {
	body := struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      json.RawMessage `json:"id"`
		Error   errorObject     `json:"error"`
	}{
		JSONRPC: "2.0",
		ID:      responseID(id),
		Error:   errorObject{Code: code, Message: message},
	}

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	// JSON-RPC messages are not HTML; escaping <, > or & would rewrite server text.
	enc.SetEscapeHTML(false)
	if err := enc.Encode(body); err != nil {
		// The fields above always encode. Keep the []byte contract total with a
		// valid frame if that ever stops being true.
		return []byte(`{"jsonrpc":"2.0","id":null,"error":{"code":-32603,"message":"internal error"}}` + "\n")
	}
	return buf.Bytes()
}

// ResultResponse builds a compact JSON-RPC success response terminated by a
// newline. It fails only when result cannot be marshaled.
func ResultResponse(id json.RawMessage, result any) ([]byte, error) {
	body := struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      json.RawMessage `json:"id"`
		Result  any             `json:"result"`
	}{
		JSONRPC: "2.0",
		ID:      responseID(id),
		Result:  result,
	}

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(body); err != nil {
		return nil, fmt.Errorf("wire: encode result response: %w", err)
	}
	return buf.Bytes(), nil
}

// responseID keeps raw ids that are JSON strings, numbers, or null and
// replaces anything else with null.
func responseID(id json.RawMessage) json.RawMessage {
	trimmed := bytes.TrimSpace(id)
	if len(trimmed) == 0 || !json.Valid(trimmed) {
		return json.RawMessage("null")
	}
	switch trimmed[0] {
	case '"', '-', '0', '1', '2', '3', '4', '5', '6', '7', '8', '9':
		return trimmed
	case 'n':
		if bytes.Equal(trimmed, []byte("null")) {
			return trimmed
		}
	}
	return json.RawMessage("null")
}
