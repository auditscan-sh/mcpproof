package wire

import (
	"bytes"
	"encoding/json"
	"math"
	"strings"
	"testing"
)

func TestErrorCodeValues(t *testing.T) {
	tests := []struct {
		name string
		got  int
		want int
	}{
		{"CodeParseError", CodeParseError, -32700},
		{"CodeInvalidRequest", CodeInvalidRequest, -32600},
		{"CodeMethodNotFound", CodeMethodNotFound, -32601},
		{"CodeInvalidParams", CodeInvalidParams, -32602},
		{"CodeInternalError", CodeInternalError, -32603},
		{"CodeMessageTooLarge", CodeMessageTooLarge, -32010},
	}
	for _, tc := range tests {
		if tc.got != tc.want {
			t.Errorf("%s = %d, want %d", tc.name, tc.got, tc.want)
		}
	}
	if CodeMessageTooLarge > -32000 || CodeMessageTooLarge < -32099 {
		t.Errorf("CodeMessageTooLarge = %d, want a value in the server error range [-32099, -32000]", CodeMessageTooLarge)
	}
}

func TestErrorResponseExact(t *testing.T) {
	got := string(ErrorResponse(json.RawMessage("7"), CodeMethodNotFound, "method not found"))
	want := `{"jsonrpc":"2.0","id":7,"error":{"code":-32601,"message":"method not found"}}` + "\n"
	if got != want {
		t.Fatalf("ErrorResponse = %q, want %q", got, want)
	}

	m, err := Parse([]byte(got))
	if err != nil {
		t.Fatalf("Parse(ErrorResponse) error = %v", err)
	}
	if !m.IsResponse() || m.IDKey() != "7" || m.Result != nil {
		t.Fatalf("parsed response = (kind=%q id=%q result=%q), want error response with id 7", m.Kind(), m.IDKey(), m.Result)
	}
	var rpcErr struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal(m.Error, &rpcErr); err != nil {
		t.Fatalf("unmarshal error member: %v", err)
	}
	if rpcErr.Code != CodeMethodNotFound || rpcErr.Message != "method not found" {
		t.Errorf("error member = %+v, want code %d and message %q", rpcErr, CodeMethodNotFound, "method not found")
	}
}

func TestErrorResponseIDHandling(t *testing.T) {
	tests := []struct {
		name   string
		nilID  bool
		id     string
		wantID string
	}{
		{"nil id", true, "", "null"},
		{"empty id", false, "", "null"},
		{"whitespace id", false, "   ", "null"},
		{"numeric id", false, "7", "7"},
		{"numeric id with spaces", false, " 42 ", "42"},
		{"negative number", false, "-3.5", "-3.5"},
		{"exponent number", false, "1e3", "1e3"},
		{"string id", false, `"abc"`, `"abc"`},
		{"string id with spaces", false, ` "abc" `, `"abc"`},
		{"null id", false, "null", "null"},
		{"bool true", false, "true", "null"},
		{"bool false", false, "false", "null"},
		{"object id", false, `{}`, "null"},
		{"array id", false, `[1]`, "null"},
		{"truncated json", false, `{`, "null"},
		{"not json", false, "not-json", "null"},
		{"nan literal", false, "NaN", "null"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var id json.RawMessage
			if !tc.nilID {
				id = json.RawMessage(tc.id)
			}
			got := string(ErrorResponse(id, CodeInvalidRequest, "bad request"))
			want := `{"jsonrpc":"2.0","id":` + tc.wantID + `,"error":{"code":-32600,"message":"bad request"}}` + "\n"
			if got != want {
				t.Fatalf("ErrorResponse = %q, want %q", got, want)
			}
			if strings.Count(got, "\n") != 1 || !strings.HasSuffix(got, "\n") {
				t.Errorf("response is not a single newline-terminated line: %q", got)
			}
			m, err := Parse([]byte(got))
			if err != nil {
				t.Fatalf("Parse(ErrorResponse) error = %v", err)
			}
			if !m.IsResponse() || m.IDKey() != tc.wantID {
				t.Errorf("parsed id = %q, want %q", m.IDKey(), tc.wantID)
			}
		})
	}
}

func TestErrorResponseDoesNotEscapeMessage(t *testing.T) {
	message := `bad <tag> & "quote" \ path`
	got := string(ErrorResponse(json.RawMessage("1"), CodeParseError, message))
	if strings.Contains(got, `\u003c`) || strings.Contains(got, `\u0026`) || strings.Contains(got, `\u003e`) {
		t.Errorf("message was HTML-escaped: %q", got)
	}
	if !strings.Contains(got, `<tag>`) || !strings.Contains(got, `&`) {
		t.Errorf("message text missing from response: %q", got)
	}
	if strings.Count(got, "\n") != 1 || !strings.HasSuffix(got, "\n") {
		t.Errorf("response is not a single newline-terminated line: %q", got)
	}
	m, err := Parse([]byte(got))
	if err != nil {
		t.Fatalf("Parse(ErrorResponse) error = %v", err)
	}
	var rpcErr struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal(m.Error, &rpcErr); err != nil {
		t.Fatalf("unmarshal error member: %v", err)
	}
	if rpcErr.Code != CodeParseError || rpcErr.Message != message {
		t.Errorf("error member = %+v, want code %d and message %q", rpcErr, CodeParseError, message)
	}
}

func TestResultResponse(t *testing.T) {
	type payload struct {
		OK bool `json:"ok"`
	}

	tests := []struct {
		name       string
		id         json.RawMessage
		result     any
		wantExact  string
		wantID     string
		wantResult string
	}{
		{
			name:       "empty struct result",
			id:         json.RawMessage("2"),
			result:     struct{}{},
			wantExact:  `{"jsonrpc":"2.0","id":2,"result":{}}` + "\n",
			wantID:     "2",
			wantResult: "{}",
		},
		{
			name:       "nil result becomes null",
			id:         json.RawMessage(`"x"`),
			result:     nil,
			wantExact:  `{"jsonrpc":"2.0","id":"x","result":null}` + "\n",
			wantID:     `"x"`,
			wantResult: "null",
		},
		{
			name:       "missing id falls back to null",
			id:         nil,
			result:     payload{OK: true},
			wantExact:  `{"jsonrpc":"2.0","id":null,"result":{"ok":true}}` + "\n",
			wantID:     "null",
			wantResult: `{"ok":true}`,
		},
		{
			name:       "invalid id falls back to null",
			id:         json.RawMessage("{bad"),
			result:     payload{OK: false},
			wantExact:  `{"jsonrpc":"2.0","id":null,"result":{"ok":false}}` + "\n",
			wantID:     "null",
			wantResult: `{"ok":false}`,
		},
		{
			name:       "map keys are sorted by encoding/json",
			id:         json.RawMessage("3"),
			result:     map[string]int{"b": 2, "a": 1},
			wantExact:  `{"jsonrpc":"2.0","id":3,"result":{"a":1,"b":2}}` + "\n",
			wantID:     "3",
			wantResult: `{"a":1,"b":2}`,
		},
		{
			name:       "raw result is passed through",
			id:         json.RawMessage("4"),
			result:     json.RawMessage(`{"content":[{"type":"text","text":"hi"}]}`),
			wantExact:  `{"jsonrpc":"2.0","id":4,"result":{"content":[{"type":"text","text":"hi"}]}}` + "\n",
			wantID:     "4",
			wantResult: `{"content":[{"type":"text","text":"hi"}]}`,
		},
		{
			name:       "result string is not html escaped",
			id:         json.RawMessage("5"),
			result:     "a < b & c > d",
			wantExact:  `{"jsonrpc":"2.0","id":5,"result":"a < b & c > d"}` + "\n",
			wantID:     "5",
			wantResult: `"a < b & c > d"`,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ResultResponse(tc.id, tc.result)
			if err != nil {
				t.Fatalf("ResultResponse error = %v", err)
			}
			if string(got) != tc.wantExact {
				t.Fatalf("ResultResponse = %q, want %q", got, tc.wantExact)
			}
			if strings.Count(string(got), "\n") != 1 || !strings.HasSuffix(string(got), "\n") {
				t.Errorf("response is not a single newline-terminated line: %q", got)
			}

			m, err := Parse(got)
			if err != nil {
				t.Fatalf("Parse(ResultResponse) error = %v", err)
			}
			if !m.IsResponse() || m.IDKey() != tc.wantID || m.Error != nil {
				t.Fatalf("parsed response = (kind=%q id=%q error=%q), want result response with id %s", m.Kind(), m.IDKey(), m.Error, tc.wantID)
			}
			if string(m.Result) != tc.wantResult {
				t.Errorf("parsed Result = %q, want %q", m.Result, tc.wantResult)
			}
		})
	}
}

func TestResultResponseErrors(t *testing.T) {
	tests := []struct {
		name   string
		result any
	}{
		{"channel", make(chan int)},
		{"func", func() {}},
		{"NaN", math.NaN()},
		{"positive infinity", math.Inf(1)},
		{"invalid raw message", json.RawMessage("{bad")},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ResultResponse(json.RawMessage("1"), tc.result)
			if err == nil {
				t.Fatalf("ResultResponse = %q, nil error; want marshal error", got)
			}
			if got != nil {
				t.Errorf("ResultResponse bytes = %q with error, want nil", got)
			}
		})
	}
}

func TestResponsesRoundTripThroughParse(t *testing.T) {
	// Both encoders must emit frames whose id bytes survive Parse byte for byte.
	ids := []string{`"abc"`, "0", "-1", "1.25", "null"}
	for _, id := range ids {
		errFrame := ErrorResponse(json.RawMessage(id), CodeInternalError, "internal error")
		resFrame, err := ResultResponse(json.RawMessage(id), map[string]bool{"ok": true})
		if err != nil {
			t.Fatalf("ResultResponse(id=%s) error = %v", id, err)
		}
		for _, frame := range [][]byte{errFrame, resFrame} {
			if !bytes.HasSuffix(frame, []byte("\n")) {
				t.Fatalf("frame %q lacks trailing newline", frame)
			}
			m, err := Parse(frame)
			if err != nil {
				t.Fatalf("Parse(%q) error = %v", frame, err)
			}
			if !m.IsResponse() || m.IDKey() != id {
				t.Errorf("Parse(%q) id = %q, want %q", frame, m.IDKey(), id)
			}
		}
	}
}
