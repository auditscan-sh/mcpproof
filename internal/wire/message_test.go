package wire

import (
	"bytes"
	"encoding/json"
	"sort"
	"strings"
	"testing"
)

func mustParse(t *testing.T, frame string) *Message {
	t.Helper()
	m, err := Parse([]byte(frame))
	if err != nil {
		t.Fatalf("Parse(%q) error = %v", frame, err)
	}
	if m == nil {
		t.Fatalf("Parse(%q) returned nil message", frame)
	}
	return m
}

func TestParseRequest(t *testing.T) {
	frame := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"text":"hi"}}}` + "\n"
	m := mustParse(t, frame)

	if m.Kind() != KindRequest || !m.IsRequest() || m.IsNotification() || m.IsResponse() {
		t.Fatalf("classification = (%q, request=%v notification=%v response=%v), want request",
			m.Kind(), m.IsRequest(), m.IsNotification(), m.IsResponse())
	}
	if m.JSONRPC != "2.0" {
		t.Errorf("JSONRPC = %q, want \"2.0\"", m.JSONRPC)
	}
	if !m.HasID || string(m.ID) != "1" || m.IDKey() != "1" {
		t.Errorf("id = (has=%v raw=%q key=%q), want raw 1", m.HasID, m.ID, m.IDKey())
	}
	if m.Method != "tools/call" {
		t.Errorf("Method = %q, want tools/call", m.Method)
	}
	if want := `{"name":"echo","arguments":{"text":"hi"}}`; string(m.Params) != want {
		t.Errorf("Params = %q, want %q", m.Params, want)
	}
	if m.Result != nil || m.Error != nil {
		t.Errorf("Result = %q, Error = %q, want both nil on a request", m.Result, m.Error)
	}
	if m.Unknown != nil {
		t.Errorf("Unknown = %v, want nil", m.Unknown)
	}
	if want := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"text":"hi"}}}`; string(m.Raw) != want {
		t.Errorf("Raw = %q, want %q", m.Raw, want)
	}
}

func TestParseRequestIDAndParamsForms(t *testing.T) {
	tests := []struct {
		name       string
		frame      string
		wantID     string
		wantParams string
		paramsSet  bool
	}{
		{
			name:   "null id is still a request",
			frame:  `{"jsonrpc":"2.0","id":null,"method":"ping"}`,
			wantID: "null",
		},
		{
			name:       "params null is kept",
			frame:      `{"jsonrpc":"2.0","id":9,"method":"ping","params":null}`,
			wantID:     "9",
			wantParams: "null",
			paramsSet:  true,
		},
		{
			name:       "params array",
			frame:      `{"jsonrpc":"2.0","id":"x","method":"tools/call","params":[1,2]}`,
			wantID:     `"x"`,
			wantParams: "[1,2]",
			paramsSet:  true,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m := mustParse(t, tc.frame)
			if !m.IsRequest() || m.Kind() != KindRequest {
				t.Fatalf("kind = %q, want request", m.Kind())
			}
			if !m.HasID || m.IDKey() != tc.wantID {
				t.Errorf("id = (has=%v key=%q), want %q", m.HasID, m.IDKey(), tc.wantID)
			}
			if m.Method != "ping" && m.Method != "tools/call" {
				t.Errorf("Method = %q, want ping or tools/call", m.Method)
			}
			if tc.paramsSet {
				if string(m.Params) != tc.wantParams {
					t.Errorf("Params = %q, want %q", m.Params, tc.wantParams)
				}
			} else if m.Params != nil {
				t.Errorf("Params = %q, want nil when absent", m.Params)
			}
		})
	}
}

func TestParseNotification(t *testing.T) {
	tests := []struct {
		name       string
		frame      string
		wantMethod string
		wantParams string
		paramsSet  bool
	}{
		{
			name:       "no params",
			frame:      `{"jsonrpc":"2.0","method":"notifications/initialized"}`,
			wantMethod: "notifications/initialized",
		},
		{
			name:       "with params",
			frame:      `{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":99,"reason":"done"}}`,
			wantMethod: "notifications/cancelled",
			wantParams: `{"requestId":99,"reason":"done"}`,
			paramsSet:  true,
		},
		{
			name:       "params null",
			frame:      `{"jsonrpc":"2.0","method":"notifications/progress","params":null}`,
			wantMethod: "notifications/progress",
			wantParams: "null",
			paramsSet:  true,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m := mustParse(t, tc.frame)
			if m.Kind() != KindNotification || !m.IsNotification() || m.IsRequest() || m.IsResponse() {
				t.Fatalf("classification = (%q, request=%v notification=%v response=%v), want notification",
					m.Kind(), m.IsRequest(), m.IsNotification(), m.IsResponse())
			}
			if m.HasID || m.ID != nil || m.IDKey() != "" {
				t.Errorf("id = (has=%v raw=%q key=%q), want absent", m.HasID, m.ID, m.IDKey())
			}
			if m.Method != tc.wantMethod {
				t.Errorf("Method = %q, want %q", m.Method, tc.wantMethod)
			}
			if tc.paramsSet {
				if string(m.Params) != tc.wantParams {
					t.Errorf("Params = %q, want %q", m.Params, tc.wantParams)
				}
			} else if m.Params != nil {
				t.Errorf("Params = %q, want nil when absent", m.Params)
			}
		})
	}
}

func TestParseResponse(t *testing.T) {
	tests := []struct {
		name       string
		frame      string
		wantID     string
		wantResult string
		wantError  string
	}{
		{
			name:       "result object",
			frame:      `{"jsonrpc":"2.0","id":"abc","result":{"content":[{"type":"text","text":"ok"}],"isError":false}}`,
			wantID:     `"abc"`,
			wantResult: `{"content":[{"type":"text","text":"ok"}],"isError":false}`,
		},
		{
			name:       "null result is a result",
			frame:      `{"jsonrpc":"2.0","id":1,"result":null}`,
			wantID:     "1",
			wantResult: "null",
		},
		{
			name:      "error with numeric id",
			frame:     `{"jsonrpc":"2.0","id":5,"error":{"code":-32601,"message":"method not found"}}`,
			wantID:    "5",
			wantError: `{"code":-32601,"message":"method not found"}`,
		},
		{
			name:      "error with null id",
			frame:     `{"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"parse error"}}`,
			wantID:    "null",
			wantError: `{"code":-32700,"message":"parse error"}`,
		},
		{
			name:       "array result",
			frame:      `{"jsonrpc":"2.0","id":0,"result":[1,2,3]}`,
			wantID:     "0",
			wantResult: "[1,2,3]",
		},
		{
			name:      "null error value counts as error member",
			frame:     `{"jsonrpc":"2.0","id":2,"error":null}`,
			wantID:    "2",
			wantError: "null",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m := mustParse(t, tc.frame)
			if m.Kind() != KindResponse || !m.IsResponse() || m.IsRequest() || m.IsNotification() {
				t.Fatalf("classification = (%q, request=%v notification=%v response=%v), want response",
					m.Kind(), m.IsRequest(), m.IsNotification(), m.IsResponse())
			}
			if !m.HasID || m.IDKey() != tc.wantID {
				t.Errorf("id = (has=%v key=%q), want %q", m.HasID, m.IDKey(), tc.wantID)
			}
			if m.Method != "" {
				t.Errorf("Method = %q, want empty", m.Method)
			}
			if m.Params != nil {
				t.Errorf("Params = %q, want nil", m.Params)
			}
			if tc.wantResult == "" {
				if m.Result != nil {
					t.Errorf("Result = %q, want nil", m.Result)
				}
			} else if string(m.Result) != tc.wantResult {
				t.Errorf("Result = %q, want %q", m.Result, tc.wantResult)
			}
			if tc.wantError == "" {
				if m.Error != nil {
					t.Errorf("Error = %q, want nil", m.Error)
				}
			} else if string(m.Error) != tc.wantError {
				t.Errorf("Error = %q, want %q", m.Error, tc.wantError)
			}
			if m.Unknown != nil {
				t.Errorf("Unknown = %v, want nil", m.Unknown)
			}
		})
	}
}

func TestParseIDFormsPreserved(t *testing.T) {
	ids := []string{
		"0", "1", "-7", "1.5", "1e3",
		`"abc"`, `"a\"b"`, `""`, "null",
	}
	for _, id := range ids {
		t.Run(id, func(t *testing.T) {
			req := `{"jsonrpc":"2.0","id":` + id + `,"method":"ping"}`
			m := mustParse(t, req)
			if !m.IsRequest() || !m.HasID {
				t.Fatalf("request with id %s classified as %q (HasID=%v)", id, m.Kind(), m.HasID)
			}
			if string(m.ID) != id || m.IDKey() != id {
				t.Errorf("request id = (raw=%q key=%q), want %q", m.ID, m.IDKey(), id)
			}

			resp := `{"jsonrpc":"2.0","id":` + id + `,"result":{}}`
			m = mustParse(t, resp)
			if !m.IsResponse() || !m.HasID {
				t.Fatalf("response with id %s classified as %q (HasID=%v)", id, m.Kind(), m.HasID)
			}
			if string(m.ID) != id || m.IDKey() != id {
				t.Errorf("response id = (raw=%q key=%q), want %q", m.ID, m.IDKey(), id)
			}
		})
	}
}

func TestParseUnknownFields(t *testing.T) {
	t.Run("request", func(t *testing.T) {
		frame := `{"jsonrpc":"2.0","id":1,"method":"ping","x-trace":{"id":9},"_meta":{"progressToken":"p"},"z":[1,2,3]}`
		m := mustParse(t, frame)
		if !m.IsRequest() {
			t.Fatalf("kind = %q, want request", m.Kind())
		}
		wantKeys := []string{"_meta", "x-trace", "z"}
		wantValues := map[string]string{
			"_meta":   `{"progressToken":"p"}`,
			"x-trace": `{"id":9}`,
			"z":       `[1,2,3]`,
		}
		if len(m.Unknown) != len(wantKeys) {
			t.Fatalf("Unknown has %d entries (%v), want %d", len(m.Unknown), m.Unknown, len(wantKeys))
		}
		gotKeys := make([]string, 0, len(m.Unknown))
		for k := range m.Unknown {
			gotKeys = append(gotKeys, k)
		}
		sort.Strings(gotKeys)
		for i, k := range wantKeys {
			if gotKeys[i] != k {
				t.Errorf("sorted Unknown keys = %v, want %v", gotKeys, wantKeys)
				break
			}
		}
		for k, want := range wantValues {
			if got := string(m.Unknown[k]); got != want {
				t.Errorf("Unknown[%q] = %q, want %q", k, got, want)
			}
		}
		for _, standard := range []string{"jsonrpc", "id", "method", "params", "result", "error"} {
			if _, ok := m.Unknown[standard]; ok {
				t.Errorf("standard member %q leaked into Unknown", standard)
			}
		}
		if m.Method != "ping" {
			t.Errorf("Method = %q, want ping", m.Method)
		}
	})

	t.Run("notification", func(t *testing.T) {
		frame := `{"jsonrpc":"2.0","method":"notifications/initialized","_meta":{"trace":"t"}}`
		m := mustParse(t, frame)
		if !m.IsNotification() {
			t.Fatalf("kind = %q, want notification", m.Kind())
		}
		if len(m.Unknown) != 1 || string(m.Unknown["_meta"]) != `{"trace":"t"}` {
			t.Errorf("Unknown = %v, want only _meta", m.Unknown)
		}
	})

	t.Run("response", func(t *testing.T) {
		frame := `{"jsonrpc":"2.0","id":"r","result":{"ok":true},"x-server":"v","x-count":2}`
		m := mustParse(t, frame)
		if !m.IsResponse() {
			t.Fatalf("kind = %q, want response", m.Kind())
		}
		if len(m.Unknown) != 2 {
			t.Fatalf("Unknown = %v, want 2 entries", m.Unknown)
		}
		if got := string(m.Unknown["x-server"]); got != `"v"` {
			t.Errorf("Unknown[x-server] = %q, want %q", got, `"v"`)
		}
		if got := string(m.Unknown["x-count"]); got != "2" {
			t.Errorf("Unknown[x-count] = %q, want 2", got)
		}
		if string(m.Result) != `{"ok":true}` {
			t.Errorf("Result = %q, want the untouched result", m.Result)
		}
	})
}

func TestParseLineEndingAndWhitespaceHandling(t *testing.T) {
	tests := []struct {
		name       string
		frame      string
		wantRaw    string
		wantKey    string
		wantKind   Kind
		wantNoCRLF bool
	}{
		{
			name:       "lf stripped from raw",
			frame:      `{"jsonrpc":"2.0","method":"notifications/initialized"}` + "\n",
			wantRaw:    `{"jsonrpc":"2.0","method":"notifications/initialized"}`,
			wantKind:   KindNotification,
			wantNoCRLF: true,
		},
		{
			name:       "crlf stripped from raw",
			frame:      `{"jsonrpc":"2.0","id":1,"result":{}}` + "\r\n",
			wantRaw:    `{"jsonrpc":"2.0","id":1,"result":{}}`,
			wantKey:    "1",
			wantKind:   KindResponse,
			wantNoCRLF: true,
		},
		{
			name:       "repeated trailing crlf stripped",
			frame:      `{"jsonrpc":"2.0","id":2,"method":"ping"}` + "\r\n\r\n",
			wantRaw:    `{"jsonrpc":"2.0","id":2,"method":"ping"}`,
			wantKey:    "2",
			wantKind:   KindRequest,
			wantNoCRLF: true,
		},
		{
			name:     "no terminator at all",
			frame:    `{"jsonrpc":"2.0","id":3,"method":"ping"}`,
			wantRaw:  `{"jsonrpc":"2.0","id":3,"method":"ping"}`,
			wantKey:  "3",
			wantKind: KindRequest,
		},
		{
			name:     "trailing spaces are content and preserved",
			frame:    `{"jsonrpc":"2.0","method":"notifications/initialized"} ` + "\n",
			wantRaw:  `{"jsonrpc":"2.0","method":"notifications/initialized"} `,
			wantKind: KindNotification,
		},
		{
			name:     "leading and internal whitespace preserved",
			frame:    `  { "jsonrpc" : "2.0" , "id" : 1 , "result" : { } }  ` + "\n",
			wantRaw:  `  { "jsonrpc" : "2.0" , "id" : 1 , "result" : { } }  `,
			wantKey:  "1",
			wantKind: KindResponse,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m := mustParse(t, tc.frame)
			if m.Kind() != tc.wantKind {
				t.Errorf("Kind = %q, want %q", m.Kind(), tc.wantKind)
			}
			if string(m.Raw) != tc.wantRaw {
				t.Errorf("Raw = %q, want %q", m.Raw, tc.wantRaw)
			}
			if m.IDKey() != tc.wantKey {
				t.Errorf("IDKey = %q, want %q", m.IDKey(), tc.wantKey)
			}
			if tc.wantNoCRLF && strings.ContainsAny(string(m.Raw), "\r\n") {
				t.Errorf("Raw = %q still contains CR or LF", m.Raw)
			}
		})
	}
}

func TestParseUnicodePreserved(t *testing.T) {
	frame := `{"jsonrpc":"2.0","id":"é","method":"tools/call","params":{"text":"日本語"}}`
	m := mustParse(t, frame)
	if string(m.Raw) != frame {
		t.Errorf("Raw = %q, want %q", m.Raw, frame)
	}
	if m.IDKey() != `"é"` {
		t.Errorf("IDKey = %q, want %q", m.IDKey(), `"é"`)
	}
	var params struct {
		Text string `json:"text"`
	}
	if err := json.Unmarshal(m.Params, &params); err != nil {
		t.Fatalf("unmarshal Params: %v", err)
	}
	if params.Text != "日本語" {
		t.Errorf("params.text = %q, want 日本語", params.Text)
	}
}

func TestParseRawIsIndependentCopy(t *testing.T) {
	input := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo"},"x-meta":{"k":"v"}}`)
	m, err := Parse(input)
	if err != nil {
		t.Fatalf("Parse error = %v", err)
	}
	wantRaw := append([]byte(nil), m.Raw...)

	for i := range input {
		input[i] = '#'
	}

	if !bytes.Equal(m.Raw, wantRaw) {
		t.Fatalf("Raw changed after mutating the input frame: got %q, want %q", m.Raw, wantRaw)
	}
	if m.Method != "tools/call" {
		t.Errorf("Method = %q after mutating input, want tools/call", m.Method)
	}
	if string(m.Params) != `{"name":"echo"}` {
		t.Errorf("Params = %q after mutating input, want original", m.Params)
	}
	if string(m.Unknown["x-meta"]) != `{"k":"v"}` {
		t.Errorf("Unknown[x-meta] = %q after mutating input, want original", m.Unknown["x-meta"])
	}
}

func TestParseNilMethodsAndKind(t *testing.T) {
	var nilMsg *Message
	if nilMsg.IsRequest() || nilMsg.IsNotification() || nilMsg.IsResponse() || nilMsg.Kind() != "" || nilMsg.IDKey() != "" {
		t.Fatal("nil *Message helpers must return zero values")
	}
	// A manually built Message has no classification until Parse assigns one.
	manual := &Message{Method: "ping", HasID: true, ID: json.RawMessage("1")}
	if manual.IsRequest() || manual.IsNotification() || manual.IsResponse() || manual.Kind() != "" {
		t.Fatal("Message without Parse classification should not report a kind")
	}
}

func TestParseRejectsInvalidMessages(t *testing.T) {
	tests := []struct {
		name  string
		frame string
	}{
		{"empty", ""},
		{"only newline", "\n"},
		{"only whitespace", "   \r\n"},
		{"truncated object", `{"jsonrpc":"2.0"`},
		{"trailing garbage", `{"jsonrpc":"2.0","id":1,"method":"ping"} junk`},
		{"batch array", `[{"jsonrpc":"2.0","id":1,"method":"ping"}]`},
		{"empty batch", `[]`},
		{"bare string", `"hello"`},
		{"bare number", `42`},
		{"bare bool", `true`},
		{"null", `null`},
		{"missing jsonrpc", `{"id":1,"method":"ping"}`},
		{"old jsonrpc", `{"jsonrpc":"1.0","id":1,"method":"ping"}`},
		{"wrong jsonrpc case", `{"jsonrpc":"2.0 ","id":1,"method":"ping"}`},
		{"numeric jsonrpc", `{"jsonrpc":2.0,"id":1,"method":"ping"}`},
		{"null jsonrpc", `{"jsonrpc":null,"id":1,"method":"ping"}`},
		{"object jsonrpc", `{"jsonrpc":{},"id":1,"method":"ping"}`},
		{"method number", `{"jsonrpc":"2.0","id":1,"method":7}`},
		{"method null", `{"jsonrpc":"2.0","id":1,"method":null}`},
		{"method bool", `{"jsonrpc":"2.0","id":1,"method":true}`},
		{"method object", `{"jsonrpc":"2.0","id":1,"method":{}}`},
		{"method array", `{"jsonrpc":"2.0","id":1,"method":[]}`},
		{"empty method request", `{"jsonrpc":"2.0","id":1,"method":""}`},
		{"empty method notification", `{"jsonrpc":"2.0","method":""}`},
		{"response without id", `{"jsonrpc":"2.0","result":{}}`},
		{"error response without id", `{"jsonrpc":"2.0","error":{"code":-32600,"message":"bad"}}`},
		{"response with both result and error", `{"jsonrpc":"2.0","id":1,"result":{},"error":{"code":-1,"message":"x"}}`},
		{"request with result", `{"jsonrpc":"2.0","id":1,"method":"ping","result":{}}`},
		{"request with error", `{"jsonrpc":"2.0","id":1,"method":"ping","error":{"code":-1,"message":"x"}}`},
		{"notification with result", `{"jsonrpc":"2.0","method":"notifications/initialized","result":{}}`},
		{"request with result and error", `{"jsonrpc":"2.0","id":1,"method":"ping","result":{},"error":{"code":-1,"message":"x"}}`},
		{"response with neither result nor error", `{"jsonrpc":"2.0","id":1}`},
		{"response with neither and null id", `{"jsonrpc":"2.0","id":null}`},
		{"no method with only params", `{"jsonrpc":"2.0","id":1,"params":{}}`},
		{"no method and no id", `{"jsonrpc":"2.0"}`},
		{"result value is invalid json", `{"jsonrpc":"2.0","id":1,"result":{bad}}`},
		{"params value is invalid json", `{"jsonrpc":"2.0","id":1,"method":"ping","params":{bad}}`},
		{"unknown value is invalid json", `{"jsonrpc":"2.0","id":1,"method":"ping","x":{bad}}`},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m, err := Parse([]byte(tc.frame))
			if err == nil {
				t.Fatalf("Parse(%q) = %+v, nil error; want rejection", tc.frame, m)
			}
			if m != nil {
				t.Errorf("Parse(%q) returned non-nil message alongside error", tc.frame)
			}
		})
	}
}

func TestCanonicalIDKeyEquivalentForms(t *testing.T) {
	groups := [][]string{
		{`2`, `2.0`, `2e0`, `20e-1`},
		{`"a"`, `"\u0061"`, `"\u0061"`},
		{`"a\"b"`, `"a\u0022b"`},
		{`null`},
	}
	for gi, group := range groups {
		var want string
		for _, id := range group {
			req := mustParse(t, `{"jsonrpc":"2.0","id":`+id+`,"method":"ping"}`)
			got, err := req.CanonicalIDKey()
			if err != nil {
				t.Fatalf("group %d id %s: %v", gi, id, err)
			}
			if got == "" {
				t.Fatalf("group %d id %s produced empty key", gi, id)
			}
			if want == "" {
				want = got
			} else if got != want {
				t.Errorf("group %d id %s canonical key %q want %q", gi, id, got, want)
			}
			resp := mustParse(t, `{"jsonrpc":"2.0","id":`+id+`,"result":{}}`)
			rgot, err := resp.CanonicalIDKey()
			if err != nil || rgot != got {
				t.Errorf("group %d response id %s key=%q err=%v want %q", gi, id, rgot, err, got)
			}
		}
	}
	// Out-of-range numeric ids cannot be canonicalized and must error.
	req := mustParse(t, `{"jsonrpc":"2.0","id":1e400,"method":"ping"}`)
	if _, err := req.CanonicalIDKey(); err == nil {
		t.Fatal("1e400 id canonicalized without error")
	}
	var nilMsg *Message
	if key, err := nilMsg.CanonicalIDKey(); err != nil || key != "" {
		t.Fatalf("nil message key=%q err=%v", key, err)
	}
}
