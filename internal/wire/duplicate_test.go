package wire

import (
	"strings"
	"testing"
)

func TestParseRejectsDuplicateObjectMembers(t *testing.T) {
	cases := []string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","method":"tools/list","params":{}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"a","name":"b"}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"arguments":{"x":1,"x":2}}}`,
	}
	for _, raw := range cases {
		_, err := Parse([]byte(raw))
		if err == nil || !strings.Contains(err.Error(), "duplicate object member") {
			t.Errorf("Parse(%s) error = %v, want duplicate member error", raw, err)
		}
	}
}
