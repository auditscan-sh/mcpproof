package main

import (
	"maps"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"
)

func FuzzParseCodexConfig(f *testing.F) {
	seeds := []string{
		"",
		"\n# comment only\n",
		"\ufeff[mcp_servers.bom]\ncommand = \"node\"\n",
		`# Codex config sample
model = "gpt-5"

[features]
some_flag = true

[mcp_servers.notes]
command = "uvx"
args = [
  "mcp-server-notes", # trailing comment
  "--flag",
]
env = { NOTES_TOKEN = "a", PLAIN = 'literal # not comment' }

[mcp_servers.notes.env]
EXTRA = "b"

[mcp_servers.remote]
url = "https://example.com/mcp"

[mcp_servers.remote.http_headers]
Authorization = "Bearer x"

[mcp_servers."quoted.name"]
command = "npx"
args = ["-y", "@scope/pkg"]

[mcp_servers.inline]
command = "python"
args = ['-c', "print(\"hi\")"]
env = { A = "1", FLAG = true }
headers = { "X-Custom" = "val" }
`,
		"[mcp_servers]\nnotes = { command = \"node\", args = [\"s.js\"], env = { K = \"V\" } }\n",
		"[[ignored.array_table]]\nname = \"x\"\n[mcp_servers.a]\ncommand = \"echo\"\n",
		"[mcp_servers.multi]\ncommand = \"\"\"line1\nline2\"\"\"\nurl = '''http://a/b'''\n",
		"[mcp_servers.escapes]\ncommand = \"a\\nb\\tc\\\"d\\\\e\\u0041\\U00000042\"\n",
		// Malformed / broken config fragments
		"\xff\xfe\x00",
		"[mcp_servers.notes\ncommand = \"python\"\n",
		"[[mcp_servers.notes\ncommand = \"python\"\n",
		"[]\n",
		"[mcp_servers.]\ncommand = \"python\"\n",
		"[mcp_servers.notes]\ncommand = \"python\n",
		"[mcp_servers.notes]\ncommand = 'unterminated\n",
		"[mcp_servers.notes]\nargs = [\"a\", \"b\"\n",
		"[mcp_servers.notes]\ncommand = \"python\"\nargs = [\"unterminated]\n",
		"[mcp_servers.notes]\ncommand = { bad = }\n",
		"[mcp_servers.notes]\nenv = { A = \"1\"\n",
		"[mcp_servers.notes]\ncommand = \"python\"\nargs = \"not-an-array\"\n",
		"[mcp_servers.notes]\nenv = [\"not-a-map\"]\n",
		"[mcp_servers.notes]\njust_a_key_without_equals\n",
		"[mcp_servers]\nnotes = \"not-an-inline-table\"\n",
		"[mcp_servers.deep]\nargs = [[[[[[[[[[[]]]]]]]]]]]\n",
		"[mcp_servers.deep]\nenv = {{{{{{{{{{}}}}}}}}}}\n",
	}
	for _, s := range seeds {
		f.Add([]byte(s))
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		servers, err := parseCodexConfig(data)
		trimmed := strings.TrimPrefix(string(data), "\ufeff")
		if !utf8.ValidString(trimmed) {
			if err == nil {
				t.Fatalf("parseCodexConfig accepted invalid UTF-8 (%x)", data)
			}
		}
		if err != nil {
			if err.Error() == "" {
				t.Fatalf("parseCodexConfig returned empty error message")
			}
			if servers != nil {
				t.Fatalf("parseCodexConfig returned non-nil servers alongside error %v", err)
			}
			return
		}
		if servers == nil {
			t.Fatalf("parseCodexConfig returned nil map with nil error")
		}
		for name, srv := range servers {
			if srv == nil {
				t.Fatalf("server %q is nil", name)
			}
		}
		// Parsing must be deterministic.
		again, err2 := parseCodexConfig(data)
		if err2 != nil {
			t.Fatalf("second parseCodexConfig failed after success: %v", err2)
		}
		if len(again) != len(servers) {
			t.Fatalf("nondeterministic server count: %d vs %d", len(servers), len(again))
		}
		for name, srv := range servers {
			other := again[name]
			if other == nil ||
				srv.Command != other.Command ||
				srv.URL != other.URL ||
				!slices.Equal(srv.Args, other.Args) ||
				!maps.Equal(srv.Env, other.Env) ||
				!maps.Equal(srv.Headers, other.Headers) {
				t.Fatalf("nondeterministic entry %q: %#v vs %#v", name, srv, other)
			}
		}
	})
}
