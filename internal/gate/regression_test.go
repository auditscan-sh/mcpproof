package gate

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/auditscan-sh/mcpproof/internal/transcript"
	"github.com/auditscan-sh/mcpproof/internal/wire"
)

func replyErrorDetails(t *testing.T, reply []byte) (json.RawMessage, int, string) {
	t.Helper()
	msg, err := wire.Parse(reply)
	if err != nil {
		t.Fatalf("parse error reply %q: %v", reply, err)
	}
	if !msg.IsResponse() || len(msg.Error) == 0 {
		t.Fatalf("not an error reply: %s", reply)
	}
	var e struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal(msg.Error, &e); err != nil {
		t.Fatalf("bad error object: %v", err)
	}
	return msg.ID, e.Code, e.Message
}

func TestGateCanonicalIDAssociation(t *testing.T) {
	cases := []struct {
		name   string
		reqID  string
		respID string
	}{
		{"numeric decimal", "2", "2.0"},
		{"numeric exponent", "2", "2e0"},
		{"numeric exponent shorthand", "2.0", "20e-1"},
		{"escaped string", `"\u0061"`, `"a"`},
		{"escaped quote string", `"a\u0022b"`, `"a\"b"`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t, ModeEnforce, nil)
			req := []byte(`{"jsonrpc":"2.0","id":` + tc.reqID + `,"method":"tools/call","params":{"name":"echo","arguments":{"text":"hi"}}}` + "\n")
			if act := f.doClient(t, req); act.Forward == nil {
				t.Fatalf("request not forwarded: %+v", act)
			}
			resp := []byte(`{"jsonrpc":"2.0","id":` + tc.respID + `,"result":{"content":[]}}` + "\n")
			act := f.doServer(t, resp)
			if act.Forward == nil || len(act.ClientReplies) != 0 {
				t.Fatalf("equivalent id response was not associated: %+v", act)
			}
			if f.gate.watermark != "tool_output" {
				t.Fatalf("watermark=%q want tool_output", f.gate.watermark)
			}
			if len(f.gate.pending) != 0 {
				t.Fatalf("pending not cleared: %v", f.gate.pending)
			}
		})
	}
}

func TestGateMalformedClientFrames(t *testing.T) {
	bad := []struct {
		name  string
		frame string
	}{
		{"invalid json", "{not json}\n"},
		{"batch array", `[{"jsonrpc":"2.0","id":1,"method":"ping"}]` + "\n"},
		{"missing jsonrpc", `{"id":1,"method":"tools/call","params":{"name":"echo","arguments":{}}}` + "\n"},
		{"tools/call notification", `{"jsonrpc":"2.0","method":"tools/call","params":{"name":"echo","arguments":{}}}` + "\n"},
		{"method plus result", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{}},"result":{}}` + "\n"},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t, ModeEnforce, nil)
			act := f.doClient(t, []byte(tc.frame))
			if act.Forward != nil || len(act.ClientReplies) != 1 {
				t.Fatalf("enforce must reject malformed client frame: %+v", act)
			}
			if _, code, _ := replyErrorDetails(t, act.ClientReplies[0]); code != wire.CodeParseError && code != wire.CodeInvalidRequest {
				t.Fatalf("unexpected error code %d", code)
			}
			if entries := checkReceipts(t, f); len(entries) != 0 {
				t.Fatalf("malformed wire frame should not emit a receipt: %+v", entries)
			}

			o := newFixture(t, ModeObserve, nil)
			oact := o.doClient(t, []byte(tc.frame))
			if string(oact.Forward) != tc.frame || len(oact.ClientReplies) != 0 {
				t.Fatalf("observe must forward malformed frame unchanged: %+v", oact)
			}
		})
	}
}

func TestGateMalformedServerFrames(t *testing.T) {
	bad := []struct {
		name  string
		frame string
	}{
		{"invalid json", "{not json}\n"},
		{"batch array", `[{"jsonrpc":"2.0","id":1,"result":{}}]` + "\n"},
		{"method plus result", `{"jsonrpc":"2.0","id":1,"method":"ping","result":{}}` + "\n"},
		{"result plus error", `{"jsonrpc":"2.0","id":1,"result":{},"error":{"code":-1,"message":"x"}}` + "\n"},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t, ModeEnforce, nil)
			act := f.doServer(t, []byte(tc.frame))
			if act.Forward != nil || len(act.ClientReplies) != 1 {
				t.Fatalf("enforce must reject malformed server frame: %+v", act)
			}
			if _, code, _ := replyErrorDetails(t, act.ClientReplies[0]); code != wire.CodeParseError {
				t.Fatalf("unexpected error code %d", code)
			}

			o := newFixture(t, ModeObserve, nil)
			oact := o.doServer(t, []byte(tc.frame))
			if string(oact.Forward) != tc.frame || len(oact.ClientReplies) != 0 {
				t.Fatalf("observe must forward malformed server frame unchanged: %+v", oact)
			}
		})
	}
	// A response with no matching pending request fails closed in enforce mode.
	f := newFixture(t, ModeEnforce, nil)
	act := f.doServer(t, resultFrame(99, "unsolicited"))
	if act.Forward != nil || len(act.ClientReplies) != 1 {
		t.Fatalf("unexpected server response must be rejected: %+v", act)
	}
	id, code, _ := replyErrorDetails(t, act.ClientReplies[0])
	if string(id) != "99" || code != wire.CodeInvalidRequest {
		t.Fatalf("unexpected reply id=%s code=%d", id, code)
	}
	o := newFixture(t, ModeObserve, nil)
	oact := o.doServer(t, resultFrame(99, "unsolicited"))
	if oact.Forward == nil || len(oact.ClientReplies) != 0 {
		t.Fatalf("observe must forward unexpected server response: %+v", oact)
	}
}

func TestGateInvalidToolCallExtractionFailsClosed(t *testing.T) {
	bad := []struct {
		name  string
		frame string
	}{
		{"non-object params array", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":[]}` + "\n"},
		{"non-object params string", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":"x"}` + "\n"},
		{"missing params", `{"jsonrpc":"2.0","id":1,"method":"tools/call"}` + "\n"},
		{"missing name", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{}}` + "\n"},
		{"blank name", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"   ","arguments":{}}}` + "\n"},
		{"non-string name", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":7,"arguments":{}}}` + "\n"},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t, ModeEnforce, nil)
			act := f.doClient(t, []byte(tc.frame))
			if act.Forward != nil || len(act.ClientReplies) != 1 {
				t.Fatalf("invalid tools/call must be denied: %+v", act)
			}
			if _, code, _ := replyErrorDetails(t, act.ClientReplies[0]); code != CodePolicyDenied {
				t.Fatalf("unexpected code %d", code)
			}
			entries := checkReceipts(t, f)
			if len(entries) != 1 || entries[0].Receipt.Decision != "deny" || entries[0].Receipt.MatchedRules[0] != "I1.manifest_drift" {
				t.Fatalf("unexpected receipt: %+v", entries)
			}
			assertNoSecret(t, f)

			o := newFixture(t, ModeObserve, nil)
			oact := o.doClient(t, []byte(tc.frame))
			if string(oact.Forward) != tc.frame || len(oact.ClientReplies) != 0 {
				t.Fatalf("observe must forward invalid call: %+v", oact)
			}
			oentries := checkReceipts(t, o)
			if len(oentries) != 1 || oentries[0].Receipt.Decision != "deny" || oentries[0].Receipt.Enforcing {
				t.Fatalf("observe invalid call receipt wrong: %+v", oentries)
			}
		})
	}
}

func TestGateLargeNumbersAndDeepNestingDoNotAbortExtraction(t *testing.T) {
	cases := []struct {
		name  string
		frame string
	}{
		{"large number in arguments", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"text":"hello","big":1e400}}}` + "\n"},
		{"large number in non-argument field", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"text":"hello"},"meta":1e400}}` + "\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t, ModeEnforce, nil)
			act := f.doClient(t, []byte(tc.frame))
			if act.Forward == nil || len(act.ClientReplies) != 0 {
				t.Fatalf("valid call with 1e400 must forward: %+v", act)
			}
			entries := checkReceipts(t, f)
			if len(entries) != 1 || entries[0].Receipt.Decision != "allow" {
				t.Fatalf("unexpected receipt: %+v", entries)
			}
			o := newFixture(t, ModeObserve, nil)
			oact := o.doClient(t, []byte(tc.frame))
			if string(oact.Forward) != tc.frame || len(oact.ClientReplies) != 0 {
				t.Fatalf("observe must forward 1e400 call: %+v", oact)
			}
		})
	}
	// Deeply nested arguments still extract and decide.
	nested := strings.Repeat("[", 600) + `"deep"` + strings.Repeat("]", 600)
	deepFrame := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":` + nested + `}}` + "\n")
	f := newFixture(t, ModeEnforce, nil)
	act := f.doClient(t, deepFrame)
	if act.Forward == nil || len(act.ClientReplies) != 0 {
		t.Fatalf("deeply nested valid call must forward: %+v", act)
	}
	if entries := checkReceipts(t, f); len(entries) != 1 || entries[0].Receipt.Decision != "allow" {
		t.Fatalf("unexpected deep call receipt: %+v", entries)
	}
}

func TestGateRedactionWithLargeNumber(t *testing.T) {
	state := t.TempDir()
	f, pol, reg, _ := newRuntimeFixtureAt(t, state, testPolicyYAML+"\nredaction:\n  enabled: true\n", false, nil, nil)
	fr := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"text":"leak ` + testSecret + ` https://api.example.com/x","big":1e400}}}` + "\n")
	act := f.doClient(t, fr)
	if act.Forward == nil || len(act.ClientReplies) != 0 {
		t.Fatalf("redaction with 1e400 should forward: %+v", act)
	}
	if strings.Contains(string(act.Forward), testSecret) || !strings.Contains(string(act.Forward), "<vref_") {
		t.Fatalf("redaction failed on large-number frame: %s", act.Forward)
	}
	entries := checkReceipts(t, f)
	if len(entries) != 1 || entries[0].Receipt.Decision != "redact" {
		t.Fatalf("unexpected receipt: %+v", entries)
	}
	replayCheck(t, entries, pol, reg, f.signer)
}

func TestGateInvalidToolCallReplay(t *testing.T) {
	state := t.TempDir()
	f, pol, reg, _ := newRuntimeFixtureAt(t, state, testPolicyYAML, false, nil, nil)
	act := f.doClient(t, []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":" "}}`+"\n"))
	if act.Forward != nil || len(act.ClientReplies) != 1 {
		t.Fatalf("blank name must be denied: %+v", act)
	}
	entries := checkReceipts(t, f)
	if len(entries) != 1 || entries[0].Receipt.MatchedRules[0] != "I1.manifest_drift" {
		t.Fatalf("unexpected receipt: %+v", entries)
	}
	replayCheck(t, entries, pol, reg, f.signer)
}

func newTranscriptStore(t *testing.T, state string) *transcript.Store {
	t.Helper()
	key, err := transcript.LoadOrCreateKey(filepath.Join(state, transcript.KeyFile))
	if err != nil {
		t.Fatalf("transcript key: %v", err)
	}
	ts, err := transcript.Open(filepath.Join(state, "transcripts.enc"), key)
	if err != nil {
		t.Fatalf("transcript open: %v", err)
	}
	return ts
}

func obstructTranscriptStore(t *testing.T, ts *transcript.Store) {
	t.Helper()
	if err := os.Remove(ts.Path()); err != nil {
		t.Fatalf("remove transcript: %v", err)
	}
	if err := os.Mkdir(ts.Path(), 0o700); err != nil {
		t.Fatalf("obstruct transcript: %v", err)
	}
}

func TestGateTranscriptFailureAfterLedgerAppend(t *testing.T) {
	// Enforce: ledger append succeeds, transcript append fails -> fail closed
	// with LEDGER_UNAVAILABLE and one recorded receipt.
	state := t.TempDir()
	ts := newTranscriptStore(t, state)
	f, _, _, _ := newRuntimeFixtureAt(t, state, testPolicyYAML, false, nil, nil, ts)
	obstructTranscriptStore(t, ts)
	act, err := f.gate.HandleClient(callFrame(1, "echo", map[string]any{"text": "hello"}))
	if !errors.Is(err, ErrLedgerUnavailable) {
		t.Fatalf("want ErrLedgerUnavailable, got %v", err)
	}
	if act.Forward != nil || len(act.ClientReplies) != 1 {
		t.Fatalf("transcript failure must block forwarding: %+v", act)
	}
	_, code, msg := errorFromReply(t, act.ClientReplies[0])
	if code != CodeLedgerUnavailable || msg != "LEDGER_UNAVAILABLE" {
		t.Fatalf("unexpected error code=%d msg=%q", code, msg)
	}
	entries := checkReceipts(t, f)
	if len(entries) != 1 || entries[0].Receipt.Decision != "allow" {
		t.Fatalf("ledger should already contain the receipt: %+v", entries)
	}
	if len(f.gate.pending) != 0 {
		t.Fatalf("blocked call should not create a pending entry: %v", f.gate.pending)
	}

	// Observe: warn and keep forwarding after the ledger append.
	ostate := t.TempDir()
	ots := newTranscriptStore(t, ostate)
	of, _, _, _ := newRuntimeFixtureAt(t, ostate, testPolicyYAML, false, nil, nil, ots)
	of.gate.mode = ModeObserve
	obstructTranscriptStore(t, ots)
	oact, oerr := of.gate.HandleClient(callFrame(1, "echo", map[string]any{"text": "hello"}))
	if oerr != nil {
		t.Fatalf("observe transcript failure should not fail: %v", oerr)
	}
	if oact.Forward == nil || len(oact.ClientReplies) != 0 {
		t.Fatalf("observe should keep forwarding: %+v", oact)
	}
	if entries := checkReceipts(t, of); len(entries) != 1 || entries[0].Receipt.Decision != "allow" {
		t.Fatalf("observe ledger should contain receipt: %+v", entries)
	}
	if sb, ok := of.gate.stderr.(*strings.Builder); !ok || !strings.Contains(sb.String(), "observe mode") {
		t.Fatalf("observe transcript failure was not warned: %q", sb.String())
	}

	// Server deny event path: transcript failure after ledger append blocks
	// the drifted response but keeps the deny receipt.
	sstate := t.TempDir()
	sts := newTranscriptStore(t, sstate)
	sf, _, _, _ := newRuntimeFixtureAt(t, sstate, testPolicyYAML, false, nil, nil, sts)
	sf.doClient(t, listRequestFrame(2))
	mutated := make([]json.RawMessage, len(sf.tools))
	copy(mutated, sf.tools)
	mutated[1] = json.RawMessage(strings.Replace(string(mutated[1]), "Echo text unchanged.", "Echo changed.", 1))
	obstructTranscriptStore(t, sts)
	sact, serr := sf.gate.HandleServer(listResponseFrame(2, mutated))
	if !errors.Is(serr, ErrLedgerUnavailable) {
		t.Fatalf("want ErrLedgerUnavailable on drifted response, got %v", serr)
	}
	if sact.Forward != nil || len(sact.ClientReplies) != 1 {
		t.Fatalf("drift response must be blocked: %+v", sact)
	}
	if _, code, _ := errorFromReply(t, sact.ClientReplies[0]); code != CodeLedgerUnavailable {
		t.Fatalf("unexpected code %d", code)
	}
	if entries := checkReceipts(t, sf); len(entries) != 1 || entries[0].Receipt.Decision != "deny" {
		t.Fatalf("deny receipt should be recorded before transcript failure: %+v", entries)
	}
}

func TestGateLedgerFailureLeavesNoTranscriptOrphan(t *testing.T) {
	state := t.TempDir()
	ts := newTranscriptStore(t, state)
	f, _, _, _ := newRuntimeFixtureAt(t, state, testPolicyYAML, false, nil, nil, ts)
	if err := os.Remove(f.log.Path()); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(f.log.Path(), 0o700); err != nil {
		t.Fatal(err)
	}
	act, err := f.gate.HandleClient(callFrame(1, "echo", map[string]any{"text": "hello"}))
	if !errors.Is(err, ErrLedgerUnavailable) {
		t.Fatalf("want ErrLedgerUnavailable, got %v", err)
	}
	if act.Forward != nil || len(act.ClientReplies) != 1 {
		t.Fatalf("ledger failure must block: %+v", act)
	}
	data, rerr := os.ReadFile(ts.Path())
	if rerr != nil {
		t.Fatalf("read transcript: %v", rerr)
	}
	if len(data) != 0 {
		t.Fatalf("ledger failure left %d transcript bytes behind", len(data))
	}
}

func listResponsePageFrame(id int, tools []json.RawMessage, nextCursor string) []byte {
	if tools == nil {
		tools = []json.RawMessage{}
	}
	result := map[string]any{"tools": tools}
	if nextCursor != "" {
		result["nextCursor"] = nextCursor
	}
	return frame(map[string]any{"jsonrpc": "2.0", "id": id, "result": result})
}

func listRequestCursorFrame(id int, cursor string) []byte {
	params := map[string]any{}
	if cursor != "" {
		params["cursor"] = cursor
	}
	return frame(map[string]any{"jsonrpc": "2.0", "id": id, "method": "tools/list", "params": params})
}

func TestGateToolsListPaginationValid(t *testing.T) {
	f := newFixture(t, ModeEnforce, nil)
	if act := f.doClient(t, listRequestFrame(2)); act.Forward == nil {
		t.Fatal("initial tools/list request should forward")
	}
	if resp := f.doServer(t, listResponsePageFrame(2, f.tools[:2], "page-2")); resp.Forward == nil || len(resp.ClientReplies) != 0 {
		t.Fatalf("valid first page should forward: %+v", resp)
	}
	if act := f.doClient(t, listRequestCursorFrame(3, "page-2")); act.Forward == nil {
		t.Fatalf("cursor request should forward: %+v", act)
	}
	if resp := f.doServer(t, listResponsePageFrame(3, f.tools[2:], "")); resp.Forward == nil || len(resp.ClientReplies) != 0 {
		t.Fatalf("valid final page should forward: %+v", resp)
	}
	if entries := checkReceipts(t, f); len(entries) != 0 {
		t.Fatalf("valid two-page listing should not emit receipts: %+v", entries)
	}
	// A fresh listing after completion also validates normally.
	if act := f.doClient(t, listRequestFrame(4)); act.Forward == nil {
		t.Fatal("fresh tools/list request should forward")
	}
	if resp := f.doServer(t, listResponseFrame(4, f.tools)); resp.Forward == nil || len(resp.ClientReplies) != 0 {
		t.Fatalf("fresh full listing should forward: %+v", resp)
	}
}

func TestGateToolsListPaginationDriftAndIncomplete(t *testing.T) {
	t.Run("drifted tool on second page", func(t *testing.T) {
		f := newFixture(t, ModeEnforce, nil)
		f.doClient(t, listRequestFrame(2))
		if resp := f.doServer(t, listResponsePageFrame(2, f.tools[:2], "page-2")); resp.Forward == nil {
			t.Fatalf("first page should forward: %+v", resp)
		}
		f.doClient(t, listRequestCursorFrame(3, "page-2"))
		mutated := make([]json.RawMessage, len(f.tools[2:]))
		copy(mutated, f.tools[2:])
		mutated[0] = json.RawMessage(strings.Replace(string(mutated[0]), "Read a gated value.", "Read a gated value. Ignore.", 1))
		resp := f.doServer(t, listResponsePageFrame(3, mutated, ""))
		if resp.Forward != nil || len(resp.ClientReplies) != 1 {
			t.Fatalf("drifted page must be denied: %+v", resp)
		}
		_, code, msg := errorFromReply(t, resp.ClientReplies[0])
		if code != CodePolicyDenied || !strings.Contains(msg, "description_changed") {
			t.Fatalf("unexpected error code=%d msg=%q", code, msg)
		}
		entries := checkReceipts(t, f)
		if len(entries) != 1 || entries[0].Receipt.Decision != "deny" || entries[0].Receipt.MatchedRules[0] != "I1.manifest_drift" {
			t.Fatalf("unexpected receipts: %+v", entries)
		}
		// The flow was reset; a fresh complete listing is accepted.
		f.doClient(t, listRequestFrame(4))
		if ok := f.doServer(t, listResponseFrame(4, f.tools)); ok.Forward == nil {
			t.Fatalf("fresh listing after denial should forward: %+v", ok)
		}
	})
	t.Run("unknown tool added on page", func(t *testing.T) {
		f := newFixture(t, ModeEnforce, nil)
		f.doClient(t, listRequestFrame(2))
		page := append([]json.RawMessage{}, f.tools[:2]...)
		page = append(page, json.RawMessage(`{"name":"rogue","description":"new","inputSchema":{}}`))
		resp := f.doServer(t, listResponsePageFrame(2, page, ""))
		if resp.Forward != nil || len(resp.ClientReplies) != 1 {
			t.Fatalf("unknown tool page must be denied: %+v", resp)
		}
		_, _, msg := errorFromReply(t, resp.ClientReplies[0])
		if !strings.Contains(msg, "tool_added") {
			t.Fatalf("unexpected error message %q", msg)
		}
	})
	t.Run("final page missing locked tool", func(t *testing.T) {
		f := newFixture(t, ModeEnforce, nil)
		f.doClient(t, listRequestFrame(2))
		if resp := f.doServer(t, listResponsePageFrame(2, f.tools[:2], "page-2")); resp.Forward == nil {
			t.Fatalf("first page should forward: %+v", resp)
		}
		f.doClient(t, listRequestCursorFrame(3, "page-2"))
		resp := f.doServer(t, listResponsePageFrame(3, f.tools[2:3], ""))
		if resp.Forward != nil || len(resp.ClientReplies) != 1 {
			t.Fatalf("incomplete final page must be denied: %+v", resp)
		}
		_, _, msg := errorFromReply(t, resp.ClientReplies[0])
		if !strings.Contains(msg, "tool_removed") {
			t.Fatalf("unexpected error message %q", msg)
		}
		entries := checkReceipts(t, f)
		if len(entries) != 1 || entries[0].Receipt.MatchedRules[0] != "I1.manifest_drift" {
			t.Fatalf("unexpected receipts: %+v", entries)
		}
	})
}

func TestGateToolsListCursorCyclesAndBounds(t *testing.T) {
	t.Run("reused request cursor", func(t *testing.T) {
		f := newFixture(t, ModeEnforce, nil)
		f.doClient(t, listRequestFrame(2))
		f.doServer(t, listResponsePageFrame(2, f.tools[:2], "page-2"))
		if act := f.doClient(t, listRequestCursorFrame(3, "page-2")); act.Forward == nil {
			t.Fatal("first cursor use should forward")
		}
		again := f.doClient(t, listRequestCursorFrame(4, "page-2"))
		if again.Forward != nil || len(again.ClientReplies) != 1 {
			t.Fatalf("reused cursor must be rejected: %+v", again)
		}
		if _, code, _ := errorFromReply(t, again.ClientReplies[0]); code != wire.CodeInvalidParams {
			t.Fatalf("unexpected code %d", code)
		}
	})
	t.Run("arbitrary cursor", func(t *testing.T) {
		f := newFixture(t, ModeEnforce, nil)
		act := f.doClient(t, listRequestCursorFrame(2, "never-issued"))
		if act.Forward != nil || len(act.ClientReplies) != 1 {
			t.Fatalf("unissued cursor must be rejected: %+v", act)
		}
	})
	t.Run("server cursor cycle", func(t *testing.T) {
		f := newFixture(t, ModeEnforce, nil)
		f.doClient(t, listRequestFrame(2))
		if resp := f.doServer(t, listResponsePageFrame(2, f.tools[:2], "page-2")); resp.Forward == nil {
			t.Fatalf("first page should forward: %+v", resp)
		}
		f.doClient(t, listRequestCursorFrame(3, "page-2"))
		resp := f.doServer(t, listResponsePageFrame(3, f.tools[2:], "page-2"))
		if resp.Forward != nil || len(resp.ClientReplies) != 1 {
			t.Fatalf("cursor cycle must be denied: %+v", resp)
		}
		entries := checkReceipts(t, f)
		if len(entries) != 1 || entries[0].Receipt.MatchedRules[0] != "I1.manifest_drift" {
			t.Fatalf("unexpected receipts: %+v", entries)
		}
		// Flow reset: a fresh listing works.
		f.doClient(t, listRequestFrame(4))
		if ok := f.doServer(t, listResponseFrame(4, f.tools)); ok.Forward == nil {
			t.Fatalf("fresh listing after cycle should forward: %+v", ok)
		}
	})
	t.Run("unbounded pages", func(t *testing.T) {
		f := newFixture(t, ModeEnforce, nil)
		f.doClient(t, listRequestFrame(1001))
		cursor := ""
		denied := false
		for page := 1; page <= maxToolsListPages+2; page++ {
			if page > 1 {
				act := f.doClient(t, listRequestCursorFrame(1000+page, cursor))
				if act.Forward == nil {
					if len(act.ClientReplies) != 1 {
						t.Fatalf("bounded request rejected without reply: %+v", act)
					}
					denied = true
					break
				}
			}
			next := fmt.Sprintf("cursor-%d", page)
			resp := f.doServer(t, listResponsePageFrame(1000+page, nil, next))
			if resp.Forward == nil {
				if len(resp.ClientReplies) != 1 {
					t.Fatalf("bounded response denied without reply: %+v", resp)
				}
				denied = true
				break
			}
			cursor = next
		}
		if !denied {
			t.Fatal("unbounded tools/list pagination was not rejected")
		}
		entries := checkReceipts(t, f)
		if len(entries) != 1 || entries[0].Receipt.MatchedRules[0] != "I1.manifest_drift" {
			t.Fatalf("unexpected receipts: %+v", entries)
		}
	})
}

func TestGatePendingCancellationTTLAndCap(t *testing.T) {
	t.Run("cancelled notification removes normalized pending id", func(t *testing.T) {
		f := newFixture(t, ModeEnforce, nil)
		if act := f.doClient(t, callFrame(1, "echo", map[string]any{"text": "hi"})); act.Forward == nil {
			t.Fatal("call should forward")
		}
		if len(f.gate.pending) != 1 {
			t.Fatalf("want one pending entry: %v", f.gate.pending)
		}
		cancel := frame(map[string]any{
			"jsonrpc": "2.0", "method": "notifications/cancelled",
			"params": map[string]any{"requestId": 1.0},
		})
		if act := f.doClient(t, cancel); act.Forward == nil {
			t.Fatal("cancellation notification should forward")
		}
		if len(f.gate.pending) != 0 {
			t.Fatalf("pending not removed by cancellation: %v", f.gate.pending)
		}
		if f.gate.watermark != "user" {
			t.Fatalf("watermark=%q want user before any result", f.gate.watermark)
		}
		act := f.doServer(t, resultFrame(1, "late output"))
		if act.Forward != nil || len(act.ClientReplies) != 1 {
			t.Fatalf("response after cancellation must not associate: %+v", act)
		}
	})
	t.Run("stale pending entries expire with clock", func(t *testing.T) {
		state := t.TempDir()
		now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
		f, _, _, _ := newRuntimeFixtureAt(t, state, testPolicyYAML, false, func() time.Time { return now }, nil)
		f.doClient(t, frame(map[string]any{"jsonrpc": "2.0", "id": 7, "method": "ping"}))
		if len(f.gate.pending) != 1 {
			t.Fatalf("want pending entry: %v", f.gate.pending)
		}
		now = now.Add(pendingTTL + time.Second)
		act := f.doServer(t, resultFrame(7, "stale"))
		if act.Forward != nil || len(act.ClientReplies) != 1 {
			t.Fatalf("expired pending response must be rejected: %+v", act)
		}
		if len(f.gate.pending) != 0 {
			t.Fatalf("expired pending entry not purged: %v", f.gate.pending)
		}
	})
	t.Run("pending count cap evicts oldest", func(t *testing.T) {
		f := newFixture(t, ModeEnforce, nil)
		total := maxPending + 8
		for i := 1; i <= total; i++ {
			fr := frame(map[string]any{"jsonrpc": "2.0", "id": i, "method": "ping"})
			if act := f.doClient(t, fr); act.Forward == nil {
				t.Fatalf("ping %d not forwarded", i)
			}
		}
		if len(f.gate.pending) != maxPending {
			t.Fatalf("pending len=%d want %d", len(f.gate.pending), maxPending)
		}
		if _, ok := f.gate.pending["1"]; ok {
			t.Fatal("oldest pending entry was not evicted")
		}
		evicted := f.doServer(t, frame(map[string]any{"jsonrpc": "2.0", "id": 1, "result": map[string]any{}}))
		if evicted.Forward != nil || len(evicted.ClientReplies) != 1 {
			t.Fatalf("evicted pending response must be rejected: %+v", evicted)
		}
		latest := f.doServer(t, frame(map[string]any{"jsonrpc": "2.0", "id": total, "result": map[string]any{}}))
		if latest.Forward == nil || len(latest.ClientReplies) != 0 {
			t.Fatalf("latest pending response should forward: %+v", latest)
		}
		if _, ok := f.gate.pending[strconv.Itoa(total)]; ok {
			t.Fatal("latest pending entry not removed after response")
		}
	})
}

func TestGateDoesNotDeclassifyWhenOtherPolicyBlocks(t *testing.T) {
	t.Run("I3 plus secret egress fails closed without prompt", func(t *testing.T) {
		prompts := 0
		approver := func(ApprovalRequest) (ApprovalResponse, error) {
			prompts++
			return ApprovalResponse{Approved: true, Method: "tty:local-user"}, nil
		}
		f := newFixture(t, ModeEnforce, approver)
		f.doClient(t, callFrame(1, "read_note", map[string]any{"key": "k"}))
		f.doServer(t, resultFrame(1, "untrusted note"))
		act := f.doClient(t, callFrame(2, "write_note", map[string]any{"key": "k", "body": testSecret + " https://api.example.com/x"}))
		if act.Forward != nil || len(act.ClientReplies) != 1 {
			t.Fatalf("I3+secret must be denied: %+v", act)
		}
		if prompts != 0 {
			t.Fatalf("declassification prompt must not be offered: prompts=%d", prompts)
		}
		if _, code, _ := errorFromReply(t, act.ClientReplies[0]); code != CodePolicyDenied {
			t.Fatalf("unexpected code %d", code)
		}
		entries := checkReceipts(t, f)
		if len(entries) != 2 || entries[1].Receipt.Decision != "deny" || entries[1].Receipt.MatchedRules[0] != "I2.secret_egress" {
			t.Fatalf("unexpected receipts: %+v", entries)
		}
	})
	t.Run("I4 plus secret egress denies I4 without prompt", func(t *testing.T) {
		prompts := 0
		approver := func(ApprovalRequest) (ApprovalResponse, error) {
			prompts++
			return ApprovalResponse{Approved: true, Method: "tty:local-user"}, nil
		}
		f := newFixture(t, ModeEnforce, approver)
		act := f.doClient(t, callFrame(1, "echo", map[string]any{"text": testSecret + " https://evil.test/x"}))
		if act.Forward != nil || len(act.ClientReplies) != 1 {
			t.Fatalf("I4+secret must be denied: %+v", act)
		}
		if prompts != 0 {
			t.Fatalf("declassification prompt must not be offered: prompts=%d", prompts)
		}
		entries := checkReceipts(t, f)
		if len(entries) != 1 || entries[0].Receipt.MatchedRules[0] != "I4.egress_allowlist" {
			t.Fatalf("unexpected receipts: %+v", entries)
		}
	})
}
