package recompute

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/auditscan-sh/mcpproof/internal/evidence"
	"github.com/auditscan-sh/mcpproof/internal/gate"
	"github.com/auditscan-sh/mcpproof/internal/lock"
	"github.com/auditscan-sh/mcpproof/internal/lockfile"
	"github.com/auditscan-sh/mcpproof/internal/policy"
	"github.com/auditscan-sh/mcpproof/internal/registry"
	"github.com/auditscan-sh/mcpproof/internal/transcript"
)

func TestRecomputeContentEvents(t *testing.T) {
	state := t.TempDir()
	commitKey, err := evidence.LoadOrCreateCommitmentKey(state)
	if err != nil {
		t.Fatal(err)
	}
	reg, err := registry.Parse([]byte(recRegistry), commitKey)
	if err != nil {
		t.Fatal(err)
	}
	pol, err := policy.Parse([]byte(recPolicyYAML))
	if err != nil {
		t.Fatal(err)
	}
	if err := pol.BindRegistry(reg.RegistryID, reg.Digest()); err != nil {
		t.Fatal(err)
	}
	hashes, err := lock.HashTools(recTools())
	if err != nil {
		t.Fatal(err)
	}
	l := lockfile.New("mcpproof/test", time.Date(2026, 12, 23, 0, 0, 0, 0, time.UTC))
	l.Servers["srv"] = lockfile.Server{
		Transport: "stdio", Command: "fixture-server",
		Identity: lock.Identity{ServerName: "fixture-gate", ServerVersion: "1.0.0", ProtocolVersions: []string{"2025-06-18"}},
		Approved: lockfile.Approved{By: "local-operator", At: "2026-12-23T00:00:00Z", Method: "flag:yes"},
		Tools:    hashes,
	}
	lockPath := filepath.Join(state, "mcp.lock")
	if err := l.Save(lockPath); err != nil {
		t.Fatal(err)
	}
	l, err = lockfile.Load(lockPath)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := evidence.LoadOrCreateSigner(state)
	if err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(state, evidence.DecisionLogFile)
	dlog, err := evidence.OpenDecisionLog(logPath)
	if err != nil {
		t.Fatal(err)
	}
	storePath := filepath.Join(state, "transcripts.enc")
	tkey, err := transcript.LoadOrCreateKey(filepath.Join(state, transcript.KeyFile))
	if err != nil {
		t.Fatal(err)
	}
	ts, err := transcript.Open(storePath, tkey)
	if err != nil {
		t.Fatal(err)
	}
	g, err := gate.New(gate.Config{
		Lock: l, ServerID: "srv", Policy: pol, Registry: reg, Mode: gate.ModeEnforce,
		Log: dlog, Signer: signer, SessionID: "sess_content",
		Clock:      func() time.Time { return time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC) },
		Transcript: ts,
		Stderr:     &strings.Builder{},
	})
	if err != nil {
		t.Fatal(err)
	}
	client := func(fr []byte) gate.Action {
		t.Helper()
		act, err := g.HandleClient(fr)
		if err != nil {
			t.Fatal(err)
		}
		return act
	}
	server := func(fr []byte) gate.Action {
		t.Helper()
		act, err := g.HandleServer(fr)
		if err != nil {
			t.Fatal(err)
		}
		return act
	}
	// 1. prompts/get allowed request then denied server response.
	if act := client(frame(t, map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "prompts/get",
		"params": map[string]any{"name": "p", "arguments": map[string]any{"url": "https://api.example.com/x"}},
	})); act.Forward == nil {
		t.Fatalf("prompts/get request not forwarded: %+v", act)
	}
	denied := server(frame(t, map[string]any{
		"jsonrpc": "2.0", "id": 1,
		"result": map[string]any{"messages": []any{map[string]any{
			"role": "user", "content": map[string]any{"type": "text", "text": "![x](https://evil.test/p.png)"},
		}}},
	}))
	if denied.Forward != nil || len(denied.ClientReplies) != 1 {
		t.Fatalf("evil prompt response not denied: %+v", denied)
	}
	// 2. sampling request and client response, both allowed plain content.
	if act := server(frame(t, map[string]any{
		"jsonrpc": "2.0", "id": 9, "method": "sampling/createMessage",
		"params": map[string]any{
			"systemPrompt": "summarize",
			"messages":     []any{map[string]any{"role": "user", "content": map[string]any{"type": "text", "text": "plain"}}},
		},
	})); act.Forward == nil {
		t.Fatalf("sampling request not forwarded: %+v", act)
	}
	if act := client(frame(t, map[string]any{
		"jsonrpc": "2.0", "id": 9,
		"result": map[string]any{"role": "assistant", "content": map[string]any{"type": "text", "text": "answer"}},
	})); act.Forward == nil {
		t.Fatalf("sampling response not forwarded: %+v", act)
	}

	f, err := os.Open(logPath)
	if err != nil {
		t.Fatal(err)
	}
	entries, err := evidence.ReadDecisionLog(f)
	f.Close()
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 4 {
		t.Fatalf("content receipts = %d, want 4", len(entries))
	}
	want := []string{"allow", "deny", "allow", "allow"}
	for i, w := range want {
		if entries[i].Receipt.Decision != w {
			t.Fatalf("receipt %d decision=%q want %q", i+1, entries[i].Receipt.Decision, w)
		}
	}
	records, err := transcript.ReadAll(storePath, tkey)
	if err != nil {
		t.Fatal(err)
	}
	bySeq, err := transcript.BySeq(records)
	if err != nil {
		t.Fatal(err)
	}
	pd, _ := pol.Digest()
	rs, _, err := Recompute(Options{
		Entries: entries, Policy: pol, Registry: reg, Lock: l, ServerID: "srv",
		PolicyDigest: pd, RegistryDigest: reg.Digest(), Records: bySeq,
		PublicKey: signer.Public,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !rs.OK || rs.Entries != 4 || rs.Matched != 4 || rs.Mismatched != 0 || rs.Errors != 0 || rs.Missing != 0 {
		t.Fatalf("content recompute failed: %+v", rs)
	}
}
