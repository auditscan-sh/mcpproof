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

func TestRecomputeLimitUsageFromTranscripts(t *testing.T) {
	state := t.TempDir()
	commitKey, err := evidence.LoadOrCreateCommitmentKey(state)
	if err != nil {
		t.Fatal(err)
	}
	reg, err := registry.Parse([]byte(recRegistry), commitKey)
	if err != nil {
		t.Fatal(err)
	}
	limitPolicy := recPolicyYAML + `
limits:
  - id: echo-budget
    tool: echo
    metric: sum
    argument: amount
    group_by: ["order_id"]
    max: 50
    decision: require_approval
    reason: cumulative echo budget exceeded
`
	pol, err := policy.Parse([]byte(limitPolicy))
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
	prompts := 0
	approver := func(gate.ApprovalRequest) (gate.ApprovalResponse, error) {
		prompts++
		return gate.ApprovalResponse{Approved: true, Method: "tty:local-user"}, nil
	}
	g, err := gate.New(gate.Config{
		Lock: l, ServerID: "srv", Policy: pol, Registry: reg, Mode: gate.ModeEnforce,
		Log: dlog, Signer: signer, SessionID: "sess_limits",
		Clock:      func() time.Time { return time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC) },
		Approver:   approver,
		Transcript: ts,
		Stderr:     &strings.Builder{},
	})
	if err != nil {
		t.Fatal(err)
	}
	for i, amount := range []float64{48, 48} {
		act, err := g.HandleClient(frame(t, map[string]any{
			"jsonrpc": "2.0", "id": i + 1, "method": "tools/call",
			"params": map[string]any{"name": "echo", "arguments": map[string]any{"order_id": "O1", "amount": amount}},
		}))
		if err != nil || act.Forward == nil {
			t.Fatalf("call %d: act=%+v err=%v", i+1, act, err)
		}
	}
	if prompts != 1 {
		t.Fatalf("prompts = %d, want 1 (second cumulative echo requires approval)", prompts)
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
	if len(entries) != 3 {
		t.Fatalf("entries = %d, want allow+approve+allow", len(entries))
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
		PolicyDigest: pd, RegistryDigest: reg.Digest(), Records: bySeq, PublicKey: signer.Public,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !rs.OK || rs.Matched != 3 || rs.Mismatched != 0 || rs.Errors != 0 {
		t.Fatalf("limit recompute failed: %+v", rs)
	}
	if len(bySeq[3].LimitUsage) != 1 || bySeq[3].LimitUsage[0].Total != 96 || bySeq[3].LimitUsage[0].Calls != 2 {
		t.Fatalf("transcript limit usage = %+v", bySeq[3].LimitUsage)
	}
}
