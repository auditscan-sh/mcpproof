package gate

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/auditscan-sh/mcpproof/internal/approvals"
	"github.com/auditscan-sh/mcpproof/internal/evidence"
	"github.com/auditscan-sh/mcpproof/internal/lock"
	"github.com/auditscan-sh/mcpproof/internal/lockfile"
	"github.com/auditscan-sh/mcpproof/internal/policy"
	"github.com/auditscan-sh/mcpproof/internal/registry"
	"github.com/auditscan-sh/mcpproof/internal/replay"
	"github.com/auditscan-sh/mcpproof/internal/transcript"
)

func newRuntimeFixtureAt(t *testing.T, state, policyYAML string, withStore bool, clock func() time.Time, approver Approver, tr ...*transcript.Store) (*fixture, *policy.Policy, *registry.Registry, *approvals.Store) {
	t.Helper()
	if clock == nil {
		clock = func() time.Time { return time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC) }
	}
	key, err := evidence.LoadOrCreateCommitmentKey(state)
	if err != nil {
		t.Fatalf("commit key: %v", err)
	}
	reg, err := registry.Parse([]byte(testRegistryDoc), key)
	if err != nil {
		t.Fatalf("registry: %v", err)
	}
	pol, err := policy.Parse([]byte(policyYAML))
	if err != nil {
		t.Fatalf("policy: %v", err)
	}
	if err := pol.BindRegistry(reg.RegistryID, reg.Digest()); err != nil {
		t.Fatalf("BindRegistry: %v", err)
	}
	toolsRaw := testTools()
	hashes, err := lock.HashTools(toolsRaw)
	if err != nil {
		t.Fatalf("HashTools: %v", err)
	}
	l := lockfile.New("mcpproof/test", time.Date(2026, 12, 23, 0, 0, 0, 0, time.UTC))
	l.Servers["srv"] = lockfile.Server{
		Transport: "stdio",
		Command:   "fixture-server",
		Identity: lock.Identity{
			ServerName:       "fixture-gate",
			ServerVersion:    "1.0.0",
			ProtocolVersions: []string{"2025-06-18"},
		},
		Approved: lockfile.Approved{By: "local-operator", At: "2026-12-23T00:00:00Z", Method: "flag:yes"},
		Tools:    hashes,
	}
	lockPath := filepath.Join(state, "mcp.lock")
	if err := l.Save(lockPath); err != nil {
		t.Fatalf("save lock: %v", err)
	}
	l, err = lockfile.Load(lockPath)
	if err != nil {
		t.Fatalf("load lock: %v", err)
	}
	signer, err := evidence.LoadOrCreateSigner(state)
	if err != nil {
		t.Fatalf("signer: %v", err)
	}
	log, err := evidence.OpenDecisionLog(filepath.Join(state, evidence.DecisionLogFile))
	if err != nil {
		t.Fatalf("decision log: %v", err)
	}
	var store *approvals.Store
	if withStore {
		store, err = approvals.Open(filepath.Join(state, "approvals.jsonl"))
		if err != nil {
			t.Fatalf("approvals: %v", err)
		}
	}
	g, err := New(Config{
		Lock: l, ServerID: "srv", Policy: pol, Registry: reg, Mode: ModeEnforce,
		Log: log, Signer: signer, SessionID: "sess_runtime", Clock: clock,
		Approver: approver, Approvals: store, Transcript: firstTranscript(tr), Stderr: &strings.Builder{},
	})
	if err != nil {
		t.Fatalf("gate.New: %v", err)
	}
	return &fixture{gate: g, log: log, signer: signer, tools: toolsRaw, state: state}, pol, reg, store
}

func replayCheck(t *testing.T, entries []evidence.DecisionEntry, pol *policy.Policy, reg *registry.Registry, signer *evidence.Signer) replay.Summary {
	t.Helper()
	pd, err := pol.Digest()
	if err != nil {
		t.Fatal(err)
	}
	sum, err := replay.Replay(replay.Options{
		Entries: entries, Policy: pol, PolicyDigest: pd, RegistryDigest: reg.Digest(), PublicKey: signer.Public,
	})
	if err != nil {
		t.Fatalf("replay: %v", err)
	}
	if !sum.OK {
		t.Fatalf("replay mismatch: %+v", sum)
	}
	return sum
}

func TestGateRedactsRegisteredValueAndForwards(t *testing.T) {
	state := t.TempDir()
	f, pol, reg, _ := newRuntimeFixtureAt(t, state, testPolicyYAML+"\nredaction:\n  enabled: true\n", false, nil, nil)
	act := f.doClient(t, callFrame(1, "echo", map[string]any{"text": "leak " + testSecret + " to https://api.example.com/x"}))
	if act.Forward == nil || len(act.ClientReplies) != 0 {
		t.Fatalf("redact should forward: %+v", act)
	}
	if strings.Contains(string(act.Forward), testSecret) {
		t.Fatalf("forwarded frame still contains raw secret: %s", act.Forward)
	}
	if !strings.Contains(string(act.Forward), "<vref_") {
		t.Fatalf("forwarded frame missing vref placeholder: %s", act.Forward)
	}
	var msg struct {
		Params struct {
			Arguments struct {
				Text string `json:"text"`
			} `json:"arguments"`
		} `json:"params"`
	}
	if err := json.Unmarshal(act.Forward, &msg); err != nil {
		t.Fatalf("forwarded frame is not valid JSON: %v", err)
	}
	if !strings.Contains(msg.Params.Arguments.Text, "https://api.example.com/x") {
		t.Fatalf("redaction dropped non-secret content: %q", msg.Params.Arguments.Text)
	}
	entries := checkReceipts(t, f)
	if len(entries) != 1 || entries[0].Receipt.Decision != "redact" || entries[0].Receipt.MatchedRules[0] != "I2.secret_egress" {
		t.Fatalf("unexpected redact receipt: %+v", entries)
	}
	assertNoSecret(t, f)
	replayCheck(t, entries, pol, reg, f.signer)
}

func TestGateRedactionStillDeniesHardI4(t *testing.T) {
	state := t.TempDir()
	f, _, _, _ := newRuntimeFixtureAt(t, state, testPolicyYAML+"\nredaction:\n  enabled: true\n", false, nil, nil)
	act := f.doClient(t, callFrame(1, "echo", map[string]any{"text": "leak " + testSecret + " to https://evil.test/x"}))
	if act.Forward != nil || len(act.ClientReplies) != 1 {
		t.Fatalf("I4 must still deny with redaction enabled: %+v", act)
	}
	if _, code, _ := errorFromReply(t, act.ClientReplies[0]); code != CodePolicyDenied {
		t.Fatalf("unexpected code %d", code)
	}
	entries := checkReceipts(t, f)
	if len(entries) != 1 || entries[0].Receipt.Decision != "deny" || entries[0].Receipt.MatchedRules[0] != "I4.egress_allowlist" {
		t.Fatalf("unexpected receipt: %+v", entries)
	}
}

func TestGateObserveRedactionForwardsRaw(t *testing.T) {
	state := t.TempDir()
	newRuntimeFixtureAt(t, state, testPolicyYAML+"\nredaction:\n  enabled: true\n", false, nil, nil)
	key, _ := evidence.LoadOrCreateCommitmentKey(state)
	reg, _ := registry.Parse([]byte(testRegistryDoc), key)
	pol, err := policy.Parse([]byte(testPolicyYAML + "\nredaction:\n  enabled: true\n"))
	if err != nil {
		t.Fatal(err)
	}
	if err := pol.BindRegistry(reg.RegistryID, reg.Digest()); err != nil {
		t.Fatal(err)
	}
	hashes, _ := lock.HashTools(testTools())
	l := lockfile.New("mcpproof/test", time.Date(2026, 12, 23, 0, 0, 0, 0, time.UTC))
	l.Servers["srv"] = lockfile.Server{
		Transport: "stdio", Command: "fixture-server",
		Identity: lock.Identity{ServerName: "fixture-gate", ServerVersion: "1.0.0", ProtocolVersions: []string{"2025-06-18"}},
		Approved: lockfile.Approved{By: "local-operator", At: "2026-12-23T00:00:00Z", Method: "flag:yes"},
		Tools:    hashes,
	}
	signer, _ := evidence.LoadOrCreateSigner(state)
	log, _ := evidence.OpenDecisionLog(filepath.Join(state, evidence.DecisionLogFile))
	g, err := New(Config{
		Lock: l, ServerID: "srv", Policy: pol, Registry: reg, Mode: ModeObserve,
		Log: log, Signer: signer, SessionID: "sess_observe",
		Clock:  func() time.Time { return time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC) },
		Stderr: &strings.Builder{},
	})
	if err != nil {
		t.Fatal(err)
	}
	fr := callFrame(1, "echo", map[string]any{"text": "leak " + testSecret + " to https://api.example.com/x"})
	act, err := g.HandleClient(fr)
	if err != nil {
		t.Fatal(err)
	}
	if string(act.Forward) != string(fr) {
		t.Fatalf("observe mode must forward raw frame: %s", act.Forward)
	}
	entries, err := evidence.ReadDecisionLog(mustOpen(t, log.Path()))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Receipt.Decision != "redact" || entries[0].Receipt.Enforcing {
		t.Fatalf("unexpected observe redact receipt: %+v", entries)
	}
}

func mustOpen(t *testing.T, path string) *os.File {
	t.Helper()
	fh, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { fh.Close() })
	return fh
}

func TestGatePersistentApprovalReuseAndReplay(t *testing.T) {
	state := t.TempDir()
	now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	prompts := 0
	approver := func(req ApprovalRequest) (ApprovalResponse, error) {
		prompts++
		return ApprovalResponse{Approved: true, Method: "tty:local-user"}, nil
	}
	f, pol, reg, _ := newRuntimeFixtureAt(t, state, testPolicyYAML, true, clock, approver)
	f.doClient(t, callFrame(1, "read_note", map[string]any{"key": "k"}))
	f.doServer(t, resultFrame(1, "note body"))
	first := f.doClient(t, callFrame(2, "write_note", map[string]any{"key": "k", "body": "v"}))
	if first.Forward == nil || prompts != 1 {
		t.Fatalf("first gated write should prompt once: prompts=%d act=%+v", prompts, first)
	}
	// Identical call reuses the persisted approval: no new prompt.
	second := f.doClient(t, callFrame(3, "write_note", map[string]any{"key": "k", "body": "v"}))
	if second.Forward == nil || prompts != 1 {
		t.Fatalf("repeat call should reuse approval: prompts=%d act=%+v", prompts, second)
	}
	entries := checkReceipts(t, f)
	if len(entries) != 4 {
		t.Fatalf("want 4 receipts (read, approve, allow, allow), got %d: %+v", len(entries), entries)
	}
	if entries[1].Receipt.Decision != "approve" || entries[2].Receipt.Decision != "allow" || entries[3].Receipt.Decision != "allow" {
		t.Fatalf("unexpected decisions: %+v", entries)
	}
	if entries[3].Receipt.ApprovalRef == nil || entries[3].Receipt.ApprovalRef.ApprovalID != entries[1].Receipt.ApprovalRef.ApprovalID {
		t.Fatalf("reused allow should carry the original approval ref: %+v", entries[3].Receipt.ApprovalRef)
	}
	sum := replayCheck(t, entries, pol, reg, f.signer)
	if sum.Events != 1 || sum.Matched != 3 {
		t.Fatalf("unexpected replay summary: %+v", sum)
	}

	// A different call with the same approval scope does not reuse a call-scoped approval.
	third := f.doClient(t, callFrame(4, "write_note", map[string]any{"key": "k", "body": "other"}))
	if third.Forward == nil || prompts != 2 {
		t.Fatalf("different call must prompt again: prompts=%d act=%+v", prompts, third)
	}

	// Restart: a new gate over the same state still reuses the stored approvals.
	prompts2 := 0
	f2, pol2, reg2, _ := newRuntimeFixtureAt(t, state, testPolicyYAML, true, clock, func(ApprovalRequest) (ApprovalResponse, error) {
		prompts2++
		return ApprovalResponse{Approved: true, Method: "tty:local-user"}, nil
	})
	f2.doClient(t, callFrame(1, "read_note", map[string]any{"key": "k"}))
	f2.doServer(t, resultFrame(1, "note body"))
	reused := f2.doClient(t, callFrame(2, "write_note", map[string]any{"key": "k", "body": "v"}))
	if reused.Forward == nil || prompts2 != 0 {
		t.Fatalf("restart should reuse stored approval without prompt: prompts=%d act=%+v", prompts2, reused)
	}
	entries2 := checkReceipts(t, f2)
	// Verify the whole persisted ledger still chains and replays.
	replayCheck(t, entries2, pol2, reg2, f2.signer)
}

func TestGateStoredApprovalExpires(t *testing.T) {
	state := t.TempDir()
	now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	prompts := 0
	approver := func(ApprovalRequest) (ApprovalResponse, error) {
		prompts++
		return ApprovalResponse{Approved: true, Method: "tty:local-user"}, nil
	}
	f, _, _, _ := newRuntimeFixtureAt(t, state, testPolicyYAML, true, clock, approver)
	f.doClient(t, callFrame(1, "read_note", map[string]any{"key": "k"}))
	f.doServer(t, resultFrame(1, "note body"))
	if act := f.doClient(t, callFrame(2, "write_note", map[string]any{"key": "k", "body": "v"})); act.Forward == nil || prompts != 1 {
		t.Fatalf("first approval failed: prompts=%d", prompts)
	}
	now = now.Add(2 * time.Minute) // TTL is 60s
	act := f.doClient(t, callFrame(3, "write_note", map[string]any{"key": "k", "body": "v"}))
	if act.Forward == nil || prompts != 2 {
		t.Fatalf("expired approval should prompt again: prompts=%d act=%+v", prompts, act)
	}
}

func TestGateSessionScopeApprovalReusedAcrossCalls(t *testing.T) {
	state := t.TempDir()
	policySession := strings.Replace(testPolicyYAML, "scope: call", "scope: session", 1)
	prompts := 0
	approver := func(ApprovalRequest) (ApprovalResponse, error) {
		prompts++
		return ApprovalResponse{Approved: true, Method: "tty:local-user"}, nil
	}
	f, pol, reg, _ := newRuntimeFixtureAt(t, state, policySession, true, nil, approver)
	f.doClient(t, callFrame(1, "read_note", map[string]any{"key": "k"}))
	f.doServer(t, resultFrame(1, "note body"))
	if act := f.doClient(t, callFrame(2, "write_note", map[string]any{"key": "k", "body": "v"})); act.Forward == nil || prompts != 1 {
		t.Fatalf("first write failed: prompts=%d", prompts)
	}
	// Different arguments, same session: session-scoped approval is reused.
	if act := f.doClient(t, callFrame(3, "write_note", map[string]any{"key": "other", "body": "different"})); act.Forward == nil || prompts != 1 {
		t.Fatalf("session approval should cover other calls: prompts=%d act=%+v", prompts, act)
	}
	entries := checkReceipts(t, f)
	replayCheck(t, entries, pol, reg, f.signer)
}

func firstTranscript(tr []*transcript.Store) *transcript.Store {
	if len(tr) == 0 {
		return nil
	}
	return tr[0]
}

func TestGateZeroTTLApprovalReplayableButNotReused(t *testing.T) {
	state := t.TempDir()
	policyZero := strings.Replace(testPolicyYAML, "default_ttl_seconds: 60", "default_ttl_seconds: 0", 1)
	prompts := 0
	approver := func(ApprovalRequest) (ApprovalResponse, error) {
		prompts++
		return ApprovalResponse{Approved: true, Method: "tty:local-user"}, nil
	}
	f, pol, reg, _ := newRuntimeFixtureAt(t, state, policyZero, true, nil, approver)
	f.doClient(t, callFrame(1, "read_note", map[string]any{"key": "k"}))
	f.doServer(t, resultFrame(1, "note body"))
	if act := f.doClient(t, callFrame(2, "write_note", map[string]any{"key": "k", "body": "v"})); act.Forward == nil || prompts != 1 {
		t.Fatalf("first zero-TTL call failed: prompts=%d act=%+v", prompts, act)
	}
	if act := f.doClient(t, callFrame(3, "write_note", map[string]any{"key": "k", "body": "v"})); act.Forward == nil || prompts != 2 {
		t.Fatalf("zero-TTL approval must not be reused: prompts=%d act=%+v", prompts, act)
	}
	entries := checkReceipts(t, f)
	if len(entries) != 5 {
		t.Fatalf("want 5 receipts, got %d: %+v", len(entries), entries)
	}
	sum := replayCheck(t, entries, pol, reg, f.signer)
	if sum.Events != 2 || sum.Matched != 3 {
		t.Fatalf("unexpected zero-TTL replay: %+v", sum)
	}
}

func TestGateStoredDeclassificationReused(t *testing.T) {
	state := t.TempDir()
	prompts := 0
	approver := func(ApprovalRequest) (ApprovalResponse, error) {
		prompts++
		return ApprovalResponse{Approved: true, Method: "tty:local-user"}, nil
	}
	f, pol, reg, _ := newRuntimeFixtureAt(t, state, testPolicyYAML, true, nil, approver)
	secretCall := callFrame(1, "echo", map[string]any{"text": "leak " + testSecret + " https://api.example.com/x"})
	if act := f.doClient(t, secretCall); act.Forward == nil || prompts != 1 {
		t.Fatalf("first declassify failed: prompts=%d", prompts)
	}
	// Same call again: the stored declassification is visible in facts and allows.
	if act := f.doClient(t, callFrame(2, "echo", map[string]any{"text": "leak " + testSecret + " https://api.example.com/x"})); act.Forward == nil || prompts != 1 {
		t.Fatalf("repeat declassify should not prompt: prompts=%d act=%+v", prompts, act)
	}
	entries := checkReceipts(t, f)
	if len(entries) != 3 || entries[0].Receipt.Decision != "declassify" || entries[1].Receipt.Decision != "allow" || entries[2].Receipt.Decision != "allow" {
		t.Fatalf("unexpected receipts: %+v", entries)
	}
	assertNoSecret(t, f)
	replayCheck(t, entries, pol, reg, f.signer)
}
