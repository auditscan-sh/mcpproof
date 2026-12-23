package replay

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/auditscan-sh/mcpproof/internal/evidence"
	"github.com/auditscan-sh/mcpproof/internal/facts"
	"github.com/auditscan-sh/mcpproof/internal/policy"
	"github.com/auditscan-sh/mcpproof/internal/registry"
)

const replayPolicyYAML = `
schema: mcpproof/policy/v1
policy_version: 1
name: replay-test
defaults: {decision: deny, on_error: deny, on_ledger_failure: deny}
egress:
  allow_hosts: ["api.example.com"]
  deny_private_ranges: true
  deny_link_previews: true
  deny_shell_redirects: true
secrets: {registry_id: reg, registry_digest: auto, value_ref_mode: opaque_id}
tools:
  read_note: {effect: read, privileged: false, require_approval_when_untrusted: false}
  write_note: {effect: write, privileged: true, require_approval_when_untrusted: true}
approvals: {scope: call, default_ttl_seconds: 60, require_local_method: "tty:local-user"}
`

const replayRegistryDoc = `{"schema":"mcpproof/registry/v1","registry_id":"reg","secrets":[{"id":"canary","value":"CANARY-REPLAY","class":"secret"}]}`

type replayer struct {
	t       *testing.T
	signer  *evidence.Signer
	pol     *policy.Policy
	reg     *registry.Registry
	digest  string
	entries []evidence.DecisionEntry
	prev    *string
	seq     int64
}

func newReplayer(t *testing.T) *replayer {
	t.Helper()
	key := []byte("0123456789abcdef0123456789abcdef")
	reg, err := registry.Parse([]byte(replayRegistryDoc), key)
	if err != nil {
		t.Fatal(err)
	}
	pol, err := policy.Parse([]byte(replayPolicyYAML))
	if err != nil {
		t.Fatal(err)
	}
	if err := pol.BindRegistry(reg.RegistryID, reg.Digest()); err != nil {
		t.Fatal(err)
	}
	pd, _ := pol.Digest()
	signer, _ := evidence.LoadOrCreateSigner(t.TempDir())
	return &replayer{t: t, signer: signer, pol: pol, reg: reg, digest: pd}
}

func (r *replayer) facts(tool string, trust facts.Trust) facts.Facts {
	tn := tool
	return facts.Facts{
		Schema:             facts.SchemaV1,
		Mode:               "enforce",
		Operation:          "tools/call",
		ToolName:           &tn,
		Drift:              facts.Drift{Status: "none", Kinds: []string{}},
		EffectClass:        "read",
		Trust:              trust,
		SensitivityRefs:    []string{},
		SensitivityClasses: []string{},
		EgressExtractions:  []facts.EgressExtraction{},
		ClockTS:            "2026-12-23T10:00:00Z",
		ApprovalState:      facts.ApprovalState{PriorApprovals: []facts.Approval{}},
		CallDigest:         "sha256:" + strings.Repeat("d", 64),
		SessionID:          "sess_replay",
		PolicyDigest:       r.digest,
		RegistryDigest:     r.reg.Digest(),
		LockDigest:         "sha256:" + strings.Repeat("a", 64),
		ManifestDigest:     "sha256:" + strings.Repeat("b", 64),
	}
}

func (r *replayer) add(decision string, rules []string, f facts.Facts, approval *evidence.ApprovalRef) evidence.DecisionEntry {
	r.t.Helper()
	r.seq++
	factsJSON, _ := json.Marshal(f)
	receipt := &evidence.Receipt{
		Schema:            evidence.ReceiptSchema,
		ReceiptID:         "rcpt_" + strings.Repeat("0", 23) + string(rune('a'+r.seq-1)),
		SessionID:         "sess_replay",
		Seq:               r.seq,
		Timestamp:         f.ClockTS,
		EventHash:         strings.Repeat("c", 64),
		Decision:          decision,
		MatchedRules:      append([]string(nil), rules...),
		PolicyDigest:      r.digest,
		RegistryDigest:    r.reg.Digest(),
		LockDigest:        f.LockDigest,
		ManifestDigest:    f.ManifestDigest,
		LabelsSummary:     facts.LabelsSummary{Trust: f.Trust, SensitivityClasses: []string{}},
		ValueRefs:         append([]string(nil), f.SensitivityRefs...),
		EgressExtractions: append([]facts.EgressExtraction(nil), f.EgressExtractions...),
		Enforcing:         true,
		PrevHash:          r.prev,
		Limitations:       append([]string(nil), evidence.BaseLimitations...),
		ApprovalRef:       approval,
		Mode:              "enforce",
	}
	receipt.EventHash, _ = evidence.FactsEventHash(factsJSON)
	if err := receipt.Sign(r.signer); err != nil {
		r.t.Fatal(err)
	}
	h := receipt.Hash
	r.prev = &h
	r.entries = append(r.entries, evidence.DecisionEntry{Receipt: *receipt, Facts: factsJSON})
	return r.entries[len(r.entries)-1]
}

func (r *replayer) run() Summary {
	s, err := Replay(Options{
		Entries:        r.entries,
		Policy:         r.pol,
		PolicyDigest:   r.digest,
		RegistryDigest: r.reg.Digest(),
		PublicKey:      r.signer.Public,
	})
	if err != nil {
		r.t.Fatalf("Replay: %v", err)
	}
	return s
}

func TestReplayAllowsDeniesAndRequireApproval(t *testing.T) {
	r := newReplayer(t)
	allowFacts := r.facts("read_note", facts.TrustUser)
	r.add("allow", []string{"policy.tool"}, allowFacts, nil)

	denyFacts := r.facts("write_note", facts.TrustToolOutput)
	r.add("require_approval", []string{"I3.untrusted_privileged"}, denyFacts, nil)

	driftFacts := r.facts("read_note", facts.TrustUser)
	driftFacts.Drift = facts.Drift{Status: "drift", Kinds: []string{"description_changed"}}
	r.add("deny", []string{"I1.manifest_drift"}, driftFacts, nil)

	e := r.facts("read_note", facts.TrustUser)
	e.EgressExtractions = []facts.EgressExtraction{{Host: "evil.test", Scheme: "https", SourceField: "arguments.url", Kind: "url"}}
	r.add("deny", []string{"I4.egress_allowlist"}, e, nil)

	sum := r.run()
	if !sum.OK || sum.Entries != 4 || sum.Matched != 4 || sum.Mismatched != 0 || sum.Unverifiable != 0 {
		t.Fatalf("unexpected summary: %+v", sum)
	}
	for _, res := range sum.Results {
		if res.Status != StatusMatch {
			t.Fatalf("unexpected result: %+v", res)
		}
	}
}

func TestReplayApprovalBackedAllow(t *testing.T) {
	r := newReplayer(t)
	f := r.facts("write_note", facts.TrustToolOutput)
	ref := &evidence.ApprovalRef{
		ApprovalID: "apr_1", Scope: "call", Method: "tty:local-user",
		ApprovedAt: "2026-12-23T10:00:00Z", ExpiresAt: "2026-12-23T10:01:00Z",
	}
	r.add("approve", []string{"I3.untrusted_privileged"}, f, ref)
	r.add("allow", []string{"I3.untrusted_privileged"}, f, ref)
	sum := r.run()
	if !sum.OK || sum.Events != 1 || sum.Matched != 1 || sum.Entries != 2 {
		t.Fatalf("approval replay summary: %+v", sum)
	}
	if sum.Results[0].Status != StatusEvent || sum.Results[1].Status != StatusMatch {
		t.Fatalf("unexpected statuses: %+v", sum.Results)
	}
}

func TestReplayApprovalScopeSubject(t *testing.T) {
	r := newReplayer(t)
	ref := &evidence.ApprovalRef{
		ApprovalID: "apr_scope", Scope: "call", Method: "tty:local-user",
		ApprovedAt: "2026-12-23T10:00:00Z", ExpiresAt: "2026-12-23T10:01:00Z",
	}
	f1 := r.facts("write_note", facts.TrustToolOutput)
	r.add("approve", []string{"I3.untrusted_privileged"}, f1, ref)
	f2 := f1
	f2.CallDigest = "sha256:" + strings.Repeat("e", 64)
	r.add("allow", []string{"I3.untrusted_privileged"}, f2, ref)
	sum := r.run()
	if sum.OK || sum.Events != 1 || sum.Mismatched != 1 || sum.Results[1].Status != StatusMismatch {
		t.Fatalf("call-scoped approval reused across call digests: %+v", sum)
	}
	if !strings.Contains(sum.Results[1].Reason, "call-scoped") {
		t.Fatalf("unexpected reason: %q", sum.Results[1].Reason)
	}

	// A value-scoped approval only backs the same value subject.
	r2 := newReplayer(t)
	vref := &evidence.ApprovalRef{
		ApprovalID: "apr_value", Scope: "value", Method: "tty:local-user",
		ApprovedAt: "2026-12-23T10:00:00Z", ExpiresAt: "2026-12-23T10:01:00Z",
		DeclassifiedRule: "I2.secret_egress",
	}
	vf := r2.facts("echo", facts.TrustUser)
	vf.SensitivityRefs = []string{"vref_aaaaaaaaaaaa"}
	vf.EgressExtractions = []facts.EgressExtraction{{Host: "api.example.com", Scheme: "https", SourceField: "arguments.text", Kind: "url"}}
	r2.add("declassify", []string{"I2.secret_egress"}, vf, vref)
	vf2 := vf
	vf2.SensitivityRefs = []string{"vref_bbbbbbbbbbbb"}
	r2.add("allow", []string{"I2.secret_egress"}, vf2, vref)
	sum2 := r2.run()
	if sum2.OK || sum2.Events != 1 || sum2.Mismatched != 1 {
		t.Fatalf("value-scoped approval reused for other value: %+v", sum2)
	}
}

func TestReplayDeclassifyBackedAllow(t *testing.T) {
	r := newReplayer(t)
	f := r.facts("read_note", facts.TrustUser)
	f.SensitivityRefs = []string{"vref_0123456789ab"}
	f.EgressExtractions = []facts.EgressExtraction{{Host: "api.example.com", Scheme: "https", SourceField: "arguments.url", Kind: "url"}}
	ref := &evidence.ApprovalRef{
		ApprovalID: "apr_2", Scope: "call", Method: "tty:local-user",
		ApprovedAt: "2026-12-23T10:00:00Z", ExpiresAt: "2026-12-23T10:01:00Z",
		DeclassifiedRule: "I2.secret_egress",
	}
	r.add("declassify", []string{"I2.secret_egress"}, f, ref)
	r.add("allow", []string{"I2.secret_egress"}, f, ref)
	sum := r.run()
	if !sum.OK || sum.Events != 1 || sum.Matched != 1 {
		t.Fatalf("declassify replay: %+v", sum)
	}
}

func TestReplayMismatches(t *testing.T) {
	t.Run("allow without approval", func(t *testing.T) {
		r := newReplayer(t)
		f := r.facts("write_note", facts.TrustToolOutput)
		ref := &evidence.ApprovalRef{ApprovalID: "apr_x", Scope: "call", Method: "tty:local-user", ApprovedAt: "2026-12-23T10:00:00Z", ExpiresAt: "2026-12-23T10:01:00Z"}
		r.add("allow", []string{"I3.untrusted_privileged"}, f, ref)
		sum := r.run()
		if sum.OK || sum.Mismatched != 1 || sum.Results[0].Expected != "require_approval" {
			t.Fatalf("expected mismatch: %+v", sum)
		}
	})
	t.Run("wrong decision", func(t *testing.T) {
		r := newReplayer(t)
		r.add("allow", []string{"policy.tool"}, r.facts("write_note", facts.TrustUser), nil)
		f := r.facts("read_note", facts.TrustUser)
		f.Drift = facts.Drift{Status: "drift", Kinds: []string{"tool_added"}}
		r.add("allow", []string{"I1.manifest_drift"}, f, nil)
		sum := r.run()
		if sum.OK || sum.Mismatched != 1 || sum.Results[1].Expected != "deny" {
			t.Fatalf("expected drift mismatch: %+v", sum)
		}
	})
	t.Run("expired approval", func(t *testing.T) {
		r := newReplayer(t)
		f := r.facts("write_note", facts.TrustToolOutput)
		ref := &evidence.ApprovalRef{ApprovalID: "apr_old", Scope: "call", Method: "tty:local-user", ApprovedAt: "2026-12-23T09:00:00Z", ExpiresAt: "2026-12-23T09:30:00Z"}
		r.add("approve", []string{"I3.untrusted_privileged"}, f, ref)
		r.add("allow", []string{"I3.untrusted_privileged"}, f, ref)
		sum := r.run()
		if sum.OK || sum.Mismatched != 1 || sum.Events != 1 {
			t.Fatalf("expected expired mismatch: %+v", sum)
		}
	})
	t.Run("approval event wrong method", func(t *testing.T) {
		r := newReplayer(t)
		f := r.facts("write_note", facts.TrustToolOutput)
		ref := &evidence.ApprovalRef{ApprovalID: "apr_bad", Scope: "call", Method: "tty:other", ApprovedAt: "2026-12-23T10:00:00Z", ExpiresAt: "2026-12-23T10:01:00Z"}
		r.add("approve", []string{"I3.untrusted_privileged"}, f, ref)
		sum := r.run()
		if sum.OK || sum.Unverifiable != 1 {
			t.Fatalf("expected unverifiable event: %+v", sum)
		}
	})
	t.Run("digest mismatch", func(t *testing.T) {
		r := newReplayer(t)
		f := r.facts("read_note", facts.TrustUser)
		f.PolicyDigest = "sha256:" + strings.Repeat("0", 64)
		r.add("allow", []string{"policy.tool"}, f, nil)
		sum := r.run()
		if sum.OK || sum.Unverifiable != 1 {
			t.Fatalf("expected unverifiable digest: %+v", sum)
		}
	})
	t.Run("invalid facts", func(t *testing.T) {
		r := newReplayer(t)
		r.add("allow", []string{"policy.tool"}, r.facts("read_note", facts.TrustUser), nil)
		r.entries[0].Facts = json.RawMessage(`{`)
		sum := r.run()
		if sum.OK || sum.Unverifiable != 1 {
			t.Fatalf("expected unverifiable facts: %+v", sum)
		}
	})
}

func TestReplayRejectsTamperedLedger(t *testing.T) {
	r := newReplayer(t)
	r.add("allow", []string{"policy.tool"}, r.facts("read_note", facts.TrustUser), nil)
	r.entries[0].Receipt.Decision = "deny"
	if _, err := Replay(Options{Entries: r.entries, Policy: r.pol, PolicyDigest: r.digest, RegistryDigest: r.reg.Digest(), PublicKey: r.signer.Public}); err == nil {
		t.Fatal("tampered receipt replayed without error")
	}
}

func TestReplayEmpty(t *testing.T) {
	r := newReplayer(t)
	sum := r.run()
	if !sum.OK || sum.Entries != 0 || len(sum.Results) != 0 {
		t.Fatalf("empty replay: %+v", sum)
	}
	_ = time.Now
}
