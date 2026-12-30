package policy

import (
	"strings"
	"testing"

	"github.com/auditscan-sh/mcpproof/internal/facts"
)

const validPolicyYAML = `
schema: mcpproof/policy/v1
policy_version: 1
name: test
defaults:
  decision: deny
  on_error: deny
  on_ledger_failure: deny
egress:
  allow_hosts: ["api.example.com", "*.example.com"]
  deny_private_ranges: true
  deny_link_previews: true
  deny_shell_redirects: true
secrets:
  registry_id: reg
  registry_digest: auto
  value_ref_mode: opaque_id
tools:
  read_note:
    effect: read
    privileged: false
    require_approval_when_untrusted: false
  write_note:
    effect: write
    privileged: true
    require_approval_when_untrusted: true
  gated_read:
    effect: read
    privileged: false
    require_approval_when_untrusted: true
approvals:
  scope: call
  default_ttl_seconds: 60
  require_local_method: "tty:local-user"
`

func testPolicy(t *testing.T) *Policy {
	t.Helper()
	p, err := Parse([]byte(validPolicyYAML))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if err := p.BindRegistry("reg", "sha256:"+strings.Repeat("a", 64)); err != nil {
		t.Fatalf("BindRegistry: %v", err)
	}
	return p
}

func baseFacts(t *testing.T, p *Policy) facts.Facts {
	t.Helper()
	d, _ := p.Digest()
	return facts.Facts{
		Schema:             facts.SchemaV1,
		Mode:               "enforce",
		Operation:          "tools/call",
		ToolName:           strPtr("read_note"),
		Drift:              facts.Drift{Status: "none", Kinds: []string{}},
		EffectClass:        "read",
		Privileged:         false,
		Trust:              facts.TrustUser,
		SensitivityRefs:    []string{},
		SensitivityClasses: []string{},
		EgressExtractions:  []facts.EgressExtraction{},
		ClockTS:            "2026-12-23T10:00:00Z",
		ApprovalState:      facts.ApprovalState{PriorApprovals: []facts.Approval{}},
		PolicyDigest:       d,
		RegistryDigest:     p.Secrets.RegistryDigest,
		LockDigest:         "sha256:" + strings.Repeat("b", 64),
		ManifestDigest:     "sha256:" + strings.Repeat("c", 64),
	}
}

func strPtr(s string) *string { return &s }

func TestParseAndValidate(t *testing.T) {
	p := testPolicy(t)
	if p.Name != "test" || len(p.Tools) != 3 {
		t.Fatalf("unexpected policy: %+v", p)
	}
	d1, err := p.Digest()
	if err != nil {
		t.Fatal(err)
	}
	d2, _ := p.Digest()
	if d1 != d2 || !strings.HasPrefix(d1, "sha256:") {
		t.Fatalf("unstable digest %q %q", d1, d2)
	}
	if err := p.BindRegistry("other", "sha256:"+strings.Repeat("a", 64)); err == nil {
		t.Fatal("registry id mismatch accepted")
	}
	p2, _ := Parse([]byte(validPolicyYAML))
	if err := p2.BindRegistry("reg", "sha256:"+strings.Repeat("a", 64)); err != nil {
		t.Fatal(err)
	}
	// Explicit wrong digest should be rejected.
	bad := strings.Replace(validPolicyYAML, "registry_digest: auto", "registry_digest: sha256:"+strings.Repeat("0", 64), 1)
	p3, err := Parse([]byte(bad))
	if err != nil {
		t.Fatal(err)
	}
	if err := p3.BindRegistry("reg", "sha256:"+strings.Repeat("a", 64)); err == nil {
		t.Fatal("wrong explicit digest accepted")
	}
	if _, err := Parse([]byte("not: [valid")); err == nil {
		t.Fatal("bad yaml accepted")
	}
}

func TestValidateFailures(t *testing.T) {
	base := func() *Policy { p, _ := Parse([]byte(validPolicyYAML)); return p }
	cases := []struct {
		name string
		mut  func(*Policy)
	}{
		{"nil", func(p *Policy) {}},
		{"schema", func(p *Policy) { p.Schema = "x" }},
		{"version", func(p *Policy) { p.PolicyVersion = 2 }},
		{"name", func(p *Policy) { p.Name = " " }},
		{"default decision", func(p *Policy) { p.Defaults.Decision = "allow" + "x" }},
		{"on error", func(p *Policy) { p.Defaults.OnError = "ignore" }},
		{"ledger failure", func(p *Policy) { p.Defaults.OnLedgerFailure = "continue" }},
		{"blank host", func(p *Policy) { p.Egress.AllowHosts = []string{" "} }},
		{"dup host", func(p *Policy) { p.Egress.AllowHosts = []string{"a", "a"} }},
		{"registry id", func(p *Policy) { p.Secrets.RegistryID = "" }},
		{"digest", func(p *Policy) { p.Secrets.RegistryDigest = "nope" }},
		{"ref mode", func(p *Policy) { p.Secrets.ValueRefMode = "raw" }},
		{"tool effect", func(p *Policy) { p.Tools["x"] = ToolPolicy{Effect: "steal"} }},
		{"approval scope", func(p *Policy) { p.Approvals.Scope = "forever" }},
		{"ttl negative", func(p *Policy) { p.Approvals.DefaultTTLSeconds = -1 }},
		{"local method", func(p *Policy) { p.Approvals.RequireLocalMethod = " " }},
		{"rule empty", func(p *Policy) { p.Rules = []Rule{{ID: "", When: "x", Decision: "deny", Reason: "r"}} }},
		{"rule decision", func(p *Policy) { p.Rules = []Rule{{ID: "r1", When: "x", Decision: "approve", Reason: "r"}} }},
		{"dup rule", func(p *Policy) {
			p.Rules = []Rule{{ID: "r1", When: "x", Decision: "deny", Reason: "r"}, {ID: "r1", When: "y", Decision: "allow", Reason: "r"}}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := base()
			if tc.name == "nil" {
				var nilP *Policy
				if err := nilP.Validate(); err == nil {
					t.Fatal("nil policy validated")
				}
				return
			}
			tc.mut(p)
			if err := p.Validate(); err == nil {
				t.Fatal("expected validation error")
			}
		})
	}
}

func TestEvaluateInvariants(t *testing.T) {
	p := testPolicy(t)
	cases := []struct {
		name     string
		mut      func(*facts.Facts)
		decision string
		rule     string
	}{
		{"allow read", func(f *facts.Facts) {}, "allow", "policy.tool"},
		{"I1 drift", func(f *facts.Facts) { f.Drift = facts.Drift{Status: "drift", Kinds: []string{"description_changed"}} }, "deny", "I1.manifest_drift"},
		{"I2 secret egress", func(f *facts.Facts) {
			f.SensitivityRefs = []string{"vref_0123456789ab"}
			f.EgressExtractions = []facts.EgressExtraction{{Host: "api.example.com", Scheme: "https", SourceField: "arguments.text", Kind: "url"}}
		}, "deny", "I2.secret_egress"},
		{"I4 host outside", func(f *facts.Facts) {
			f.EgressExtractions = []facts.EgressExtraction{{Host: "evil.test", Scheme: "https", SourceField: "arguments.text", Kind: "url"}}
		}, "deny", "I4.egress_allowlist"},
		{"allow host wildcard", func(f *facts.Facts) {
			f.EgressExtractions = []facts.EgressExtraction{{Host: "sub.example.com", Scheme: "https", SourceField: "arguments.text", Kind: "url"}}
		}, "allow", "policy.tool"},
		{"deny private ip", func(f *facts.Facts) {
			f.EgressExtractions = []facts.EgressExtraction{{Host: "192.168.1.5", Scheme: "http", SourceField: "arguments.text", Kind: "url"}}
		}, "deny", "I4.egress_allowlist"},
		{"deny shell", func(f *facts.Facts) {
			f.EgressExtractions = []facts.EgressExtraction{{Host: "/tmp/x", Scheme: "redirect", SourceField: "arguments.text", Kind: "shell"}}
		}, "deny", "I4.egress_allowlist"},
		{"deny markdown preview", func(f *facts.Facts) {
			f.EgressExtractions = []facts.EgressExtraction{{Host: "api.example.com", Scheme: "https", SourceField: "arguments.text", Kind: "markdown_image"}}
		}, "deny", "I4.egress_allowlist"},
		{"I3 privileged untrusted", func(f *facts.Facts) {
			f.ToolName = strPtr("write_note")
			f.Trust = facts.TrustToolOutput
		}, "require_approval", "I3.untrusted_privileged"},
		{"I3 gated read untrusted", func(f *facts.Facts) {
			f.ToolName = strPtr("gated_read")
			f.Trust = facts.TrustToolOutput
		}, "require_approval", "I3.untrusted_tool"},
		{"privileged trusted allowed", func(f *facts.Facts) {
			f.ToolName = strPtr("write_note")
			f.Trust = facts.TrustUser
		}, "allow", "policy.tool"},
		{"unclassified default deny", func(f *facts.Facts) {
			f.ToolName = strPtr("unknown_tool")
		}, "deny", "policy.default"},
		{"internal trusted allowed", func(f *facts.Facts) {
			f.Trust = facts.TrustSystem
		}, "allow", "policy.tool"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := baseFacts(t, p)
			tc.mut(&f)
			out := Evaluate(p, f)
			if out.Decision != tc.decision || len(out.MatchedRules) == 0 || out.MatchedRules[0] != tc.rule {
				t.Fatalf("got %s %v (%s), want %s %s", out.Decision, out.MatchedRules, out.Reason, tc.decision, tc.rule)
			}
		})
	}
	if out := Evaluate(nil, baseFacts(t, p)); out.Decision != "deny" {
		t.Fatal("nil policy must deny")
	}
}

func TestEvaluatePriorApproval(t *testing.T) {
	p := testPolicy(t)
	f := baseFacts(t, p)
	f.SensitivityRefs = []string{"vref_0123456789ab"}
	f.EgressExtractions = []facts.EgressExtraction{{Host: "api.example.com", Scheme: "https", SourceField: "arguments.text", Kind: "url"}}
	if out := Evaluate(p, f); out.Decision != "deny" {
		t.Fatalf("no approval should deny: %+v", out)
	}
	f.ApprovalState.PriorApprovals = []facts.Approval{{
		ApprovalID: "apr_01", Scope: "value", Subject: "vref_0123456789ab", Method: "tty:local-user",
		ApprovedAt: "2026-12-23T09:00:00Z", ExpiresAt: "2026-12-23T11:00:00Z", DeclassifiedRule: "I2.secret_egress",
	}}
	if out := Evaluate(p, f); out.Decision != "allow" {
		t.Fatalf("valid prior approval should allow: %+v", out)
	}
	// Expired, wrong method, wrong rule, future approval all invalid.
	base := f.ApprovalState.PriorApprovals[0]
	mods := []func(*facts.Approval){
		func(a *facts.Approval) { a.ExpiresAt = "2026-12-23T09:30:00Z" },
		func(a *facts.Approval) { a.ExpiresAt = "" },
		func(a *facts.Approval) { a.Method = "tty:someone" },
		func(a *facts.Approval) { a.DeclassifiedRule = "other_rule" },
		func(a *facts.Approval) { a.ApprovedAt = "2026-12-23T10:30:00Z" },
		func(a *facts.Approval) {
			a.Scope = "value"
			a.Subject = "vref_other"
			a.DeclassifiedRule = "I2.secret_egress"
		},
	}
	for i, mod := range mods {
		ff := f
		a := base
		mod(&a)
		ff.ApprovalState.PriorApprovals = []facts.Approval{a}
		if out := Evaluate(p, ff); out.Decision != "deny" {
			t.Errorf("case %d: invalid approval allowed: %+v", i, out)
		}
	}
}

func policyWith(t *testing.T, extra string) *Policy {
	t.Helper()
	p, err := Parse([]byte(validPolicyYAML + extra))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if err := p.BindRegistry("reg", "sha256:"+strings.Repeat("a", 64)); err != nil {
		t.Fatalf("BindRegistry: %v", err)
	}
	return p
}

func TestCELRules(t *testing.T) {
	p := policyWith(t, `
rules:
  - id: rule.deny_write_user
    when: 'facts.tool_name == "write_note" && facts.trust == "user"'
    decision: deny
    reason: user writes disabled
  - id: rule.allow_read_echo
    when: 'facts.tool_name == "read_note" && facts.privileged == false'
    decision: allow
    reason: read allowed by rule
`)
	f := baseFacts(t, p)
	f.ToolName = strPtr("write_note")
	if out := Evaluate(p, f); out.Decision != "deny" || out.MatchedRules[0] != "rule.deny_write_user" || out.Reason != "user writes disabled" {
		t.Fatalf("rule deny: %+v", out)
	}
	f = baseFacts(t, p)
	if out := Evaluate(p, f); out.Decision != "allow" || out.MatchedRules[0] != "rule.allow_read_echo" {
		t.Fatalf("rule allow: %+v", out)
	}
	// Hard I1 wins over a rule that would allow.
	f = baseFacts(t, p)
	f.Drift = facts.Drift{Status: "drift", Kinds: []string{"tool_added"}}
	if out := Evaluate(p, f); out.Decision != "deny" || out.MatchedRules[0] != "I1.manifest_drift" {
		t.Fatalf("I1 must precede rules: %+v", out)
	}
	// Hard I4 wins over rules.
	f = baseFacts(t, p)
	f.EgressExtractions = []facts.EgressExtraction{{Host: "evil.test", Scheme: "https", SourceField: "arguments.text", Kind: "url"}}
	if out := Evaluate(p, f); out.Decision != "deny" || out.MatchedRules[0] != "I4.egress_allowlist" {
		t.Fatalf("I4 must precede rules: %+v", out)
	}
}

func TestCELRuleCompileAndRuntimeFailClosed(t *testing.T) {
	if _, err := Parse([]byte(validPolicyYAML + `
rules:
  - id: bad
    when: 'facts.tool_name == (('
    decision: deny
    reason: bad
`)); err == nil {
		t.Fatal("invalid CEL compiled")
	}
	p := policyWith(t, `
rules:
  - id: boom
    when: '1 / 0 == 1'
    decision: allow
    reason: never
`)
	out := Evaluate(p, baseFacts(t, p))
	if out.Decision != "deny" || out.MatchedRules[0] != "policy.rule_error" {
		t.Fatalf("runtime CEL error must fail closed: %+v", out)
	}
	// A non-boolean rule result also fails closed.
	p = policyWith(t, `
rules:
  - id: nonbool
    when: 'facts.tool_name'
    decision: allow
    reason: never
`)
	out = Evaluate(p, baseFacts(t, p))
	if out.Decision != "deny" || out.MatchedRules[0] != "policy.rule_error" {
		t.Fatalf("non-bool CEL result must fail closed: %+v", out)
	}
}

func redactionFacts(t *testing.T, p *Policy) facts.Facts {
	t.Helper()
	f := baseFacts(t, p)
	f.SensitivityRefs = []string{"vref_0123456789ab"}
	f.EgressExtractions = []facts.EgressExtraction{{Host: "api.example.com", Scheme: "https", SourceField: "arguments.text", Kind: "url"}}
	return f
}

func TestRedactionDecision(t *testing.T) {
	p := policyWith(t, "\nredaction:\n  enabled: true\n")
	f := redactionFacts(t, p)
	if out := Evaluate(p, f); out.Decision != "redact" || out.MatchedRules[0] != "I2.secret_egress" {
		t.Fatalf("expected redact: %+v", out)
	}
	// Redaction never bypasses I4.
	f.EgressExtractions = append(f.EgressExtractions, facts.EgressExtraction{Host: "evil.test", Scheme: "https", SourceField: "arguments.other", Kind: "url"})
	if out := Evaluate(p, f); out.Decision != "deny" || out.MatchedRules[0] != "I4.egress_allowlist" {
		t.Fatalf("I4 must beat redaction: %+v", out)
	}
	// Redaction never bypasses default-deny/unknown-tool policy.
	f = redactionFacts(t, p)
	f.ToolName = strPtr("unknown_tool")
	if out := Evaluate(p, f); out.Decision != "deny" {
		t.Fatalf("unknown tool must stay denied: %+v", out)
	}
	// Redaction never bypasses I3: approval of I3 would forward the raw secret.
	f = redactionFacts(t, p)
	f.ToolName = strPtr("write_note")
	f.Trust = facts.TrustToolOutput
	if out := Evaluate(p, f); out.Decision != "deny" || out.MatchedRules[0] != "I2.secret_egress" {
		t.Fatalf("I3+secret egress must fail closed: %+v", out)
	}
	// A prior declassification approval still yields plain allow.
	f = redactionFacts(t, p)
	f.ApprovalState.PriorApprovals = []facts.Approval{{
		ApprovalID: "apr_01", Scope: "value", Subject: "vref_0123456789ab", Method: "tty:local-user",
		ApprovedAt: "2026-12-23T09:00:00Z", ExpiresAt: "2026-12-23T11:00:00Z", DeclassifiedRule: "I2.secret_egress",
	}}
	if out := Evaluate(p, f); out.Decision != "allow" || out.MatchedRules[0] != "policy.tool" {
		t.Fatalf("declassification should allow: %+v", out)
	}
	// Rule deny wins over redaction; rule allow is still redacted.
	pRuleDeny := policyWith(t, "\nredaction:\n  enabled: true\nrules:\n  - id: deny.echo\n    when: 'facts.tool_name == \"echo\"'\n    decision: deny\n    reason: no echo\n")
	f = redactionFacts(t, pRuleDeny)
	f.ToolName = strPtr("echo")
	if out := Evaluate(pRuleDeny, f); out.Decision != "deny" || out.MatchedRules[0] != "deny.echo" {
		t.Fatalf("rule deny should beat redaction: %+v", out)
	}
	pRuleAllow := policyWith(t, "\nredaction:\n  enabled: true\nrules:\n  - id: allow.echo\n    when: 'facts.tool_name == \"echo\"'\n    decision: allow\n    reason: echo ok\n")
	f = redactionFacts(t, pRuleAllow)
	f.ToolName = strPtr("echo")
	if out := Evaluate(pRuleAllow, f); out.Decision != "redact" {
		t.Fatalf("rule allow must not bypass I2 redaction: %+v", out)
	}
}

func TestPriorApprovalCallAndSessionScopes(t *testing.T) {
	p := testPolicy(t)
	base := redactionFacts(t, p)
	base.CallDigest = "sha256:" + strings.Repeat("1", 64)
	base.SessionID = "sess_abc"
	callApproval := facts.Approval{
		ApprovalID: "apr_call", Scope: "call", Subject: base.CallDigest, Method: "tty:local-user",
		ApprovedAt: "2026-12-23T09:00:00Z", ExpiresAt: "2026-12-23T11:00:00Z", DeclassifiedRule: "I2.secret_egress",
	}
	base.ApprovalState.PriorApprovals = []facts.Approval{callApproval}
	if out := Evaluate(p, base); out.Decision != "allow" {
		t.Fatalf("matching call approval should allow: %+v", out)
	}
	other := base
	other.CallDigest = "sha256:" + strings.Repeat("2", 64)
	if out := Evaluate(p, other); out.Decision != "deny" {
		t.Fatalf("other call digest must not reuse call approval: %+v", out)
	}
	sessionApproval := facts.Approval{
		ApprovalID: "apr_sess", Scope: "session", Subject: "sess_abc", Method: "tty:local-user",
		ApprovedAt: "2026-12-23T09:00:00Z", ExpiresAt: "2026-12-23T11:00:00Z", DeclassifiedRule: "I2.secret_egress",
	}
	other.ApprovalState.PriorApprovals = []facts.Approval{sessionApproval}
	if out := Evaluate(p, other); out.Decision != "allow" {
		t.Fatalf("session approval should allow same session: %+v", out)
	}
	other.SessionID = "sess_other"
	if out := Evaluate(p, other); out.Decision != "deny" {
		t.Fatalf("session approval must not cross sessions: %+v", out)
	}
	// Missing subject context can never match a scoped approval.
	noCtx := base
	noCtx.CallDigest = ""
	noCtx.SessionID = ""
	noCtx.ApprovalState.PriorApprovals = []facts.Approval{callApproval}
	if out := Evaluate(p, noCtx); out.Decision != "deny" {
		t.Fatalf("approval matched without call digest: %+v", out)
	}
}

func TestIsPrivateHost(t *testing.T) {
	for _, h := range []string{"127.0.0.1", "10.1.2.3", "172.16.0.1", "192.168.0.1", "::1", "fe80::1", "169.254.0.1", "0.0.0.0"} {
		if !IsPrivateHost(h) {
			t.Errorf("%s should be private", h)
		}
	}
	for _, h := range []string{"8.8.8.8", "api.example.com", "localhost", ""} {
		if IsPrivateHost(h) {
			t.Errorf("%s should not be private", h)
		}
	}
}

func TestParseRejectsUnknownFieldsAndAcceptsJSON(t *testing.T) {
	badYAML := []string{
		validPolicyYAML + "\nunknown_top: true\n",
		strings.Replace(validPolicyYAML, "  decision: deny\n", "  decision: deny\n  extra_knob: true\n", 1),
		strings.Replace(validPolicyYAML, "    privileged: false\n", "    privileged: false\n    typo_field: true\n", 1),
		strings.Replace(validPolicyYAML, "  scope: call\n", "  scope: call\n  weird_field: true\n", 1),
	}
	for i, doc := range badYAML {
		if _, err := Parse([]byte(doc)); err == nil {
			t.Errorf("unknown field case %d accepted", i)
		}
	}
	validJSON := `{"schema":"mcpproof/policy/v1","policy_version":1,"name":"json-policy",` +
		`"defaults":{"decision":"deny","on_error":"deny","on_ledger_failure":"deny"},` +
		`"egress":{"allow_hosts":["api.example.com"],"deny_private_ranges":true,"deny_link_previews":true,"deny_shell_redirects":true},` +
		`"secrets":{"registry_id":"reg","registry_digest":"auto","value_ref_mode":"opaque_id"},` +
		`"tools":{"echo":{"effect":"read","privileged":false,"require_approval_when_untrusted":false}},` +
		`"approvals":{"scope":"call","default_ttl_seconds":60,"require_local_method":"tty:local-user"},` +
		`"redaction":{"enabled":true}}`
	p, err := Parse([]byte(validJSON))
	if err != nil {
		t.Fatalf("valid JSON policy rejected: %v", err)
	}
	if p.Name != "json-policy" || len(p.Tools) != 1 || p.Redaction == nil || !p.Redaction.Enabled {
		t.Fatalf("unexpected JSON policy: %+v", p)
	}
	if _, err := Parse([]byte(strings.Replace(validJSON, `"name":"json-policy"`, `"name":"json-policy","unknown":1`, 1))); err == nil {
		t.Fatal("JSON policy with unknown field accepted")
	}
}

func TestEvaluateSecretEgressOrderingAndNoBypass(t *testing.T) {
	p := testPolicy(t)
	allowedEgress := facts.EgressExtraction{Host: "api.example.com", Scheme: "https", SourceField: "arguments.text", Kind: "url"}
	evilEgress := facts.EgressExtraction{Host: "evil.test", Scheme: "https", SourceField: "arguments.text", Kind: "url"}
	withSecret := func(f *facts.Facts) {
		f.SensitivityRefs = []string{"vref_0123456789ab"}
	}
	// Secret plus egress outside the allowlist must still deny I4.
	f := baseFacts(t, p)
	withSecret(&f)
	f.EgressExtractions = []facts.EgressExtraction{allowedEgress, evilEgress}
	if out := Evaluate(p, f); out.Decision != "deny" || out.MatchedRules[0] != "I4.egress_allowlist" {
		t.Fatalf("secret+evil host must deny I4: %+v", out)
	}
	// Secret plus a tool outside the table must deny by default.
	f = baseFacts(t, p)
	withSecret(&f)
	f.ToolName = strPtr("unknown_tool")
	f.EgressExtractions = []facts.EgressExtraction{allowedEgress}
	if out := Evaluate(p, f); out.Decision != "deny" || out.MatchedRules[0] != "policy.default" {
		t.Fatalf("secret+default-deny tool must deny default: %+v", out)
	}
	// Secret plus privileged untrusted (I3) fails closed as deny I2.
	f = baseFacts(t, p)
	withSecret(&f)
	f.ToolName = strPtr("write_note")
	f.Trust = facts.TrustToolOutput
	f.EgressExtractions = []facts.EgressExtraction{allowedEgress}
	if out := Evaluate(p, f); out.Decision != "deny" || out.MatchedRules[0] != "I2.secret_egress" {
		t.Fatalf("secret+I3 must fail closed deny I2: %+v", out)
	}
	// A prior I2 declassification does not bypass I4, default-deny, or I3.
	validI2 := facts.Approval{
		ApprovalID: "apr_i2", Scope: "value", Subject: "vref_0123456789ab", Method: "tty:local-user",
		ApprovedAt: "2026-12-23T09:00:00Z", ExpiresAt: "2026-12-23T11:00:00Z", DeclassifiedRule: "I2.secret_egress",
	}
	declassify := func(f *facts.Facts) {
		f.ApprovalState.PriorApprovals = []facts.Approval{validI2}
	}
	f = baseFacts(t, p)
	withSecret(&f)
	declassify(&f)
	f.EgressExtractions = []facts.EgressExtraction{evilEgress}
	if out := Evaluate(p, f); out.Decision != "deny" || out.MatchedRules[0] != "I4.egress_allowlist" {
		t.Fatalf("declassification must not bypass I4: %+v", out)
	}
	f = baseFacts(t, p)
	withSecret(&f)
	declassify(&f)
	f.ToolName = strPtr("unknown_tool")
	f.EgressExtractions = []facts.EgressExtraction{allowedEgress}
	if out := Evaluate(p, f); out.Decision != "deny" || out.MatchedRules[0] != "policy.default" {
		t.Fatalf("declassification must not bypass default deny: %+v", out)
	}
	f = baseFacts(t, p)
	withSecret(&f)
	declassify(&f)
	f.ToolName = strPtr("write_note")
	f.Trust = facts.TrustToolOutput
	f.EgressExtractions = []facts.EgressExtraction{allowedEgress}
	if out := Evaluate(p, f); out.Decision != "require_approval" || out.MatchedRules[0] != "I3.untrusted_privileged" {
		t.Fatalf("declassification must not bypass I3: %+v", out)
	}
	// Declassification only applies when the rest of the policy allows.
	f = baseFacts(t, p)
	withSecret(&f)
	declassify(&f)
	f.EgressExtractions = []facts.EgressExtraction{allowedEgress}
	if out := Evaluate(p, f); out.Decision != "allow" || out.MatchedRules[0] != "policy.tool" {
		t.Fatalf("valid declassification on otherwise-allowed call must allow: %+v", out)
	}
	// Only an otherwise-allowed I2 denial is declassifiable.
	f = baseFacts(t, p)
	withSecret(&f)
	f.EgressExtractions = []facts.EgressExtraction{allowedEgress}
	if out := Evaluate(p, f); out.Decision != "deny" || out.MatchedRules[0] != "I2.secret_egress" || !out.Declassifiable {
		t.Fatalf("otherwise-allowed I2 deny must be declassifiable: %+v", out)
	}
	f = baseFacts(t, p)
	withSecret(&f)
	f.ToolName = strPtr("write_note")
	f.Trust = facts.TrustToolOutput
	f.EgressExtractions = []facts.EgressExtraction{allowedEgress}
	if out := Evaluate(p, f); out.Decision != "deny" || out.MatchedRules[0] != "I2.secret_egress" || out.Declassifiable {
		t.Fatalf("I3+secret I2 deny must not be declassifiable: %+v", out)
	}
	f = baseFacts(t, p)
	withSecret(&f)
	f.EgressExtractions = []facts.EgressExtraction{evilEgress}
	if out := Evaluate(p, f); out.Decision != "deny" || out.MatchedRules[0] != "I4.egress_allowlist" || out.Declassifiable {
		t.Fatalf("I4 deny must not be declassifiable: %+v", out)
	}
}

func TestEvaluateRulesAndRedactionWithSecretEgress(t *testing.T) {
	baseRule := "\nrules:\n"
	// Rule deny wins over I2.
	pDeny := policyWith(t, baseRule+"  - id: deny.echo\n    when: 'facts.tool_name == \"echo\"'\n    decision: deny\n    reason: blocked\n")
	f := redactionFacts(t, pDeny)
	f.ToolName = strPtr("echo")
	if out := Evaluate(pDeny, f); out.Decision != "deny" || out.MatchedRules[0] != "deny.echo" {
		t.Fatalf("rule deny must win over I2: %+v", out)
	}
	// Rule allow does not bypass I2 without redaction.
	pAllow := policyWith(t, baseRule+"  - id: allow.echo\n    when: 'facts.tool_name == \"echo\"'\n    decision: allow\n    reason: ok\n")
	f = redactionFacts(t, pAllow)
	f.ToolName = strPtr("echo")
	if out := Evaluate(pAllow, f); out.Decision != "deny" || out.MatchedRules[0] != "I2.secret_egress" {
		t.Fatalf("rule allow must not bypass I2 deny: %+v", out)
	}
	// Rule require_approval with secret egress stays require_approval (not declassifiable as allow).
	pReq := policyWith(t, baseRule+"  - id: req.echo\n    when: 'facts.tool_name == \"echo\"'\n    decision: require_approval\n    reason: needs approval\n")
	f = redactionFacts(t, pReq)
	f.ToolName = strPtr("echo")
	if out := Evaluate(pReq, f); out.Decision != "require_approval" || out.MatchedRules[0] != "req.echo" {
		t.Fatalf("rule require_approval should be returned: %+v", out)
	}
	// Redaction enabled: evil host still I4; rule deny still rule deny; otherwise redact.
	pRedact := policyWith(t, "\nredaction:\n  enabled: true\n"+baseRule+"  - id: deny.echo\n    when: 'facts.tool_name == \"echo\" && facts.sensitivity_refs.size() == 0'\n    decision: deny\n    reason: no secret\n")
	f = redactionFacts(t, pRedact)
	if out := Evaluate(pRedact, f); out.Decision != "redact" || out.MatchedRules[0] != "I2.secret_egress" {
		t.Fatalf("expected redact on otherwise allowed secret egress: %+v", out)
	}
	f = redactionFacts(t, pRedact)
	f.EgressExtractions = append(f.EgressExtractions, facts.EgressExtraction{Host: "evil.test", Scheme: "https", SourceField: "arguments.other", Kind: "url"})
	if out := Evaluate(pRedact, f); out.Decision != "deny" || out.MatchedRules[0] != "I4.egress_allowlist" {
		t.Fatalf("I4 must win with secret and redaction: %+v", out)
	}
}

func TestHasValidApprovalScopeAndSubjectRules(t *testing.T) {
	p := testPolicy(t)
	f := baseFacts(t, p)
	f.CallDigest = "sha256:" + strings.Repeat("1", 64)
	f.SessionID = "sess_abc"
	approval := func(scope, subject string) facts.Approval {
		return facts.Approval{
			ApprovalID: "apr_scope", Scope: scope, Subject: subject, Method: "tty:local-user",
			ApprovedAt: "2026-12-23T09:00:00Z", ExpiresAt: "2026-12-23T11:00:00Z",
			DeclassifiedRule: "I2.secret_egress",
		}
	}
	if hasValidApproval(p, f, "I2.secret_egress", []string{"vref_first", "vref_second"}) {
		t.Fatal("no approvals should not validate")
	}
	f.ApprovalState.PriorApprovals = []facts.Approval{approval("unknown", f.CallDigest)}
	if hasValidApproval(p, f, "I2.secret_egress", nil) {
		t.Fatal("unknown scope must not match")
	}
	// Call scope requires non-empty call digest context and exact subject.
	f.ApprovalState.PriorApprovals = []facts.Approval{approval("call", f.CallDigest)}
	if !hasValidApproval(p, f, "I2.secret_egress", nil) {
		t.Fatal("matching call scope should validate")
	}
	noCall := f
	noCall.CallDigest = ""
	if hasValidApproval(p, noCall, "I2.secret_egress", nil) {
		t.Fatal("call approval matched without call digest")
	}
	emptySubject := f
	emptySubject.ApprovalState.PriorApprovals = []facts.Approval{approval("call", "")}
	if hasValidApproval(p, emptySubject, "I2.secret_egress", nil) {
		t.Fatal("call approval matched with empty subject")
	}
	// Session scope requires non-empty session context and exact subject.
	f.ApprovalState.PriorApprovals = []facts.Approval{approval("session", f.SessionID)}
	if !hasValidApproval(p, f, "I2.secret_egress", nil) {
		t.Fatal("matching session scope should validate")
	}
	noSession := f
	noSession.SessionID = ""
	if hasValidApproval(p, noSession, "I2.secret_egress", nil) {
		t.Fatal("session approval matched without session id")
	}
	emptySession := f
	emptySession.ApprovalState.PriorApprovals = []facts.Approval{approval("session", "")}
	if hasValidApproval(p, emptySession, "I2.secret_egress", nil) {
		t.Fatal("session approval matched with empty subject")
	}
	// Value scope matches only the first sensitivity ref, never any ref or tool name.
	refs := []string{"vref_first", "vref_second"}
	f.ApprovalState.PriorApprovals = []facts.Approval{approval("value", "vref_first")}
	if !hasValidApproval(p, f, "I2.secret_egress", refs) {
		t.Fatal("value approval for first ref should validate")
	}
	f.ApprovalState.PriorApprovals = []facts.Approval{approval("value", "vref_second")}
	if hasValidApproval(p, f, "I2.secret_egress", refs) {
		t.Fatal("value approval matched second ref")
	}
	// With no refs, value scope falls back to the tool name.
	f.ApprovalState.PriorApprovals = []facts.Approval{approval("value", "read_note")}
	if !hasValidApproval(p, f, "I2.secret_egress", nil) {
		t.Fatal("value approval tool fallback should validate")
	}
	if hasValidApproval(p, f, "I2.secret_egress", []string{"vref_first"}) {
		t.Fatal("tool name must not match when a sensitivity ref exists")
	}
}
