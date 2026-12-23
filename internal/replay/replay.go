// Package replay re-evaluates recorded decision facts under a pinned policy
// and compares the outcome with the recorded receipt decision.
package replay

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/auditscan-sh/mcpproof/internal/evidence"
	"github.com/auditscan-sh/mcpproof/internal/facts"
	"github.com/auditscan-sh/mcpproof/internal/ledger"
	"github.com/auditscan-sh/mcpproof/internal/policy"
)

// Status values for one replayed entry.
const (
	StatusMatch        = "match"
	StatusEvent        = "event"
	StatusMismatch     = "mismatch"
	StatusUnverifiable = "unverifiable"
)

// Options are the verified ledger entries and the policy/registry digests the
// caller loaded.
type Options struct {
	Entries        []evidence.DecisionEntry
	Policy         *policy.Policy
	PolicyDigest   string
	RegistryDigest string
	PublicKey      ed25519.PublicKey
}

// Result is the replay outcome for one receipt.
type Result struct {
	ReceiptID string `json:"receipt_id"`
	Seq       int64  `json:"seq"`
	Decision  string `json:"decision"`
	Expected  string `json:"expected,omitempty"`
	Status    string `json:"status"`
	Reason    string `json:"reason,omitempty"`
}

// Summary aggregates replay results.
type Summary struct {
	Entries      int      `json:"entries"`
	Matched      int      `json:"matched"`
	Events       int      `json:"events"`
	Mismatched   int      `json:"mismatched"`
	Unverifiable int      `json:"unverifiable"`
	OK           bool     `json:"ok"`
	Results      []Result `json:"results"`
}

type priorApproval struct {
	decision     string
	ref          evidence.ApprovalRef
	callDigest   string
	sessionID    string
	valueSubject string
}

func approvalValueSubject(f facts.Facts) string {
	if len(f.SensitivityRefs) > 0 {
		return f.SensitivityRefs[0]
	}
	if f.ToolName != nil {
		return *f.ToolName
	}
	return ""
}

func approvalSubjectMatches(prior priorApproval, f facts.Facts) error {
	switch prior.ref.Scope {
	case "call":
		if prior.callDigest == "" || prior.callDigest != f.CallDigest {
			return errors.New("call-scoped approval does not match call_digest")
		}
	case "session":
		if prior.sessionID == "" || prior.sessionID != f.SessionID {
			return errors.New("session-scoped approval does not match session_id")
		}
	case "value":
		if prior.valueSubject == "" || prior.valueSubject != approvalValueSubject(f) {
			return errors.New("value-scoped approval does not match value subject")
		}
	default:
		return errors.New("approval has invalid scope")
	}
	return nil
}

// Replay first verifies receipt signatures and chain order, then recomputes
// each decision from its recorded facts. Approval events (approve, declassify)
// are counted as events and become available to later decisions only.
func Replay(opts Options) (Summary, error) {
	if opts.Policy == nil {
		return Summary{}, errors.New("replay: nil policy")
	}
	if _, err := ledger.VerifyEntries(opts.Entries, opts.PublicKey); err != nil {
		return Summary{}, err
	}
	sum := Summary{Results: make([]Result, 0, len(opts.Entries))}
	approvals := map[string]priorApproval{}
	for _, e := range opts.Entries {
		r := e.Receipt
		res := Result{ReceiptID: r.ReceiptID, Seq: r.Seq, Decision: r.Decision}

		if r.Decision == "approve" || r.Decision == "declassify" {
			var f facts.Facts
			if len(e.Facts) == 0 || json.Unmarshal(e.Facts, &f) != nil || f.Schema != facts.SchemaV1 {
				res.Status = StatusUnverifiable
				res.Reason = "approval event facts missing or invalid"
				sum.Unverifiable++
			} else if factsHash, herr := evidence.FactsEventHash(e.Facts); herr != nil || factsHash != r.EventHash {
				res.Status = StatusUnverifiable
				res.Reason = "approval event facts do not match receipt event_hash"
				sum.Unverifiable++
			} else if r.PolicyDigest != opts.PolicyDigest || f.PolicyDigest != opts.PolicyDigest ||
				r.RegistryDigest != opts.RegistryDigest || f.RegistryDigest != opts.RegistryDigest {
				res.Status = StatusUnverifiable
				res.Reason = "approval event policy or registry digest does not match recorded facts"
				sum.Unverifiable++
			} else if err := recordApproval(opts.Policy, approvals, r, f); err != nil {
				res.Status = StatusUnverifiable
				res.Reason = err.Error()
				sum.Unverifiable++
			} else {
				res.Status = StatusEvent
				sum.Events++
			}
			sum.Results = append(sum.Results, res)
			continue
		}

		var f facts.Facts
		if len(e.Facts) == 0 || json.Unmarshal(e.Facts, &f) != nil {
			res.Status = StatusUnverifiable
			res.Reason = "facts missing or not valid JSON"
			sum.Unverifiable++
			sum.Results = append(sum.Results, res)
			continue
		}
		factsHash, herr := evidence.FactsEventHash(e.Facts)
		if herr != nil || factsHash != r.EventHash {
			res.Status = StatusUnverifiable
			res.Reason = "facts do not match receipt event_hash"
			sum.Unverifiable++
			sum.Results = append(sum.Results, res)
			continue
		}
		if f.Schema != facts.SchemaV1 {
			res.Status = StatusUnverifiable
			res.Reason = fmt.Sprintf("unsupported facts schema %q", f.Schema)
			sum.Unverifiable++
			sum.Results = append(sum.Results, res)
			continue
		}
		if r.PolicyDigest != opts.PolicyDigest || f.PolicyDigest != opts.PolicyDigest ||
			r.RegistryDigest != opts.RegistryDigest || f.RegistryDigest != opts.RegistryDigest {
			res.Status = StatusUnverifiable
			res.Reason = "policy or registry digest does not match recorded facts"
			sum.Unverifiable++
			sum.Results = append(sum.Results, res)
			continue
		}

		outcome := policy.Evaluate(opts.Policy, f)
		expected := outcome.Decision
		if r.Decision == expected && slices.Equal(r.MatchedRules, outcome.MatchedRules) {
			res.Status = StatusMatch
			sum.Matched++
			sum.Results = append(sum.Results, res)
			continue
		}

		// An allow receipt may be backed by an earlier approval event.
		if r.Decision == "allow" && r.ApprovalRef != nil && outcome.Decision != "allow" && slices.Equal(r.MatchedRules, outcome.MatchedRules) {
			if err := approvalBacksAllow(opts.Policy, f, r, outcome, approvals); err == nil {
				res.Status = StatusMatch
				sum.Matched++
				sum.Results = append(sum.Results, res)
				continue
			} else {
				res.Status = StatusMismatch
				res.Expected = expected
				res.Reason = err.Error()
				sum.Mismatched++
				sum.Results = append(sum.Results, res)
				continue
			}
		}

		res.Status = StatusMismatch
		res.Expected = expected
		res.Reason = "recorded decision does not follow from recorded facts"
		sum.Mismatched++
		sum.Results = append(sum.Results, res)
	}
	sum.Entries = len(opts.Entries)
	sum.OK = sum.Mismatched == 0 && sum.Unverifiable == 0
	return sum, nil
}

func recordApproval(p *policy.Policy, approvals map[string]priorApproval, r evidence.Receipt, f facts.Facts) error {
	if r.ApprovalRef == nil {
		return errors.New("approval event has no approval_ref")
	}
	ref := *r.ApprovalRef
	if ref.ApprovalID == "" {
		return errors.New("approval event has empty approval_id")
	}
	if ref.Method != p.Approvals.RequireLocalMethod {
		return fmt.Errorf("approval method %q does not match policy %q", ref.Method, p.Approvals.RequireLocalMethod)
	}
	if _, err := time.Parse(time.RFC3339, ref.ApprovedAt); err != nil {
		return errors.New("approval event has invalid approved_at")
	}
	if r.Decision == "declassify" && strings.TrimSpace(ref.DeclassifiedRule) == "" {
		return errors.New("declassify event has no declassified_rule")
	}
	approvals[ref.ApprovalID] = priorApproval{
		decision: r.Decision, ref: ref, callDigest: f.CallDigest, sessionID: f.SessionID,
		valueSubject: approvalValueSubject(f),
	}
	return nil
}

func approvalBacksAllow(p *policy.Policy, f facts.Facts, r evidence.Receipt, outcome policy.Outcome, approvals map[string]priorApproval) error {
	ref := r.ApprovalRef
	prior, ok := approvals[ref.ApprovalID]
	if !ok {
		return errors.New("allow receipt references no earlier approval event")
	}
	if prior.ref.Method != ref.Method || prior.ref.Scope != ref.Scope || prior.ref.ApprovedAt != ref.ApprovedAt ||
		prior.ref.ExpiresAt != ref.ExpiresAt || prior.ref.DeclassifiedRule != ref.DeclassifiedRule {
		return errors.New("approval_ref differs from the earlier approval event")
	}
	if err := approvalSubjectMatches(prior, f); err != nil {
		return err
	}
	if ref.Method != p.Approvals.RequireLocalMethod {
		return errors.New("approval method does not match policy")
	}
	clock, err := time.Parse(time.RFC3339, f.ClockTS)
	if err != nil {
		return errors.New("facts clock_ts is not RFC 3339")
	}
	approved, err := time.Parse(time.RFC3339, ref.ApprovedAt)
	if err != nil {
		return errors.New("approval approved_at is not RFC 3339")
	}
	if ref.ExpiresAt == "" {
		// TTL 0: zero lifetime, valid only at the recorded approval instant
		// (the allow receipt recorded by the same decision).
		if !clock.Equal(approved) {
			return errors.New("approval has no expiry and clock_ts is not the approval instant")
		}
	} else {
		expires, err := time.Parse(time.RFC3339, ref.ExpiresAt)
		if err != nil {
			return errors.New("approval has no valid expiry")
		}
		if clock.Before(approved) || !clock.Before(expires) {
			return errors.New("approval is not valid at clock_ts")
		}
	}
	switch outcome.Decision {
	case "require_approval":
		if prior.decision != "approve" {
			return errors.New("require_approval outcome is not backed by an approve event")
		}
		return nil
	case "deny":
		if len(outcome.MatchedRules) == 0 || outcome.MatchedRules[0] != "I2.secret_egress" {
			return errors.New("deny outcome cannot be declassified")
		}
		if prior.decision != "declassify" || ref.DeclassifiedRule != "I2.secret_egress" {
			return errors.New("I2 deny is not backed by an I2 declassify event")
		}
		return nil
	default:
		return errors.New("allow is not backed by a matching approval event")
	}
}
