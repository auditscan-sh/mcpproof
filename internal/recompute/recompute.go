// Package recompute re-extracts normalized decision facts from encrypted raw
// transcripts and compares them with the facts bound to signed receipts before
// replay evaluates policy.
package recompute

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/auditscan-sh/mcpproof/internal/evidence"
	"github.com/auditscan-sh/mcpproof/internal/facts"
	"github.com/auditscan-sh/mcpproof/internal/gate"
	"github.com/auditscan-sh/mcpproof/internal/jcs"
	"github.com/auditscan-sh/mcpproof/internal/ledger"
	"github.com/auditscan-sh/mcpproof/internal/lock"
	"github.com/auditscan-sh/mcpproof/internal/lockfile"
	"github.com/auditscan-sh/mcpproof/internal/policy"
	"github.com/auditscan-sh/mcpproof/internal/registry"
	"github.com/auditscan-sh/mcpproof/internal/transcript"
	"github.com/auditscan-sh/mcpproof/internal/wire"
)

const (
	StatusMatch    = "match"
	StatusMismatch = "mismatch"
	StatusMissing  = "missing"
	StatusError    = "error"
)

// Options supplies the ledger entries, loaded policy/registry/lock, and
// decrypted transcript records indexed by receipt sequence.
type Options struct {
	Entries        []evidence.DecisionEntry
	Policy         *policy.Policy
	Registry       *registry.Registry
	Lock           *lockfile.Lock
	ServerID       string
	PolicyDigest   string
	RegistryDigest string
	Records        map[int64]transcript.Record
	// PublicKey, when non-empty, makes Recompute verify every receipt
	// signature and the seq/prev_hash chain before recomputing any facts.
	PublicKey ed25519.PublicKey
}

// EntryResult is the recomputation result for one ledger entry.
type EntryResult struct {
	Seq                 int64  `json:"seq"`
	ReceiptID           string `json:"receipt_id"`
	Status              string `json:"status"`
	RecordedEventHash   string `json:"recorded_event_hash,omitempty"`
	RecomputedEventHash string `json:"recomputed_event_hash,omitempty"`
	Error               string `json:"error,omitempty"`
}

// Summary aggregates recomputation results.
type Summary struct {
	Entries    int           `json:"entries"`
	Matched    int           `json:"matched"`
	Mismatched int           `json:"mismatched"`
	Missing    int           `json:"missing"`
	Errors     int           `json:"errors"`
	OK         bool          `json:"ok"`
	Results    []EntryResult `json:"results"`
}

// Recompute rebuilds facts for each ledger entry from its raw transcript frame
// and ambient record context. It returns a summary plus replay entries where
// recomputed facts replace recorded facts whenever recomputation succeeded.
func Recompute(opts Options) (Summary, []evidence.DecisionEntry, error) {
	if opts.Policy == nil || opts.Registry == nil || opts.Lock == nil {
		return Summary{}, nil, errors.New("recompute: policy, registry, and lock are required")
	}
	if len(opts.PublicKey) > 0 {
		if _, err := ledger.VerifyEntries(opts.Entries, opts.PublicKey); err != nil {
			return Summary{}, nil, err
		}
	}
	serverID := opts.ServerID
	srv, ok := opts.Lock.Servers[serverID]
	if !ok {
		return Summary{}, nil, fmt.Errorf("recompute: server %q not found in lock", serverID)
	}
	lockedSnap, err := srv.Snapshot()
	if err != nil {
		return Summary{}, nil, fmt.Errorf("recompute: locked snapshot: %w", err)
	}
	lockDigest := ""
	if opts.Lock.Integrity != nil {
		lockDigest = opts.Lock.Integrity.Checksum
	}
	if lockDigest == "" {
		lockDigest, err = opts.Lock.ComputeChecksum()
		if err != nil {
			return Summary{}, nil, fmt.Errorf("recompute: lock digest: %w", err)
		}
	}
	rawServer, err := json.Marshal(srv)
	if err != nil {
		return Summary{}, nil, err
	}
	canonServer, err := jcs.CanonicalizeJSON(rawServer)
	if err != nil {
		return Summary{}, nil, err
	}
	manifestDigest := lock.DigestBytes(canonServer)
	policyDigest := opts.PolicyDigest
	if policyDigest == "" {
		policyDigest, err = opts.Policy.Digest()
		if err != nil {
			return Summary{}, nil, fmt.Errorf("recompute: policy digest: %w", err)
		}
	}
	registryDigest := opts.RegistryDigest
	if registryDigest == "" {
		registryDigest = opts.Registry.Digest()
	}
	if opts.Policy.Secrets.RegistryID != opts.Registry.RegistryID {
		return Summary{}, nil, errors.New("recompute: policy registry_id does not match registry")
	}

	replayEntries := make([]evidence.DecisionEntry, len(opts.Entries))
	copy(replayEntries, opts.Entries)
	sum := Summary{Entries: len(opts.Entries), Results: make([]EntryResult, 0, len(opts.Entries))}
	for i, entry := range opts.Entries {
		r := entry.Receipt
		res := EntryResult{Seq: r.Seq, ReceiptID: r.ReceiptID}
		recordedHash, herr := evidence.FactsEventHash(entry.Facts)
		if herr != nil {
			res.Status = StatusError
			res.Error = "recorded facts are not valid JSON: " + herr.Error()
			sum.Errors++
			sum.Results = append(sum.Results, res)
			continue
		}
		res.RecordedEventHash = recordedHash
		var recordedFacts facts.Facts
		if uerr := json.Unmarshal(entry.Facts, &recordedFacts); uerr != nil {
			res.Status = StatusError
			res.Error = "recorded facts are not a facts document: " + uerr.Error()
			sum.Errors++
			sum.Results = append(sum.Results, res)
			continue
		}
		if r.Mode != gate.ModeEnforce && r.Mode != gate.ModeObserve {
			res.Status = StatusMismatch
			res.Error = fmt.Sprintf("receipt mode %q is not enforce or observe", r.Mode)
			sum.Mismatched++
			sum.Results = append(sum.Results, res)
			continue
		}
		if recordedFacts.Mode != r.Mode {
			res.Status = StatusMismatch
			res.Error = "recorded facts mode does not match receipt mode"
			sum.Mismatched++
			sum.Results = append(sum.Results, res)
			continue
		}
		if r.Enforcing != (r.Mode == gate.ModeEnforce) {
			res.Status = StatusMismatch
			res.Error = "receipt enforcing flag does not match receipt mode"
			sum.Mismatched++
			sum.Results = append(sum.Results, res)
			continue
		}
		rec, found := opts.Records[r.Seq]
		if !found {
			res.Status = StatusMissing
			res.Error = "no transcript record for receipt"
			sum.Missing++
			sum.Results = append(sum.Results, res)
			continue
		}
		if rec.ReceiptID != r.ReceiptID || rec.SessionID != r.SessionID || rec.ClockTS != r.Timestamp {
			res.Status = StatusMismatch
			res.Error = "transcript record binding does not match receipt (receipt_id/session/clock)"
			sum.Mismatched++
			sum.Results = append(sum.Results, res)
			continue
		}
		if rec.Mode != r.Mode {
			res.Status = StatusMismatch
			res.Error = fmt.Sprintf("transcript record mode %q does not match receipt mode %q", rec.Mode, r.Mode)
			sum.Mismatched++
			sum.Results = append(sum.Results, res)
			continue
		}
		ctx := gate.ExtractContext{
			Mode: rec.Mode, Policy: opts.Policy, Registry: opts.Registry, Server: srv,
			LockedSnapshot: lockedSnap, SessionID: rec.SessionID, Watermark: rec.WatermarkBefore,
			PriorApprovals: rec.PriorApprovals, LimitUsage: rec.LimitUsage, SessionHistory: rec.SessionHistory, ClockTS: rec.ClockTS,
			PolicyDigest: policyDigest, RegistryDigest: registryDigest,
			LockDigest: lockDigest, ManifestDigest: manifestDigest,
		}
		f, ferr := rebuildFacts(ctx, rec)
		if ferr != nil {
			res.Status = StatusError
			res.Error = ferr.Error()
			sum.Errors++
			sum.Results = append(sum.Results, res)
			continue
		}
		rawFacts, merr := json.Marshal(f)
		if merr != nil {
			res.Status = StatusError
			res.Error = merr.Error()
			sum.Errors++
			sum.Results = append(sum.Results, res)
			continue
		}
		recomputedHash, eerr := evidence.FactsEventHash(rawFacts)
		if eerr != nil {
			res.Status = StatusError
			res.Error = eerr.Error()
			sum.Errors++
			sum.Results = append(sum.Results, res)
			continue
		}
		res.RecomputedEventHash = recomputedHash
		replayEntries[i].Facts = rawFacts
		if recomputedHash != recordedHash {
			res.Status = StatusMismatch
			res.Error = "recomputed facts do not match recorded facts"
			sum.Mismatched++
			sum.Results = append(sum.Results, res)
			continue
		}
		res.Status = StatusMatch
		sum.Matched++
		sum.Results = append(sum.Results, res)
	}
	sum.OK = sum.Mismatched == 0 && sum.Missing == 0 && sum.Errors == 0
	return sum, replayEntries, nil
}

func rebuildFacts(ctx gate.ExtractContext, rec transcript.Record) (facts.Facts, error) {
	msg, err := wire.Parse(rec.Frame)
	if err != nil {
		return facts.Facts{}, fmt.Errorf("parse transcript frame: %w", err)
	}
	if msg == nil {
		return facts.Facts{}, errors.New("transcript frame parsed to an empty message")
	}
	switch rec.Direction {
	case "client":
		if rec.Operation == "tools/call" && msg.IsRequest() && msg.Method == "tools/call" {
			plan, err := gate.ExtractToolCall(ctx, msg)
			if err != nil {
				return facts.Facts{}, err
			}
			if !plan.OK {
				return facts.Facts{}, errors.New("tools/call request did not yield facts")
			}
			return facts.Facts(plan.Facts), nil
		}
		if rec.Operation == "prompts/get" && msg.IsRequest() && msg.Method == "prompts/get" {
			plan, err := gate.ExtractContentEvent(ctx, msg, "client", rec.Operation)
			if err != nil {
				return facts.Facts{}, err
			}
			if !plan.OK {
				return facts.Facts{}, errors.New("prompts/get request did not yield content facts")
			}
			return plan.Facts, nil
		}
		if rec.Operation == "resources/read" && msg.IsRequest() && msg.Method == "resources/read" {
			plan, err := gate.ExtractContentEvent(ctx, msg, "client", rec.Operation)
			if err != nil {
				return facts.Facts{}, err
			}
			if !plan.OK {
				return facts.Facts{}, errors.New("resources/read request did not yield content facts")
			}
			return plan.Facts, nil
		}
		if msg.IsResponse() && (rec.Operation == "sampling/createMessage" || rec.Operation == "elicitation/create") {
			plan, err := gate.ExtractContentEvent(ctx, msg, "client", rec.Operation)
			if err != nil {
				return facts.Facts{}, err
			}
			if !plan.OK {
				return facts.Facts{}, errors.New("client response did not yield content facts")
			}
			return plan.Facts, nil
		}
		return facts.Facts{}, errors.New("client transcript record is not an extracted request or response")
	case "server":
		if !msg.IsResponse() && gate.IsContentOperation(rec.Operation) {
			plan, err := gate.ExtractContentEvent(ctx, msg, "server", rec.Operation)
			if err != nil {
				return facts.Facts{}, err
			}
			if !plan.OK {
				return facts.Facts{}, errors.New("server request did not yield content facts")
			}
			return plan.Facts, nil
		}
		if msg.IsResponse() && gate.IsContentOperation(rec.Operation) {
			plan, err := gate.ExtractContentEvent(ctx, msg, "server", rec.Operation)
			if err != nil {
				return facts.Facts{}, err
			}
			if plan.OK {
				return plan.Facts, nil
			}
		}
		if !msg.IsResponse() {
			return facts.Facts{}, errors.New("server transcript record is not a response")
		}
		f, ok, err := gate.BuildDenyEvent(ctx, rec.Operation, rec.Frame)
		if err != nil {
			return facts.Facts{}, err
		}
		if !ok {
			return facts.Facts{}, errors.New("server response did not yield a decision event")
		}
		return facts.Facts(f), nil
	default:
		return facts.Facts{}, fmt.Errorf("unsupported transcript direction %q", rec.Direction)
	}
}
