package gate

import (
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/auditscan-sh/mcpproof/internal/evidence"
	"github.com/auditscan-sh/mcpproof/internal/facts"
	"github.com/auditscan-sh/mcpproof/internal/policy"
	"github.com/auditscan-sh/mcpproof/internal/transcript"
	"github.com/auditscan-sh/mcpproof/internal/wire"
)

// IsContentOperation reports whether operation is one of the non-tool
// protocol operations inspected as content events.
func IsContentOperation(operation string) bool {
	return policy.IsContentOperation(operation)
}

// ContentEventPlan is the extracted facts and policy outcome for one
// non-tool protocol content message (prompt arguments/content, resource
// content, sampling or elicitation request/response).
type ContentEventPlan struct {
	Facts     facts.Facts
	Outcome   policy.Outcome
	Operation string
	Trust     facts.Trust
	OK        bool
}

// ExtractContentEvent builds facts for the inspected fields of
// resources/read, prompts/get, sampling/createMessage and elicitation/create
// messages (docs/FACTS.md section 5). OK is false when msg/direction does not
// identify one of those extracted events.
func ExtractContentEvent(ctx ExtractContext, msg *wire.Message, direction, pendingMethod string) (ContentEventPlan, error) {
	if ctx.Policy == nil || ctx.Registry == nil {
		return ContentEventPlan{}, errors.New("gate: extract context missing policy or registry")
	}
	if msg == nil {
		return ContentEventPlan{}, nil
	}
	var stringsIn []facts.NamedString
	var operation string
	fieldTrust := facts.TrustExternalContent
	outbound := false

	switch direction {
	case "client":
		if msg.IsRequest() && msg.Method == "prompts/get" {
			operation = "prompts/get"
			stringsIn = facts.CollectPromptArguments(msg.Params)
			if inputResponses, ok := facts.CollectInputResponses(msg.Params); ok {
				stringsIn = append(stringsIn, inputResponses...)
			}
			fieldTrust = facts.TrustUser
			outbound = true
		} else if msg.IsRequest() && msg.Method == "resources/read" && facts.HasInputResponses(msg.Params) {
			// 2026-07-28 MRTR retry for resources/read: inspect user-supplied
			// inputResponses before forwarding the retried request.
			operation = "resources/read"
			stringsIn, _ = facts.CollectInputResponses(msg.Params)
			fieldTrust = facts.TrustUser
			outbound = true
		} else if msg.IsResponse() && len(msg.Error) == 0 &&
			(pendingMethod == "sampling/createMessage" || pendingMethod == "elicitation/create") {
			operation = pendingMethod
			stringsIn = facts.CollectClientResponse(msg.Result)
			fieldTrust = facts.TrustUser
			outbound = true
		}
	case "server":
		if msg.IsResponse() && len(msg.Error) == 0 && facts.IsInputRequiredResult(msg.Result) {
			// 2026-07-28 MRTR replaces server-initiated sampling/elicitation
			// requests with an InputRequiredResult. Inspect its inputRequests
			// as external content before relaying it to the client.
			operation = "input_required"
			stringsIn = facts.CollectInputRequiredResult(msg.Result)
			fieldTrust = facts.TrustExternalContent
		} else if msg.IsResponse() && len(msg.Error) == 0 && pendingMethod == "resources/read" {
			operation = "resources/read"
			stringsIn = facts.CollectResourceResult(msg.Result)
			fieldTrust = facts.TrustExternalContent
		} else if msg.IsResponse() && len(msg.Error) == 0 && pendingMethod == "prompts/get" {
			operation = "prompts/get"
			stringsIn = facts.CollectPromptResult(msg.Result)
			fieldTrust = facts.TrustExternalContent
		} else if msg.IsRequest() && msg.Method == "sampling/createMessage" {
			operation = "sampling/createMessage"
			stringsIn = facts.CollectSamplingRequest(msg.Params)
			fieldTrust = facts.TrustExternalContent
		} else if msg.IsRequest() && msg.Method == "elicitation/create" {
			operation = "elicitation/create"
			stringsIn = facts.CollectElicitationRequest(msg.Params)
			fieldTrust = facts.TrustExternalContent
		}
	}
	if operation == "" {
		return ContentEventPlan{}, nil
	}

	refSet := map[string]struct{}{}
	classSet := map[string]struct{}{}
	for _, s := range stringsIn {
		refs, classes := ctx.Registry.MatchString(s.Value)
		for _, r := range refs {
			refSet[r] = struct{}{}
		}
		for _, c := range classes {
			classSet[c] = struct{}{}
		}
	}
	refs := sortedKeys(refSet)
	classes := sortedKeys(classSet)
	egress := facts.ExtractEgress(stringsIn)
	if egress == nil {
		egress = []facts.EgressExtraction{}
	}
	trust := facts.JoinTrust(fieldTrust, ctx.Watermark)
	inputs := facts.TrustInputs{SessionWatermark: ctx.Watermark}
	if outbound {
		inputs.Arguments = fieldTrust
	} else {
		inputs.Content = fieldTrust
	}
	f := facts.Facts{
		Schema:             facts.SchemaV1,
		Mode:               ctx.Mode,
		Operation:          operation,
		ToolName:           nil,
		Drift:              facts.Drift{Status: "none", Kinds: []string{}},
		EffectClass:        "unclassified",
		Privileged:         false,
		Trust:              trust,
		TrustInputs:        inputs,
		SensitivityRefs:    refs,
		SensitivityClasses: classes,
		EgressExtractions:  egress,
		SessionHistory:     sessionHistoryFact(ctx),
		AnnotationFlip:     false,
		ClockTS:            ctx.ClockTS,
		ApprovalState:      facts.ApprovalState{PriorApprovals: []facts.Approval{}},
		SessionID:          ctx.SessionID,
		PolicyDigest:       ctx.PolicyDigest,
		RegistryDigest:     ctx.RegistryDigest,
		LockDigest:         ctx.LockDigest,
		ManifestDigest:     ctx.ManifestDigest,
	}
	outcome := policy.Evaluate(ctx.Policy, f)
	return ContentEventPlan{Facts: f, Outcome: outcome, Operation: operation, Trust: trust, OK: true}, nil
}

func (g *Gate) contentErrorReply(msg *wire.Message, code int, message string, replyToServer bool) Action {
	var id json.RawMessage
	if msg != nil && msg.HasID {
		id = msg.ID
	}
	reply := wire.ErrorResponse(id, code, message)
	if replyToServer {
		return Action{ServerReplies: [][]byte{reply}}
	}
	return Action{ClientReplies: [][]byte{reply}}
}

// handleContentEventLocked evaluates one content message, writes its signed
// receipt/ledger entry and optional transcript record, and returns the gate
// action. replyToServer selects whether a deny/ledger error is returned to the
// MCP server (client response or server request) or to the MCP client.
func (g *Gate) handleContentEventLocked(frame []byte, msg *wire.Message, direction, operation, pendingMethod string, replyToServer bool) (Action, error) {
	ctx := g.extractContext(g.clock().UTC().Format(time.RFC3339), nil)
	plan, err := ExtractContentEvent(ctx, msg, direction, pendingMethod)
	if err != nil {
		return Action{}, err
	}
	if !plan.OK {
		return Action{Forward: frame}, nil
	}
	decision := plan.Outcome.Decision
	if decision != "allow" && decision != "deny" {
		decision = "deny"
	}
	nowText := ctx.ClockTS
	factsJSON, err := json.Marshal(plan.Facts)
	if err != nil {
		return Action{}, err
	}
	eventHash, err := evidence.FactsEventHash(factsJSON)
	if err != nil {
		return Action{}, err
	}
	g.appendMu.Lock()
	defer g.appendMu.Unlock()
	seq, prev := g.log.NextState()
	rid, err := randomReceiptID()
	if err != nil {
		return Action{}, err
	}
	valueRefs := plan.Facts.SensitivityRefs
	if valueRefs == nil {
		valueRefs = []string{}
	}
	egress := plan.Facts.EgressExtractions
	if egress == nil {
		egress = []facts.EgressExtraction{}
	}
	classes := plan.Facts.SensitivityClasses
	if classes == nil {
		classes = []string{}
	}
	r := &evidence.Receipt{
		Schema:            evidence.ReceiptSchema,
		ReceiptID:         rid,
		SessionID:         g.sessionID,
		Seq:               seq,
		Timestamp:         nowText,
		EventHash:         eventHash,
		Decision:          decision,
		MatchedRules:      append([]string(nil), plan.Outcome.MatchedRules...),
		PolicyDigest:      g.policyDigest,
		RegistryDigest:    g.registryDigest,
		LockDigest:        g.lockDigest,
		ManifestDigest:    g.manifestDigest,
		LabelsSummary:     facts.LabelsSummary{Trust: plan.Facts.Trust, SensitivityClasses: classes},
		ValueRefs:         valueRefs,
		EgressExtractions: egress,
		Enforcing:         g.mode == ModeEnforce,
		Degraded:          false,
		PrevHash:          prev,
		Limitations:       append([]string(nil), evidence.BaseLimitations...),
		Mode:              g.mode,
	}
	if err := r.Sign(g.signer); err != nil {
		return Action{}, err
	}
	if appendErr := g.log.Append(evidence.DecisionEntry{Receipt: *r, Facts: factsJSON}); appendErr != nil {
		appendErr = fmt.Errorf("%w: %v", ErrLedgerUnavailable, appendErr)
		if g.mode == ModeObserve {
			fmt.Fprintf(g.stderr, "mcpproof: observe mode: %v\n", appendErr)
			return Action{Forward: frame}, nil
		}
		return g.contentErrorReply(msg, CodeLedgerUnavailable, "LEDGER_UNAVAILABLE", replyToServer), appendErr
	}
	if trErr := g.appendTranscript(r, transcript.Record{
		Direction: direction, Operation: operation, Frame: append([]byte(nil), frame...),
		ClockTS: ctx.ClockTS, Mode: g.mode, WatermarkBefore: ctx.Watermark, PendingMethod: operation,
		SessionHistory: append([]facts.SessionEvent(nil), ctx.SessionHistory...),
	}); trErr != nil {
		trErr = fmt.Errorf("%w: %v", ErrLedgerUnavailable, trErr)
		if g.mode == ModeObserve {
			fmt.Fprintf(g.stderr, "mcpproof: observe mode: %v\n", trErr)
			return Action{Forward: frame}, nil
		}
		return g.contentErrorReply(msg, CodeLedgerUnavailable, "LEDGER_UNAVAILABLE", replyToServer), trErr
	}
	if g.mode == ModeObserve {
		g.watermark = facts.JoinTrust(g.watermark, plan.Trust)
		g.recordSessionEvent(facts.SessionEvent{
			Operation: plan.Operation, Decision: decision, Trust: plan.Trust,
			EgressHosts: sessionEventHosts(plan.Facts.EgressExtractions),
		})
		return Action{Forward: frame}, nil
	}
	if decision == "allow" {
		g.watermark = facts.JoinTrust(g.watermark, plan.Trust)
		g.recordSessionEvent(facts.SessionEvent{
			Operation: plan.Operation, Decision: decision, Trust: plan.Trust,
			EgressHosts: sessionEventHosts(plan.Facts.EgressExtractions),
		})
		return Action{Forward: frame}, nil
	}
	reason := plan.Outcome.Reason
	if reason == "" {
		reason = "content denied by policy"
	}
	return g.contentErrorReply(msg, CodePolicyDenied, "policy denied: "+reason, replyToServer), nil
}

func (g *Gate) purgeServerPendingLocked(now time.Time) {
	for key, entry := range g.serverPending {
		if !entry.inserted.IsZero() && now.Sub(entry.inserted) > pendingTTL {
			delete(g.serverPending, key)
		}
	}
}

func (g *Gate) setServerPendingLocked(key string, entry pendingEntry) {
	now := g.clock().UTC()
	g.purgeServerPendingLocked(now)
	entry.inserted = now
	g.serverPendingSeq++
	entry.order = g.serverPendingSeq
	if _, exists := g.serverPending[key]; !exists {
		for len(g.serverPending) >= maxPending {
			var oldestKey string
			var oldestOrder uint64
			first := true
			for k, e := range g.serverPending {
				if first || e.order < oldestOrder {
					oldestKey, oldestOrder, first = k, e.order, false
				}
			}
			if first {
				break
			}
			delete(g.serverPending, oldestKey)
		}
	}
	g.serverPending[key] = entry
}
