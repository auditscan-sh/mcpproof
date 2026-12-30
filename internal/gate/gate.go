// Package gate implements the deterministic stdio enforcement proxy: policy
// decisions over protocol-visible facts, signed receipts, and fail-closed
// write-ahead recording for protected actions.
package gate

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/auditscan-sh/mcpproof/internal/approvals"
	"github.com/auditscan-sh/mcpproof/internal/evidence"
	"github.com/auditscan-sh/mcpproof/internal/facts"
	"github.com/auditscan-sh/mcpproof/internal/jcs"
	"github.com/auditscan-sh/mcpproof/internal/lock"
	"github.com/auditscan-sh/mcpproof/internal/lockfile"
	"github.com/auditscan-sh/mcpproof/internal/policy"
	"github.com/auditscan-sh/mcpproof/internal/registry"
	"github.com/auditscan-sh/mcpproof/internal/transcript"
	"github.com/auditscan-sh/mcpproof/internal/wire"
)

const (
	ModeObserve = "observe"
	ModeEnforce = "enforce"

	CodePolicyDenied      = -32020
	CodeApprovalRequired  = -32021
	CodeLedgerUnavailable = -32022

	// pendingTTL and maxPending bound the pending-request table so stale ids
	// cannot be misclassified indefinitely and memory stays bounded.
	pendingTTL = 10 * time.Minute
	maxPending = 1024
)

// ErrLedgerUnavailable wraps a decision-log append failure in enforce mode.
var ErrLedgerUnavailable = errors.New("LEDGER_UNAVAILABLE")

// ApprovalRequest is what the proxy asks the local operator to approve.
// Arguments is a redacted, size-capped preview of tools/call params.arguments
// computed for display only; it is never written to receipts or the ledger.
type ApprovalRequest struct {
	Tool           string                   `json:"tool"`
	Rule           string                   `json:"rule"`
	Reason         string                   `json:"reason"`
	Summary        string                   `json:"summary"`
	EffectClass    string                   `json:"effect_class,omitempty"`
	Privileged     bool                     `json:"privileged,omitempty"`
	RequiredMethod string                   `json:"required_method,omitempty"`
	ApprovalScope  string                   `json:"approval_scope,omitempty"`
	TTLSeconds     int                      `json:"ttl_seconds,omitempty"`
	Arguments      json.RawMessage          `json:"arguments,omitempty"`
	ArgumentsNote  string                   `json:"arguments_note,omitempty"`
	Destinations   []facts.EgressExtraction `json:"destinations,omitempty"`
	CallDigest     string                   `json:"call_digest,omitempty"`
}

// ApprovalResponse is the operator's decision. Method describes the local
// approval method (for example "tty:local-user"); it is not an identity.
type ApprovalResponse struct {
	Approved bool
	Method   string
}

// Approver is called for require_approval decisions in enforce mode. A nil
// approver means no approval channel is available and the call is refused.
type Approver func(ApprovalRequest) (ApprovalResponse, error)

// Config assembles a Gate.
type Config struct {
	Lock       *lockfile.Lock
	ServerID   string
	Policy     *policy.Policy
	Registry   *registry.Registry
	Mode       string
	Log        *evidence.DecisionLog
	Signer     *evidence.Signer
	SessionID  string
	Clock      func() time.Time
	Approver   Approver
	Approvals  *approvals.Store
	Transcript *transcript.Store
	HTTP       bool
	Stderr     io.Writer
}

// Action is the outcome of handling one frame.
type Action struct {
	Forward       []byte
	ClientReplies [][]byte
	// ServerReplies are frames (for example JSON-RPC error responses) sent to
	// the MCP server when the gate rejects a server-initiated request or a
	// client response to one.
	ServerReplies [][]byte
}

type pendingEntry struct {
	method   string
	inserted time.Time
	order    uint64
}

// Gate is a deterministic MCP stdio policy gate.
type Gate struct {
	mu sync.Mutex

	lock             *lockfile.Lock
	serverID         string
	server           lockfile.Server
	lockedSnap       lock.Snapshot
	policy           *policy.Policy
	registry         *registry.Registry
	mode             string
	log              *evidence.DecisionLog
	signer           *evidence.Signer
	sessionID        string
	clock            func() time.Time
	approver         Approver
	approvals        *approvals.Store
	transcript       *transcript.Store
	stderr           io.Writer
	watermark        facts.Trust
	pending          map[string]pendingEntry
	pendingSeq       uint64
	serverPending    map[string]pendingEntry
	serverPendingSeq uint64
	limitState       map[string]map[string]policy.LimitCounter
	history          []facts.SessionEvent
	appendMu         *sync.Mutex
	toolsList        *ToolsListTracker
	lockDigest       string
	policyDigest     string
	registryDigest   string
	manifestDigest   string
}

// New validates inputs and builds a Gate.
func New(cfg Config) (*Gate, error) {
	if cfg.Lock == nil || cfg.Policy == nil || cfg.Registry == nil || cfg.Log == nil || cfg.Signer == nil {
		return nil, errors.New("gate: lock, policy, registry, log, and signer are required")
	}
	id := strings.TrimSpace(cfg.ServerID)
	if id == "" {
		return nil, errors.New("gate: server id is required")
	}
	srv, ok := cfg.Lock.Servers[id]
	if !ok {
		return nil, fmt.Errorf("gate: server %q is not in the lock", id)
	}
	switch srv.Transport {
	case "stdio":
		if cfg.HTTP {
			return nil, fmt.Errorf("gate: server %q transport %q is not allowed in HTTP proxy mode", id, srv.Transport)
		}
	case "http_streamable":
		if !cfg.HTTP {
			return nil, fmt.Errorf("gate: server %q transport %q requires HTTP proxy mode", id, srv.Transport)
		}
	default:
		return nil, fmt.Errorf("gate: server %q transport %q is not supported", id, srv.Transport)
	}
	mode := cfg.Mode
	if mode == "" {
		mode = ModeEnforce
	}
	if mode != ModeObserve && mode != ModeEnforce {
		return nil, fmt.Errorf("gate: invalid mode %q", mode)
	}
	if err := cfg.Policy.Validate(); err != nil {
		return nil, fmt.Errorf("gate: policy: %w", err)
	}
	if cfg.Policy.Secrets.RegistryDigest == "" || cfg.Policy.Secrets.RegistryDigest == "auto" {
		return nil, errors.New("gate: policy registry_digest is not bound to a registry")
	}
	if cfg.Policy.Secrets.RegistryDigest != cfg.Registry.Digest() {
		return nil, fmt.Errorf("gate: policy registry_digest does not match registry")
	}
	lockDigest := ""
	if cfg.Lock.Integrity != nil {
		lockDigest = cfg.Lock.Integrity.Checksum
	}
	if lockDigest == "" {
		sum, err := cfg.Lock.ComputeChecksum()
		if err != nil {
			return nil, fmt.Errorf("gate: lock digest: %w", err)
		}
		lockDigest = sum
	}
	policyDigest, err := cfg.Policy.Digest()
	if err != nil {
		return nil, fmt.Errorf("gate: policy digest: %w", err)
	}
	snap, err := srv.Snapshot()
	if err != nil {
		return nil, fmt.Errorf("gate: locked snapshot: %w", err)
	}
	rawServer, err := json.Marshal(srv)
	if err != nil {
		return nil, err
	}
	canonServer, err := jcs.CanonicalizeJSON(rawServer)
	if err != nil {
		return nil, err
	}
	sessionID := cfg.SessionID
	if sessionID == "" {
		h, err := randomHex(12)
		if err != nil {
			return nil, err
		}
		sessionID = "sess_" + h
	}
	clock := cfg.Clock
	if clock == nil {
		clock = time.Now
	}
	stderr := cfg.Stderr
	if stderr == nil {
		stderr = io.Discard
	}
	return &Gate{
		lock:           cfg.Lock,
		serverID:       id,
		server:         srv,
		lockedSnap:     snap,
		policy:         cfg.Policy,
		registry:       cfg.Registry,
		mode:           mode,
		log:            cfg.Log,
		signer:         cfg.Signer,
		sessionID:      sessionID,
		clock:          clock,
		approver:       cfg.Approver,
		approvals:      cfg.Approvals,
		transcript:     cfg.Transcript,
		stderr:         stderr,
		watermark:      facts.TrustSystem,
		pending:        make(map[string]pendingEntry),
		serverPending:  make(map[string]pendingEntry),
		limitState:     make(map[string]map[string]policy.LimitCounter),
		appendMu:       &sync.Mutex{},
		toolsList:      newToolsListTracker(),
		lockDigest:     lockDigest,
		policyDigest:   policyDigest,
		registryDigest: cfg.Registry.Digest(),
		manifestDigest: lock.DigestBytes(canonServer),
	}, nil
}

// Fork builds a new independent gate session that shares the same lock,
// policy, registry, ledger, signer, approval store, transcript store and
// digests but has its own session id, pending request tables, pagination
// tracker and trust watermark. Callers must serialize operations across forks
// that share a DecisionLog (the HTTP proxy does) so ledger sequence updates
// stay atomic.
func (g *Gate) Fork() (*Gate, error) {
	if g == nil {
		return nil, errors.New("gate: nil gate")
	}
	h, err := randomHex(12)
	if err != nil {
		return nil, err
	}
	return &Gate{
		lock: g.lock, serverID: g.serverID, server: g.server, lockedSnap: g.lockedSnap,
		policy: g.policy, registry: g.registry, mode: g.mode, log: g.log, signer: g.signer,
		sessionID: "sess_" + h, clock: g.clock, approver: g.approver, approvals: g.approvals,
		transcript: g.transcript, stderr: g.stderr, watermark: facts.TrustSystem,
		pending: make(map[string]pendingEntry), serverPending: make(map[string]pendingEntry),
		limitState: make(map[string]map[string]policy.LimitCounter),
		appendMu:   g.appendMu,
		toolsList:  newToolsListTracker(), lockDigest: g.lockDigest, policyDigest: g.policyDigest,
		registryDigest: g.registryDigest, manifestDigest: g.manifestDigest,
	}, nil
}

// Mode returns the configured mode.
func (g *Gate) Mode() string { return g.mode }

// SessionID returns the session identifier used in receipts.
func (g *Gate) SessionID() string { return g.sessionID }

// HandleClient processes one frame traveling from the MCP client to the
// server. Frames are returned for forwarding or replaced by client replies.
// In enforce mode malformed or unclassifiable frames are rejected rather than
// forwarded; observe mode keeps forwarding them per its observation contract.
func (g *Gate) HandleClient(frame []byte) (Action, error) {
	g.mu.Lock()
	defer g.mu.Unlock()

	msg, err := wire.Parse(frame)
	if err != nil {
		if g.mode == ModeObserve {
			return Action{Forward: frame}, nil
		}
		return Action{ClientReplies: [][]byte{wire.ErrorResponse(nil, wire.CodeParseError, "malformed JSON-RPC message")}}, nil
	}
	// tools/call is only valid as a request with an id; a notification form
	// cannot carry a response correlation id and is rejected in enforce mode.
	if msg.Method == "tools/call" && !msg.IsRequest() {
		if g.mode == ModeObserve {
			g.watermark = facts.JoinTrust(g.watermark, facts.TrustUser)
			return Action{Forward: frame}, nil
		}
		return g.rejectClient(msg, wire.CodeInvalidRequest, "tools/call must be a request with an id"), nil
	}
	if !msg.IsRequest() {
		if msg.IsResponse() {
			if idKey, keyErr := msg.CanonicalIDKey(); keyErr == nil {
				if entry, ok := g.serverPending[idKey]; ok {
					delete(g.serverPending, idKey)
					if len(msg.Error) == 0 && len(msg.Result) > 0 &&
						(entry.method == "sampling/createMessage" || entry.method == "elicitation/create") {
						return g.handleContentEventLocked(frame, msg, "client", entry.method, entry.method, true)
					}
				}
			}
		}
		if msg.IsNotification() && msg.Method == "notifications/cancelled" {
			g.handleCancelledLocked(msg)
		}
		// Notifications and client responses carry user-origin payloads.
		g.watermark = facts.JoinTrust(g.watermark, facts.TrustUser)
		return Action{Forward: frame}, nil
	}
	idKey, keyErr := msg.CanonicalIDKey()
	if keyErr != nil {
		if g.mode == ModeEnforce {
			return g.rejectClient(msg, wire.CodeInvalidRequest, "invalid request id"), nil
		}
		g.watermark = facts.JoinTrust(g.watermark, facts.TrustUser)
		return Action{Forward: frame}, nil
	}
	if msg.Method == "tools/call" {
		return g.handleToolCallLocked(frame, msg, idKey)
	}
	if msg.Method == "tools/list" {
		return g.handleToolsListRequestLocked(frame, msg, idKey)
	}
	if msg.Method == "prompts/get" {
		act, herr := g.handleContentEventLocked(frame, msg, "client", "prompts/get", "prompts/get", false)
		if act.Forward != nil {
			g.setPendingLocked(idKey, pendingEntry{method: "prompts/get"})
		}
		return act, herr
	}
	if msg.Method == "resources/read" && facts.HasInputResponses(msg.Params) {
		act, herr := g.handleContentEventLocked(frame, msg, "client", "resources/read", "resources/read", false)
		if act.Forward != nil {
			g.setPendingLocked(idKey, pendingEntry{method: "resources/read"})
		}
		return act, herr
	}
	g.setPendingLocked(idKey, pendingEntry{method: msg.Method})
	g.watermark = facts.JoinTrust(g.watermark, facts.TrustUser)
	return Action{Forward: frame}, nil
}

func (g *Gate) rejectClient(msg *wire.Message, code int, message string) Action {
	var id json.RawMessage
	if msg != nil && msg.HasID {
		id = msg.ID
	}
	return Action{ClientReplies: [][]byte{wire.ErrorResponse(id, code, message)}}
}

func (g *Gate) purgeExpiredPendingLocked(now time.Time) {
	for key, entry := range g.pending {
		if !entry.inserted.IsZero() && now.Sub(entry.inserted) > pendingTTL {
			delete(g.pending, key)
		}
	}
	g.purgeServerPendingLocked(now)
}

func (g *Gate) setPendingLocked(key string, entry pendingEntry) {
	now := g.clock().UTC()
	g.purgeExpiredPendingLocked(now)
	entry.inserted = now
	g.pendingSeq++
	entry.order = g.pendingSeq
	if _, exists := g.pending[key]; !exists {
		for len(g.pending) >= maxPending {
			var oldestKey string
			var oldestOrder uint64
			first := true
			for k, e := range g.pending {
				if first || e.order < oldestOrder {
					oldestKey = k
					oldestOrder = e.order
					first = false
				}
			}
			if first {
				break
			}
			delete(g.pending, oldestKey)
		}
	}
	g.pending[key] = entry
}

func (g *Gate) handleCancelledLocked(msg *wire.Message) {
	trimmed := bytes.TrimSpace(msg.Params)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return
	}
	var params struct {
		RequestID json.RawMessage `json:"requestId"`
	}
	if err := json.Unmarshal(trimmed, &params); err != nil || len(params.RequestID) == 0 {
		return
	}
	keyBytes, err := jcs.CanonicalizeJSON(params.RequestID)
	if err != nil {
		return
	}
	key := string(keyBytes)
	if entry, ok := g.pending[key]; ok {
		if entry.method == "tools/list" && g.toolsList != nil {
			g.toolsList.reset()
		}
		delete(g.pending, key)
	}
}

func parseToolsListRequestCursor(msg *wire.Message) (string, error) {
	if msg == nil || len(msg.Params) == 0 {
		return "", nil
	}
	trimmed := bytes.TrimSpace(msg.Params)
	if bytes.Equal(trimmed, []byte("null")) {
		return "", nil
	}
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return "", errors.New("tools/list params must be an object")
	}
	var params map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &params); err != nil {
		return "", errors.New("tools/list params must be an object")
	}
	raw, ok := params["cursor"]
	if !ok {
		return "", nil
	}
	cursorRaw := bytes.TrimSpace(raw)
	if bytes.Equal(cursorRaw, []byte("null")) {
		return "", nil
	}
	var cursor string
	if err := json.Unmarshal(cursorRaw, &cursor); err != nil {
		return "", errors.New("tools/list cursor must be a string")
	}
	return cursor, nil
}

func (g *Gate) handleToolsListRequestLocked(frame []byte, msg *wire.Message, idKey string) (Action, error) {
	if g.toolsList == nil {
		g.toolsList = newToolsListTracker()
	}
	cursor, cerr := parseToolsListRequestCursor(msg)
	if cerr != nil {
		if g.mode == ModeEnforce {
			g.toolsList.reset()
			return g.rejectClient(msg, wire.CodeInvalidParams, cerr.Error()), nil
		}
		// Observe mode forwards, but the response cannot be accepted as part of
		// an invalid cursor flow and will be recorded as an invalid listing.
		g.toolsList.reset()
	} else if cursor == "" {
		// A cursor-less request starts a fresh listing flow.
		g.toolsList.reset()
		g.toolsList.Active = true
		g.toolsList.Pages = 1
	} else {
		tr := g.toolsList
		valid := tr.Active && cursor == tr.ExpectedCursor && tr.Pages < maxToolsListPages
		if valid {
			if _, ok := tr.Issued[cursor]; !ok {
				valid = false
			}
		}
		if valid {
			if _, ok := tr.Used[cursor]; ok {
				valid = false
			}
		}
		if valid {
			if tr.Used == nil {
				tr.Used = map[string]struct{}{}
			}
			tr.Used[cursor] = struct{}{}
			tr.Pages++
		} else {
			if g.mode == ModeEnforce {
				tr.reset()
				return g.rejectClient(msg, wire.CodeInvalidParams, "invalid or reused tools/list cursor"), nil
			}
			tr.reset()
		}
	}
	g.setPendingLocked(idKey, pendingEntry{method: "tools/list"})
	g.watermark = facts.JoinTrust(g.watermark, facts.TrustUser)
	return Action{Forward: frame}, nil
}

func (g *Gate) extractContext(clockTS string, prior []facts.Approval) ExtractContext {
	return ExtractContext{
		Mode: g.mode, Policy: g.policy, Registry: g.registry, Server: g.server,
		LockedSnapshot: g.lockedSnap, SessionID: g.sessionID, Watermark: g.watermark,
		PriorApprovals: prior, SessionHistory: append([]facts.SessionEvent(nil), g.history...), ClockTS: clockTS,
		PolicyDigest: g.policyDigest, RegistryDigest: g.registryDigest,
		LockDigest: g.lockDigest, ManifestDigest: g.manifestDigest,
		ToolsList: g.toolsList,
	}
}

func toolLimitArgs(msg *wire.Message) (string, map[string]any) {
	if msg == nil || len(msg.Params) == 0 {
		return "", nil
	}
	trimmed := bytes.TrimSpace(msg.Params)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return "", nil
	}
	var params map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &params); err != nil {
		return "", nil
	}
	var name string
	if rawName, ok := params["name"]; ok {
		_ = json.Unmarshal(rawName, &name)
	}
	rawArgs, ok := params["arguments"]
	if !ok {
		return name, nil
	}
	dec := json.NewDecoder(bytes.NewReader(rawArgs))
	dec.UseNumber()
	var decoded any
	if err := dec.Decode(&decoded); err != nil {
		return name, nil
	}
	args, _ := decoded.(map[string]any)
	return name, args
}

func (g *Gate) commitLimitUsage(usage []facts.LimitUsage) {
	if len(usage) == 0 {
		return
	}
	if g.limitState == nil {
		g.limitState = make(map[string]map[string]policy.LimitCounter)
	}
	for _, u := range usage {
		if g.limitState[u.LimitID] == nil {
			g.limitState[u.LimitID] = make(map[string]policy.LimitCounter)
		}
		g.limitState[u.LimitID][u.Subject] = policy.LimitCounter{Calls: u.Calls, Total: u.Total}
	}
}

func (g *Gate) handleToolCallLocked(frame []byte, msg *wire.Message, idKey string) (Action, error) {
	now := g.clock().UTC()
	nowText := now.Format(time.RFC3339)
	priorApprovals := []facts.Approval{}
	if g.approvals != nil {
		priorApprovals = g.approvals.Facts()
	}
	ctx := g.extractContext(nowText, priorApprovals)
	limitTool, limitArgs := toolLimitArgs(msg)
	ctx.LimitUsage = policy.ProjectLimitUsage(g.policy, limitTool, limitArgs, g.limitState)
	plan, err := ExtractToolCall(ctx, msg)
	if err != nil {
		return Action{}, err
	}
	if !plan.OK {
		if g.mode == ModeObserve {
			return Action{Forward: frame}, nil
		}
		return Action{ClientReplies: [][]byte{wire.ErrorResponse(msg.ID, CodePolicyDenied, "policy denied: tools/call could not be extracted")}}, nil
	}
	toolName := plan.ToolName
	f := plan.Facts
	outcome := plan.Outcome
	effectClass := plan.EffectClass
	callTrust := plan.Trust
	refs := plan.ValueRefs
	classes := plan.Classes
	egress := plan.Egress

	factsJSON, err := json.Marshal(f)
	if err != nil {
		return Action{}, err
	}
	eventHash, err := evidence.FactsEventHash(factsJSON)
	if err != nil {
		return Action{}, err
	}
	labels := facts.LabelsSummary{Trust: callTrust, SensitivityClasses: classes}

	makeReceipt := func(decision string, approval *evidence.ApprovalRef) (*evidence.Receipt, error) {
		seq, prev := g.log.NextState()
		id, err := randomReceiptID()
		if err != nil {
			return nil, err
		}
		r := &evidence.Receipt{
			Schema:            evidence.ReceiptSchema,
			ReceiptID:         id,
			SessionID:         g.sessionID,
			Seq:               seq,
			Timestamp:         nowText,
			EventHash:         eventHash,
			Decision:          decision,
			MatchedRules:      append([]string(nil), outcome.MatchedRules...),
			PolicyDigest:      g.policyDigest,
			RegistryDigest:    g.registryDigest,
			LockDigest:        g.lockDigest,
			ManifestDigest:    g.manifestDigest,
			LabelsSummary:     labels,
			ValueRefs:         refs,
			EgressExtractions: egress,
			Enforcing:         g.mode == ModeEnforce,
			Degraded:          false,
			PrevHash:          prev,
			Limitations:       append([]string(nil), evidence.BaseLimitations...),
			ApprovalRef:       approval,
			Mode:              g.mode,
		}
		if err := r.Sign(g.signer); err != nil {
			return nil, err
		}
		return r, nil
	}

	appendReceipt := func(decision string, approval *evidence.ApprovalRef) (*evidence.Receipt, error) {
		g.appendMu.Lock()
		defer g.appendMu.Unlock()
		r, err := makeReceipt(decision, approval)
		if err != nil {
			return nil, err
		}
		// Ledger first: a failed ledger append must not leave an orphaned
		// transcript sequence behind. A transcript failure after the ledger
		// append still fails closed in enforce mode (over-recording is safer).
		if err := g.log.Append(evidence.DecisionEntry{Receipt: *r, Facts: factsJSON}); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrLedgerUnavailable, err)
		}
		if err := g.appendTranscript(r, transcript.Record{
			Direction: "client", Operation: "tools/call", Frame: append([]byte(nil), frame...),
			ClockTS: ctx.ClockTS, Mode: g.mode, WatermarkBefore: ctx.Watermark,
			PriorApprovals: append([]facts.Approval(nil), priorApprovals...),
			LimitUsage:     append([]facts.LimitUsage(nil), ctx.LimitUsage...),
			SessionHistory: append([]facts.SessionEvent(nil), ctx.SessionHistory...),
		}); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrLedgerUnavailable, err)
		}
		return r, nil
	}

	// Protected deny: fail closed if the receipt cannot be recorded.
	clientError := func(code int, message string) Action {
		return Action{ClientReplies: [][]byte{wire.ErrorResponse(msg.ID, code, message)}}
	}

	finish := func(forward []byte, decision string, ref *evidence.ApprovalRef) (Action, error) {
		_, aerr := g.appendWithObserveFallback(appendReceipt, decision, ref)
		if g.mode == ModeObserve {
			g.recordSessionEvent(sessionEventTool(toolName, effectClass, f, decision))
			g.watermark = facts.JoinTrust(g.watermark, facts.TrustUser)
			g.commitLimitUsage(f.LimitUsage)
			g.setPendingLocked(idKey, pendingEntry{method: "tools/call"})
			return Action{Forward: frame}, nil
		}
		if aerr != nil {
			return clientError(CodeLedgerUnavailable, "LEDGER_UNAVAILABLE"), aerr
		}
		g.recordSessionEvent(sessionEventTool(toolName, effectClass, f, decision))
		g.watermark = facts.JoinTrust(g.watermark, facts.TrustUser)
		g.commitLimitUsage(f.LimitUsage)
		g.setPendingLocked(idKey, pendingEntry{method: "tools/call"})
		return Action{Forward: forward}, nil
	}
	methodValid := func(m string) string {
		if m == "" {
			m = g.policy.Approvals.RequireLocalMethod
		}
		if m != g.policy.Approvals.RequireLocalMethod {
			return ""
		}
		return m
	}

	if outcome.Decision == "redact" {
		if g.mode == ModeObserve {
			return finish(frame, "redact", nil)
		}
		redacted, rerr := g.redactFrame(frame)
		if rerr != nil {
			return clientError(CodePolicyDenied, "policy denied: redaction failed"), nil
		}
		return finish(redacted, "redact", nil)
	}

	if outcome.Decision == "deny" {
		rule := ""
		if len(outcome.MatchedRules) > 0 {
			rule = outcome.MatchedRules[0]
		}
		if g.mode == ModeEnforce && rule == "I2.secret_egress" && outcome.Declassifiable {
			if _, ref, ok := g.storedApproval(rule, f, toolName, now); ok {
				return finish(frame, "allow", ref)
			}
			if g.approver != nil {
				resp, aerr := g.callApprover(g.buildApprovalRequest(msg, f, toolName, rule, outcome.Reason,
					fmt.Sprintf("declassify registered value egress for tool %s; %s", toolName, outcome.Reason), effectClass))
				if aerr == nil && resp.Approved && g.approvalStateUnchanged(ctx, limitTool, limitArgs) && methodValid(resp.Method) != "" {
					method := methodValid(resp.Method)
					approvalID, idErr := randomApprovalID()
					if idErr != nil {
						return Action{}, idErr
					}
					ref := &evidence.ApprovalRef{
						ApprovalID: approvalID, Scope: g.policy.Approvals.Scope,
						Method: method, ApprovedAt: nowText, DeclassifiedRule: rule,
					}
					ref.ExpiresAt = g.expiresAt(now)
					decR, err := appendReceipt("declassify", ref)
					if err != nil {
						g.watermark = facts.JoinTrust(g.watermark, facts.TrustUser)
						return clientError(CodeLedgerUnavailable, "LEDGER_UNAVAILABLE"), err
					}
					if err := g.persistApproval("declassify", rule, g.approvalSubject(f, toolName), method, nowText, ref.ExpiresAt, approvalID, rule, decR.ReceiptID); err != nil {
						g.watermark = facts.JoinTrust(g.watermark, facts.TrustUser)
						return clientError(CodeLedgerUnavailable, "LEDGER_UNAVAILABLE"), err
					}
					return finish(frame, "allow", ref)
				}
			}
		}
		_, aerr := g.appendWithObserveFallback(appendReceipt, "deny", nil)
		g.watermark = facts.JoinTrust(g.watermark, facts.TrustUser)
		if g.mode == ModeObserve {
			g.recordSessionEvent(sessionEventTool(toolName, effectClass, f, "deny"))
			g.commitLimitUsage(f.LimitUsage)
			g.setPendingLocked(idKey, pendingEntry{method: "tools/call"})
			return Action{Forward: frame}, nil
		}
		if aerr != nil {
			return clientError(CodeLedgerUnavailable, "LEDGER_UNAVAILABLE"), aerr
		}
		return clientError(CodePolicyDenied, "policy denied: "+outcome.Reason), nil
	}

	if outcome.Decision == "require_approval" {
		if g.mode == ModeObserve {
			return finish(frame, "require_approval", nil)
		}
		rule := ""
		if len(outcome.MatchedRules) > 0 {
			rule = outcome.MatchedRules[0]
		}
		if _, ref, ok := g.storedApproval(rule, f, toolName, now); ok {
			return finish(frame, "allow", ref)
		}
		var approved bool
		var method string
		if g.approver != nil {
			resp, aerr := g.callApprover(g.buildApprovalRequest(msg, f, toolName, strings.Join(outcome.MatchedRules, ","),
				outcome.Reason, fmt.Sprintf("tool %s (%s); %s", toolName, effectClass, outcome.Reason), effectClass))
			if aerr == nil && resp.Approved && g.approvalStateUnchanged(ctx, limitTool, limitArgs) {
				method = methodValid(resp.Method)
				approved = method != ""
			}
		}
		if !approved {
			_, aerr := appendReceipt("require_approval", nil)
			g.watermark = facts.JoinTrust(g.watermark, facts.TrustUser)
			if aerr != nil {
				return clientError(CodeLedgerUnavailable, "LEDGER_UNAVAILABLE"), aerr
			}
			return clientError(CodeApprovalRequired, "approval required: "+outcome.Reason), nil
		}
		approvalID, err := randomApprovalID()
		if err != nil {
			return Action{}, err
		}
		ref := &evidence.ApprovalRef{ApprovalID: approvalID, Scope: g.policy.Approvals.Scope, Method: method, ApprovedAt: nowText}
		ref.ExpiresAt = g.expiresAt(now)
		approveR, err := appendReceipt("approve", ref)
		if err != nil {
			g.watermark = facts.JoinTrust(g.watermark, facts.TrustUser)
			return clientError(CodeLedgerUnavailable, "LEDGER_UNAVAILABLE"), err
		}
		if err := g.persistApproval("approve", rule, g.approvalSubject(f, toolName), method, nowText, ref.ExpiresAt, approvalID, "", approveR.ReceiptID); err != nil {
			g.watermark = facts.JoinTrust(g.watermark, facts.TrustUser)
			return clientError(CodeLedgerUnavailable, "LEDGER_UNAVAILABLE"), err
		}
		return finish(frame, "allow", ref)
	}

	// allow
	return finish(frame, "allow", nil)
}

// appendWithObserveFallback runs append in enforce mode, while observe mode
// treats recording failures as a warning and keeps relaying. It never swallows
// an enforce-mode error.
func (g *Gate) appendWithObserveFallback(fn func(string, *evidence.ApprovalRef) (*evidence.Receipt, error), decision string, approval *evidence.ApprovalRef) (*evidence.Receipt, error) {
	r, err := fn(decision, approval)
	if err != nil && g.mode == ModeObserve {
		fmt.Fprintf(g.stderr, "mcpproof: observe mode: %v\n", err)
		return nil, nil
	}
	return r, err
}

// HandleServer processes one frame traveling from the MCP server to the client.
// In enforce mode malformed frames and responses that do not associate with a
// pending request fail closed instead of being forwarded as valid results;
// observe mode keeps forwarding per its contract.
func (g *Gate) HandleServer(frame []byte) (Action, error) {
	g.mu.Lock()
	defer g.mu.Unlock()

	msg, err := wire.Parse(frame)
	if err != nil {
		g.watermark = facts.JoinTrust(g.watermark, facts.TrustExternalContent)
		if g.mode == ModeObserve {
			return Action{Forward: frame}, nil
		}
		return Action{ClientReplies: [][]byte{wire.ErrorResponse(nil, wire.CodeParseError, "malformed server frame")}}, nil
	}
	if msg.IsResponse() {
		idKey, keyErr := msg.CanonicalIDKey()
		if keyErr != nil {
			g.watermark = facts.JoinTrust(g.watermark, facts.TrustExternalContent)
			if g.mode == ModeObserve {
				return Action{Forward: frame}, nil
			}
			return Action{ClientReplies: [][]byte{wire.ErrorResponse(msg.ID, wire.CodeInvalidRequest, "invalid server response id")}}, nil
		}
		now := g.clock().UTC()
		g.purgeExpiredPendingLocked(now)
		entry, known := g.pending[idKey]
		if !known {
			g.watermark = facts.JoinTrust(g.watermark, facts.TrustExternalContent)
			if g.mode == ModeObserve {
				return Action{Forward: frame}, nil
			}
			return Action{ClientReplies: [][]byte{wire.ErrorResponse(msg.ID, wire.CodeInvalidRequest, "server response does not match a pending request")}}, nil
		}
		delete(g.pending, idKey)
		method := entry.method
		if len(msg.Error) == 0 && facts.IsInputRequiredResult(msg.Result) {
			// 2026-07-28 MRTR: the server is asking the client for input
			// instead of returning a final result. Inspect inputRequests as
			// external content before relaying them.
			return g.handleContentEventLocked(frame, msg, "server", "input_required", "input_required", false)
		}
		switch method {
		case "tools/call":
			g.watermark = facts.JoinTrust(g.watermark, facts.TrustToolOutput)
		case "resources/read", "prompts/get":
			if len(msg.Error) == 0 {
				return g.handleContentEventLocked(frame, msg, "server", method, method, false)
			}
			g.watermark = facts.JoinTrust(g.watermark, facts.TrustExternalContent)
		}
		if method == "tools/list" {
			if len(msg.Error) != 0 {
				if g.toolsList != nil {
					g.toolsList.reset()
				}
				return Action{Forward: frame}, nil
			}
			return g.handleToolsListLocked(frame, msg)
		}
		if method == "initialize" && len(msg.Error) == 0 {
			return g.handleInitializeLocked(frame, msg)
		}
		if method == "server/discover" && len(msg.Error) == 0 {
			return g.handleDiscoverLocked(frame, msg)
		}
		return Action{Forward: frame}, nil
	}
	// Server requests (sampling, elicitation) are evaluated as external-content
	// events; their success is correlated with the client's later response.
	if msg.IsRequest() && (msg.Method == "sampling/createMessage" || msg.Method == "elicitation/create") {
		idKey, keyErr := msg.CanonicalIDKey()
		act, herr := g.handleContentEventLocked(frame, msg, "server", msg.Method, msg.Method, true)
		if act.Forward != nil && keyErr == nil {
			g.setServerPendingLocked(idKey, pendingEntry{method: msg.Method})
		}
		return act, herr
	}
	// Server requests (roots/list, etc.) and notifications are external content.
	if msg.Method != "" {
		g.watermark = facts.JoinTrust(g.watermark, facts.TrustExternalContent)
	}
	return Action{Forward: frame}, nil
}

func (g *Gate) handleToolsListLocked(frame []byte, msg *wire.Message) (Action, error) {
	ctx := g.extractContext(g.clock().UTC().Format(time.RFC3339), nil)
	f, kinds, ok, err := BuildToolsListEvent(ctx, msg)
	if err != nil {
		return Action{}, err
	}
	if !ok {
		return Action{Forward: frame}, nil
	}
	if g.toolsList != nil {
		g.toolsList.reset()
	}
	return g.denyEventLocked(frame, msg, "tools/list", kinds, f, ctx)
}

func (g *Gate) handleInitializeLocked(frame []byte, msg *wire.Message) (Action, error) {
	ctx := g.extractContext(g.clock().UTC().Format(time.RFC3339), nil)
	f, kinds, ok, err := BuildInitializeEvent(ctx, msg)
	if err != nil {
		return Action{}, err
	}
	if !ok {
		return Action{Forward: frame}, nil
	}
	return g.denyEventLocked(frame, msg, "initialize", kinds, f, ctx)
}

func (g *Gate) handleDiscoverLocked(frame []byte, msg *wire.Message) (Action, error) {
	ctx := g.extractContext(g.clock().UTC().Format(time.RFC3339), nil)
	f, kinds, ok, err := BuildDiscoverEvent(ctx, msg)
	if err != nil {
		return Action{}, err
	}
	if !ok {
		return Action{Forward: frame}, nil
	}
	return g.denyEventLocked(frame, msg, "server/discover", kinds, f, ctx)
}

func (g *Gate) denyEventLocked(frame []byte, msg *wire.Message, operation string, kinds []string, f facts.Facts, ctx ExtractContext) (Action, error) {
	nowText := ctx.ClockTS
	outcome := policy.Evaluate(g.policy, f)
	factsJSON, err := json.Marshal(f)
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
	r := &evidence.Receipt{
		Schema:            evidence.ReceiptSchema,
		ReceiptID:         rid,
		SessionID:         g.sessionID,
		Seq:               seq,
		Timestamp:         nowText,
		EventHash:         eventHash,
		Decision:          "deny",
		MatchedRules:      append([]string(nil), outcome.MatchedRules...),
		PolicyDigest:      g.policyDigest,
		RegistryDigest:    g.registryDigest,
		LockDigest:        g.lockDigest,
		ManifestDigest:    g.manifestDigest,
		LabelsSummary:     facts.LabelsSummary{Trust: f.Trust, SensitivityClasses: []string{}},
		ValueRefs:         []string{},
		EgressExtractions: []facts.EgressExtraction{},
		Enforcing:         g.mode == ModeEnforce,
		Degraded:          false,
		PrevHash:          prev,
		Limitations:       append([]string(nil), evidence.BaseLimitations...),
		Mode:              g.mode,
	}
	if err := r.Sign(g.signer); err != nil {
		return Action{}, err
	}
	// Ledger first so a failed ledger append does not leave an orphaned
	// transcript sequence. A transcript failure after the ledger append is
	// fail-closed in enforce mode and a warning in observe mode.
	if appendErr := g.log.Append(evidence.DecisionEntry{Receipt: *r, Facts: factsJSON}); appendErr != nil {
		appendErr = fmt.Errorf("%w: %v", ErrLedgerUnavailable, appendErr)
		if g.mode == ModeObserve {
			fmt.Fprintf(g.stderr, "mcpproof: observe mode: %v\n", appendErr)
			return Action{Forward: frame}, nil
		}
		return Action{ClientReplies: [][]byte{wire.ErrorResponse(msg.ID, CodeLedgerUnavailable, "LEDGER_UNAVAILABLE")}}, appendErr
	}
	if trErr := g.appendTranscript(r, transcript.Record{
		Direction: "server", Operation: operation, Frame: append([]byte(nil), frame...),
		ClockTS: ctx.ClockTS, Mode: g.mode, WatermarkBefore: ctx.Watermark, PendingMethod: operation,
	}); trErr != nil {
		trErr = fmt.Errorf("%w: %v", ErrLedgerUnavailable, trErr)
		if g.mode == ModeObserve {
			fmt.Fprintf(g.stderr, "mcpproof: observe mode: %v\n", trErr)
			return Action{Forward: frame}, nil
		}
		return Action{ClientReplies: [][]byte{wire.ErrorResponse(msg.ID, CodeLedgerUnavailable, "LEDGER_UNAVAILABLE")}}, trErr
	}
	if g.mode == ModeObserve {
		return Action{Forward: frame}, nil
	}
	reason := "manifest drift: " + strings.Join(kinds, ", ")
	return Action{ClientReplies: [][]byte{wire.ErrorResponse(msg.ID, CodePolicyDenied, reason)}}, nil
}

func lookupTool(tools []lock.ToolHashes, name string) (lock.ToolHashes, bool) {
	for _, t := range tools {
		if t.Name == name {
			return t, true
		}
	}
	return lock.ToolHashes{}, false
}

func sortedKeys(m map[string]struct{}) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// callApprover invokes the local approver without holding g.mu so other
// sessions/requests can proceed while a human decides. Callers re-check
// approvalStateUnchanged after re-acquiring the lock.
func (g *Gate) callApprover(req ApprovalRequest) (ApprovalResponse, error) {
	g.mu.Unlock()
	defer g.mu.Lock()
	return g.approver(req)
}

func (g *Gate) approvalStateUnchanged(ctx ExtractContext, limitTool string, limitArgs map[string]any) bool {
	if g.watermark != ctx.Watermark && (facts.IsUntrusted(g.watermark) || facts.IsUntrusted(ctx.Watermark)) {
		return false
	}
	if !reflect.DeepEqual(g.history, ctx.SessionHistory) {
		return false
	}
	prior := []facts.Approval{}
	if g.approvals != nil {
		prior = g.approvals.Facts()
	}
	if !reflect.DeepEqual(prior, ctx.PriorApprovals) {
		return false
	}
	projected := policy.ProjectLimitUsage(g.policy, limitTool, limitArgs, g.limitState)
	return reflect.DeepEqual(projected, ctx.LimitUsage)
}

func randomHex(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func randomReceiptID() (string, error) {
	h, err := randomHex(12)
	if err != nil {
		return "", err
	}
	return "rcpt_" + h, nil
}

func randomApprovalID() (string, error) {
	h, err := randomHex(8)
	if err != nil {
		return "", err
	}
	return "apr_" + h, nil
}
