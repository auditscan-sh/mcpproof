// Package gate implements the deterministic stdio enforcement proxy: policy
// decisions over protocol-visible facts, signed receipts, and fail-closed
// write-ahead recording for protected actions.
package gate

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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
)

// ErrLedgerUnavailable wraps a decision-log append failure in enforce mode.
var ErrLedgerUnavailable = errors.New("LEDGER_UNAVAILABLE")

// ApprovalRequest is what the proxy asks the local operator to approve.
type ApprovalRequest struct {
	Tool    string
	Rule    string
	Reason  string
	Summary string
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
	Stderr     io.Writer
}

// Action is the outcome of handling one frame.
type Action struct {
	Forward       []byte
	ClientReplies [][]byte
}

// Gate is a deterministic MCP stdio policy gate.
type Gate struct {
	mu sync.Mutex

	lock           *lockfile.Lock
	serverID       string
	server         lockfile.Server
	lockedSnap     lock.Snapshot
	policy         *policy.Policy
	registry       *registry.Registry
	mode           string
	log            *evidence.DecisionLog
	signer         *evidence.Signer
	sessionID      string
	clock          func() time.Time
	approver       Approver
	approvals      *approvals.Store
	transcript     *transcript.Store
	stderr         io.Writer
	watermark      facts.Trust
	pending        map[string]string
	lockDigest     string
	policyDigest   string
	registryDigest string
	manifestDigest string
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
	if srv.Transport != "stdio" {
		return nil, fmt.Errorf("gate: server %q transport %q is not supported for stdio wrap", id, srv.Transport)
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
		pending:        make(map[string]string),
		lockDigest:     lockDigest,
		policyDigest:   policyDigest,
		registryDigest: cfg.Registry.Digest(),
		manifestDigest: lock.DigestBytes(canonServer),
	}, nil
}

// Mode returns the configured mode.
func (g *Gate) Mode() string { return g.mode }

// SessionID returns the session identifier used in receipts.
func (g *Gate) SessionID() string { return g.sessionID }

// HandleClient processes one frame traveling from the MCP client to the
// server. Frames are returned for forwarding or replaced by client replies.
func (g *Gate) HandleClient(frame []byte) (Action, error) {
	g.mu.Lock()
	defer g.mu.Unlock()

	msg, err := wire.Parse(frame)
	if err != nil {
		// Non-conforming traffic is relayed unchanged; policy decisions only
		// apply to parsed requests.
		return Action{Forward: frame}, nil
	}
	if !msg.IsRequest() {
		// Notifications and client responses carry user-origin payloads.
		g.watermark = facts.JoinTrust(g.watermark, facts.TrustUser)
		return Action{Forward: frame}, nil
	}
	idKey := string(msg.ID)
	if msg.Method == "tools/call" {
		return g.handleToolCallLocked(frame, msg, idKey)
	}
	g.pending[idKey] = msg.Method
	g.watermark = facts.JoinTrust(g.watermark, facts.TrustUser)
	return Action{Forward: frame}, nil
}

func (g *Gate) extractContext(clockTS string, prior []facts.Approval) ExtractContext {
	return ExtractContext{
		Mode: g.mode, Policy: g.policy, Registry: g.registry, Server: g.server,
		LockedSnapshot: g.lockedSnap, SessionID: g.sessionID, Watermark: g.watermark,
		PriorApprovals: prior, ClockTS: clockTS,
		PolicyDigest: g.policyDigest, RegistryDigest: g.registryDigest,
		LockDigest: g.lockDigest, ManifestDigest: g.manifestDigest,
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
	plan, err := ExtractToolCall(ctx, msg)
	if err != nil {
		return Action{}, err
	}
	if !plan.OK {
		return Action{Forward: frame}, nil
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
		r, err := makeReceipt(decision, approval)
		if err != nil {
			return nil, err
		}
		if err := g.appendTranscript(r, transcript.Record{
			Direction: "client", Operation: "tools/call", Frame: append([]byte(nil), frame...),
			ClockTS: ctx.ClockTS, Mode: g.mode, WatermarkBefore: ctx.Watermark,
			PriorApprovals: append([]facts.Approval(nil), priorApprovals...),
		}); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrLedgerUnavailable, err)
		}
		if err := g.log.Append(evidence.DecisionEntry{Receipt: *r, Facts: factsJSON}); err != nil {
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
		g.watermark = facts.JoinTrust(g.watermark, facts.TrustUser)
		g.pending[idKey] = "tools/call"
		if g.mode == ModeObserve {
			return Action{Forward: frame}, nil
		}
		if aerr != nil {
			return clientError(CodeLedgerUnavailable, "LEDGER_UNAVAILABLE"), aerr
		}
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
		if g.mode == ModeEnforce && rule == "I2.secret_egress" {
			if _, ref, ok := g.storedApproval(rule, f, toolName, now); ok {
				return finish(frame, "allow", ref)
			}
			if g.approver != nil {
				resp, aerr := g.approver(ApprovalRequest{
					Tool: toolName, Rule: rule, Reason: outcome.Reason,
					Summary: fmt.Sprintf("declassify registered value egress for tool %s; %s", toolName, outcome.Reason),
				})
				if aerr == nil && resp.Approved && methodValid(resp.Method) != "" {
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
			g.pending[idKey] = "tools/call"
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
			resp, aerr := g.approver(ApprovalRequest{
				Tool: toolName, Rule: strings.Join(outcome.MatchedRules, ","), Reason: outcome.Reason,
				Summary: fmt.Sprintf("tool %s (%s); %s", toolName, effectClass, outcome.Reason),
			})
			if aerr == nil && resp.Approved {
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
func (g *Gate) HandleServer(frame []byte) (Action, error) {
	g.mu.Lock()
	defer g.mu.Unlock()

	msg, err := wire.Parse(frame)
	if err != nil {
		g.watermark = facts.JoinTrust(g.watermark, facts.TrustExternalContent)
		return Action{Forward: frame}, nil
	}
	idKey := string(msg.ID)
	if msg.IsResponse() {
		method, known := g.pending[idKey]
		if known {
			delete(g.pending, idKey)
		}
		switch method {
		case "tools/call":
			g.watermark = facts.JoinTrust(g.watermark, facts.TrustToolOutput)
		case "resources/read", "prompts/get":
			g.watermark = facts.JoinTrust(g.watermark, facts.TrustExternalContent)
		}
		if method == "tools/list" && len(msg.Error) == 0 {
			return g.handleToolsListLocked(frame, msg)
		}
		if method == "initialize" && len(msg.Error) == 0 {
			return g.handleInitializeLocked(frame, msg)
		}
		return Action{Forward: frame}, nil
	}
	// Server requests (sampling, elicitation, roots) and notifications are
	// external content.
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
	if err := g.appendTranscript(r, transcript.Record{
		Direction: "server", Operation: operation, Frame: append([]byte(nil), frame...),
		ClockTS: ctx.ClockTS, Mode: g.mode, WatermarkBefore: ctx.Watermark, PendingMethod: operation,
	}); err != nil {
		err = fmt.Errorf("%w: %v", ErrLedgerUnavailable, err)
		if g.mode == ModeObserve {
			fmt.Fprintf(g.stderr, "mcpproof: observe mode: %v\n", err)
		} else {
			return Action{ClientReplies: [][]byte{wire.ErrorResponse(msg.ID, CodeLedgerUnavailable, "LEDGER_UNAVAILABLE")}}, err
		}
	}
	appendErr := g.log.Append(evidence.DecisionEntry{Receipt: *r, Facts: factsJSON})
	if appendErr != nil {
		appendErr = fmt.Errorf("%w: %v", ErrLedgerUnavailable, appendErr)
	}
	if g.mode == ModeObserve {
		if appendErr != nil {
			fmt.Fprintf(g.stderr, "mcpproof: observe mode: %v\n", appendErr)
		}
		return Action{Forward: frame}, nil
	}
	if appendErr != nil {
		return Action{ClientReplies: [][]byte{wire.ErrorResponse(msg.ID, CodeLedgerUnavailable, "LEDGER_UNAVAILABLE")}}, appendErr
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
