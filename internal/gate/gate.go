// Package gate implements the deterministic stdio enforcement proxy: policy
// decisions over protocol-visible facts, signed receipts, and fail-closed
// write-ahead recording for protected actions.
package gate

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/auditscan-sh/mcpproof/internal/evidence"
	"github.com/auditscan-sh/mcpproof/internal/facts"
	"github.com/auditscan-sh/mcpproof/internal/jcs"
	"github.com/auditscan-sh/mcpproof/internal/lock"
	"github.com/auditscan-sh/mcpproof/internal/lockfile"
	"github.com/auditscan-sh/mcpproof/internal/policy"
	"github.com/auditscan-sh/mcpproof/internal/registry"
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
	Lock      *lockfile.Lock
	ServerID  string
	Policy    *policy.Policy
	Registry  *registry.Registry
	Mode      string
	Log       *evidence.DecisionLog
	Signer    *evidence.Signer
	SessionID string
	Clock     func() time.Time
	Approver  Approver
	Stderr    io.Writer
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

func (g *Gate) handleToolCallLocked(frame []byte, msg *wire.Message, idKey string) (Action, error) {
	var params map[string]json.RawMessage
	if len(msg.Params) == 0 || json.Unmarshal(msg.Params, &params) != nil {
		return Action{Forward: frame}, nil
	}
	var toolName string
	if rawName, ok := params["name"]; ok {
		_ = json.Unmarshal(rawName, &toolName)
	}
	if strings.TrimSpace(toolName) == "" {
		return Action{Forward: frame}, nil
	}
	args := params["arguments"]

	// Lock lookup: unknown tool or drift is denied by I1.
	drift := facts.Drift{Status: "none", Kinds: []string{}}
	lockedTool, pinned := lookupTool(g.server.Tools, toolName)
	if !pinned {
		drift = facts.Drift{Status: "drift", Kinds: []string{string(lock.DriftToolAdded)}}
	}

	// Tool policy classification.
	tp, found := g.policy.Tools[toolName]
	effectClass := "unclassified"
	privileged := true
	if found {
		effectClass = tp.Effect
		privileged = tp.Privileged
	}

	// Protocol-visible strings: tool name and all arguments strings.
	var stringsIn []facts.NamedString
	stringsIn = append(stringsIn, facts.NamedString{Path: "name", Value: toolName})
	argStrings, err := facts.CollectArguments(args)
	if err != nil {
		return Action{Forward: frame}, nil
	}
	stringsIn = append(stringsIn, argStrings...)

	refSet := map[string]struct{}{}
	classSet := map[string]struct{}{}
	for _, s := range stringsIn {
		refs, classes := g.registry.MatchString(s.Value)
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

	now := g.clock().UTC()
	nowText := now.Format(time.RFC3339)
	argsTrust := facts.TrustUser
	callTrust := facts.JoinTrust(argsTrust, g.watermark)
	if !pinned {
		// Unknown tool has no lock record; use conservative labels.
	}
	var annotations json.RawMessage
	if pinned && lockedTool.AnnotationsObserved != nil {
		if b, err := json.Marshal(lockedTool.AnnotationsObserved); err == nil {
			annotations = b
		}
	}

	toolNameCopy := toolName
	f := facts.Facts{
		Schema:             facts.SchemaV1,
		Mode:               g.mode,
		Operation:          "tools/call",
		ToolName:           &toolNameCopy,
		Drift:              drift,
		EffectClass:        effectClass,
		Privileged:         privileged,
		Trust:              callTrust,
		TrustInputs:        facts.TrustInputs{Arguments: argsTrust, SessionWatermark: g.watermark},
		SensitivityRefs:    refs,
		SensitivityClasses: classes,
		EgressExtractions:  egress,
		Annotations:        annotations,
		AnnotationFlip:     false,
		ClockTS:            nowText,
		ApprovalState:      facts.ApprovalState{PriorApprovals: []facts.Approval{}},
		PolicyDigest:       g.policyDigest,
		RegistryDigest:     g.registryDigest,
		LockDigest:         g.lockDigest,
		ManifestDigest:     g.manifestDigest,
	}

	outcome := policy.Evaluate(g.policy, f)
	eventHash, err := g.eventHash(frame)
	if err != nil {
		eventHash = rawSHA256(frame)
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
		factsJSON, err := json.Marshal(f)
		if err != nil {
			return nil, err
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

	if outcome.Decision == "deny" {
		// I2 denies secret egress unless the operator records a scoped
		// declassification approval. Other denies have no approval route.
		if g.mode == ModeEnforce && len(outcome.MatchedRules) > 0 && outcome.MatchedRules[0] == "I2.secret_egress" && g.approver != nil {
			resp, aerr := g.approver(ApprovalRequest{
				Tool:    toolName,
				Rule:    "I2.secret_egress",
				Reason:  outcome.Reason,
				Summary: fmt.Sprintf("declassify registered value egress for tool %s; %s", toolName, outcome.Reason),
			})
			method := ""
			if aerr == nil && resp.Approved {
				method = resp.Method
				if method == "" {
					method = g.policy.Approvals.RequireLocalMethod
				}
				if method != g.policy.Approvals.RequireLocalMethod {
					method = ""
				}
			}
			if method != "" {
				approvalID, idErr := randomApprovalID()
				if idErr != nil {
					return Action{}, idErr
				}
				ref := &evidence.ApprovalRef{
					ApprovalID:       approvalID,
					Scope:            g.policy.Approvals.Scope,
					Method:           method,
					ApprovedAt:       nowText,
					DeclassifiedRule: "I2.secret_egress",
				}
				if g.policy.Approvals.DefaultTTLSeconds > 0 {
					ref.ExpiresAt = now.Add(time.Duration(g.policy.Approvals.DefaultTTLSeconds) * time.Second).UTC().Format(time.RFC3339)
				}
				if _, err := appendReceipt("declassify", ref); err != nil {
					g.watermark = facts.JoinTrust(g.watermark, facts.TrustUser)
					return clientError(CodeLedgerUnavailable, "LEDGER_UNAVAILABLE"), err
				}
				if _, err := appendReceipt("allow", ref); err != nil {
					g.watermark = facts.JoinTrust(g.watermark, facts.TrustUser)
					return clientError(CodeLedgerUnavailable, "LEDGER_UNAVAILABLE"), err
				}
				g.watermark = facts.JoinTrust(g.watermark, facts.TrustUser)
				g.pending[idKey] = "tools/call"
				return Action{Forward: frame}, nil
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
			_, aerr := g.appendWithObserveFallback(appendReceipt, "require_approval", nil)
			if aerr != nil {
				fmt.Fprintf(g.stderr, "mcpproof: observe mode: %v\n", aerr)
			}
			g.watermark = facts.JoinTrust(g.watermark, facts.TrustUser)
			g.pending[idKey] = "tools/call"
			return Action{Forward: frame}, nil
		}
		var approved bool
		var method string
		if g.approver != nil {
			resp, aerr := g.approver(ApprovalRequest{
				Tool:    toolName,
				Rule:    strings.Join(outcome.MatchedRules, ","),
				Reason:  outcome.Reason,
				Summary: fmt.Sprintf("tool %s (%s); %s", toolName, effectClass, outcome.Reason),
			})
			if aerr == nil && resp.Approved {
				method = resp.Method
				if method == "" {
					method = g.policy.Approvals.RequireLocalMethod
				}
				if method == g.policy.Approvals.RequireLocalMethod {
					approved = true
				} else {
					method = ""
				}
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
		ref := &evidence.ApprovalRef{
			ApprovalID: approvalID,
			Scope:      g.policy.Approvals.Scope,
			Method:     method,
			ApprovedAt: nowText,
		}
		if g.policy.Approvals.DefaultTTLSeconds > 0 {
			ref.ExpiresAt = now.Add(time.Duration(g.policy.Approvals.DefaultTTLSeconds) * time.Second).UTC().Format(time.RFC3339)
		}
		if _, err := appendReceipt("approve", ref); err != nil {
			g.watermark = facts.JoinTrust(g.watermark, facts.TrustUser)
			return clientError(CodeLedgerUnavailable, "LEDGER_UNAVAILABLE"), err
		}
		if _, err := appendReceipt("allow", ref); err != nil {
			g.watermark = facts.JoinTrust(g.watermark, facts.TrustUser)
			return clientError(CodeLedgerUnavailable, "LEDGER_UNAVAILABLE"), err
		}
		g.watermark = facts.JoinTrust(g.watermark, facts.TrustUser)
		g.pending[idKey] = "tools/call"
		return Action{Forward: frame}, nil
	}

	// allow
	_, aerr := g.appendWithObserveFallback(appendReceipt, "allow", nil)
	g.watermark = facts.JoinTrust(g.watermark, facts.TrustUser)
	if g.mode == ModeObserve {
		g.pending[idKey] = "tools/call"
		return Action{Forward: frame}, nil
	}
	if aerr != nil {
		return clientError(CodeLedgerUnavailable, "LEDGER_UNAVAILABLE"), aerr
	}
	g.pending[idKey] = "tools/call"
	return Action{Forward: frame}, nil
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
	var result struct {
		Tools []json.RawMessage `json:"tools"`
	}
	trust := facts.JoinTrust(g.watermark, facts.TrustExternalContent)
	inputs := facts.TrustInputs{SessionWatermark: g.watermark, Content: facts.TrustExternalContent}
	if err := json.Unmarshal(msg.Result, &result); err != nil || result.Tools == nil {
		// Malformed tools/list result cannot match the pinned manifest.
		return g.denyEventLocked(frame, msg, "tools/list", []string{"tool_list_invalid"}, trust, inputs)
	}
	hashes, err := lock.HashTools(result.Tools)
	if err != nil {
		return g.denyEventLocked(frame, msg, "tools/list", []string{"tool_list_invalid"}, trust, inputs)
	}
	liveSnap, err := lock.NewSnapshot(g.server.Identity, hashes)
	if err != nil {
		return g.denyEventLocked(frame, msg, "tools/list", []string{"tool_list_invalid"}, trust, inputs)
	}
	classified := lock.Classify(g.lockedSnap, liveSnap)
	if len(classified) == 0 {
		return Action{Forward: frame}, nil
	}
	kindsSet := map[string]struct{}{}
	for _, c := range classified {
		kindsSet[string(c.Kind)] = struct{}{}
	}
	return g.denyEventLocked(frame, msg, "tools/list", sortedKeys(kindsSet), trust, inputs)
}

func (g *Gate) handleInitializeLocked(frame []byte, msg *wire.Message) (Action, error) {
	var result struct {
		ServerInfo struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"serverInfo"`
	}
	if err := json.Unmarshal(msg.Result, &result); err != nil ||
		result.ServerInfo.Name != g.server.Identity.ServerName ||
		result.ServerInfo.Version != g.server.Identity.ServerVersion {
		return g.denyEventLocked(frame, msg, "initialize", []string{"server_identity_changed"}, g.watermark,
			facts.TrustInputs{SessionWatermark: g.watermark})
	}
	return Action{Forward: frame}, nil
}

func (g *Gate) denyEventLocked(frame []byte, msg *wire.Message, operation string, kinds []string, trust facts.Trust, inputs facts.TrustInputs) (Action, error) {
	nowText := g.clock().UTC().Format(time.RFC3339)
	f := facts.Facts{
		Schema:             facts.SchemaV1,
		Mode:               g.mode,
		Operation:          operation,
		ToolName:           nil,
		Drift:              facts.Drift{Status: "drift", Kinds: kinds},
		EffectClass:        "unclassified",
		Privileged:         false,
		Trust:              trust,
		TrustInputs:        inputs,
		SensitivityRefs:    []string{},
		SensitivityClasses: []string{},
		EgressExtractions:  []facts.EgressExtraction{},
		AnnotationFlip:     false,
		ClockTS:            nowText,
		ApprovalState:      facts.ApprovalState{PriorApprovals: []facts.Approval{}},
		PolicyDigest:       g.policyDigest,
		RegistryDigest:     g.registryDigest,
		LockDigest:         g.lockDigest,
		ManifestDigest:     g.manifestDigest,
	}
	outcome := policy.Evaluate(g.policy, f)
	eventHash, err := g.eventHash(frame)
	if err != nil {
		eventHash = rawSHA256(frame)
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
	factsJSON, err := json.Marshal(f)
	if err != nil {
		return Action{}, err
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

func rawSHA256(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// redactJSON replaces registered raw values in every string of a JSON value.
func (g *Gate) redactValue(v any) any {
	switch x := v.(type) {
	case string:
		return g.registry.RedactString(x)
	case []any:
		out := make([]any, len(x))
		for i := range x {
			out[i] = g.redactValue(x[i])
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			out[k] = g.redactValue(val)
		}
		return out
	default:
		return v
	}
}

func (g *Gate) eventHash(frame []byte) (string, error) {
	trimmed := strings.TrimRight(string(frame), "\r\n")
	var v any
	if err := json.Unmarshal([]byte(trimmed), &v); err != nil {
		return rawSHA256(frame), nil
	}
	redacted := g.redactValue(v)
	canonical, err := jcs.Canonicalize(redacted)
	if err != nil {
		return rawSHA256(frame), nil
	}
	sum := sha256.Sum256(canonical)
	return hex.EncodeToString(sum[:]), nil
}
