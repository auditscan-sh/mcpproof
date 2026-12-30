package gate

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"

	"github.com/auditscan-sh/mcpproof/internal/facts"
	"github.com/auditscan-sh/mcpproof/internal/jcs"
	"github.com/auditscan-sh/mcpproof/internal/lock"
	"github.com/auditscan-sh/mcpproof/internal/lockfile"
	"github.com/auditscan-sh/mcpproof/internal/policy"
	"github.com/auditscan-sh/mcpproof/internal/registry"
	"github.com/auditscan-sh/mcpproof/internal/wire"
)

// ExtractContext is the ambient, non-frame state needed to build decision
// facts from a raw wire frame. Gate uses it during live handling and
// recompute uses it to re-extract facts from stored transcripts.
type ExtractContext struct {
	Mode           string
	Policy         *policy.Policy
	Registry       *registry.Registry
	Server         lockfile.Server
	LockedSnapshot lock.Snapshot
	SessionID      string
	Watermark      facts.Trust
	PriorApprovals []facts.Approval
	LimitUsage     []facts.LimitUsage
	SessionHistory []facts.SessionEvent
	ClockTS        string
	PolicyDigest   string
	RegistryDigest string
	LockDigest     string
	ManifestDigest string
	// ToolsList carries pagination state for tools/list responses handled by a
	// live gate. It is nil during transcript recomputation, where a single
	// response is evaluated on its own.
	ToolsList *ToolsListTracker
}

// ToolsListTracker accumulates validation state across a paginated tools/list
// exchange. It is owned by one Gate and reset when a flow completes, fails, or
// a new initial page starts.
type ToolsListTracker struct {
	Active         bool
	Seen           map[string]lock.ToolHashes
	Issued         map[string]struct{}
	Used           map[string]struct{}
	ExpectedCursor string
	Pages          int
}

func newToolsListTracker() *ToolsListTracker {
	t := &ToolsListTracker{}
	t.reset()
	return t
}

func (t *ToolsListTracker) reset() {
	if t == nil {
		return
	}
	t.Active = false
	t.Seen = map[string]lock.ToolHashes{}
	t.Issued = map[string]struct{}{}
	t.Used = map[string]struct{}{}
	t.ExpectedCursor = ""
	t.Pages = 0
}

// ToolCallPlan is the extracted facts and outcome for one tools/call request.
type ToolCallPlan struct {
	Facts       facts.Facts
	Outcome     policy.Outcome
	ToolName    string
	EffectClass string
	Trust       facts.Trust
	ValueRefs   []string
	Classes     []string
	Egress      []facts.EgressExtraction
	Drift       facts.Drift
	OK          bool
}

// ExtractToolCall builds facts for a tools/call request. A well-formed JSON-RPC
// tools/call request always yields facts and a decision: non-object params,
// missing or blank tool names, and unextractable arguments fail closed as an
// invalid tool-call drift event rather than being forwarded without a decision.
// OK is false only when msg is not a tools/call request (or the context is
// missing policy/registry).
func ExtractToolCall(ctx ExtractContext, msg *wire.Message) (ToolCallPlan, error) {
	if ctx.Policy == nil || ctx.Registry == nil {
		return ToolCallPlan{}, errors.New("gate: extract context missing policy or registry")
	}
	if msg == nil || !msg.IsRequest() || msg.Method != "tools/call" {
		return ToolCallPlan{}, nil
	}
	params, toolName, ok := parseToolCallParams(msg.Params)
	if !ok {
		return invalidToolCallPlan(ctx, nil), nil
	}
	args := params["arguments"]

	drift := facts.Drift{Status: "none", Kinds: []string{}}
	lockedTool, pinned := lookupTool(ctx.Server.Tools, toolName)
	if !pinned {
		drift = facts.Drift{Status: "drift", Kinds: []string{string(lock.DriftToolAdded)}}
	}

	tp, found := ctx.Policy.Tools[toolName]
	effectClass := "unclassified"
	privileged := true
	if found {
		effectClass = tp.Effect
		privileged = tp.Privileged
	}

	var stringsIn []facts.NamedString
	stringsIn = append(stringsIn, facts.NamedString{Path: "name", Value: toolName})
	argStrings, err := facts.CollectArguments(args)
	if err != nil {
		name := toolName
		return invalidToolCallPlan(ctx, &name), nil
	}
	stringsIn = append(stringsIn, argStrings...)
	// 2026-07-28 MRTR retry: params.inputResponses carries user input for the
	// original tool call and must be inspected for registered values/egress.
	inputResponseStrings, inputOK := facts.CollectInputResponses(msg.Params)
	if !inputOK {
		name := toolName
		return invalidToolCallPlan(ctx, &name), nil
	}
	stringsIn = append(stringsIn, inputResponseStrings...)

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

	argumentFacts := projectArgumentFacts(ctx.Policy, args, ctx.Registry)

	argsTrust := facts.TrustUser
	callTrust := facts.JoinTrust(argsTrust, ctx.Watermark)
	var annotations json.RawMessage
	if pinned && lockedTool.AnnotationsObserved != nil {
		if b, err := json.Marshal(lockedTool.AnnotationsObserved); err == nil {
			annotations = b
		}
	}

	toolNameCopy := toolName
	callDigest := ""
	if len(msg.Params) > 0 {
		if canon, err := jcs.CanonicalizeJSON(msg.Params); err == nil {
			sum := sha256.Sum256(canon)
			callDigest = "sha256:" + hex.EncodeToString(sum[:])
		}
	}
	priorApprovals := ctx.PriorApprovals
	if priorApprovals == nil {
		priorApprovals = []facts.Approval{}
	}
	f := facts.Facts{
		Schema:             facts.SchemaV1,
		Mode:               ctx.Mode,
		Operation:          "tools/call",
		ToolName:           &toolNameCopy,
		Drift:              drift,
		EffectClass:        effectClass,
		Privileged:         privileged,
		Trust:              callTrust,
		TrustInputs:        facts.TrustInputs{Arguments: argsTrust, SessionWatermark: ctx.Watermark},
		SensitivityRefs:    refs,
		SensitivityClasses: classes,
		EgressExtractions:  egress,
		LimitUsage:         append([]facts.LimitUsage(nil), ctx.LimitUsage...),
		ArgumentFacts:      argumentFacts,
		SessionHistory:     sessionHistoryFact(ctx),
		Annotations:        annotations,
		AnnotationFlip:     false,
		ClockTS:            ctx.ClockTS,
		ApprovalState:      facts.ApprovalState{PriorApprovals: priorApprovals},
		CallDigest:         callDigest,
		SessionID:          ctx.SessionID,
		PolicyDigest:       ctx.PolicyDigest,
		RegistryDigest:     ctx.RegistryDigest,
		LockDigest:         ctx.LockDigest,
		ManifestDigest:     ctx.ManifestDigest,
	}
	outcome := policy.Evaluate(ctx.Policy, f)
	return ToolCallPlan{
		Facts: f, Outcome: outcome, ToolName: toolName, EffectClass: effectClass,
		Trust: callTrust, ValueRefs: refs, Classes: classes, Egress: egress, Drift: drift, OK: true,
	}, nil
}

// sessionHistoryFact returns a non-nil pointer to a copy (including empty)
// only when the policy opts in with session_history, so CEL can reference
// facts.session_history as an array from the very first call while policies
// without session_history keep their existing facts digest unchanged.
func sessionHistoryFact(ctx ExtractContext) *[]facts.SessionEvent {
	if ctx.Policy == nil || ctx.Policy.SessionHistory == nil {
		return nil
	}
	cp := append([]facts.SessionEvent{}, ctx.SessionHistory...)
	return &cp
}

// projectArgumentFacts selects policy-declared argument values for the facts
// document. Values are limited to scalars and arrays of scalars, and string
// values are redacted through the registry so raw registered values never
// enter the ledger. Missing paths and unsupported values are omitted.
func projectArgumentFacts(p *policy.Policy, rawArgs json.RawMessage, reg *registry.Registry) map[string]any {
	if p == nil || len(p.ArgumentFacts) == 0 {
		return nil
	}
	trimmed := bytes.TrimSpace(rawArgs)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var decoded any
	if err := dec.Decode(&decoded); err != nil {
		return nil
	}
	args, ok := decoded.(map[string]any)
	if !ok {
		return nil
	}
	var out map[string]any
	for name, path := range p.ArgumentFacts {
		value, found := policy.LookupArgument(args, path)
		if !found {
			continue
		}
		projected, ok := projectArgumentFactValue(value, reg)
		if !ok {
			continue
		}
		if out == nil {
			out = make(map[string]any)
		}
		out[name] = projected
	}
	return out
}

const (
	maxProjectedArgumentStringBytes = 1024
	maxProjectedArgumentArrayItems  = 32
)

func projectArgumentFactValue(value any, reg *registry.Registry) (any, bool) {
	switch v := value.(type) {
	case string:
		s := reg.RedactString(v)
		if len(s) > maxProjectedArgumentStringBytes {
			s = strings.ToValidUTF8(s[:maxProjectedArgumentStringBytes], "") + "...[truncated]"
		}
		return s, true
	case json.Number:
		f, err := v.Float64()
		if err != nil {
			return nil, false
		}
		return f, true
	case float64:
		return v, true
	case bool:
		return v, true
	case []any:
		limit := len(v)
		if limit > maxProjectedArgumentArrayItems {
			limit = maxProjectedArgumentArrayItems
		}
		out := make([]any, 0, limit)
		for _, item := range v[:limit] {
			projected, ok := projectArgumentFactValue(item, reg)
			if !ok {
				return nil, false
			}
			out = append(out, projected)
		}
		return out, true
	default:
		// Objects and null are not projected: selecting a whole object would
		// risk copying unselected sensitive fields into facts.
		return nil, false
	}
}

const (
	// maxToolsListPages bounds a paginated tools/list exchange so a server
	// cannot keep a flow open indefinitely.
	maxToolsListPages = 256
	// invalidToolCallKind is the documented invalid-listing drift kind reused
	// for tool-call payloads that cannot be extracted and must fail closed.
	invalidToolCallKind = "tool_list_invalid"
)

func parseToolCallParams(raw json.RawMessage) (map[string]json.RawMessage, string, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, "", false
	}
	var params map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &params); err != nil || params == nil {
		return nil, "", false
	}
	rawName, ok := params["name"]
	if !ok {
		return nil, "", false
	}
	var name string
	if err := json.Unmarshal(rawName, &name); err != nil || strings.TrimSpace(name) == "" {
		return nil, "", false
	}
	return params, name, true
}

func invalidToolCallPlan(ctx ExtractContext, toolName *string) ToolCallPlan {
	prior := ctx.PriorApprovals
	if prior == nil {
		prior = []facts.Approval{}
	}
	trust := facts.JoinTrust(facts.TrustUser, ctx.Watermark)
	drift := facts.Drift{Status: "drift", Kinds: []string{invalidToolCallKind}}
	f := facts.Facts{
		Schema:             facts.SchemaV1,
		Mode:               ctx.Mode,
		Operation:          "tools/call",
		ToolName:           toolName,
		Drift:              drift,
		EffectClass:        "unclassified",
		Privileged:         true,
		Trust:              trust,
		TrustInputs:        facts.TrustInputs{Arguments: facts.TrustUser, SessionWatermark: ctx.Watermark},
		SensitivityRefs:    []string{},
		SensitivityClasses: []string{},
		EgressExtractions:  []facts.EgressExtraction{},
		AnnotationFlip:     false,
		ClockTS:            ctx.ClockTS,
		ApprovalState:      facts.ApprovalState{PriorApprovals: prior},
		SessionID:          ctx.SessionID,
		PolicyDigest:       ctx.PolicyDigest,
		RegistryDigest:     ctx.RegistryDigest,
		LockDigest:         ctx.LockDigest,
		ManifestDigest:     ctx.ManifestDigest,
	}
	outcome := policy.Evaluate(ctx.Policy, f)
	name := ""
	if toolName != nil {
		name = *toolName
	}
	return ToolCallPlan{
		Facts: f, Outcome: outcome, ToolName: name, EffectClass: "unclassified",
		Trust: trust, ValueRefs: []string{}, Classes: []string{}, Egress: []facts.EgressExtraction{},
		Drift: drift, OK: true,
	}
}

func parseToolsListResult(raw json.RawMessage) ([]json.RawMessage, string, bool, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, "", false, false
	}
	var result struct {
		Tools      []json.RawMessage `json:"tools"`
		NextCursor json.RawMessage   `json:"nextCursor"`
	}
	if err := json.Unmarshal(trimmed, &result); err != nil || result.Tools == nil {
		return nil, "", false, false
	}
	cursorRaw := bytes.TrimSpace(result.NextCursor)
	if len(cursorRaw) == 0 || bytes.Equal(cursorRaw, []byte("null")) {
		return result.Tools, "", false, true
	}
	var cursor string
	if err := json.Unmarshal(cursorRaw, &cursor); err != nil {
		return nil, "", false, false
	}
	if cursor == "" {
		return result.Tools, "", false, true
	}
	return result.Tools, cursor, true, true
}

func classifiedKinds(classified []lock.ClassifiedDrift) []string {
	kindsSet := map[string]struct{}{}
	for _, c := range classified {
		kindsSet[string(c.Kind)] = struct{}{}
	}
	kinds := sortedKeys(kindsSet)
	if len(kinds) == 0 {
		return []string{"tool_list_invalid"}
	}
	return kinds
}

// BuildToolsListEvent builds the drift-deny facts for a tools/list response.
// OK is false when the response matches the locked manifest (no receipt) or is
// a valid intermediate page of a paginated listing. Each page is validated
// against the locked hashes immediately; a live gate accumulates pages and
// requires the complete locked set on the final page. During transcript
// recomputation ctx.ToolsList is nil and a final page is checked against the
// whole locked snapshot.
func BuildToolsListEvent(ctx ExtractContext, msg *wire.Message) (facts.Facts, []string, bool, error) {
	if ctx.Policy == nil {
		return facts.Facts{}, nil, false, errors.New("gate: extract context missing policy")
	}
	trust := facts.JoinTrust(ctx.Watermark, facts.TrustExternalContent)
	inputs := facts.TrustInputs{SessionWatermark: ctx.Watermark, Content: facts.TrustExternalContent}
	deny := func(kinds []string) (facts.Facts, []string, bool, error) {
		f := buildDenyFacts(ctx, "tools/list", kinds, trust, inputs)
		return f, kinds, true, nil
	}
	if msg == nil {
		return deny([]string{"tool_list_invalid"})
	}
	pageTools, nextCursor, hasNext, ok := parseToolsListResult(msg.Result)
	if !ok {
		return deny([]string{"tool_list_invalid"})
	}
	hashes, err := lock.HashTools(pageTools)
	if err != nil {
		return deny([]string{"tool_list_invalid"})
	}

	// Validate this page's tools individually against the locked hashes. Start
	// from the locked snapshot so absent tools on a partial page are not
	// reported as removals here.
	pageLive := make(map[string]lock.ToolHashes, len(ctx.LockedSnapshot.Tools)+len(hashes))
	for name, tool := range ctx.LockedSnapshot.Tools {
		pageLive[name] = tool
	}
	for _, h := range hashes {
		pageLive[h.Name] = h
	}
	pageSnap := lock.Snapshot{Identity: ctx.LockedSnapshot.Identity, Tools: pageLive}
	if classified := lock.Classify(ctx.LockedSnapshot, pageSnap); len(classified) > 0 {
		return deny(classifiedKinds(classified))
	}

	tr := ctx.ToolsList
	if tr == nil {
		// Standalone/recompute mode: an intermediate valid page produces no
		// decision; a final page must contain every locked tool.
		if hasNext {
			return facts.Facts{}, nil, false, nil
		}
		finalSnap, serr := lock.NewSnapshot(ctx.LockedSnapshot.Identity, hashes)
		if serr != nil {
			return deny([]string{"tool_list_invalid"})
		}
		classified := lock.Classify(ctx.LockedSnapshot, finalSnap)
		if len(classified) == 0 {
			return facts.Facts{}, nil, false, nil
		}
		return deny(classifiedKinds(classified))
	}

	if !tr.Active {
		tr.reset()
		return deny([]string{"tool_list_invalid"})
	}
	if tr.Seen == nil {
		tr.Seen = map[string]lock.ToolHashes{}
	}
	for _, h := range hashes {
		tr.Seen[h.Name] = h
	}
	if hasNext {
		if _, dup := tr.Issued[nextCursor]; dup {
			tr.reset()
			return deny([]string{"tool_list_invalid"})
		}
		if _, dup := tr.Used[nextCursor]; dup {
			tr.reset()
			return deny([]string{"tool_list_invalid"})
		}
		if tr.Pages >= maxToolsListPages {
			tr.reset()
			return deny([]string{"tool_list_invalid"})
		}
		if tr.Issued == nil {
			tr.Issued = map[string]struct{}{}
		}
		tr.Issued[nextCursor] = struct{}{}
		tr.ExpectedCursor = nextCursor
		return facts.Facts{}, nil, false, nil
	}
	seenList := make([]lock.ToolHashes, 0, len(tr.Seen))
	for _, tool := range tr.Seen {
		seenList = append(seenList, tool)
	}
	seenSnap, serr := lock.NewSnapshot(ctx.LockedSnapshot.Identity, seenList)
	if serr != nil {
		tr.reset()
		return deny([]string{"tool_list_invalid"})
	}
	if classified := lock.Classify(ctx.LockedSnapshot, seenSnap); len(classified) > 0 {
		tr.reset()
		return deny(classifiedKinds(classified))
	}
	tr.reset()
	return facts.Facts{}, nil, false, nil
}

// BuildInitializeEvent builds the identity-drift deny facts for an initialize
// response. OK is false when serverInfo matches the lock (no receipt).
func BuildInitializeEvent(ctx ExtractContext, msg *wire.Message) (facts.Facts, []string, bool, error) {
	if ctx.Policy == nil {
		return facts.Facts{}, nil, false, errors.New("gate: extract context missing policy")
	}
	var result struct {
		ServerInfo struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"serverInfo"`
	}
	if err := json.Unmarshal(msg.Result, &result); err == nil &&
		result.ServerInfo.Name == ctx.Server.Identity.ServerName &&
		result.ServerInfo.Version == ctx.Server.Identity.ServerVersion {
		return facts.Facts{}, nil, false, nil
	}
	kinds := []string{"server_identity_changed"}
	f := buildDenyFacts(ctx, "initialize", kinds, ctx.Watermark, facts.TrustInputs{SessionWatermark: ctx.Watermark})
	return f, kinds, true, nil
}

// BuildDiscoverEvent builds the identity-drift deny facts for a
// server/discover response. OK is false when serverInfo matches the lock.
func BuildDiscoverEvent(ctx ExtractContext, msg *wire.Message) (facts.Facts, []string, bool, error) {
	if ctx.Policy == nil {
		return facts.Facts{}, nil, false, errors.New("gate: extract context missing policy")
	}
	var result struct {
		Meta struct {
			ServerInfo struct {
				Name    string `json:"name"`
				Version string `json:"version"`
			} `json:"io.modelcontextprotocol/serverInfo"`
		} `json:"_meta"`
	}
	if err := json.Unmarshal(msg.Result, &result); err == nil &&
		result.Meta.ServerInfo.Name == ctx.Server.Identity.ServerName &&
		result.Meta.ServerInfo.Version == ctx.Server.Identity.ServerVersion {
		return facts.Facts{}, nil, false, nil
	}
	kinds := []string{"server_identity_changed"}
	f := buildDenyFacts(ctx, "server/discover", kinds, ctx.Watermark, facts.TrustInputs{SessionWatermark: ctx.Watermark})
	return f, kinds, true, nil
}

// BuildDenyEvent rebuilds the facts for a server-response deny event from a
// raw frame.
func BuildDenyEvent(ctx ExtractContext, operation string, frame []byte) (facts.Facts, bool, error) {
	msg, err := wire.Parse(frame)
	if err != nil {
		return facts.Facts{}, false, err
	}
	if msg == nil || !msg.IsResponse() {
		return facts.Facts{}, false, errors.New("gate: deny event frame is not a response")
	}
	var f facts.Facts
	var ok bool
	switch operation {
	case "tools/list":
		f, _, ok, err = BuildToolsListEvent(ctx, msg)
	case "initialize":
		f, _, ok, err = BuildInitializeEvent(ctx, msg)
	case "server/discover":
		f, _, ok, err = BuildDiscoverEvent(ctx, msg)
	default:
		return facts.Facts{}, false, errors.New("gate: unknown deny operation")
	}
	return f, ok, err
}

func buildDenyFacts(ctx ExtractContext, operation string, kinds []string, trust facts.Trust, inputs facts.TrustInputs) facts.Facts {
	f := facts.Facts{
		Schema:             facts.SchemaV1,
		Mode:               ctx.Mode,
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
		ClockTS:            ctx.ClockTS,
		ApprovalState:      facts.ApprovalState{PriorApprovals: []facts.Approval{}},
		PolicyDigest:       ctx.PolicyDigest,
		RegistryDigest:     ctx.RegistryDigest,
		LockDigest:         ctx.LockDigest,
		ManifestDigest:     ctx.ManifestDigest,
	}
	return f
}
