package gate

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sort"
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
	ClockTS        string
	PolicyDigest   string
	RegistryDigest string
	LockDigest     string
	ManifestDigest string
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

// ExtractToolCall builds facts for a tools/call request. OK is false when the
// frame is not a well-formed call with a tool name and argument strings; such
// frames are forwarded unchanged by the gate and produce no receipt.
func ExtractToolCall(ctx ExtractContext, msg *wire.Message) (ToolCallPlan, error) {
	if ctx.Policy == nil || ctx.Registry == nil {
		return ToolCallPlan{}, errors.New("gate: extract context missing policy or registry")
	}
	var params map[string]json.RawMessage
	if msg == nil || len(msg.Params) == 0 || json.Unmarshal(msg.Params, &params) != nil {
		return ToolCallPlan{}, nil
	}
	var toolName string
	if rawName, ok := params["name"]; ok {
		_ = json.Unmarshal(rawName, &toolName)
	}
	if strings.TrimSpace(toolName) == "" {
		return ToolCallPlan{}, nil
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
		return ToolCallPlan{}, nil
	}
	stringsIn = append(stringsIn, argStrings...)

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

// BuildToolsListEvent builds the drift-deny facts for a tools/list response.
// OK is false when the response matches the locked manifest (no receipt).
func BuildToolsListEvent(ctx ExtractContext, msg *wire.Message) (facts.Facts, []string, bool, error) {
	if ctx.Policy == nil {
		return facts.Facts{}, nil, false, errors.New("gate: extract context missing policy")
	}
	trust := facts.JoinTrust(ctx.Watermark, facts.TrustExternalContent)
	inputs := facts.TrustInputs{SessionWatermark: ctx.Watermark, Content: facts.TrustExternalContent}
	kinds := []string{"tool_list_invalid"}
	var result struct {
		Tools []json.RawMessage `json:"tools"`
	}
	if err := json.Unmarshal(msg.Result, &result); err == nil && result.Tools != nil {
		if hashes, herr := lock.HashTools(result.Tools); herr == nil {
			if liveSnap, serr := lock.NewSnapshot(ctx.Server.Identity, hashes); serr == nil {
				classified := lock.Classify(ctx.LockedSnapshot, liveSnap)
				if len(classified) == 0 {
					return facts.Facts{}, nil, false, nil
				}
				kindsSet := map[string]struct{}{}
				for _, c := range classified {
					kindsSet[string(c.Kind)] = struct{}{}
				}
				kinds = sortedKeys(kindsSet)
			}
		}
	}
	f := buildDenyFacts(ctx, "tools/list", kinds, trust, inputs)
	return f, kinds, true, nil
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

func sortStrings(s []string) []string {
	out := append([]string(nil), s...)
	sort.Strings(out)
	return out
}
