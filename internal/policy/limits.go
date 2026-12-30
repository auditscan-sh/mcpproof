package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"math/big"
	"strconv"
	"strings"

	"github.com/auditscan-sh/mcpproof/internal/facts"
)

// LimitCounter is the session-scoped cumulative usage tracked for one limit
// subject (a group of argument values, or "*" when GroupBy is empty).
type LimitCounter struct {
	Calls int64   `json:"calls"`
	Total float64 `json:"total,omitempty"`
}

// ApplicableLimits returns the limits that govern a tools/call for toolName.
func (p *Policy) ApplicableLimits(toolName string) []Limit {
	if p == nil {
		return nil
	}
	var out []Limit
	for _, l := range p.Limits {
		if l.Tool == "*" || l.Tool == toolName {
			out = append(out, l)
		}
	}
	return out
}

// ProjectLimitUsage computes the projected cumulative usage for each
// applicable limit including the current call. The returned slice is stored in
// facts (and encrypted transcript records) so policy evaluation and replay are
// deterministic and independent of live gate state.
func ProjectLimitUsage(p *Policy, toolName string, args map[string]any, state map[string]map[string]LimitCounter) []facts.LimitUsage {
	limits := p.ApplicableLimits(toolName)
	if len(limits) == 0 {
		return nil
	}
	out := make([]facts.LimitUsage, 0, len(limits))
	for _, l := range limits {
		subject := limitSubject(l, args)
		previous := LimitCounter{}
		if bySubject, ok := state[l.ID]; ok {
			previous = bySubject[subject]
		}
		projected := LimitCounter{Calls: previous.Calls + 1, Total: previous.Total}
		if l.Metric == "sum" {
			projected.Total += limitAmount(l.Argument, args)
		}
		out = append(out, facts.LimitUsage{
			LimitID: l.ID, Subject: subject, Calls: projected.Calls, Total: projected.Total,
		})
	}
	return out
}

func limitSubject(l Limit, args map[string]any) string {
	if len(l.GroupBy) == 0 {
		return "*"
	}
	values := make([]any, len(l.GroupBy))
	for i, key := range l.GroupBy {
		v, ok := lookupArgument(args, key)
		if !ok {
			values[i] = []any{"m", key}
		} else {
			values[i] = []any{"v", canonicalLimitValue(v)}
		}
	}
	encoded, err := json.Marshal(values)
	if err != nil {
		return "unencodable"
	}
	subject := string(encoded)
	const maxLimitSubjectBytes = 256
	if len(subject) > maxLimitSubjectBytes {
		sum := sha256.Sum256([]byte(subject))
		return "sha256:" + hex.EncodeToString(sum[:])
	}
	return subject
}

// canonicalLimitValue makes numeric spellings (1, 1.0, 1e0) one subject so a
// model cannot reset a per-group budget by re-encoding the same number.
func canonicalLimitValue(v any) any {
	switch n := v.(type) {
	case json.Number:
		if r, ok := new(big.Rat).SetString(n.String()); ok {
			return r.RatString()
		}
		return strings.ToLower(strings.TrimSpace(n.String()))
	case float64:
		if math.IsNaN(n) || math.IsInf(n, 0) {
			return fmt.Sprintf("%v", n)
		}
		r := new(big.Rat).SetFloat64(n)
		if r == nil {
			return fmt.Sprintf("%v", n)
		}
		return r.RatString()
	default:
		return v
	}
}

// LookupArgument resolves a dotted (and numeric-indexed) argument path against
// a decoded tools/call arguments object. It is shared by cumulative limits and
// argument_facts projection so both use identical path semantics.
func LookupArgument(args map[string]any, path string) (any, bool) {
	return lookupArgument(args, path)
}

func lookupArgument(args map[string]any, path string) (any, bool) {
	if args == nil || path == "" {
		return nil, false
	}
	var current any = args
	for _, part := range strings.Split(path, ".") {
		switch node := current.(type) {
		case map[string]any:
			next, ok := node[part]
			if !ok {
				return nil, false
			}
			current = next
		case []any:
			idx, err := strconv.Atoi(part)
			if err != nil || idx < 0 || idx >= len(node) {
				return nil, false
			}
			current = node[idx]
		default:
			return nil, false
		}
	}
	return current, true
}

func limitAmount(path string, args map[string]any) float64 {
	v, ok := lookupArgument(args, path)
	if !ok {
		return 0
	}
	switch n := v.(type) {
	case json.Number:
		f, err := n.Float64()
		if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
			return 0
		}
		return f
	case float64:
		if math.IsNaN(n) || math.IsInf(n, 0) {
			return 0
		}
		return n
	case float32:
		f := float64(n)
		if math.IsNaN(f) || math.IsInf(f, 0) {
			return 0
		}
		return f
	case int:
		return float64(n)
	case int64:
		return float64(n)
	case int32:
		return float64(n)
	case uint:
		return float64(n)
	case uint64:
		return float64(n)
	default:
		return 0
	}
}

func evaluateLimits(p *Policy, f facts.Facts) (Outcome, bool) {
	if p == nil || len(p.Limits) == 0 || len(f.LimitUsage) == 0 || f.Operation != "tools/call" {
		return Outcome{}, false
	}
	usageByID := make(map[string]facts.LimitUsage, len(f.LimitUsage))
	for _, u := range f.LimitUsage {
		usageByID[u.LimitID] = u
	}
	var requireOut *Outcome
	for _, l := range p.Limits {
		if l.Tool != "*" && (f.ToolName == nil || l.Tool != *f.ToolName) {
			continue
		}
		u, ok := usageByID[l.ID]
		if !ok {
			continue
		}
		exceeded := false
		switch l.Metric {
		case "calls":
			exceeded = u.Calls > int64(l.Max)
		case "sum":
			exceeded = u.Total > l.Max
		}
		if !exceeded {
			continue
		}
		out := Outcome{Decision: l.Decision, MatchedRules: []string{l.ID}, Reason: l.Reason}
		if l.Decision == "deny" {
			return out, true
		}
		if requireOut == nil {
			copyOut := out
			requireOut = &copyOut
		}
	}
	if requireOut != nil {
		return *requireOut, true
	}
	return Outcome{}, false
}
