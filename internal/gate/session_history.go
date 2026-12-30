package gate

import (
	"sort"
	"strings"

	"github.com/auditscan-sh/mcpproof/internal/facts"
)

const defaultSessionHistoryEvents = 20

func (g *Gate) sessionHistoryLimit() int {
	if g.policy == nil || g.policy.SessionHistory == nil {
		return 0
	}
	n := g.policy.SessionHistory.MaxEvents
	if n <= 0 {
		n = defaultSessionHistoryEvents
	}
	if n > 1000 {
		n = 1000
	}
	return n
}

func (g *Gate) recordSessionEvent(ev facts.SessionEvent) {
	limit := g.sessionHistoryLimit()
	if limit == 0 {
		return
	}
	g.history = append(g.history, ev)
	if len(g.history) > limit {
		g.history = append([]facts.SessionEvent(nil), g.history[len(g.history)-limit:]...)
	}
}

func sessionEventTool(toolName, effectClass string, f facts.Facts, decision string) facts.SessionEvent {
	return facts.SessionEvent{
		Operation: "tools/call", ToolName: toolName, EffectClass: effectClass,
		Privileged: f.Privileged, Decision: decision, Trust: f.Trust,
		EgressHosts: sessionEventHosts(f.EgressExtractions),
	}
}

func sessionEventHosts(egress []facts.EgressExtraction) []string {
	if len(egress) == 0 {
		return nil
	}
	set := map[string]struct{}{}
	for _, ex := range egress {
		if h := strings.ToLower(strings.TrimSpace(ex.Host)); h != "" {
			set[h] = struct{}{}
		}
	}
	if len(set) == 0 {
		return nil
	}
	out := make([]string, 0, len(set))
	for h := range set {
		out = append(out, h)
	}
	sort.Strings(out)
	return out
}
