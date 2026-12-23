package policy

import (
	"encoding/json"
	"fmt"

	"github.com/auditscan-sh/mcpproof/internal/facts"
	"github.com/google/cel-go/cel"
)

type compiledRule struct {
	id       string
	decision string
	reason   string
	prg      cel.Program
}

func compileRules(p *Policy) ([]compiledRule, error) {
	if p == nil || len(p.Rules) == 0 {
		return nil, nil
	}
	env, err := cel.NewEnv(cel.Variable("facts", cel.DynType))
	if err != nil {
		return nil, err
	}
	out := make([]compiledRule, 0, len(p.Rules))
	for _, r := range p.Rules {
		ast, iss := env.Compile(r.When)
		if iss.Err() != nil {
			return nil, fmt.Errorf("policy: rule %q: %w", r.ID, iss.Err())
		}
		prg, err := env.Program(ast)
		if err != nil {
			return nil, fmt.Errorf("policy: rule %q: %w", r.ID, err)
		}
		out = append(out, compiledRule{id: r.ID, decision: r.Decision, reason: r.Reason, prg: prg})
	}
	return out, nil
}

func ruleDecision(p *Policy, f facts.Facts) (Outcome, bool) {
	if p == nil || len(p.Rules) == 0 {
		return Outcome{}, false
	}
	if p.compiledRules == nil {
		compiled, err := compileRules(p)
		if err != nil {
			return Outcome{Decision: "deny", MatchedRules: []string{"policy.rule_error"}, Reason: err.Error()}, true
		}
		p.compiledRules = compiled
	}
	raw, err := json.Marshal(f)
	if err != nil {
		return Outcome{Decision: "deny", MatchedRules: []string{"policy.rule_error"}, Reason: err.Error()}, true
	}
	var factsMap any
	if err := json.Unmarshal(raw, &factsMap); err != nil {
		return Outcome{Decision: "deny", MatchedRules: []string{"policy.rule_error"}, Reason: err.Error()}, true
	}
	for _, r := range p.compiledRules {
		val, _, err := r.prg.Eval(map[string]any{"facts": factsMap})
		if err != nil {
			return Outcome{Decision: "deny", MatchedRules: []string{"policy.rule_error"}, Reason: fmt.Sprintf("rule %s: %v", r.id, err)}, true
		}
		matched, ok := val.Value().(bool)
		if !ok {
			return Outcome{Decision: "deny", MatchedRules: []string{"policy.rule_error"}, Reason: fmt.Sprintf("rule %s: expression did not return bool", r.id)}, true
		}
		if matched {
			return Outcome{Decision: r.decision, MatchedRules: []string{r.id}, Reason: r.reason}, true
		}
	}
	return Outcome{}, false
}
