# ADR 0013: Session-scoped cumulative policy limits

- Status: accepted
- Date: 2026-12-29

## Context

Per-call policies and approvals can be bypassed by splitting one risky action into several smaller calls below a per-call threshold (for example, five `$48` refunds when approval is required above `$50`). They also cannot cap runaway agents that repeatedly call the same tool. The runtime needs deterministic cumulative limits and circuit breakers that remain replayable from recorded facts.

## Decision

Add an optional additive `limits[]` array to `mcpproof/policy/v1` with entries:

- `id`: unique limit identifier (cannot collide with a CEL rule id)
- `tool`: exact tool name or `"*"` for all tools
- `metric`: `calls` count or `sum` of a dotted numeric `argument` path
- `argument`: required only for `sum`
- `group_by`: optional dotted argument paths forming a counter subject (for example `["order_id"]`)
- `max`: finite non-negative maximum (`calls` requires an integer)
- `decision`: `deny` or `require_approval`
- `reason`: required explanation

The gate projects cumulative usage including the current call before `ExtractToolCall` builds facts. The projected entries are stored as `limit_usage[]` in facts (`limit_id`, `subject`, `calls`, `total`); `evaluateLimits` runs before CEL rules and the tool table, so rule allow cannot bypass a limit and `deny` dominates `require_approval`. Projected usage is also stored in each encrypted transcript record for tools/call, so `replay --recompute-facts` re-extracts identical facts without access to live counters.

Live counters are per gate session (and per fork in the HTTP proxy). They update only when a call is forwarded/allowed (all forwarded calls in observe mode). Held or denied calls do not consume budget. Counters reset on restart and are not a durable/distributed budget.

## Consequences

- Split-refund style threshold bypasses are caught when calls share a `group_by` subject and the cumulative sum exceeds `max`; a human approval is still required for a legitimate exception.
- Calls limits double as a lightweight per-session circuit breaker.
- Facts grow only when limits apply (`omitempty`), keeping existing records and policy digests unchanged when no limits are configured.
- Enforcement assumes one gate process/session owns its counters; local operators who can restart or fork sessions can reset them. Multi-process or cross-session budgets would require a shared state store and are out of scope.
