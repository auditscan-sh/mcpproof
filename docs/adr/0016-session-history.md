# ADR 0016: Opt-in session history for sequence-aware policy

- Status: accepted
- Date: 2026-12-29

## Context

Per-call policy cannot express some cross-call risks ("require approval for an
external send after reading private data", "delete only after a backup call").
The trust watermark covers coarse untrusted-to-privileged escalation and limits
cover cumulative calls/sums, but there was no generic bounded session history
for CEL.

## Decision

Add an optional additive `session_history: {max_events: N}` policy block. When
present, the gate records a compact summary of each forwarded tools/call or
content operation in `facts.session_history` (oldest first, bounded by
`max_events`, default 20, max 1000) and exposes it to CEL rules:

```json
{"operation":"tools/call","tool_name":"read_private","effect_class":"read","decision":"allow","trust":"user","egress_hosts":["api.example.com"]}
```

No raw arguments or content are recorded. Entries are added only when an
operation is forwarded/allowed (all forwarded operations in observe mode);
denied or unapproved calls do not enter history. A policy that omits
`session_history` produces byte-identical facts to before (the field is absent).
When enabled, facts always carry `session_history` (including an empty array on
the first call) so CEL expressions can reference the array without null checks.

Prior history is stored in each encrypted transcript record so
`replay --recompute-facts` reproduces the same facts. History resets per gate
session/restart and per forked HTTP/stateless client gate.

## Consequences

- Users can express deterministic cross-call sequence rules and still replay
  decisions offline.
- History is a compact summary, not semantic dataflow: users must classify tools
  and choose tool/operation names carefully (the `argument_facts` and trust
  watermark features remain complementary).
- Bounded events keep facts and receipts small; very long sequence windows
  require a larger `max_events` up to 1000 or external analysis.
