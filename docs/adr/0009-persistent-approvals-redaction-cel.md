# ADR 0009: Persistent approvals, redaction, and CEL rules

- Status: accepted
- Date: 2026-12-23

## Context

Approvals granted interactively were recorded in the ledger but not reusable across calls. The policy schema already allowed `rules[].when` and `redact`, but the built-in evaluator refused rules and denied all I2 matches, so operators could not express allow-with-redaction or custom rule decisions.

## Decision

- **Approvals** are persisted append-only to `<state-dir>/approvals.jsonl` with fsync before the protected action is forwarded or refused. Records carry `approval_id`, decision (`approve`/`declassify`), rule, scope, subject, local method, timestamps, optional declassified rule, and receipt id. `Store.Facts` exposes them as `facts.approval_state.prior_approvals` (only `declassify` records carry `declassified_rule`). `Store.Find` matches policy method, rule, scope (`call` subject = canonical `params` digest `facts.call_digest`; `session` subject = `facts.session_id`; `value` subject = sensitivity ref or tool fallback), and `approved_at <= clock_ts < expires_at`.
- A reused approval appends an `allow` receipt with the same `approval_ref`; replay accepts it only if an earlier `approve`/`declassify` event exists in the verified ledger with the same ref and valid method and clock window. TTL 0 approvals are zero-lifetime: valid for the same decision at the approval instant and never persisted.
- **Redaction** is opt-in via `redaction: {enabled: true}`. It changes an I2 secret-egress denial to `redact` only when the rest of the policy would otherwise allow the call. I1, I4, rule/default `deny`, and an I3 approval requirement still take precedence; a combination of I3 and secret egress fails closed as `deny I2` because approving I3 would forward the raw value. On `redact`, the gate recursively replaces literal registered values in the outbound tool name and arguments with `<vref_...>` placeholders, appends a `redact` receipt, and forwards the rewritten frame in enforce mode. Observe mode records `redact` and forwards the original frame. Raw values never enter facts, receipts, or the log.
- **CEL rules** compile `rules[].when` with `github.com/google/cel-go` against one dynamic variable `facts` (decoded facts JSON). Hard I1, I2 (when it remains a denial), and I4 checks run before rules; rules run in declaration order before the tool table/I3/default path. A rule must return bool. Compile errors refuse policy loading. Runtime errors and non-bool results fail closed as `deny` with `policy.rule_error`. A rule `allow` cannot bypass an active redaction (the result becomes `redact`); `deny`, `redact`, and `require_approval` are returned as written.

## Consequences

- Cross-call approvals are auditable and reproducible through facts and replay, not just in-memory state.
- Redaction is a bounded mitigation: only literal registered values in outbound `tools/call` name/arguments on otherwise-allowed calls. Server responses, non-`tools/call` payloads, and encoded/transformed/unregistered values are not redacted.
- `cel-go` and its transitive protobuf/ANTLR dependencies become part of the module graph. The CEL environment declares no clock, network, randomness, or environment functions.
- Policy digest includes the optional `redaction` field; schema gains an optional `redaction` object.
