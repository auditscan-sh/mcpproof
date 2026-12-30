# ADR 0005: Policy purity and injected facts

- Status: accepted
- Date: 2026-12-23

## Context

Replay is only meaningful if evaluation is deterministic. A decision that varies with wall clock, network state, randomness, environment variables, files or map iteration order cannot be re-derived from recorded facts. A model or classifier in the decision path adds sampling and cannot be replayed.

## Decision

The evaluator is a pure function of the policy and the recorded facts:

`Evaluate(policy, facts) -> (decision, matched_rules)`

- No wall clock, network, random values, environment variables, filesystem reads, host identity or proxy state inside evaluation. Time enters only as `facts.clock_ts` and approval timestamps, parsed as RFC 3339 and compared in UTC.
- Prior approvals are supplied in `facts.approval_state`; the evaluator never reads the approval store.
- Set-valued inputs (sensitivity refs, drift kinds, egress extractions) are sorted and de-duplicated. Rule order is policy order.
- No model and no analyzer in the decision path. Analyzer output is advisory and separate.
- Digests are pinned: `policy_digest`, `registry_digest` and `lock_digest` in decisions, plus `manifest_digest` in receipts.
- Missing or unknown labels use conservative defaults: unknown trust is `external_content`, an unclassified tool is privileged, an empty allowlist allows no host.

Records in `facts` include mode, clock, prior approvals, digests, drift, annotations, trust labels, sensitivity refs, egress extractions, call digest and session id.

Policy `rules[].when` may use CEL over the decoded `facts` map (ADR 0009). The CEL environment declares no clock, network, random, environment or host functions. Compile errors reject the policy; runtime errors and non-bool results fail closed as `policy.rule_error`.

## Failure behavior

Any evaluation error, malformed or missing fact, digest mismatch or invalid policy fails closed as `deny` for protected actions. A policy `on_error: allow_degraded` setting is not used to permit protected actions. Evaluation errors are recorded with the error as reason when the ledger is available.

## Verification

Golden cases cover each invariant and decision output; determinism tests reload facts and permute set inputs; replay tests verify matched facts and changed inputs; fuzz tests check malformed facts and policies; the evaluator package is kept free of OS, network and random imports. These are tests and review rules, not a mechanized proof.
