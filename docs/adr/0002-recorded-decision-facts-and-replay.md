# ADR 0002: Recorded decision facts and replay

- Status: accepted
- Date: 2026-12-23

## Context

Receipts must be safe to share and still let a later verifier recompute the decision. Storing raw tool traffic in the ledger would leak secrets and payloads. Storing only hashes and decisions would prove integrity but not recomputation. Re-running a model is not an option because no model is in the decision path.

## Decision

Replay runs over recorded normalized decision facts. Each decision writes one facts document beside its receipt in `decisions.jsonl`; the receipt's `event_hash` is the SHA-256 of the RFC 8785 canonical facts JSON (ADR 0008). The receipt also pins the policy, registry and lock digests, and carries the manifest digest.

A facts document contains only redacted, protocol-visible inputs: mode, operation, tool name, drift, policy effect class and privilege, trust labels, sensitivity references and classes, egress extractions, pinned annotations, clock fact, prior approvals, call digest and session id. Raw registered values never appear in it.

`replay` performs these steps:

1. Verify receipt signatures, contiguous sequence and the `prev_hash` chain; optionally verify a pinned checkpoint.
2. Load the policy and registry, bind the registry digest, and compute the policy digest.
3. For each entry, check receipt and facts digests against the loaded inputs, check `event_hash` against the canonical facts digest, and re-evaluate the facts with the deterministic evaluator (ADR 0005).
4. Compare the recomputed decision and matched rules with the receipt. Approval-backed allows must match an earlier `approve` or `declassify` event in the verified ledger with compatible scope, subject, method and clock window.
5. Report `match`, `event`, `mismatch`, or `unverifiable` per entry. Exit `0` only when every entry matches or is a valid approval event.

An optional encrypted raw-transcript store sits beside the decision path (ADR 0010). It is opt-in and separate from receipts and the ledger. `replay --recompute-facts` decrypts it, re-extracts facts from raw frames using the gate's extraction code, compares the recomputed digest with recorded facts, and replays the result.

## Limits

Replay proves that the recorded decision follows from the recorded facts under the pinned policy, registry, lock and manifest digests, and that present ledger entries are signed and ordered. It does not prove extraction from raw traffic was correct unless `--recompute-facts` is used, and then only from the stored frames and context. It does not prove completeness, policy soundness, safe action, or anything about unmediated host activity.

## Consequences

- Receipts stay shareable; facts need no rotation and contain no raw values.
- Losing the decision log makes affected decisions unverifiable although receipt signatures still check out.
- Policy, registry, lock and manifest content must be retained or obtainable by digest.
- Extractor changes are checked with `--recompute-facts`; ordinary replay remains a check of the decision step.
