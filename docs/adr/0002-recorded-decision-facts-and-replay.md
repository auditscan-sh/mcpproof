# ADR 0002: Recorded decision facts and replay

- Status: proposed
- Date: 2026-12-23

## Context

A receipt must be safe to keep and share: no raw secrets, no raw tool traffic, only labels, references, and digests. A receipt must also support replay: a later verifier must be able to recompute the decision. The two goals pull apart. The raw message is what the proxy saw; the receipt is a redacted summary. Replaying the decision from the summary requires the summary to contain every input policy used. Replaying from hashes alone proves integrity, not that the decision follows from its inputs.

Three options were considered. Store raw traffic in the ledger and redact nothing: replay is direct, but the ledger becomes a copy of every secret and payload. Store only receipts with hashes and decisions: integrity is provable, recomputation is not. Re-run the model: the decision path has no model, and model sampling cannot reproduce a past decision.

## Decision

Replay runs over recorded normalized decision facts, not over raw traffic. The facts are defined in `docs/FACTS.md` (`mcpproof/facts/v1`, proposed). Each decision produces one facts record in a local decision log, associated with the decision's receipt by `session_id`, `seq`, and `event_hash`.

A facts record holds only redacted, normalized inputs:

- mode, operation, tool name, and drift status and kinds;
- policy effect class and privilege flag;
- trust label and the labels joined into it;
- sensitivity references and class names, never raw values;
- egress extractions: kind, host, scheme, and source field;
- advisory annotation snapshot and annotation-flip flag;
- the clock fact `clock_ts`;
- prior approval facts available at decision time: identifier, scope, subject, method, timestamps, and declassified rule;
- `policy_digest`, `registry_digest`, `lock_digest`, and `manifest_digest`.

A receipt commits `event_hash`, the SHA-256 of the canonical redacted normal form of the event. Facts are referenced from the decision log, not embedded in the receipt. Receipt schema v1 has no facts digest field. Replay therefore cross-checks the facts against the signed receipt fields (`decision`, `matched_rules`, `policy_digest`, `registry_digest`, `lock_digest`, `manifest_digest`, `timestamp`, `labels_summary`, `value_refs`, `egress_extractions`, `approval_ref`, `mode`) and reports any disagreement as a mismatch. A facts digest in a later receipt schema would bind the two records directly.

Replay performs these steps:

1. Verify receipt signatures under the expected public key, the ledger hash chain, and the checkpoint. Checkpoint pinning is separate (ADR 0006).
2. Load the facts record for the receipt from the decision log.
3. Cross-check facts against the signed receipt fields.
4. Resolve the policy, registry, lock, and manifest content named by the digests, and verify that each content hashes to its recorded digest.
5. Re-evaluate the pure evaluator over the facts and pinned content (ADR 0005).
6. Compare the recomputed decision and matched rules with the receipt. Report `match`, `mismatch`, or `unverifiable` with the failing step.

An optional encrypted raw-transcript store can sit beside the decision path. It is opt-in, encrypted at rest under a local key, never part of receipts or the ledger, and off by default. When a transcript is available, `--recompute-facts` re-runs extraction over the transcript, produces new facts, and replays from those facts. Differences between recomputed and recorded facts are reported as mismatches. The same store supports incident review. Without the store, replay cannot check extraction.

## What replay proves and does not prove

Under the threat model assumptions, for the records supplied, replay proves:

- the decision and matched rules are the output of the pinned evaluator over the recorded facts under the pinned policy, registry, lock, and manifest digests;
- the receipt and ledger entries present are signed, unchanged, and ordered;
- rollback or truncation is detected relative to a pinned checkpoint, and only relative to it (ADR 0006);
- with a raw transcript and `--recompute-facts`, the recorded classification can be compared with a re-extraction of that transcript.

Replay does not prove:

- that the extractor classified the raw traffic correctly, unless the raw transcript is supplied and recomputed;
- that the facts are a complete record of what happened. Completeness and anti-truncation require a pinned checkpoint and hold only relative to it;
- that the policy is sound, the registry complete, or the permitted action safe;
- that the raw transcript, when supplied, is authentic beyond its recorded hashes;
- anything about model context, intent, or unmediated server activity.

## Failure semantics

Missing facts, missing or non-matching policy, registry, lock, or manifest content, a changed policy digest, malformed facts, facts that disagree with the receipt, or an evaluator error produce `mismatch` or `unverifiable` with a reason. Replay never reports success by default and never fills missing inputs from current local files. A record produced with `enforcing:false` or `degraded:true` replays as a record of an unenforced or degraded decision, not as evidence of enforcement.

## Consequences

- Evidence stays shareable: a receipt contains no raw secret and no raw traffic.
- Replay needs two stores, the ledger and the decision log. Losing the decision log makes affected decisions unverifiable while receipts remain integrity-checkable.
- Policy, registry, lock, and manifest content must be retained or obtainable by digest. A digest without matching content is unverifiable.
- Receipt and decision-log binding is by event hash and cross-check rather than by one signed digest. Fields outside the cross-check are bound only through recomputation.
- Extractor changes require `--recompute-facts` with a raw transcript. They do not change replay of recorded facts.

## Alternatives rejected

- Raw traffic in the ledger or receipts: exposes secrets and payloads; conflicts with redaction.
- Hash-only receipts: integrity without recomputation.
- Re-running the model or an analyzer at replay: non-deterministic, not the decision path, and outside the replay claim.
- Storing the full policy in each receipt: duplicates content that is pinned by digest.
