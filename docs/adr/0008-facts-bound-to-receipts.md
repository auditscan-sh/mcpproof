# ADR 0008: Bind recorded decision facts to receipts via event_hash

- Status: accepted
- Date: 2026-12-23

## Context

Replay reads the normalized decision facts stored next to each receipt in `decisions.jsonl`. If facts were not bound to the signed receipt, an attacker could rewrite the facts while leaving the signature valid, and a replay could reproduce a signed decision from forged inputs. Receipts also must not contain raw registered values.

## Decision

- `receipt.event_hash` is the 64-character lowercase hex SHA-256 digest of the RFC 8785 canonical JSON of the normalized facts document recorded for that decision.
- Facts contain only protocol-visible labels, registered value references (`vref_` or keyed commitments), extracted destinations, digests, injected clock/approval facts, and rule metadata. Raw registered values never appear in facts.
- `replay` and `verify-receipt` consumers check that `event_hash` equals the digest of the facts entry before evaluating policy. A mismatch is `unverifiable`, never a match.
- Approval events (`approve`, `declassify`) and approval-backed `allow` receipts carry `approval_ref`; replay accepts an approval-backed allow only when an earlier event in the same verified ledger has the same approval id and matches the policy's local approval method and clock window.

## Consequences

- Facts and receipts are tamper-evident together: editing facts breaks the hash binding, editing receipt fields breaks the signature or hash, and reordering or dropping entries breaks the `prev_hash` chain and Merkle root.
- The original wire bytes are not signed; replay proves decision recomputation from the recorded normalized facts (ADR 0002), not that extraction from raw traffic was correct unless the optional raw transcript is supplied in a later milestone.
- Receipt schema fields do not change; only the documented derivation of `event_hash` is narrowed to the canonical facts document.
