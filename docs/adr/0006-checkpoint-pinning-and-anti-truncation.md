# ADR 0006: Checkpoint pinning and anti-truncation limits

- Status: accepted
- Date: 2026-12-23

## Context

Receipts chain by `seq` and `prev_hash`, and the ledger can produce signed Merkle checkpoints in RFC 9162 shape. Together they prove that present entries are signed, ordered and consistent with a given root. They do not prove that the ledger is complete. Someone with write access can delete a suffix or restore an older copy; with the signing key they can replace the ledger with a shorter signed history. A verifier holding only the ledger and key cannot distinguish a truncated history from a shorter original one.

## Decision

`mcpproof checkpoint pin --state-dir DIR --out FILE` signs a `mcpproof/checkpoint/v1` head over the current receipt hashes. The checkpoint carries `schema`, `size`, `root_hash`, `timestamp`, `keyid` and an Ed25519 signature over DSSE PAE (`application/vnd.mcpproof.checkpoint.v1+json`) of the canonical payload. Store the pin outside the ledger's write scope; a pin kept beside the ledger can be removed or rolled back with it.

`verify-ledger --pinned-checkpoint FILE` verifies the checkpoint signature and compares the Merkle root of the first `pinned.size` entries with `pinned.root_hash`:

- A ledger shorter than the pin fails as truncated.
- A prefix root that differs fails as rollback or rewritten history.
- Entries appended after the pinned size are allowed, but are bound only by their own signatures until a newer pin is stored.

Without a pin, `verify-ledger` reports `limitations: ["no_anti_truncation_without_pinned_checkpoint"]`. Receipts always carry the same limitation because a receipt predates any later pin.

External anchoring (transparency logs, witness cosigning, automatic pin distribution) is out of scope.

## Limits

- A pin detects change only at or below its size and root. Later entries still need a newer pin.
- The protection holds only while the pin stays outside the ledger writer's control. Deleting the pin removes the guarantee.
- A compromised signing key plus control of the pin storage defeats detection.
- Pinning changes what a verifier can claim; it does not add a network dependency or change proxy enforcement.

## Consequences

- Pinned checkpoints provide the only anti-truncation claim, and it is relative to the pin.
- Verification fails on rollback or truncation until repaired; availability loss is accepted in exchange for detection.
- Pin storage and backup belong to the client or CI holding the pin.
