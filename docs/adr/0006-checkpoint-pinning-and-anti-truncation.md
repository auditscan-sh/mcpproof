# ADR 0006: Checkpoint pinning and anti-truncation limits

- Status: proposed
- Date: 2026-12-23

## Context

Receipts are chained by `seq` and `prev_hash`, and the ledger produces Merkle checkpoints in RFC 9162 shape signed with Ed25519. Together these prove that the entries present are signed, unchanged, and in order. They do not prove that all entries are present. An actor with write access to the ledger can delete a suffix, restore an older copy, or, with the signing key, replace the ledger with a shorter validly signed history. A verifier given only the ledger and the key cannot distinguish a truncated history from an originally shorter one. A checkpoint signed by the ledger's own key attests to the tree the writer chose to sign; freshness is a separate question from consistency. The receipt and ledger schemas therefore carry `no_anti_truncation_without_pinned_checkpoint` for the case where no external reference exists. This ADR defines the one external reference v1.0 supports and the limit that remains.

## Decision

MCPProof supports optional client-side checkpoint pinning. A pin is a signed checkpoint accepted earlier by a verifier and stored outside the ledger's write scope: client configuration, CI state, or another account or host the ledger writer cannot modify. A pin file stored beside the ledger is not a pin, because it can be rolled back or deleted with the ledger.

A checkpoint carries `ledger_id`, tree size, Merkle root hash, timestamp, signing key id, and an Ed25519 signature. Pinning proceeds as follows:

- A client or CI obtains a ledger segment and its checkpoint, verifies entries against the checkpoint, verifies the checkpoint signature under the expected key, and stores `{ledger_id, size, root_hash, timestamp, keyid, signature}` in its own storage.
- A later pin replaces the stored pin only if the ledger verifies and the new checkpoint extends the old one: its size is at least the old size, and a consistency proof shows the old checkpoint is a prefix of the new tree. A size regression, or equal size with a different root, is rejected and reported.
- Pins are bound to `ledger_id`. A pin for one ledger is never compared against another ledger.

Verification with a pin. Ledger verification accepts `--pinned-checkpoint <file>` carrying a previously pinned checkpoint. The verifier checks that the pin names the same ledger and a trusted key, that the supplied ledger checkpoint is consistent with the pin (size at least the pinned size, and the pinned root equals the root of the ledger prefix at the pinned size or a valid consistency proof), and that the entries hash to the supplied checkpoint. If the pin is malformed, names another ledger, fails signature checks, or is inconsistent with the supplied ledger, verification fails with that finding; it does not fall back to the no-pin case. Outcomes:

- Detected: the supplied ledger is shorter than the pin (truncation), has a different root at or below the pinned size (rollback or rewritten history), or cannot produce a consistent prefix.
- Not detected: entries added after the pinned size. They are outside the pin and need a new pin to be bound.

Without a pin, verification reports `no_anti_truncation_without_pinned_checkpoint` in its output, and the ledger and receipt carry the same entry. The verifier confirms consistency of the supplied entries with the supplied checkpoint only. It does not report the ledger as complete. A receipt is produced at decision time and cannot know later pins, so the limitation stays in the receipt even if a verifier pins afterwards; the verifier output states the bound it actually applied.

External anchoring, such as a transparency log or independent witness, is out of scope for v1.0. A pin held on a machine that an attacker fully controls is not an external reference. Pinning changes only what a verifier can claim. The proxy's enforcement path never reads pins, and an unpinned ledger remains usable evidence with the stated limitation.

## Threat model

- Ledger writer without the signing key: edits and reordering are detected by signatures and the hash chain. Truncation is detected only when the verifier holds a pin. Without a pin, truncation is undetected.
- Signing key compromise, pin intact: the attacker can re-sign a rewritten or truncated ledger. Pin comparison detects any change at or below the pinned size. Entries after the pinned size can be rewritten freely, but the attacker cannot make a verifier replace its pin with a divergent checkpoint, because a pin is updated only after consistency with the previous pin is shown.
- Signing key and pin storage both under attacker control, or deletion of the pin: no detection against that attacker. The protection holds only while the pin stays outside the write scope. When the pin is absent, the verifier reports the limitation rather than passing as pinned. Deleting the ledger fails against the pin rather than passing.
- Entries after the most recent pin are bound only by the ledger's own signatures. An attacker with the signing key can replace them without contradicting the pin; they become pinned only when a client or CI stores a newer checkpoint.
- Key rotation: the checkpoint records `keyid`. A verifier must trust the key that signed the pinned checkpoint and the key that signs the supplied checkpoint. Rotation does not by itself invalidate the pinned prefix.

## Consequences

- A pinned checkpoint gives the only anti-truncation claim in v1.0, and that claim is relative to the pinned size and root. It is not a claim of completeness.
- Pinning adds an operational step outside the proxy. A client or CI must fetch, verify, and store checkpoints.
- A ledger that rolls back after a pin fails verification until repaired. Availability loss is accepted in exchange for detecting rollback.
- No network dependency is added to the proxy. Pin transfer belongs to verification, not enforcement.
- A pin covers entries up to its size. Later entries are detected as altered only by their own signatures until a newer pin is stored.
- Pin storage is outside the proxy's control. Its access control, backup, and integrity belong to the client or CI that holds it. A pin that can be edited by the ledger writer provides no anti-truncation claim.

## Alternatives rejected

- Claiming a signed local ledger is complete: a writer can truncate it.
- Storing the pin beside the ledger: the same write access removes both.
- Embedding the pin in the receipt: the receipt predates later pins and shares the ledger's write scope.
- Relying on checkpoint timestamps for freshness: a rewritten ledger can carry newer timestamps.
- External anchoring in v1.0: adds a network dependency and an external trust root; deferred.

## Future work

External anchoring of checkpoints, witness cosigning, and automated pin distribution can extend anti-truncation beyond locally held pins. They are outside v1.0 and are not claimed.
