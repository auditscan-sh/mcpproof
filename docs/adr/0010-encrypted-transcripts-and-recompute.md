# ADR 0010: Encrypted raw-transcript store and recompute replay

- Status: accepted
- Date: 2026-12-23

## Context

`replay` verifies decisions from recorded normalized facts bound to receipts by `event_hash`. That proves the decision step, not that the extractor produced those facts from raw wire traffic. Raw frames may contain registered values, so storing them must be opt-in, encrypted at rest, and kept separate from receipts, facts, and the decision log.

## Decision

- Add an opt-in transcript store (`wrap --transcript-store PATH`, key from `--transcript-key PATH` or default `<state-dir>/transcript.key`, generated `0600`). Each record is encrypted independently with AES-256-GCM using a random 12-byte nonce and stored as a JSONL envelope `{v, alg:"AES-256-GCM", nonce, ciphertext}` with fsync. The store is separate from the ledger and never part of receipts.
- Each plaintext record (`mcpproof/transcript/v1`) binds `receipt_id`, `seq`, `session_id`, direction (`client`/`server`), operation, raw frame, `clock_ts`, mode, watermark before the frame, pending method for server responses, and the prior approvals array visible at decision time. A record is written for every receipt before its ledger append; records are ignored if no matching ledger entry exists.
- `replay --recompute-facts` loads and must integrity-check the lock, decrypts the whole store (wrong key, tampered ciphertext, malformed envelope/record, or duplicate seq fails the command), indexes records by receipt sequence, and for each ledger entry checks binding (`receipt_id`, `session_id`, `clock_ts` equal the receipt) before calling the same extraction code as the gate (`internal/gate` `ExtractToolCall` for `tools/call` client frames and `BuildDenyEvent` for `initialize`/`tools/list` server frames) with the record's stored context and loaded policy/registry/lock digests.
- The recomputed facts document is hashed with `FactsEventHash` and compared with the recorded facts digest. Results are `match`, `mismatch`, `missing`, or `error`; `replay` then runs over the recomputed facts (when extraction succeeded). Exit succeeds only when recompute and replay both succeed.

## Consequences

- Operators who need extraction-level replay must enable an encrypted store and protect `transcript.key`; losing/rotating the key makes old records unreadable.
- The store intentionally contains raw frames (including registered values), encrypted at rest; it must not be committed or included in evidence bundles unless protected appropriately.
- Recomputation uses non-frame context stored in the encrypted record (clock, watermark, prior approvals, digests). It re-extracts from the recorded frame but does not reconstruct omitted frames or prove non-decision frames were irrelevant.
- Normal `replay` remains fully offline and does not require transcripts.
