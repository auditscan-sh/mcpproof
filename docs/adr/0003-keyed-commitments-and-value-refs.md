# ADR 0003: Keyed commitments and value references

- Status: accepted
- Date: 2026-12-23

## Context

Facts and receipts must show that a registered value appeared in a mediated field without recording the value. Plain or salted hashes fail for low-entropy values because anyone holding the evidence can guess candidate values offline. Evidence also needs a stable way to refer to the same registered value across records.

## Decision

Registered values are referenced in one of two forms, selected by policy `secrets.value_ref_mode`:

- `opaque_id`: `vref_<random-id>` (lowercase hex, 12–64 characters), generated from a secure random source and stored in the registry. This is the default.
- `hmac_sha256`: `HMAC-SHA-256(K_commit, value)` over the exact UTF-8 bytes of the value. The per-install commitment key is stored in `<state-dir>/commit.key` (0600), is used for no other purpose, and its derived id (`ck_<16 hex>`) is recorded in facts when commitments are used.

Raw values live only in the local registry. They never appear in facts, receipts, logs, policy or `mcp.lock`. Salted and unsalted hashes are rejected, and values are not encrypted inside evidence.

The commitment key is separate from the Ed25519 receipt/checkpoint signing key. Offline receipt and ledger verification needs only the public key. Replay over recorded facts needs no commitment key; matching raw values and recomputing facts from a registry with HMAC commitments does.

## Limits

- Equality leaks: the same value yields the same reference under a key, so recurring values and their destinations are visible.
- Key compromise removes the protection; `K_commit` must stay secret and random.
- The registry is sensitive: it maps references to values.
- Unregistered values, encoded forms and paraphrases are not covered. A reference proves a match, not that the value is truly sensitive.
- Deleting the key or registry entry does not change receipts already written, but makes matching or resolving references impossible.

## Consequences

- Evidence can be shared without enabling offline recovery of low-entropy values while the registry and key stay private.
- Operators choose between simpler opaque ids and keyed commitments.
- Registry and key backup/recovery become part of operating the proxy; there is no automated rotation.
