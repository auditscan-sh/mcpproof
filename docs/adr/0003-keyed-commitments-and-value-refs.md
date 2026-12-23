# ADR 0003: Keyed commitments and value references

- Status: proposed
- Date: 2026-12-23

## Context

Receipts and decision facts must show that a registered value appeared in a mediated field without recording the value. A hash is the obvious tool and the wrong one here. Registered values include secrets, canaries, and PII that may be short or guessable. Anyone holding a receipt can guess candidate values offline against an unsalted or salted hash; a salt stored beside the hash does not change that. For low-entropy values, a salted hash is a cost per guess, not a protection. Evidence must also let replay and a verifier identify the same registered value across records without the raw value. The adversary for this decision is anyone who obtains receipts or the ledger without holding the registry or the commitment key.

## Decision

Registered values are referenced in two allowed forms. Policy `secrets.value_ref_mode` selects the form used in receipts (`opaque_id` or `hmac_sha256`).

- **Opaque identifier.** `vref_<random-id>`, lowercase hex, 12 to 64 characters, generated from a cryptographically secure random source at registration and stored in the local registry with the raw value. It is the default form. It reveals nothing about the value and is stable across facts, receipts, and replay.
- **Keyed HMAC-SHA-256 commitment.** `HMAC-SHA-256(K_commit, value)` over the exact UTF-8 bytes of the registered value, recorded as `hmac-sha256:<64 hex>` or bare 64 lowercase hex, as allowed by `value_refs` in `mcpproof/receipt/v1`. `K_commit` is a per-install commitment key used for no other purpose. Its key id is recorded with the commitment in the registry and in decision facts (`commitment_keyid`), so facts can be re-checked and rotated keys distinguished.

Both forms may appear in facts as `sensitivity_refs`. Raw registered values remain only in the local registry. They MUST NOT appear in facts, logs, receipts, the ledger, policy, or `mcp.lock`.

Salted and unsalted hashes are rejected. Offline guessing against a receipt succeeds for low-entropy values regardless of salt. Encryption of values inside evidence is also rejected: it keeps a recoverable copy of the secret beside the evidence and adds key management risk without improving accountability.

Key handling:

- The commitment key is separate from the Ed25519 receipt signing key and the checkpoint signing key. It is stored in a local file with mode 0600 or in the OS keyring. It is never written to receipts, the ledger, or the decision log, and never sent over a network.
- Generation: created at install or first registration. Keys carry identifiers (`ck_01`, `ck_02`, ...) recorded in the registry and in facts that use HMAC commitments.
- Rotation: a new key gets a new id. Registry entries may carry commitments under more than one key id, so old and new records both match during a transition. Facts and receipts produced under the old key remain valid and keep the old key id. The old key is retained while any record needs matching under it.
- Deletion: deleting the commitment key makes existing HMAC references unusable, because no one can test candidate values against them. Deleting a registry entry removes the identifier-to-value mapping. Neither action alters receipts already written.
- Offline verification: receipt and ledger verification needs only the Ed25519 public key. Replay over recorded facts needs no commitment key. The key is needed only to compute commitments at registration, to match raw values against HMAC references, and for `--recompute-facts` when the registry holds HMAC commitments.
- Compromise: an attacker who can read the registry or `K_commit` can resolve or guess registered values. That is a registry compromise under `docs/THREAT_MODEL.md` and outside the claim.

## Limits

- Equality leaks. The same registered value yields the same `vref` or HMAC under the same key in every record. An observer learns that a value recurred, how often, and with which destinations and sessions, even without knowing the value.
- Key compromise removes the protection. HMAC-SHA-256 over low-entropy values is brute-forceable by anyone holding `K_commit`. The key must be random and kept secret. The threat model treats its compromise as a registry compromise.
- The registry remains sensitive. An opaque identifier is only as protective as the local registry that maps it to a value. Facts and receipts never carry the value; the registry does.
- Unregistered values are not covered. A commitment says nothing about values absent from the registry, and no commitment is computed for them.
- No proof of registration. A commitment shows knowledge of a value and the key, not that the value was registered or is sensitive.
- Metadata remains visible. A reference and its class name show that a registered value of that class was present, even when the value stays hidden.
- Rotation does not re-key old records. Old HMAC references remain tied to the old key id.

## Consequences

- Receipts can be shared without enabling offline recovery of low-entropy registered values, as long as `K_commit` and the registry stay secret.
- Operators choose between opaque identifiers, which are simpler and reveal least, and HMAC commitments, which allow matching without registry identifiers at the cost of a long-lived key.
- The registry and commitment key become part of backup and incident recovery. Losing either degrades matching; it does not break receipt signatures.
- Old receipts stay verifiable after key or registry deletion, because signature checks use public keys only. Replay of decisions under opaque identifiers does not need the registry; resolving any reference to its value always does.
- Key rotation, registry update, and deletion need operator procedure. The protocol does not automate them.

## Alternatives rejected

- Salted hashes: offline guessable for low-entropy registered values regardless of salt storage.
- Unsalted hashes: the same offline guessing with no salt at all.
- Raw or encrypted values inside evidence: retains a readable or recoverable secret beside the receipt and adds key management burden.
- Keyless deterministic tokens derived from the value: guessable like a hash.
