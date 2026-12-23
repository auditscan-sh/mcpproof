# Review packet

This packet is for independent reviewers of the pre-release MCPProof code and design. It lists what to attack, what to run, and what claims are in and out of scope.

## What to review

1. **Policy evaluator** (`internal/policy`, `docs/FACTS.md`): determinism, purity (no clock/network/random/environment reads), invariant coverage I1 to I4, default-deny behavior, prior-approval and declassification semantics.
2. **Flow extraction** (`internal/facts`): trust watermark rules, argument traversal, URL/markdown/email/shell extraction, host allowlist and private-range checks, bypasses that are claimed to be in or out of scope.
3. **Registry and commitments** (`internal/registry`): keyed HMAC commitment and registry digest, opaque `vref_` derivation, literal matching, redaction, absence of raw values in facts/receipts/logs.
4. **Receipts and evidence** (`internal/evidence`): canonical payload definition, hash exclusion rules, DSSE PAE encoding, Ed25519 signature verification, decision log append/fsync behavior, failure handling.
5. **Gate and relay** (`internal/gate`): complete mediation of `tools/call`, `initialize`, and `tools/list`; message ordering and concurrency; error responses; WAL failure; observe vs enforce; approval handling; oversize-frame behavior.
6. **Ledger, checkpoints, replay** (`internal/ledger`, `internal/replay`): RFC 9162-shape Merkle root, signed checkpoint payload, prefix verification, truncation/rollback detection, facts-to-receipt binding, approval-event handling, digest pinning.
7. **Threat model and claims** (`docs/THESIS.md`, `docs/THREAT_MODEL.md`, `README.md`, `docs/FACTS.md`): overclaims, missing limitations, mismatches between documentation and code.

Out of scope for this review: external business context, unreleased plans, and projects outside this repository.

## How to run

```sh
go test ./...
go test -race ./...
python scripts/validate_schemas.py
python scripts/fixture_smoke.py
```

Requires Go 1.26, Python 3.10+ with `jsonschema`, and Node 20 for fixture tests. CI runs the same suite plus a short fuzz smoke on the frame decoder.

## Known constraints (not bugs unless the code contradicts them)

- Only registered values in protocol-visible fields are matched, literally and without normalization. Paraphrased, encoded, transformed, or unregistered data is out of scope.
- Only `tools/call` arguments/name and `initialize`/`tools/list` responses are parsed for invariant decisions. Resource, prompt, sampling, and elicitation payloads currently only raise the trust watermark.
- Trust uses a per-session exposure watermark, not dataflow tracking through model output.
- Local approvals attest to the local approval method (`tty:local-user`), not human identity. Approvals are per decision; no cross-call approval store is wired into `wrap`.
- Policy `rules[].when` expressions are refused by the built-in evaluator; CEL is not available.
- The receipt chain is a hash chain over receipts with signed Merkle checkpoints on demand. Without a pinned checkpoint, truncation cannot be detected.
- Raw registered values are never written to facts, receipts, or logs; value references are opaque ids or keyed commitments.
- Redaction of forwarded traffic is not implemented; I2 either denies or requires an approval-backed allow.

## Questions reviewers should try to answer

- Can a registered value reach an egress extraction without triggering I2, or after a malformed/oversized message, via an unhandled MCP primitive, or through tool-name handling?
- Can an untrusted tool result be followed by a privileged call without approval, including when requests overlap or arrive out of order?
- Can a drifted tool manifest or substituted server identity pass I1 through `initialize`, `tools/list`, pagination, error responses, or notification interleavings?
- Can receipts, facts, decision-log entries, or checkpoints be modified, reordered, dropped, truncated, or replayed without detection?
- Can `replay` accept a decision that does not follow from the recorded facts under the pinned policy/registry, or reject a valid approval-backed decision?
- Is any claim in README, THESIS, THREAT_MODEL, or FACTS stronger than the implementation and tests support?

Report findings through the repository's private vulnerability reporting channel for security issues, or open a normal issue for documentation and non-sensitive correctness gaps.
