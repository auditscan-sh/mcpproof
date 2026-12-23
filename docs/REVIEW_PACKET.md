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
8. **Runtime features** (`internal/approvals`, `internal/policy/cel.go`, `internal/transcript`, `internal/recompute`, `internal/httpwrap`): persistent approval scope/subject/TTL and replay binding; CEL purity/fail-closed behavior, redaction precedence and forwarded-frame rewriting; AES-256-GCM transcript binding, wrong-key/tamper detection, and recompute context; HTTP request/response/SSE mediation, batch rejection, session header relay, loopback default, and error paths.

Out of scope for this review: external business context, unreleased plans, and projects outside this repository.

## How to run

```sh
go test ./...
go test -race ./...
python scripts/validate_schemas.py
python scripts/fixture_smoke.py
python adapters/auditscan/test_adapter.py
```

Requires Go 1.26 (dependencies in `go.mod`: `yaml.v3` and `cel-go`), Python 3.10+ with `jsonschema`, and Node 20 for fixture tests. CI runs the same suite plus a short fuzz smoke on the frame decoder and the evaluation corpus.

## Known constraints (not bugs unless the code contradicts them)

- Only registered values in protocol-visible fields are matched, literally and without normalization. Paraphrased, encoded, transformed, or unregistered data is out of scope.
- Only `tools/call` arguments/name and `initialize`/`tools/list` responses are parsed for invariant decisions. Resource, prompt, sampling, and elicitation payloads currently only raise the trust watermark.
- Trust uses a per-session exposure watermark, not dataflow tracking through model output.
- Local approvals attest to the local approval method (`tty:local-user`), not human identity. Persisted approvals (`approvals.jsonl`) are reused only within the policy scope (`call`/`session`/`value`), local method, subject, and expiry; replay validates reused allows against earlier approval events.
- Policy `rules[].when` expressions are CEL over `facts` (dynamic map, must return bool), evaluated after hard I1/I2/I4 and before tool/I3/default handling. Compile errors refuse the policy; runtime errors and non-bool results fail closed as `policy.rule_error`. Rules receive no clock/network/random/environment functions.
- The receipt chain is a hash chain over receipts with signed Merkle checkpoints on demand. Without a pinned checkpoint, truncation cannot be detected.
- Raw registered values are never written to facts, receipts, or logs; value references are opaque ids or keyed commitments. With `redaction.enabled`, literal registered values in outbound tool name/arguments are replaced with `<vref_...>` placeholders on an otherwise-allowed I2 call; I1, I4, default-deny, and I3 approval requirements still win. Redaction does not rewrite server responses or non-`tools/call` payloads.
- Encrypted raw transcripts are opt-in (`--transcript-store`), AES-256-GCM per record under a local key, separate from the ledger. `replay --recompute-facts` re-extracts facts from decrypted frames using stored context (clock, prior approvals, watermark, digests) and compares digests; wrong key, tampered ciphertext, missing records, or altered frames fail closed.
- The Streamable HTTP proxy accepts one JSON-RPC message per POST (batches rejected), streams JSON or SSE responses through `HandleServer`, relays upstream headers including `Mcp-Session-Id`, binds loopback by default, and adds no authentication of its own. `GET`/`DELETE` and non-200 upstream responses are relayed as described in `docs/CLI.md`.

## Questions reviewers should try to answer

- Can a registered value reach an egress extraction without triggering I2, or after a malformed/oversized message, via an unhandled MCP primitive, or through tool-name handling?
- Can an untrusted tool result be followed by a privileged call without approval, including when requests overlap or arrive out of order?
- Can a drifted tool manifest or substituted server identity pass I1 through `initialize`, `tools/list`, pagination, error responses, or notification interleavings?
- Can receipts, facts, decision-log entries, or checkpoints be modified, reordered, dropped, truncated, or replayed without detection?
- Can `replay` accept a decision that does not follow from the recorded facts under the pinned policy/registry, or reject a valid approval-backed decision?
- Can an approval be reused outside its scope/subject/TTL, or can a persisted approval mismatch the ledger event backing a reused allow?
- Can a CEL rule bypass I1/I2/I4 or fail open on runtime errors, or can redaction leak a raw value into forwarded frames, receipts, facts, or logs?
- Can `replay --recompute-facts` accept a swapped, altered, truncated, or wrong-key transcript record?
- Can a client bypass the HTTP gate with batching, malformed bodies, SSE framing, header confusion, or non-200 upstream responses; can a non-loopback listener be started without explicit opt-in?
- Is any claim in README, THESIS, THREAT_MODEL, or FACTS stronger than the implementation and tests support?

Report findings through the repository's private vulnerability reporting channel for security issues, or open a normal issue for documentation and non-sensitive correctness gaps.
