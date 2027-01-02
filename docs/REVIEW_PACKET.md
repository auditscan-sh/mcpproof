# Review packet

This packet is for an independent review of MCPProof before a stable release. It lists where to look, what to run and what is already out of scope.

## Where to look

| Area | Code and docs | What to attack |
| --- | --- | --- |
| Policy evaluator | `internal/policy`, `docs/FACTS.md` | Determinism, purity, default-deny, invariant order, approvals and CEL rules |
| Flow extraction | `internal/facts` | Trust watermark, argument traversal, URL/markdown/email/shell extraction, host checks |
| Registry and commitments | `internal/registry` | Keyed HMAC commitments, registry digest, opaque refs, literal matching, raw-value absence |
| Receipts and log | `internal/evidence` | Canonical payload, hash exclusions, DSSE PAE, Ed25519 verification, append/fsync failure handling |
| Gate and relay | `internal/gate` | Complete mediation, ordering, concurrency, observe vs enforce, approvals, oversize frames |
| Ledger, checkpoints, replay | `internal/ledger`, `internal/replay` | Merkle shape, signed checkpoints, truncation/rollback detection, facts binding, approval validation |
| Runtime features | `internal/approvals`, `internal/policy/cel.go`, `internal/transcript`, `internal/recompute`, `internal/httpwrap` | Approval scope/TTL, redaction precedence, CEL fail-closed, transcript tamper detection, HTTP/SSE mediation and Origin/Content-Type checks |
| Policy packs and preflight | `internal/policypack`, `internal/skillscan`, `internal/policygen`, `cmd/mcpproof/{inspect,policy_cmd}.go` | Signature/target/expiry binding, conservative policy rejection, offline cache fallback, static capability reporting and safe file traversal |
| OpenCode plugin and sandbox | `integrations/opencode-plugin`, `internal/sandbox`, `cmd/mcpproof/sandbox_cli.go` | Secret redaction/env stripping/hook fail-closed behavior; container argv hardening, mounts, env names, resource limits and flag injection |
| Claims | `README.md`, `docs/THESIS.md`, `docs/THREAT_MODEL.md`, `docs/FACTS.md` | Overclaims, missing limits, documentation that outruns the code |

External business context and unreleased plans are out of scope.

## Running the checks

```sh
go test ./...
go test -race ./...
python scripts/validate_schemas.py
python scripts/fixture_smoke.py
python adapters/auditscan/test_adapter.py
(cd integrations/opencode-plugin && npm test)
(cd npm/mcpproof && npm test)
```

Requires Go 1.26 (`yaml.v3` and `cel-go` in `go.mod`), Python 3.10+ with `jsonschema`, and Node 22. CI adds CodeQL, the evaluation corpus and a short frame-decoder fuzz smoke.

## Constraints that are design choices, not bugs

- Registered values are matched literally in protocol-visible fields. Encoded, paraphrased, transformed or unregistered data is out of scope.
- Decisions cover `tools/call` name/arguments, `initialize`/`tools/list` responses and extracted text fields of resources, prompts, sampling and elicitation. Content messages run I4/I2/CEL rules but not the tool table; non-text content, blobs, notifications and unlisted fields only contribute to the trust watermark.
- The watermark tracks exposure in a session, not semantic dataflow through model output.
- Local approvals attest to the local method (`tty:local-user`), not human identity. Persisted approvals (`approvals.jsonl`) are scoped to `call`, `session` or `value`, method, subject and expiry; replay checks them against earlier approval events.
- CEL `rules[].when` evaluate over the normalized `facts` map and must return a bool. Compile errors reject the policy; runtime errors fail closed as `policy.rule_error`. Session-scoped cumulative `limits[]` (calls/sum with optional `group_by`) evaluate before rules/tool table and record projected `limit_usage` in facts for deterministic replay; counters reset per gate session/restart.
- Raw registered values never enter facts, receipts or logs. Redaction replaces literal registered values in outbound `tools/call` name/arguments on otherwise-allowed I2 calls; I1/I4/default-deny/I3 still win.
- The transcript store is opt-in, AES-256-GCM encrypted per record under a local key, and separate from the ledger. `replay --recompute-facts` re-extracts facts using context stored in each record; wrong key, tampered records, missing entries and altered frames fail closed.
- The HTTP proxy accepts one JSON-RPC message per POST, rejects batches, validates Origin/Content-Type, serializes POST exchanges, relays JSON and SSE responses through the gate, binds loopback by default, optionally requires a constant-time Bearer token (`--http-token` / `MCPPROOF_HTTP_TOKEN`), and isolates per-session gate state by upstream `Mcp-Session-Id` with unknown session ids rejected.
- One live `wrap` process holds `<state-dir>/state.lock`; stale locks require manual operator confirmation. Malformed/unextractable frames fail closed in enforce mode; I4/rules/default deny/I3 cannot be bypassed by I2 declassification.
- Policy packs are signed and target-bound; downloaded packs cannot allow by default or per capability. Static skill reports are capability/risk evidence, never a malicious/safe verdict. `wrap` can verify a pinned-key pack against the lock and falls back to a deny-by-default baseline on rejection; local policy wins.
- The OpenCode plugin and container sandbox are optional defense-in-depth layers, not OS sandboxes on their own; the plugin catches known literals/patterns, strips secret-like env vars and can enforce a conservative skill policy heuristically; the sandbox does not pin images or harden hosts.

## Questions to try to answer

- Can a registered value reach an egress extraction without I2, including after malformed, oversized or out-of-order messages, or through tool-name handling?
- Can untrusted output lead to a privileged call without approval, including across overlapping requests?
- Can manifest drift or server identity substitution pass I1 through `initialize`, `tools/list`, pagination, errors or notification order?
- Can receipts, facts, log entries or checkpoints be edited, reordered, dropped, truncated or replayed without detection?
- Can `replay` accept a decision that does not follow from the facts, or reject a valid approval-backed allow?
- Can an approval be reused outside its scope, subject or TTL, or mismatch the ledger event behind it?
- Can a CEL rule bypass I1/I2/I4 or fail open, or can redaction leak a raw value into forwarded frames, facts, receipts or logs?
- Can `replay --recompute-facts` accept a swapped, altered, truncated or wrong-key transcript record?
- Can a client bypass the HTTP gate with batching, malformed bodies, SSE framing, header confusion or non-200 upstream responses? Can a non-loopback listener start without opt-in?
- Is any public claim stronger than the implementation and tests support?

Report security findings through the repository's private vulnerability reporting channel. Open a normal issue for documentation or non-sensitive bugs.
