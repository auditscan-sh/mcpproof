# MCPProof schemas

Draft v1 JSON Schema (draft 2020-12) contracts for MCPProof artifacts and local files. `schemas/` is the source of truth for wire and file shapes.

## Schemas

| Schema id | File | Covers |
| --- | --- | --- |
| `mcpproof/agentwire/v1` | `agentwire-v1.schema.json` | Normalized event for one mediated JSON-RPC 2.0 message: raw hash and size, parsed message, typed policy projection. |
| `mcpproof/mcp.lock/v1` | `mcp.lock-v1.schema.json` | `mcp.lock`: approved server identity, tool, resource, and prompt hashes, analyzer records, optional self-integrity checksum. |
| `mcpproof/policy/v1` | `policy-v1.schema.json` | Local policy: defaults, egress, secret registry refs, per-tool effects, approvals, optional rule list, optional redaction enablement. |
| `mcpproof/receipt/v1` | `receipt-v1.schema.json` | Signed decision record: redacted event hash, decision, matched rules, input digests, label summary, value refs, egress extractions, limitations, signatures. |
| `mcpproof/ledger/v1` | `ledger-v1.schema.json` | Ledger segment and checkpoint bundle for offline verification: RFC 9162-shape signed tree head, entries, optional pinned checkpoint. |
| `mcpproof/checkpoint/v1` | `checkpoint-v1.schema.json` | Signed Merkle tree head emitted by `checkpoint pin` and checked by `verify-ledger --pinned-checkpoint`. |
| `mcpproof/policy-pack/v1` | `policy-pack-v1.schema.json` | Signed, target-bound conservative policy pack for MCP or skill targets (production `keyid`/`alg`/integer version or legacy aliases). |
| `mcpproof/skill-policy/v1` | `skill-policy-v1.schema.json` | Capability-based deny/require_approval policy for skills; production and legacy shapes, never allow. |
| `auditscan/skill-report/v1` | `skill-report-v1.schema.json` | Static capability/risk report with file:line evidence, production meta/rules_version and signature object; no malicious/safe verdict. |
| `mcpproof-analyzer/v1` | `analyzer-v1.schema.json` | Analyzer input and output contract; evidence is advisory or review-only. |

## Stability

v1. Schema identifiers, field names, and required fields are frozen as of 2026-12-23. Breaking changes require a new schema version and an ADR. Additive optional fields may be added within v1. Policy `secrets.registry_digest` accepts a `sha256:` digest or `"auto"` (ADR 0007). Optional policy `redaction: {enabled}` is additive (ADR 0009); `rules[].when` expressions are CEL over the `facts` variable.

## Canonicalization and digests

- Canonical form is RFC 8785 JCS, UTF-8 bytes, hashed with SHA-256.
- Digest fields typed as digests use `sha256:` followed by 64 lowercase hex characters.
- Raw byte and Merkle values are bare 64-character lowercase hex: AgentWire `raw_sha256`, receipt `event_hash`, ledger `checkpoint.root_hash` and `pinned_checkpoint.root_hash`.
- `receipt.hash` is `sha256:` over the canonical receipt with `signatures` omitted.
- Ed25519 signatures cover DSSE PAE of the payload. `sig` and checkpoint `signature` are standard base64 (88 characters) or 128-character lowercase hex.
- The `integrity.checksum` in `mcp.lock` is self-integrity only. It detects accidental modification and is not authentication.

## Receipt honesty entries

Every receipt lists in `limitations`:

- `registered_values_only`: detection and redaction cover only values present in the secret registry.
- `mediation_only_mcp_traffic`: the proxy sees only MCP traffic routed through it.
- `local_approval_not_identity`: local approval records a host-local approval act, not the identity of a person.

When no pinned checkpoint applies, receipts also list `no_anti_truncation_without_pinned_checkpoint`. Without a pinned checkpoint, truncation of the ledger cannot be detected. The ledger schema requires this entry in `limitations` when `pinned_checkpoint` is absent; the receipt schema cannot assert list membership, so producers emit it.

## Examples

`examples/` holds one small valid instance per artifact, using placeholder hashes and values.

| File | Schema |
| --- | --- |
| `examples/agentwire-event.json` | `agentwire-v1.schema.json` |
| `examples/mcp.lock.json` | `mcp.lock-v1.schema.json` |
| `examples/policy.json` | `policy-v1.schema.json` |
| `examples/receipt.json` | `receipt-v1.schema.json` |
| `examples/ledger.json` | `ledger-v1.schema.json` |
| `examples/checkpoint.json` | `checkpoint-v1.schema.json` |
| `examples/analyzer-output.json` | `analyzer-v1.schema.json` (`$defs/output`) |
| `examples/policy-pack.json` | `policy-pack-v1.schema.json` |
| `examples/skill-policy.json` | `skill-policy-v1.schema.json` |
| `examples/skill-report.json` | `skill-report-v1.schema.json` |
