# Changelog

## 1.0.0 - 2026-12-25

First stable release. Owner-approved release; an independent external human security review has not been completed, so deploy with the documented scope and limitations in `docs/THREAT_MODEL.md` and `docs/STATUS.md`.

- Runtime policy packs: `wrap --policy-pack/--policy-pack-dir --policy-pack-key [--policy-pack-digest]` verifies a pinned-key `mcp-policy` pack bound to the locked server name/tool set, records its policy digest, falls back to a conservative deny-by-default baseline on rejection, and lets local `--policy` win.
- Content extraction: resources/read text, prompts/get arguments and message content, sampling/createMessage and elicitation/create requests and client responses now produce signed receipts under I4/I2/CEL rules (tool table/defaults do not govern content; content is never rewritten; recompute supports these transcript records).
- OpenCode plugin skill-policy enforcement: optional `skillPolicy`/`skillPolicyFile` (production or legacy `mcpproof/skill-policy/v1`), `approvedCapabilities` local require_approval overrides, capability mapping for tool/shell hooks, fail-closed invalid policy handling, and `mcpproof policy pack policy` to extract a verified skill policy from a pack.
- HTTP proxy optional Bearer token authentication (`--http-token` / `MCPPROOF_HTTP_TOKEN`), constant-time comparison, token consumed before forwarding, per-session forked gate state bound to upstream-issued `Mcp-Session-Id` (unknown session ids rejected, shared ledger serialized), and server-directed rejection replies for denied server requests/client responses (stdio and HTTP).
- Updated `github.com/google/cel-go` to v0.29.0; added sandbox Windows/macOS runtime guidance; refreshed CLI/FACTS/threat-model/README docs.
- Policy and inspect contract verified live against AuditScan production `/v1`: `auditscan/signing-keys/v1` key parsing with 32-hex `keyid`/PEM, `json-sorted-utf8-v1` Ed25519 signatures for reports and packs, Bearer-authenticated multipart/JSON `/v1/inspect` with 202 job polling, public digest lookup, exact `/v1/policy-packs/{pack_id}/{version}`, conservative live `skill-policy` validation (no allow by default or per capability), live-powered `inspect` report output preserving signature objects/meta, public production fixtures under `internal/policypack/testdata/live/`, and updated schemas/docs.
- Hardened runtime: exclusive state-directory lock, canonical request-id matching, fail-closed malformed/batch handling in enforce mode, URL parse fallbacks, approval subject/scope checks, replay prior-approval and receipt/facts validation, transcript/ledger ordering, strict receipt/checkpoint parsing, and `MCPPROOF_APPROVER_CMD`.
- Streamable HTTP locks: `lock --url/--header`, HTTP support in `verify`/`diff`, HTTP proxy validation (Origin, Content-Type, serialized POST, malformed upstream JSON/SSE rejection).
- Policy packs and onboarding: `mcpproof/policy-pack/v1` signed packs, AuditScan `/v1/keys`/`/v1/inspect`/`/v1/policy-packs` client with cache/offline verification, `mcpproof inspect` local skill/MCP preflight, `policy init` conservative starter policy, multipart archive upload.
- Optional sandbox: `internal/sandbox` Docker/Podman argv builder and `wrap --sandbox/--sandbox-image/...` wiring.
- OpenCode V2 guard plugin: secret discovery, shell env stripping, tool input block/redact, tool result redaction.
- Evaluation corpus v3 with content-extraction receipt expectations; `RESULTS.md` and `eval/results/v3/raw/` (v1/v2 archived).
- Merkle ledger over receipts with RFC 9162-shape roots, signed `mcpproof/checkpoint/v1` checkpoints, `checkpoint pin`, `verify-ledger` with `--pinned-checkpoint` (truncation and prefix-rewrite detection), and the explicit no-pin limitation.
- `replay` CLI and package: verifies receipts/ledger, binds facts to receipts through `event_hash` (ADR 0008), re-evaluates recorded facts under the loaded policy and registry, validates approval-backed allows, and reports `match`/`event`/`mismatch`/`unverifiable`.
- Optional analyzer command (`analyze`) with built-in light scanner and Semgrep adapter; separate AuditScan adapter (`adapters/auditscan`) using account-free attest/verify, capability-detected flags, `producer_verified` only with a pinned key, never invoking `scan`; advisory/review-only evidence only.
- Executable evaluation corpus v1 (23 cases), `eval` CLI, `PREREG.md`, `RESULTS.md`, raw per-case outputs, and CI corpus check. Latest recorded run: 23/23 pass, 0 raw-value leaks; p99 latency target missed on that host and reported as such.
- Independent review packet (`docs/REVIEW_PACKET.md`) and ADR 0008.
- Policy runtime additions (ADR 0009): persistent cross-call approval store (`<state-dir>/approvals.jsonl`, scopes `call`/`session`/`value`, method/TTL checks, reused approvals backed by earlier ledger events); opt-in registered-value redaction (`redaction.enabled`, `<vref_...>` placeholders in forwarded `tools/call` name/arguments with `redact` receipts); CEL `rules[].when` evaluation over `facts` (`cel-go`, ordered rules, fail-closed `policy.rule_error`). Optional `redaction` property added to the policy schema.
- Encrypted raw-transcript store (ADR 0010): `wrap --transcript-store/--transcript-key`, per-record AES-256-GCM with fsynced envelopes, local key, separate from receipts/facts/logs; `replay --recompute-facts` re-extracts facts from decrypted frames with the gate's extraction code, compares digests, and reports `match`/`mismatch`/`missing`/`error` before replay.
- Streamable HTTP proxy mode (ADR 0011): `wrap --http-listen/--upstream/--http-allow-remote`, `/mcp` POST JSON-RPC and JSON/SSE upstream relay through the same gate, receipts, ledger, approvals, and transcript store; batch/malformed/oversize requests rejected; loopback bind by default; session headers relayed.
- Stdio policy gate: `wrap --policy` with observe mode, enforce mode, manifest identity drift on `initialize`, `tools/list` drift, unknown-tool denial, registered-value egress detection, untrusted-to-privileged approval flow, interactive declassification of secret egress, failure-closed ledger append (`LEDGER_UNAVAILABLE`).
- Normalized decision facts (`mcpproof/facts/v1`), registered value registry with opaque refs and keyed commitments, local policy v1 parser/evaluator, and policy/registry fixture examples.
- Ed25519/DSSE receipts with SHA-256 chain, `verify-receipt` CLI, and decision log with fsynced WAL appends.
- Design records: ADR 0007 for registry digest auto-binding and built-in rule bounds.

## v0.1.0-alpha - 2026-12-23

First public pre-alpha.

- Audit-only CLI: `lock`, `verify`, `diff`, `import`, plus `wrap` pass-through, `version`, and `help`.
- `mcp.lock` v1 with canonical self-integrity checksum, TOFU approval records, and atomic writes.
- Live stdio MCP client: initialize, notifications/initialized, paginated tools/list, timeouts, caps.
- Tool manifest hashing using RFC 8785 canonical JSON and SHA-256, with separate description, input schema, output schema, annotation, and canonical hashes.
- Drift classification with severities: critical, high, medium, low.
- Experimental importer for `yash161004/mcplock` snapshots (MIT format; hashes recomputed).
- Draft schemas for AgentWire events, lockfile, policy, receipts, ledger, and analyzer contract.
- Design docs: thesis, threat model, facts spec, related work, ADRs 0001 to 0006.
- Dockerfile (distroless) and draft composite GitHub Action.
- Fixture servers, mutation corpus, schema validation, and CI (gofmt, vet, race, tests, fuzz smoke).
