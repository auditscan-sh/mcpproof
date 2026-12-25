# Status

MCPProof is at v1.0.0. The runtime, policy, inspection, and evidence paths below are implemented and tested. The v1.0.0 release was owner-approved without a completed independent external human security review; see Still open and the threat model for remaining limits.

## Working today

- `lock`, `verify`, `diff` for stdio and Streamable HTTP MCP servers; `import --format yash-snapshot`.
- `wrap` pass-through relay, policy gate (stdio and HTTP), state-directory exclusive lock, optional Docker/Podman container sandbox with platform guidance, optional HTTP Bearer authentication (`--http-token` / `MCPPROOF_HTTP_TOKEN`), and per-session forked gate state bound to upstream-issued `Mcp-Session-Id` (unknown session ids rejected; shared ledger operations serialized).
- Four invariants: manifest drift (I1), registered value to egress (I2), untrusted output to a privileged/gated tool (I3), and egress allowlist (I4). I4, rules, and default deny cannot be bypassed by I2 declassification; malformed/unextractable frames fail closed in enforce mode.
- Signed Ed25519/DSSE receipts, hash-chained fsynced decision log, Merkle checkpoints with pinning, offline `verify-receipt`, `verify-ledger`, and `replay`.
- Persistent approvals (`approvals.jsonl`), opt-in redaction, CEL `rules[].when`, optional encrypted transcript store with `replay --recompute-facts`, and `MCPPROOF_APPROVER_CMD` local approval helper for non-TTY clients.
- Resource/prompt/sampling/elicitation content extraction: resources/read text, prompts/get arguments and message text, sampling/createMessage requests and client responses, and elicitation/create requests and client responses produce signed receipts under I4, I2 and CEL rules; content is never rewritten and rule approval/redaction requests fail closed.
- Runtime policy pack application: `wrap` verifies a pinned-key `mcp-policy` pack or pack directory against the locked server name/tool set (and optional target digest), records its policy digest, and falls back to a conservative deny-by-default baseline on rejection; local `--policy` wins.
- Skill-policy enforcement in the OpenCode guard plugin: optional `mcpproof/skill-policy/v1` file/inline policy maps tools and shell commands to capability ids, blocks deny, requires local `approvedCapabilities` for require_approval, and fails closed on invalid policies.
- Static skill/MCP preflight: `inspect` (capability/risk report, no malicious/safe verdict), `policy init` conservative starter policy, signed policy packs (`mcpproof/policy-pack/v1`) with `policy pack pull/verify/policy`, and AuditScan production API client (Bearer-authenticated archive inspect with 202 job polling, public keys/digest/exact packs, cache/offline verification). Verified live against production `/v1` with captured public fixtures in `internal/policypack/testdata/live/`.
- Dependencies updated to `github.com/google/cel-go` v0.29.0 (resolves the moderate Dependabot advisory).
- Optional advisory analyzers: built-in scanner, Semgrep adapter, external host, AuditScan attest adapter.
- OpenCode V2 guard plugin (`integrations/opencode-plugin`): env stripping, secret input block/redact, result redaction.
- Evaluation corpus v3 (same 23 cases with content-extraction receipt expectations and I4 precedence), `PREREG.md`, `RESULTS.md`, raw outputs under `eval/results/v3/raw/` (v1/v2 archived). Latest run: 23/23 pass, 0 leaks, p99 latency 7.733 ms (met the 25 ms target on this run; an earlier v2 run missed at 40.881 ms).

## Still open

- Independent external human security review (not completed for the owner-approved v1.0.0 release; use `docs/REVIEW_PACKET.md`).
- Adaptive-attacker evaluation round; larger real-world skill/MCP benchmark corpus (AuditScan side); optional minimal AuditScan frontend.
- Documented scope limit: redaction covers literal registered values in outbound `tools/call` name/arguments only; rules requesting redaction on content messages fail closed instead.

## Checks

```sh
go test ./...
go test -race ./...
python scripts/validate_schemas.py
python scripts/fixture_smoke.py
python adapters/auditscan/test_adapter.py
(cd integrations/opencode-plugin && npm test)
```

Schema validation needs Python `jsonschema`; fixture smoke needs Python 3.10+ and Node 20. CI adds Windows tests, CodeQL, evaluation corpus and fuzz smoke.
