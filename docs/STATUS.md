# Status

MCPProof is pre-alpha. The runtime, policy, inspection, and evidence paths below are implemented and tested; interfaces may change before `v1.0.0`.

## Working today

- `lock`, `verify`, `diff` for stdio and Streamable HTTP MCP servers; `import --format yash-snapshot`.
- `wrap` pass-through relay, policy gate (stdio and HTTP), state-directory exclusive lock, and optional Docker/Podman container sandbox.
- Four invariants: manifest drift (I1), registered value to egress (I2), untrusted output to a privileged/gated tool (I3), and egress allowlist (I4). I4, rules, and default deny cannot be bypassed by I2 declassification; malformed/unextractable frames fail closed in enforce mode.
- Signed Ed25519/DSSE receipts, hash-chained fsynced decision log, Merkle checkpoints with pinning, offline `verify-receipt`, `verify-ledger`, and `replay`.
- Persistent approvals (`approvals.jsonl`), opt-in redaction, CEL `rules[].when`, optional encrypted transcript store with `replay --recompute-facts`, and `MCPPROOF_APPROVER_CMD` local approval helper for non-TTY clients.
- Static skill/MCP preflight: `inspect` (capability/risk report, no malicious/safe verdict), `policy init` conservative starter policy, signed policy packs (`mcpproof/policy-pack/v1`) with `policy pack pull/verify`, and AuditScan production API client (Bearer-authenticated archive inspect with 202 job polling, public keys/digest/exact packs, cache/offline verification). Verified live against production `/v1` with captured public fixtures in `internal/policypack/testdata/live/`.
- Optional advisory analyzers: built-in scanner, Semgrep adapter, external host, AuditScan attest adapter.
- OpenCode V2 guard plugin (`integrations/opencode-plugin`): env stripping, secret input block/redact, result redaction.
- Evaluation corpus v2 (same 23 cases as v1 with I4-precedence expectations), `PREREG.md`, `RESULTS.md`, raw outputs under `eval/results/v2/raw/` (v1 archived).

## Still open

- Independent external human security review; signed `v1.0.0` release and launch.
- Adaptive-attacker evaluation round; larger real-world skill/MCP benchmark corpus (AuditScan side).
- Resource/prompt/sampling/elicitation content extraction; they currently only raise the trust watermark.
- Multi-client HTTP session isolation beyond serialized POST exchange; proxy-level authentication.
- Native Windows/macOS container runtime guidance beyond Docker/Podman/WSL2 notes.
- Redaction outside literal registered values in outbound `tools/call` name/arguments.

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
