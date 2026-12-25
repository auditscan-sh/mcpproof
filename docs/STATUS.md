# Status

MCPProof is pre-alpha. The runtime and evidence paths below are implemented and tested; interfaces may change before `v1.0.0`.

## Working today

- `lock`, `verify`, `diff` and `import --format yash-snapshot` for pinning and checking MCP server manifests and tool definitions.
- `wrap` as a pass-through stdio relay, with a frame size cap (`-32010` on oversize).
- `wrap --policy` as an observe/enforce gate over stdio or as a local Streamable HTTP proxy (`--http-listen`, `--upstream`).
- Four invariants: manifest drift (I1), registered value to egress (I2), untrusted output to a privileged or gated tool (I3), and egress outside the allowlist (I4).
- Signed Ed25519/DSSE receipts with a canonical hash, hash chain and fsynced decision log. Ledger failure blocks protected actions in enforce mode (`-32022`).
- RFC 9162-shape Merkle checkpoints, `checkpoint pin`, `verify-ledger --pinned-checkpoint`, and explicit `no_anti_truncation_without_pinned_checkpoint` when no pin is supplied.
- Offline `replay` over recorded facts, including approval-backed allows and scope/subject/TTL checks.
- Persistent approvals (`<state-dir>/approvals.jsonl`), opt-in registered-value redaction, and CEL `rules[].when` evaluation.
- Opt-in encrypted raw-transcript store (`--transcript-store`) and `replay --recompute-facts`.
- Advisory analyzers: built-in scanner, Semgrep adapter, external command host, and a separate AuditScan attest adapter.
- Executable 23-case corpus (`mcpproof eval`), `PREREG.md`, `RESULTS.md` and raw outputs under `eval/results/v1/raw/`.
- Draft v1 schemas, fixtures, review packet and ADRs 0001–0011.

## Still open

- Independent external security review.
- Signed `v1.0.0` release and launch.
- Adaptive-attacker evaluation round (not part of the corpus-v1 numbers).
- Resource, prompt, sampling and elicitation content extraction; these currently only raise the trust watermark.
- JSON-RPC batches, proxy authentication, multi-tenant session isolation, and redaction outside literal `tools/call` name/arguments.

## Checks

```sh
go test ./...
go test -race ./...
python scripts/validate_schemas.py
python scripts/fixture_smoke.py
python adapters/auditscan/test_adapter.py
```

Schema validation needs Python `jsonschema`; the fixture smoke test needs Python 3.10+ and Node 20.

A local walk through the main paths:

```sh
go run ./cmd/mcpproof lock --id notes --yes -- python fixtures/servers/notes/server.py
go run ./cmd/mcpproof verify
```

> Record decisions in observe mode. Stdin and stdout carry MCP traffic, so this is normally driven by an MCP client.

```sh
go run ./cmd/mcpproof wrap --observe \
  --policy fixtures/policy/example.yaml \
  --registry fixtures/registry/canary.json \
  --lock mcp.lock --server notes \
  --state-dir .mcpproof \
  -- python fixtures/servers/notes/server.py
```

> Verify the ledger, pin a checkpoint outside the state directory, and replay the recorded decisions.

```sh
go run ./cmd/mcpproof verify-ledger --state-dir .mcpproof
go run ./cmd/mcpproof checkpoint pin --state-dir .mcpproof --out checkpoint.pin.json
go run ./cmd/mcpproof verify-ledger --state-dir .mcpproof --pinned-checkpoint checkpoint.pin.json
go run ./cmd/mcpproof replay --state-dir .mcpproof \
  --policy fixtures/policy/example.yaml \
  --registry fixtures/registry/canary.json
```

## Limits

See [README.md](../README.md#limits) for the short list and [THREAT_MODEL.md](THREAT_MODEL.md) for the full analysis. The main boundaries: literal registered values only, protocol-visible fields only, MCP traffic only, local approval method rather than human identity, and no completeness or anti-truncation without a pinned checkpoint.
