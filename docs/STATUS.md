# MCPProof status

Status as of this commit. MCPProof is pre-alpha and interfaces will change.

## Implemented

- Go module (Go 1.26, standard library only) with a `mcpproof` CLI that provides `version [--json]`, `wrap`, and `help`.
- JSON-RPC 2.0 frame reader and writer plus a message parser that preserves unknown fields, with a fuzzed decoder under `internal/wire`.
- Protocol version registry (2024-11-05, 2025-03-26, 2025-06-18, 2025-11-25; default 2025-06-18), method registry, and conformance transcripts under `internal/protocol`.
- Stdio pass-through proxy: `mcpproof wrap [--max-message-bytes N] -- <command> [args...]` relays child stdout byte for byte. Messages over the cap (default 4 MiB) are replaced with a JSON-RPC error with code `-32010`. Exit codes are 0 for success, 1 for a child or runtime failure, and 2 for a usage error.
- RFC 8785 JSON canonicalization under `internal/jcs`.
- Tool manifest hashing over descriptions, input and output schemas, and annotations, with a drift classification skeleton under `internal/lock`. Not wired to the CLI yet.
- Draft schemas and examples under `schemas/`, and reference fixture servers under `fixtures/` (Notes in Python, Clock in Node).
- CI covering schema validation, fixture smoke tests, Go formatting, `go vet`, race tests, build, and a short fuzz smoke run.

## Not implemented yet

- Enforcement: no denials, approval gates, taint labels, or egress checks. `wrap` relays traffic unchanged.
- Observe mode (`wrap --observe`).
- Policy evaluation over recorded facts.
- `lock`, `verify`, and `diff` commands, and `mcp.lock` generation or checking.
- Receipts, ledger, Merkle checkpoints, signing, replay, and raw-transcript storage.
- Analyzer plugins.
- Streamable HTTP transport or proxy.
- Releases, installable binaries, and versioned interfaces.

## How to check the tree

From the repository root:

```sh
go test ./...
go test -race ./...
python scripts/validate_schemas.py
python scripts/fixture_smoke.py
```

`validate_schemas.py` requires `jsonschema` (`python -m pip install "jsonschema>=4.20,<5"`). `fixture_smoke.py` requires Python 3.10+ and Node 20. To try the proxy:

```sh
go run ./cmd/mcpproof wrap -- python fixtures/servers/notes/server.py
```

## Known limits

- The design covers registered values in protocol-visible fields only. It does not interpret arbitrary model text, and paraphrased, encoded, or unregistered data is outside the claim.
- Mediation covers MCP traffic only. A server without a sandbox can exfiltrate through channels MCPProof never sees.
- Local approval records the approval method used on the machine, not the identity of the person who approved.
- A locally signed chain and Merkle checkpoint do not prove completeness or prevent truncation without a checkpoint pinned somewhere the subject cannot rewrite.
- Pass-through `wrap` currently enforces nothing. It relays traffic and caps message size.

See `README.md` and `docs/THREAT_MODEL.md` for the full claim and its bounds.
