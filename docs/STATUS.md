# MCPProof status

Status as of the `v0.1.0-alpha` tag. MCPProof is pre-alpha and interfaces will change.

## Implemented

- Go module (Go 1.26, standard library only) with a `mcpproof` CLI:
  - `version [--json]`, `help [topic]`
  - `wrap [--max-message-bytes N] -- <command>`: pass-through stdio relay, byte for byte; oversize frames get JSON-RPC error `-32010`
  - `lock`: live stdio `initialize` + `tools/list` (paginated), hashes each tool, writes an approved entry to `mcp.lock` (TOFU approval via TTY prompt or `--yes`; `--update` re-approves drift)
  - `verify`: lock integrity plus live drift check over the stored command or one passed after `--`; exit `1` on drift; `--no-live` for integrity only
  - `diff`: live comparison with severity-classified drift (`critical`, `high`, `medium`, `low`); informational exit `0`
  - `import --format yash-snapshot`: experimental importer for `yash161004/mcplock` snapshots (MIT); recomputes hashes from raw fields
- JSON-RPC 2.0 wire layer preserving unknown fields and raw IDs, with bounded frame reader and fuzzed decoder (`internal/wire`).
- Minimal stdio MCP client with pagination, cursor-loop protection, caps, and timeout cleanup (`internal/mcpclient`).
- Protocol revision registry (`2024-11-05`, `2025-03-26`, `2025-06-18`, `2025-11-25`; default `2025-06-18`), method registry, and conformance transcripts (`internal/protocol`).
- RFC 8785 canonicalization (`internal/jcs`), tool hashing over descriptions, input/output schemas, annotations, and full canonical tool object, drift classification and severity (`internal/lock`).
- Dockerfile (distroless static image) builds and runs `version`.
- `mcp.lock` v1 package (`internal/lockfile`): load/validate, atomic save, canonical self-integrity checksum, yash snapshot reader, with tests.
- Draft schemas and examples under `schemas/`, reference fixtures under `fixtures/`, and design docs (`docs/THESIS.md`, `docs/THREAT_MODEL.md`, `docs/FACTS.md`, ADRs 0001 to 0006).
- Smoke-tested against six public npm MCP servers: `@modelcontextprotocol/server-filesystem`, `-memory`, `-sequential-thinking`, `-everything`, `-postgres`, `-puppeteer` (locked and live-verified with no drift).
- CI covering schema validation, fixture smoke tests, Go formatting, `go vet`, race tests, build, and a short frame-decoder fuzz run.

## Not implemented yet

- Runtime enforcement: no policy evaluator, denials, approval gates, taint labels, or egress checks. `wrap` and `verify` do not block tool calls.
- Observe mode (`wrap --observe`).
- Signed receipts, ledger, Merkle checkpoints, signing, replay, raw-transcript storage.
- Analyzer plugin host and adapters.
- Streamable HTTP transport or proxy.
- `import` formats other than the experimental yash snapshot reader.

## How to check the tree

From the repository root:

```sh
go test ./...
go test -race ./...
python scripts/validate_schemas.py
python scripts/fixture_smoke.py
```

`validate_schemas.py` requires `jsonschema` (`python -m pip install "jsonschema>=4.20,<5"`). `fixture_smoke.py` requires Python 3.10+ and Node 20.

Try the audit flow:

```sh
go run ./cmd/mcpproof lock --id notes --yes -- python fixtures/servers/notes/server.py
go run ./cmd/mcpproof verify
go run ./cmd/mcpproof diff --lock mcp.lock -- node fixtures/servers/time/server.mjs
go run ./cmd/mcpproof verify --no-live
```

## Known limits

- The design covers registered values in protocol-visible fields only. It does not interpret arbitrary model text; paraphrased, encoded, or unregistered data is outside the claim.
- Mediation covers MCP traffic only. A server without a sandbox can exfiltrate through channels MCPProof never sees.
- Local approval records the approval method (`--yes`, TTY prompt) and tool identity `local-operator`, not the identity of a person.
- A locally signed chain and Merkle checkpoint do not prove completeness or prevent truncation without a checkpoint pinned somewhere the subject cannot rewrite.
- The lock checksum is self-integrity only: it detects accidental edits, not a malicious editor. Signatures arrive with receipts; the lock checksum is not authentication.
- Audit-only mode does not sit in the request path. Manifest checks happen when you run `lock`, `verify`, or `diff`.

See `README.md` and `docs/THREAT_MODEL.md` for the full claim and its bounds.
