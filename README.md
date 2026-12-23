<div align="center">

# MCPProof

**A local policy gate for MCP traffic.**  
Pin what an MCP server exposes. Catch manifest drift before the agent sees it. Signed enforcement and offline receipts are on the way.

[![CI](https://github.com/auditscan-sh/mcpproof/actions/workflows/ci.yml/badge.svg)](https://github.com/auditscan-sh/mcpproof/actions/workflows/ci.yml)
[![Go](https://img.shields.io/badge/Go-1.26-00ADD8?logo=go&logoColor=white)](go.mod)
[![License](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Status](https://img.shields.io/badge/status-pre--alpha-orange.svg)](docs/STATUS.md)

[Quickstart](#quickstart) · [Audit commands](#audit-commands) · [The four invariants](#the-four-invariants) · [Honest limits](#honest-limits) · [Docs](#documentation)

</div>

> [!NOTE]
> **Pre-alpha.** The audit path works today: `lock`, `verify`, `diff`, and `wrap` (pass-through stdio proxy). Runtime enforcement, approvals, receipts, the ledger, and replay are designed and specified but not implemented. Nothing here blocks a tool call yet. See [STATUS.md](docs/STATUS.md) for the exact line between built and planned.

<img src="assets/demo.gif" alt="Terminal demo: lock a server, verify it, show drift against another server, reject a tampered lock" width="860">

## How it works

MCPProof sits between an MCP client and its MCP servers, locally and over stdio. The finished `v1` is a single Go binary that:

- **pins** server identity and tool definitions in `mcp.lock`;
- **decides** every tool call with a deterministic policy over protocol-visible fields and registered values;
- **records** signed receipts for decisions, chained into an append-only ledger;
- **replays** any decision offline from recorded normalized facts.

The policy path has no model in it. A stochastic agent gets a deterministic gate, and the gate can show its work.

```text
MCP client ── stdio ──▶ mcpproof ── stdio ──▶ MCP server
                           │
                           ├─ mcp.lock      manifest pinning              [works]
                           ├─ wire/policy   deterministic decisions       [planned]
                           ├─ receipts      Ed25519 + DSSE records        [planned]
                           └─ ledger        hash chain + Merkle checkpoints [planned]
```

## Quickstart

Build from source (Go 1.26):

```sh
git clone https://github.com/auditscan-sh/mcpproof.git
cd mcpproof
go install ./cmd/mcpproof
```

Once the pre-alpha tag is on the Go proxy, `go install github.com/auditscan-sh/mcpproof/cmd/mcpproof@v0.1.0-alpha` does the same thing.

Docker is available too. The image is distroless, so it is useful for `version` and lock-file checks; live checks need the server runtime present in the image or the host binary.

```sh
docker build -t mcpproof .
docker run --rm mcpproof version
docker run --rm -v "$PWD:/work" -w /work mcpproof verify --no-live
```

Then try the audit path against the included fixture server:

```sh
# 1. Pin what the server advertises
mcpproof lock --id notes --yes -- python fixtures/servers/notes/server.py

# 2. Check the lock and the live server against it
mcpproof verify

# 3. See what drift looks like against a different server
mcpproof diff --lock mcp.lock -- node fixtures/servers/time/server.mjs

# 4. Check lock file integrity without starting any server
mcpproof verify --no-live
```

Tamper with `mcp.lock` and `mcpproof verify --no-live` fails with `lock integrity check failed`. That checksum protects against accidental edits, not attackers. Real authenticity comes later with signed receipts.

## Audit commands

| Command | What it does |
| --- | --- |
| `mcpproof lock [flags] -- <cmd>` | Starts an MCP stdio server, reads its identity and `tools/list`, hashes each tool, and records an approved entry in `mcp.lock`. A changed existing entry needs `--update` plus approval (`--yes` or a TTY prompt). |
| `mcpproof verify [flags]` | Verifies `mcp.lock` self-integrity, then launches the stored server command (or one after `--`) and compares identity and tools. Exit `1` on drift. `--no-live` checks the lock file only. |
| `mcpproof diff [flags]` | Same live comparison as `verify`, but informational: exits `0` when the comparison completes and reports each drift with a severity (`critical`, `high`, `medium`, `low`). |
| `mcpproof import --format yash-snapshot --input <file>` | Experimental import of a `mcplock` snapshot (MIT, snapshot format v1). Recomputes hashes from the recorded raw fields and marks identity fields with placeholders. |
| `mcpproof wrap -- <cmd>` | Pass-through stdio proxy. Relays frames byte for byte; messages over `--max-message-bytes` (default 4 MiB) get JSON-RPC error `-32010`. |
| `mcpproof version [--json]`, `mcpproof help [topic]` | Version and help. |

All commands take `--json` for one machine-readable object on stdout. Exit codes are `0` success, `1` failure or drift (for `verify`), and `2` usage error. Full flags and JSON shapes are in [docs/CLI.md](docs/CLI.md).

### What gets pinned

For every tool, `mcp.lock` stores separate hashes for the description, input schema, output schema, annotations, and the complete canonical tool object. The server name, version, and negotiated protocol revision are pinned too. Hashes use RFC 8785 canonical JSON and SHA-256.

Drift is classed by review priority:

| Severity | Examples |
| --- | --- |
| `critical` | server identity changed; a behavioral annotation hint flipped (`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`) |
| `high` | description, input schema, or output schema changed; new tool added |
| `medium` | tool removed; annotations changed without a hint flip |
| `low` | title or other metadata changed |

In local smoke tests the audit flow locked and live-verified six public npm MCP servers (filesystem, memory, sequential-thinking, everything, postgres, puppeteer).

## The four invariants

These are what the runtime policy engine will enforce. None are enforced yet.

1. **Manifest drift is denied.** Tool definitions, schemas, annotations, and server identity are pinned separately in `mcp.lock`. A changed or new tool requires re-approval. Denials are recorded.
2. **Secret to egress is denied.** Registered secrets and canaries leaving through tool arguments, URLs, markdown links or images, mail, or shell destinations are blocked unless a recorded approval, scoped and expiring, declassifies them.
3. **Untrusted output into a privileged tool requires approval.** Tool results, resources, and external content carry a trust label; feeding them into a write, shell, network, or other privileged tool triggers an approval gate.
4. **Egress outside the allowlist is denied.** Destinations parsed from protocol-visible arguments have to match policy.

Labels cover protocol-visible fields and values you register. Nothing here reads model internals, guesses at free text, or asks one model to police another.

## Honest limits

These are part of the design, not footnotes.

- **Registered values only.** Detection covers values in the secret registry and fields visible on the wire. Paraphrased, encoded, or unregistered data is outside the claim. MCPProof does not do semantic information-flow control over arbitrary model text.
- **MCP traffic only.** A server that runs without a sandbox can exfiltrate through paths MCPProof never sees. Host and container sandboxing is complementary and out of scope.
- **Local approval is not identity.** An approval record says which local method approved (for example, `--yes` or a TTY prompt), not which person did it.
- **A local ledger does not prove completeness by itself.** A signed hash chain and Merkle checkpoint prove integrity and order of entries that are present. Detecting rollback or truncation needs a checkpoint pinned somewhere the ledger's owner cannot rewrite. External anchoring is out of scope.
- **Audit-only still enforces nothing at runtime.** `lock`, `verify`, and `diff` check manifests before or beside the traffic. `wrap` is a size-capped relay. Do not deploy them as a control yet.

The full reasoning, guarantees, and falsifiers live in [THESIS.md](docs/THESIS.md) and [THREAT_MODEL.md](docs/THREAT_MODEL.md).

## Check the tree

```sh
go test ./...                       # wire, proxy, client, JCS, hashing, lockfile, CLI
python scripts/validate_schemas.py  # needs: pip install "jsonschema>=4.20,<5"
python scripts/fixture_smoke.py     # needs Python 3.10+ and Node 20
```

CI runs the same checks plus `go vet`, `gofmt`, `go test -race`, and a short fuzz smoke on the frame decoder.

## Documentation

| Document | What is in it |
| --- | --- |
| [Status](docs/STATUS.md) | What exists, what does not, and how to check the tree |
| [CLI reference](docs/CLI.md) | Commands, flags, exit codes, JSON output, CI usage |
| [Facts spec](docs/FACTS.md) | Labels, extraction rules, approvals, and normalized decision facts (draft v1) |
| [Thesis](docs/THESIS.md) | Why prompt injection is treated as a capability and flow problem |
| [Threat model](docs/THREAT_MODEL.md) | Trust boundaries, in-scope adversaries, guarantees, failure semantics |
| [Related work](docs/RELATED_WORK.md) | Prior art (including pipelock), verified licenses, and the working claim |
| [Schemas](schemas/README.md) | Draft v1 contracts for AgentWire events, `mcp.lock`, policy, receipts, ledger, analyzers |
| [ADRs](docs/adr/) | Go core, replay facts, keyed commitments, durability and fail-closed rules, policy purity, checkpoint pinning |
| [Fixture servers](fixtures/README.md) | Two zero-dependency MCP stdio servers for conformance checks |
| [Contributing](CONTRIBUTING.md) | Issues, PR expectations, formatting, tests, commits |
| [Security](SECURITY.md) | Private vulnerability reporting and scope |

## Contributing

Early contributions should be small and argued. Open an issue before schema, policy, receipt, or threat-model changes. Security reports go through GitHub private vulnerability reporting, never a public issue. See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

Apache-2.0. Copyright 2026 AuditScan.sh. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
