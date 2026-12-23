<div align="center">

# MCPProof

**A local policy gate for MCP traffic.**  
Pin what an MCP server exposes. Gate the tool calls and egress that leave the agent. Keep signed receipts you can check offline.

[![CI](https://github.com/auditscan-sh/mcpproof/actions/workflows/ci.yml/badge.svg)](https://github.com/auditscan-sh/mcpproof/actions/workflows/ci.yml)
[![Go](https://img.shields.io/badge/Go-1.26-00ADD8?logo=go&logoColor=white)](go.mod)
[![License](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Status](https://img.shields.io/badge/status-pre--alpha-orange.svg)](docs/STATUS.md)

[How it works](#how-it-works) · [What works today](#what-works-today) · [The four invariants](#the-four-invariants) · [Honest limits](#honest-limits) · [Docs](#documentation)

</div>

> [!NOTE]
> **Pre-alpha.** This repository is a working Go foundation, not a finished firewall. `mcpproof wrap` relays stdio traffic and caps message size. It enforces nothing yet. Enforcement, receipts, the ledger, and `lock`/`verify` are still ahead of us. See [STATUS.md](docs/STATUS.md) for the exact list.

## How it works

MCPProof is a local proxy that sits between an MCP client and its MCP servers over stdio. The finish line for `v1` is a single Go binary that:

- **pins** tool definitions and server identity in `mcp.lock`;
- **decides** every tool call with a deterministic policy over protocol-visible fields and registered values;
- **records** a signed receipt for each decision, chained into an append-only ledger;
- **replays** any decision later from the recorded normalized facts, online or off.

The policy path has no model in it. A stochastic model gets a deterministic gate, and the gate can show its work.

```text
MCP client ── stdio ──▶ mcpproof ── stdio ──▶ MCP server
                           │
                           ├─ mcp.lock      manifest pinning
                           ├─ policy        deterministic decisions
                           ├─ receipts      signed Ed25519 + DSSE records
                           └─ ledger        hash chain + Merkle checkpoints
```

Only the proxy is wired up so far. The layers beside it are schemas and library code today; see the table below.

## What works today

Pre-alpha, but it builds and runs:

```sh
git clone https://github.com/auditscan-sh/mcpproof.git
cd mcpproof

go run ./cmd/mcpproof version --json
go run ./cmd/mcpproof wrap -- python fixtures/servers/notes/server.py
```

`mcpproof wrap [--max-message-bytes N] -- <command> [args...]` starts the child server and relays newline-delimited JSON-RPC frames in both directions.

- Child stdout is relayed byte for byte, including CRLF framing and unknown fields.
- Messages over the cap (default 4 MiB) are drained and answered with a JSON-RPC error, code `-32010`. No silent truncation, no partial frames.
- Exit codes: `0` success, `1` child or runtime failure, `2` usage error.
- `version [--json]` and `help [topic]` do what they say.

| Area | State |
| --- | --- |
| CLI: `version`, `help`, pass-through `wrap` | **Works** |
| Wire layer: JSON-RPC framing, parser preserving unknown fields, fuzzed decoder | **Works** |
| Protocol registry and conformance transcripts (4 revisions) | **Works** |
| RFC 8785 canonicalization and tool manifest hashing + drift classification | **Library only**, not wired to the CLI |
| Draft schemas and examples for lockfile, policy, receipt, ledger, analyzer | **Draft** ([schemas/](schemas/README.md)) |
| `lock`, `verify`, `diff`, and `mcp.lock` I/O | Planned |
| Observe and enforce modes, approvals, receipts, ledger, replay | Planned |
| Streamable HTTP proxy, analyzer plugins | Planned |

## The four invariants

These are the rules the policy engine is being built around. None are enforced yet.

1. **Manifest drift is denied.** Tool definitions, schemas, annotations, and server identity are hash-pinned separately in `mcp.lock`. A changed or new tool needs re-approval. Denials are recorded.
2. **Secret to egress is denied.** Registered secrets and canaries leaving through tool arguments, URLs, markdown links or images, mail, or shell destinations are blocked unless a recorded approval, scoped and expiring, declassifies them.
3. **Untrusted output into a privileged tool requires approval.** Tool results, resources, and external content carry their trust label; feeding them to a write, shell, network, or other privileged tool triggers an approval gate.
4. **Egress outside the allowlist is denied.** Destinations parsed from protocol-visible arguments have to match policy.

Labels cover protocol-visible fields and values you register. Nothing here reads model internals, guesses at free text, or asks one model to police another.

## Honest limits

These are part of the design, not footnotes.

- **Registered values only.** Detection covers values in the secret registry and fields visible on the wire. Paraphrased, encoded, or unregistered data is outside the claim. MCPProof does not do semantic information-flow control over arbitrary model text.
- **MCP traffic only.** A server that runs without a sandbox can exfiltrate through paths MCPProof never sees. Host and container sandboxing is complementary and out of scope.
- **Local approval is not identity.** An approval record says which local method approved (for example, a TTY prompt), not which person did it.
- **A local ledger does not prove completeness by itself.** A signed hash chain and Merkle checkpoint prove integrity and order of entries that are present. Detecting rollback or truncation needs a checkpoint pinned somewhere the ledger's owner cannot rewrite. External anchoring is out of scope.
- **Pass-through `wrap` enforces none of the above.** It relays and size-caps messages. Do not deploy it as a control yet.

The full reasoning, guarantees, and falsifiers live in [THESIS.md](docs/THESIS.md) and [THREAT_MODEL.md](docs/THREAT_MODEL.md).

## Check it

From the repository root:

```sh
go test ./...                     # wire, proxy, protocol, JCS, lock hashing
python scripts/validate_schemas.py  # needs: pip install "jsonschema>=4.20,<5"
python scripts/fixture_smoke.py     # needs Python 3.10+ and Node 20
```

CI runs the same checks plus `go vet`, `gofmt`, `go test -race`, and a short fuzz smoke on the frame decoder.

## Documentation

| Document | What is in it |
| --- | --- |
| [Status](docs/STATUS.md) | What exists, what does not, and how to check the tree |
| [Thesis](docs/THESIS.md) | Why prompt injection is treated as a capability and flow problem |
| [Threat model](docs/THREAT_MODEL.md) | Trust boundaries, in-scope adversaries, guarantees, and failure semantics |
| [Related work](docs/RELATED_WORK.md) | Prior art (including pipelock), verified licenses, and the working claim |
| [Schemas](schemas/README.md) | Draft v1 contracts for AgentWire events, `mcp.lock`, policy, receipts, ledger, analyzers |
| [ADR 0001](docs/adr/0001-go-core.md) | Go core, single binary, minimal dependencies |
| [Fixture servers](fixtures/README.md) | Two zero-dependency MCP stdio servers used for conformance checks |
| [Contributing](CONTRIBUTING.md) | Issues, PR expectations, formatting, tests, and commits |
| [Security](SECURITY.md) | Private vulnerability reporting and scope |

## Contributing

Early contributions should be small and argued. Open an issue before schema, policy, receipt, or threat-model changes. Security reports go through GitHub private vulnerability reporting, never a public issue. See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

Apache-2.0. Copyright 2026 AuditScan.sh. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
