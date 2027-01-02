<div align="center">
  <img src="assets/logo.png" alt="MCPProof" width="72">
  <h1>MCPProof</h1>
  <p><strong>Know what your MCP servers expose. Control what your agents can do.</strong></p>

[![CI](https://github.com/auditscan-sh/mcpproof/actions/workflows/ci.yml/badge.svg)](https://github.com/auditscan-sh/mcpproof/actions/workflows/ci.yml)
[![CodeQL](https://github.com/auditscan-sh/mcpproof/actions/workflows/codeql.yml/badge.svg)](https://github.com/auditscan-sh/mcpproof/actions/workflows/codeql.yml)
![Go 1.26](https://img.shields.io/badge/Go-1.26-00ADD8?logo=go&logoColor=white)
[![Apache 2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
</div>

MCPProof is a local policy gateway for the Model Context Protocol. It sits between your MCP client and its servers, checks what the agent is about to do, and records each decision in a signed ledger you can verify offline.

No model calls on the decision path. No cloud account. Apache-2.0, single Go binary.

## What it checks

Four deterministic rules sit in front of every tool call:

- **Manifest drift** - the server's identity, tool descriptions, schemas or annotations changed after it was locked.
- **Secret egress** - a registered literal value is leaving with a destination (URL, email, markdown link, shell redirect).
- **Untrusted output** - tool output or resource content has been seen, and a privileged tool now needs local approval.
- **Egress allowlist** - a destination is not on the policy's allowlist, including link previews and private IP ranges.

On top of that: CEL rules, cumulative `limits[]`, argument facts, session history, redaction, and scoped local approvals.

## Demo

Try the local, synthetic [MCPProof demo](https://github.com/auditscan-sh/mcpproof-demo-support): a scripted support-agent run that shows the gate blocking injected calls, approving a legitimate refund, and producing signed receipts you can verify offline. See the [hosted sample report](https://auditscan.sh/guides/mcpproof-demo.html) for the output, or download a prebuilt archive from the [demo releases page](https://github.com/auditscan-sh/mcpproof-demo-support/releases/latest); no Go, Node or npm install is needed to run the demo.

## Install

### npm

Requires Node.js 20+.

```bash
npm install -g @auditscan-sh/mcpproof
```

Or run it without installing:

```bash
npx -y @auditscan-sh/mcpproof --help
```

### Go install

Requires Go 1.26.

```bash
go install github.com/auditscan-sh/mcpproof/cmd/mcpproof@latest
```

### Prebuilt archives

Linux (x64, arm64), macOS (x64, arm64) and Windows (x64) archives are on [Releases](https://github.com/auditscan-sh/mcpproof/releases).

## Quick start

The examples below use the fixture servers and policies from a repository checkout:

```bash
git clone https://github.com/auditscan-sh/mcpproof.git
cd mcpproof
```

Pin a server's manifest once:

```bash
mcpproof lock --id notes --yes -- python fixtures/servers/notes/server.py
mcpproof verify
```

Put the gate in front of it. Start in observe mode; it records everything and forwards everything.

```bash
mcpproof wrap --observe \
  --policy fixtures/policy/example.yaml \
  --registry fixtures/registry/canary.json \
  --lock mcp.lock --server notes \
  --state-dir .mcpproof \
  -- python fixtures/servers/notes/server.py
```

Drop `--observe` to enforce. A denied call is never forwarded, and the receipt is written before an allowed call moves on.

| Error | Meaning |
|---|---|
| `-32020` | Policy denied |
| `-32021` | Approval required |
| `-32022` | Ledger write failed |

## Adopt your current setup

`inventory` looks at local MCP client configs without writing anything. `adopt` rewrites stdio entries to run through `mcpproof wrap`, with a backup, a lock and a conservative policy per server.

```bash
mcpproof doctor                                  # check configs and next steps
mcpproof inventory
mcpproof adopt --client claude-desktop           # dry run
mcpproof adopt --client claude-desktop --apply
```

Remote HTTP entries and Codex TOML are left alone. See [docs/CLI.md](docs/CLI.md) for the full flag list.

## HTTP proxy

For Streamable HTTP servers, `wrap` runs as a local proxy:

```bash
mcpproof wrap \
  --policy mcp/policy.yaml \
  --http-listen 127.0.0.1:8765 \
  --upstream http://127.0.0.1:9000/mcp \
  --http-token "$MCPPROOF_HTTP_TOKEN"
```

It handles legacy `Mcp-Session-Id` sessions and stateless MCP `2026-07-28` requests (`server/discover`, MRTR `input_required`/`inputResponses`, `subscriptions/listen`). Use `--upstream-bearer-env NAME` when the upstream needs its own Bearer token.

## Evidence

Every decision becomes a signed receipt in `decisions.jsonl`. Entries are hash-chained; checkpoints are Merkle roots signed with the local Ed25519 key.

```bash
mcpproof verify-ledger --state-dir .mcpproof
mcpproof checkpoint pin --state-dir .mcpproof --out checkpoint.json
mcpproof verify-ledger --state-dir .mcpproof --pinned-checkpoint checkpoint.json
mcpproof replay --state-dir .mcpproof \
  --policy fixtures/policy/example.yaml \
  --registry fixtures/registry/canary.json
```

`replay --recompute-facts` re-extracts facts from the optional encrypted transcript store before replaying. `mcpproof report` summarizes a ledger; `mcpproof export-bundle` writes a portable ZIP with the ledger, public key, checkpoint, receipts and redacted report. A checkpoint has to live outside the state directory if you want to detect truncation.

## Policies

Local policy wins. When `--policy` is absent, `wrap` can verify a signed policy pack (`--policy-pack` or `--policy-pack-dir`) with a pinned key and use it as the runtime policy. Rejected packs fall back to a conservative deny-by-default baseline.

```bash
mcpproof policy init --lock mcp.lock --server notes --out policy.yaml
mcpproof policy suggest --state-dir .mcpproof --name notes --out policy.yaml
mcpproof policy validate policy.yaml
mcpproof policy test --policy policy.yaml --cases policy.tests.yaml
```

Starter policies live under [policies/](policies/). Policy packs and the AuditScan wire contract are in [docs/AUDITSCAN_API.md](docs/AUDITSCAN_API.md).

## Inspect skills and MCP servers

`inspect` is a static preflight. It does not execute code or contact the network.

```bash
mcpproof inspect --json path/to/skill-or-mcp
mcpproof inspect --json --policy-out skill-policy.json path/to/skill-or-mcp
```

It reports capabilities, file:line evidence, a coarse risk band and limitations. It never claims a target is "malicious" or "safe". With `--auditscan-url` and `--api-key` it can request a signed AuditScan report; if the service or key is unavailable it falls back to the local report.

The optional OpenCode V2 guard plugin lives in [integrations/opencode-plugin/](integrations/opencode-plugin/). It strips secret env vars from shell hooks, blocks or redacts known secret literals in tool input and results, and can enforce a conservative skill policy.

An optional Docker or Podman sandbox is available with `wrap --sandbox docker --sandbox-image IMAGE` (or `podman`). It defaults to `--network none`, read-only root and dropped capabilities. The image is up to you to pin.

## Evaluation

The embedded v3 corpus has 23 deterministic cases (19 attack, 4 benign). On the recorded run: 23/23 passed, 0 registered-value leaks in decision logs, p99 decision latency 7.733 ms in-process. That is a fixture harness, not a real-world benchmark or a survey of MCP servers. Numbers and raw output are in [RESULTS.md](RESULTS.md) and [PREREG.md](PREREG.md).

## Limits

MCPProof is narrow on purpose. It matches literal registry values, not encoded, paraphrased or unregistered data. It inspects documented MCP text fields, not non-text blobs, notifications or unlisted fields. The trust watermark tracks exposure, not semantic dataflow. Local approval records the method, not the person. `wrap --observe` records but never blocks.

Read [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) and [docs/FACTS.md](docs/FACTS.md) before relying on it for anything important. An independent external human security review has not been completed.

## Docs

- [CLI reference](docs/CLI.md)
- [Threat model](docs/THREAT_MODEL.md)
- [Facts and decision semantics](docs/FACTS.md)
- [Design rationale](docs/THESIS.md) and [ADRs](docs/adr/)
- [Review packet](docs/REVIEW_PACKET.md)
- [Schemas](schemas/)
- [Field guide](https://auditscan.sh/guides/mcpproof.html)

## Contributing

Small, focused PRs are welcome. Open an issue before changing policy semantics, schemas, receipt formats or security claims so we can argue about the approach before you spend time on code. Typos and small fixes can go straight to a PR. Report vulnerabilities through GitHub private vulnerability reporting, not public issues. Contributions are Apache-2.0.

## Contributors

See [CREDITS.md](CREDITS.md). Mukul Kumar ([@mukul-kumar-mishra](https://github.com/mukul-kumar-mishra)) is the contributing architect and backend engineer.

## License

Apache-2.0. Copyright 2026 [AuditScan.sh](https://auditscan.sh/).
