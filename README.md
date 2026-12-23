<div align="center">

# MCPProof

**A local policy gate for MCP traffic.**  
Pin what an MCP server exposes. Gate tool calls and egress. Keep signed receipts you can check offline.

[![CI](https://github.com/auditscan-sh/mcpproof/actions/workflows/ci.yml/badge.svg)](https://github.com/auditscan-sh/mcpproof/actions/workflows/ci.yml)
[![CodeQL](https://github.com/auditscan-sh/mcpproof/actions/workflows/codeql.yml/badge.svg)](https://github.com/auditscan-sh/mcpproof/actions/workflows/codeql.yml)
[![Go](https://img.shields.io/badge/Go-1.26-00ADD8?logo=go&logoColor=white)](go.mod)
[![License](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Status](https://img.shields.io/badge/status-pre--alpha-orange.svg)](docs/STATUS.md)

[Quickstart](#quickstart) · [The policy gate](#the-policy-gate) · [Audit commands](#audit-commands) · [Honest limits](#honest-limits) · [Docs](#documentation)

</div>

> [!NOTE]
> **Pre-alpha.** The runtime paths run today: `lock`, `verify`, `diff`, `import`, pass-through `wrap`, an observe/enforce gate for `tools/call` and manifest responses (stdio and Streamable HTTP), signed receipts bound to recorded facts, a hash-chained decision log, Merkle checkpoints with pinning, offline verification, deterministic replay with optional encrypted transcript recomputation, persistent approvals, registered-value redaction, and CEL policy rules. An executable 23-case corpus, `RESULTS.md`, a built-in advisory scanner, a Semgrep adapter, and a separate AuditScan attest adapter are included. Still ahead: independent external review and the signed `v1.0.0` release. See [STATUS.md](docs/STATUS.md) for the exact line.

<img src="assets/demo.gif" alt="Terminal demo: lock a server, verify it, show drift against another server, reject a tampered lock" width="860">

<sub>Audit-only demo: pin a server, verify it, inspect drift, reject a tampered lock.</sub>

## How it works

MCPProof sits between an MCP client and its MCP servers, locally and over stdio. It pins server identity and tool definitions in `mcp.lock`, evaluates every `tools/call` and manifest response with a deterministic policy over protocol-visible facts, and records each decision as an Ed25519-signed receipt in a hash-chained decision log.

```text
MCP client ── stdio ──▶ mcpproof ── stdio ──▶ MCP server
                           │
                           ├─ mcp.lock       manifest pinning                [works]
                           ├─ policy gate    I1 drift / I2 secret egress /
                           │                 I3 untrusted privileged /
                           │                 I4 egress allowlist            [works, stdio]
                           ├─ receipts       Ed25519 + DSSE, facts-bound     [works]
                           ├─ ledger         Merkle checkpoints + pinning   [works]
                           └─ replay         offline decision recomputation [works]
```

The policy path has no model in it. Records and decisions use normalized facts; registered values never enter receipts or logs in raw form.

## Quickstart

Build from source (Go 1.26):

```sh
git clone https://github.com/auditscan-sh/mcpproof.git
cd mcpproof
go install ./cmd/mcpproof
```

Or `go install github.com/auditscan-sh/mcpproof/cmd/mcpproof@v0.1.0-alpha`. A distroless `Dockerfile` is included for version and lock-file checks (`docker build -t mcpproof . && docker run --rm mcpproof version`).

Pin and check the included fixture server:

```sh
# 1. Pin what the server advertises
mcpproof lock --id notes --yes -- python fixtures/servers/notes/server.py

# 2. Check the lock and the live server against it
mcpproof verify

# 3. See what drift looks like against a different server
mcpproof diff --lock mcp.lock -- node fixtures/servers/time/server.mjs

# 4. Check lock integrity without starting any server
mcpproof verify --no-live
```

## The policy gate

With `--policy`, `wrap` stops being a pass-through relay and enforces the four invariants over MCP stdio traffic:

```sh
mcpproof wrap --observe \
  --policy fixtures/policy/example.yaml \
  --registry fixtures/registry/canary.json \
  --lock mcp.lock --server notes \
  --state-dir .mcpproof \
  -- python fixtures/servers/notes/server.py
```

Drop `--observe` to enforce. `--observe` records decisions and receipts with `enforcing:false` and forwards everything; enforce mode denies, requires approval, and blocks with JSON-RPC errors:

| Invariant | What the gate does | Enforcement scope today |
| --- | --- | --- |
| **I1 Manifest drift = deny** | `initialize` must match locked server name/version; `tools/list` is re-hashed and compared; calls to tools absent from the lock are denied | `initialize`, `tools/list`, `tools/call` name |
| **I2 Secret to egress = deny** | Registered values in tool arguments or name paired with an extracted destination are denied unless a local declassification approval is recorded (`declassify` + `allow` receipts with `approval_ref`) | `tools/call` arguments, tool name |
| **I3 Untrusted output to privileged tool = require approval** | After untrusted output is seen, privileged or gated tools require local approval (`approve` + `allow` receipts). No approval channel means the call is blocked | Session trust watermark after tool/resource results and server requests/notifications |
| **I4 Egress outside allowlist = deny** | URLs, markdown links/images, email/mailto, shell redirections, and private-range IP hosts are checked against policy | `tools/call` arguments |
| **Write-ahead recording** | Every decision is appended with fsync to `<state-dir>/decisions.jsonl` with its normalized facts before forwarding. Append failure blocks protected actions with `-32022` (`LEDGER_UNAVAILABLE`) in enforce mode | All gate decisions |

JSON-RPC error codes in enforce mode: `-32020` policy denied, `-32021` approval required, `-32022` ledger unavailable. Every decision receipt is independently verifiable:

```sh
mcpproof verify-receipt --state-dir .mcpproof --json <receipt-file>
```

`<receipt-file>` can be a receipt JSON object or one log line from `decisions.jsonl`. The verifier checks the receipt hash, key id, and Ed25519 signature over DSSE PAE, entirely offline.

Verify the whole ledger, pin a Merkle checkpoint, and replay the decisions:

```sh
mcpproof verify-ledger --state-dir .mcpproof
mcpproof checkpoint pin --state-dir .mcpproof --out checkpoint.pin.json
mcpproof verify-ledger --state-dir .mcpproof --pinned-checkpoint checkpoint.pin.json
mcpproof replay --state-dir .mcpproof --policy fixtures/policy/example.yaml \
  --registry fixtures/registry/canary.json
```

Keep `checkpoint.pin.json` outside the ledger's write scope. With a pinned checkpoint, `verify-ledger` detects truncation and rewritten prefixes; without one it reports `no_anti_truncation_without_pinned_checkpoint`. `replay` checks the facts-to-receipt `event_hash`, re-evaluates each recorded facts document under the pinned policy and registry, and accepts an approval-backed `allow` only with an earlier matching `approve` or `declassify` event inside the policy's method and clock window.

Runtime options layered on the same gate:

- **Persistent approvals:** approvals are stored in `<state-dir>/approvals.jsonl` (fsynced, 0600) and reused for later calls within the policy's scope (`call`, `session`, or `value`), method, and TTL. Reused allows keep the original `approval_ref` and replay validates them against the earlier approval event.
- **Registered-value redaction:** with `redaction: {enabled: true}` a policy can turn an otherwise-allowed I2 secret-egress call into `redact`; the gate replaces literal registered values in outbound tool name/arguments with `<vref_...>` placeholders before forwarding and records a `redact` receipt. I1, I4, default-deny, and I3 approval requirements still win.
- **CEL rules:** policy `rules[].when` expressions are compiled with `cel-go` against `facts` (must return bool), evaluated in order after hard I1/I2/I4 checks and before the tool table/I3/default handling. Compile errors refuse the policy; runtime errors or non-bool results fail closed as `policy.rule_error`.
- **Encrypted raw transcripts:** `wrap --transcript-store PATH [--transcript-key PATH]` writes one AES-256-GCM encrypted record per receipt (fsynced, separate from facts/receipts/logs; default key `<state-dir>/transcript.key`, mode 0600). `replay --recompute-facts --lock mcp.lock [--server ID]` decrypts the store, re-extracts facts from each raw frame with the same extraction code, compares the recomputed digest with the recorded facts, then replays. Wrong keys, tampered ciphertext, missing records, or altered frames fail closed and are reported per entry.
- **Streamable HTTP:** `wrap --policy ... --http-listen 127.0.0.1:PORT --upstream URL` serves `/mcp` (POST single JSON-RPC messages, GET SSE streams, DELETE) and relays JSON and event-stream responses through the same gate, receipts, ledger, approvals, and optional transcript store. Loopback is required by default (`--http-allow-remote` opts out); JSON-RPC batches, malformed bodies, and oversize bodies are rejected before forwarding.

See [docs/CLI.md](docs/CLI.md) for the policy and registry formats, state files, and flags; [docs/FACTS.md](docs/FACTS.md) for extraction and fact semantics; and [docs/adr/](docs/adr/) for the architecture decisions.

## Audit commands

| Command | What it does |
| --- | --- |
| `mcpproof lock [flags] -- <cmd>` | Starts an MCP stdio server, reads its identity and `tools/list`, hashes each tool, and records an approved entry in `mcp.lock`. A changed existing entry needs `--update` plus approval (`--yes` or a TTY prompt). |
| `mcpproof verify [flags]` | Verifies `mcp.lock` self-integrity, then launches the stored server command (or one after `--`) and compares identity and tools. Exit `1` on drift. `--no-live` checks the lock file only. |
| `mcpproof diff [flags]` | Same live comparison as `verify`, but informational: exits `0` when the comparison completes and reports each drift with a severity (`critical`, `high`, `medium`, `low`). |
| `mcpproof import --format yash-snapshot --input <file>` | Experimental import of a `mcplock` snapshot (MIT, snapshot format v1). Recomputes hashes from the recorded raw fields and marks identity fields with placeholders. |
| `mcpproof wrap [flags] -- <cmd>` | Without `--policy`: pass-through relay. With `--policy`: observe or enforce the policy gate (stdio, or Streamable HTTP with `--http-listen/--upstream`; `--transcript-store` adds encrypted raw transcripts). Messages over `--max-message-bytes` (default 4 MiB) get JSON-RPC error `-32010`. |
| `mcpproof verify-receipt [flags] <file>` | Offline verification of a signed receipt or decision-log line. |
| `mcpproof verify-ledger [flags]` | Verifies receipt signatures, chain, and Merkle root; compares against a pinned checkpoint when given. |
| `mcpproof checkpoint pin --out <file>` | Signs a Merkle checkpoint of the current decision log for pinning outside the ledger. |
| `mcpproof replay --policy <yaml> [--registry <json>]` | Recomputes decisions from recorded facts and compares them with signed receipts; `--recompute-facts` re-extracts facts from the encrypted transcript store first. |
| `mcpproof analyze [--analyzer builtin\|semgrep\|external] <dir>` | Runs an optional advisory analyzer; evidence is advisory or review_only and never authorizes a call. |
| `mcpproof eval [--out RESULTS.md] [--raw-dir DIR]` | Runs the embedded executable corpus through fresh gates, verifies receipts, and reports measured results. |
| `mcpproof version [--json]`, `mcpproof help [topic]` | Version and help. |

All commands take `--json` where noted in the CLI reference. Exit codes are `0` success, `1` failure or drift (for `verify`), and `2` usage error.

### What gets pinned

For every tool, `mcp.lock` stores separate hashes for the description, input schema, output schema, annotations, and the complete canonical tool object. The server name, version, and negotiated protocol revision are pinned too. Hashes use RFC 8785 canonical JSON and SHA-256.

Drift is classed by review priority:

| Severity | Examples |
| --- | --- |
| `critical` | server identity changed; a behavioral annotation hint flipped (`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`) |
| `high` | description, input schema, or output schema changed; new tool added |
| `medium` | tool removed; annotations changed without a hint flip |
| `low` | title or other metadata changed |

The audit path has been smoke-tested against six public npm MCP servers (filesystem, memory, sequential-thinking, everything, postgres, puppeteer), and the gate is exercised against the included fixtures.

### Evaluation and analyzers

The executable corpus v1 locks 19 attack cases and 4 benign cases against one synthetic fixture. Measured results and raw per-case outputs are in [RESULTS.md](RESULTS.md) and `eval/results/v1/raw/`; the pre-registration is in [PREREG.md](PREREG.md). Current run: 23/23 cases pass, 19/19 attack expectations met, 0/4 benign false positives, 0 raw registered-value leaks. Measured in-process decision latency (policy, signing, synchronous JSONL append with fsync) was p50 8.364 ms / p95 57.643 ms / p99 74.476 ms, so the pre-registered p99 <= 25 ms target was **MISSED** on that host and is reported as such. Numbers are from an in-process fixture harness, not a proxy throughput benchmark.

Optional analyzers are advisory evidence only:

```sh
mcpproof analyze --json fixtures/servers/notes        # built-in light scanner
mcpproof analyze --analyzer semgrep fixtures/servers/notes
```

`adapters/auditscan/` is a separate external-process adapter (Apache-2.0, no AuditScan code, never invokes `auditscan scan`): it runs the account-free `attest --sign-key` and `verify --public-key` path, maps bounded `findings` to advisory evidence and `review_finding_ids`/`review_candidates` to review-only evidence, and marks `producer_verified` true only when a pinned key verifies. Analyzer failure is recorded, never converted into an allow.

## Honest limits

These are part of the design, not footnotes.

- **Registered values only.** Detection covers values in the registry and fields visible on the wire, matched literally. Paraphrased, encoded, transformed, or unregistered data is outside the claim. MCPProof does not do semantic information-flow control over arbitrary model text.
- **MCP traffic only.** A server that runs without a sandbox can exfiltrate through paths MCPProof never sees. Host and container sandboxing is complementary and out of scope.
- **Current gate scope is tools/call and manifest responses.** Resource, prompt, sampling, and elicitation payloads only raise the trust watermark; they are not parsed for registered values or destinations yet. I2/I4 inspect tool arguments and the tool name only.
- **The watermark is exposure, not dataflow.** Once untrusted output has appeared in a session, later calls in that session carry the label. Influence that crosses sessions or leaves no trace in mediated fields is not tracked.
- **Local approval is not identity.** An approval record says which local method approved (`tty:local-user`, `--yes`), not which person did it. Approvals can persist across calls in a state directory within the policy scope, local method, and TTL; replay validates them against earlier approval events.
- **The decision log is locally signed, not externally anchored.** A hash chain and Merkle checkpoint prove integrity and order of entries present. Detecting rollback or truncation requires a pinned checkpoint stored outside the ledger's write scope; without one, `verify-ledger` reports `no_anti_truncation_without_pinned_checkpoint`. A key holder can sign a rewritten history. External transparency-log anchoring is out of scope.
- **Replay proves the decision step; recompute additionally checks extraction.** `replay` alone recomputes decisions from recorded, receipt-bound facts under the pinned policy and registry. Raw transcripts are stored only when explicitly enabled (`--transcript-store`), encrypted with a local AES-256-GCM key, and `replay --recompute-facts` re-extracts facts from decrypted records and compares them before replay. Recomputation uses context stored in each encrypted record (clock, prior approvals, watermark, lock/policy/registry digests); it does not prove that omitted or non-decision frames were irrelevant.
- **Redaction and CEL rules are bounded.** Redaction replaces literal registered values only in outbound `tools/call` name/arguments when the call is otherwise allowed; it does not rewrite server responses or catch encoded/paraphrased/unregistered data. CEL rules see only the normalized facts document; compile errors refuse the policy and runtime errors fail closed.
- **HTTP mode is a local proxy without its own auth.** It binds loopback unless `--http-allow-remote` is given, rejects batches and malformed/oversize bodies, and runs one gate/session per proxy instance. `Mcp-Session-Id` and client headers are relayed; the proxy does not add upstream authentication or multi-tenant isolation.
- **The demo numbers are an in-process corpus, not a proxy benchmark.** 23 deterministic cases on one synthetic fixture exercise implemented invariants; they do not establish coverage of real servers or throughput. The pre-registered p99 latency target was missed on the recorded host and is published as missed.
- **Analyzer evidence is advisory only.** Built-in, Semgrep, and the separate AuditScan adapter produce advisory or review-only evidence; none can authorize a call. The AuditScan adapter never invokes `auditscan scan`, uses only the account-free attest/verify path, and marks producer verification only with a pinned key.
- **Pass-through `wrap` and report commands enforce nothing.** Only `wrap --policy` enforces, and `--observe` never blocks. Audit-only commands check manifests.

The full reasoning, guarantees, and falsifiers live in [THESIS.md](docs/THESIS.md) and [THREAT_MODEL.md](docs/THREAT_MODEL.md).

## Check the tree

```sh
go test ./...                       # wire, proxy, client, gate, policy, evidence, JCS, lock, lockfile, CLI
python scripts/validate_schemas.py  # needs: pip install "jsonschema>=4.20,<5"
python scripts/fixture_smoke.py     # needs Python 3.10+ and Node 20
```

CI runs the same checks plus `go vet`, `gofmt`, `go test -race`, and a short fuzz smoke on the frame decoder.

## Documentation

| Document | What is in it |
| --- | --- |
| [Status](docs/STATUS.md) | What exists, what does not, and how to check the tree |
| [CLI reference](docs/CLI.md) | Commands, gate flags, policy/registry files, receipts, JSON output, CI usage |
| [Facts spec](docs/FACTS.md) | Labels, extraction rules, approvals, and normalized decision facts |
| [Thesis](docs/THESIS.md) | Why prompt injection is treated as a capability and flow problem |
| [Threat model](docs/THREAT_MODEL.md) | Trust boundaries, in-scope adversaries, guarantees, failure semantics |
| [Related work](docs/RELATED_WORK.md) | Prior art (including pipelock), verified licenses, and the working claim |
| [Schemas](schemas/README.md) | Draft contracts for AgentWire events, `mcp.lock`, policy, receipts, ledger, analyzers |
| [ADRs](docs/adr/) | Go core, replay facts, keyed commitments, durability and fail-closed rules, policy purity, checkpoint pinning, registry digest auto-binding, facts-to-receipt binding, runtime features, encrypted transcripts, HTTP transport |
| [Review packet](docs/REVIEW_PACKET.md) | What reviewers should attack, how to run it, and known constraints |
| [RESULTS.md](RESULTS.md) / [PREREG.md](PREREG.md) | Measured corpus v1 results, raw outputs, and frozen thresholds |
| [AuditScan adapter](adapters/auditscan/README.md) | Optional external analyzer adapter contract and limits |
| [Fixtures](fixtures/README.md) | Reference MCP servers, example policy, synthetic canary registry |
| [Contributing](CONTRIBUTING.md) | Issues, PR expectations, formatting, tests, commits |
| [Security](SECURITY.md) | Private vulnerability reporting and scope |

## Contributing

Early contributions should be small and argued. Open an issue before schema, policy, receipt, or threat-model changes. Security reports go through GitHub private vulnerability reporting, never a public issue. See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

Apache-2.0. Copyright 2026 AuditScan.sh. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
