<div align="center">
  <img src="assets/logo.png" alt="MCPProof" width="128">
  <h1>MCPProof</h1>
  <p>A local policy gate and evidence ledger for MCP traffic.</p>
  <p>
    <a href="https://github.com/auditscan-sh/mcpproof/actions/workflows/ci.yml"><img src="https://github.com/auditscan-sh/mcpproof/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
    <a href="https://github.com/auditscan-sh/mcpproof/actions/workflows/codeql.yml"><img src="https://github.com/auditscan-sh/mcpproof/actions/workflows/codeql.yml/badge.svg" alt="CodeQL"></a>
    <a href="go.mod"><img src="https://img.shields.io/badge/Go-1.26-00ADD8?logo=go&logoColor=white" alt="Go 1.26"></a>
    <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-blue.svg" alt="Apache-2.0"></a>
  </p>
</div>

MCPProof sits between an MCP client and its servers. It pins what each server exposes, checks tool calls and manifest responses against a deterministic policy, and records every decision as a signed receipt in an append-only ledger. Nothing in the decision path calls a model.

The runtime is pre-alpha. The audit commands, stdio gate, Streamable HTTP proxy, ledger, replay, analyzers and evaluation corpus are implemented and tested. Independent security review and the first stable release are still ahead; see [docs/STATUS.md](docs/STATUS.md).

<div align="center">
  <img src="assets/arch.png" alt="MCPProof between an MCP client and MCP servers, producing evidence that can be verified offline" width="840">
  <br>
  <sub>Requests pass through the gate. Every decision becomes evidence you can verify later, offline.</sub>
</div>

## Why this exists

Prompt injection is usually framed as a detection problem: catch the bad instruction before the model follows it. That framing has a hard ceiling. Untrusted text arrives through tool results and resources, the model is stochastic, and there are endless ways to paraphrase or encode an instruction.

The event that matters is smaller and observable: which tool is called, with what arguments, against which server, and where data leaves. When those appear in protocol-visible fields they can be checked deterministically at the MCP boundary. MCPProof enforces four rules there:

- Manifest drift is denied. Server identity, tool descriptions, schemas and annotations are pinned in `mcp.lock`; a changed or unknown tool needs re-approval.
- Registered values cannot reach egress. A value from the local registry paired with an extracted destination is denied unless a scoped local approval declassifies it, or the policy redacts it.
- Untrusted output cannot drive a privileged tool without approval. A per-session trust watermark turns `tool_output` and external content into an approval requirement for privileged or gated tools.
- Destinations outside the policy allowlist are denied, including markdown link previews, shell redirections and private-range IPs.

Registered values are matched literally in protocol-visible fields. This is not semantic information-flow control, and it is not a sandbox.

## Quickstart

Go 1.26 is required. Build from source:

```sh
git clone https://github.com/auditscan-sh/mcpproof.git
cd mcpproof
go install ./cmd/mcpproof
```

A distroless `Dockerfile` is included for lock-file checks and version calls:

```sh
docker build -t mcpproof .
docker run --rm mcpproof version
```

> Pin the included notes fixture. `lock` starts it, reads `initialize` and `tools/list`, hashes each tool, and writes `mcp.lock`.

```sh
mcpproof lock --id notes --yes -- python fixtures/servers/notes/server.py
```

> `verify` checks the lock and compares a live server with it. `diff` reports drift without failing the build. `--no-live` checks only the lock file.

```sh
mcpproof verify
mcpproof diff --lock mcp.lock -- node fixtures/servers/time/server.mjs
mcpproof verify --no-live
```

<div align="center">
  <img src="assets/demo.gif" alt="Terminal demo: pin a server, verify it, inspect drift and reject a tampered lock" width="760">
  <br>
  <sub>Pinning, verification, drift and tamper detection in the terminal.</sub>
</div>

## Running the gate

Pass `--policy` to `wrap` and it stops being a plain relay. `--observe` records decisions without blocking; dropping it enables enforcement.

> Start in observe mode and send MCP traffic over stdin/stdout. The fixture policy allows an example host, denies untrusted writes without approval and treats shell/link-preview/private-range egress as deny.

```sh
mcpproof wrap --observe \
  --policy fixtures/policy/example.yaml \
  --registry fixtures/registry/canary.json \
  --lock mcp.lock --server notes \
  --state-dir .mcpproof \
  -- python fixtures/servers/notes/server.py
```

In enforce mode the gate returns JSON-RPC errors for blocked calls. `-32020` means policy denied, `-32021` approval required, and `-32022` the ledger write failed. A decision is appended with its facts to `<state-dir>/decisions.jsonl` and fsynced before the call is forwarded.

> Verify one receipt, then the ledger. `checkpoint pin` writes a signed Merkle checkpoint; keep it outside the ledger directory so later truncation or a rewritten prefix can be detected. `replay` re-evaluates the recorded facts under the same policy and registry.

```sh
mcpproof verify-receipt --state-dir .mcpproof --json <receipt-file>
mcpproof verify-ledger --state-dir .mcpproof
mcpproof checkpoint pin --state-dir .mcpproof --out checkpoint.pin.json
mcpproof verify-ledger --state-dir .mcpproof --pinned-checkpoint checkpoint.pin.json
mcpproof replay --state-dir .mcpproof \
  --policy fixtures/policy/example.yaml \
  --registry fixtures/registry/canary.json
```

Without a pinned checkpoint, `verify-ledger` reports `no_anti_truncation_without_pinned_checkpoint`. The chain proves order and integrity of the entries that are present; the pin is what makes a missing tail visible.

### Other gate options

- Persistent approvals live in `<state-dir>/approvals.jsonl`, scoped by policy to `call`, `session` or `value`, the local method, and TTL. Reused approvals keep the original `approval_ref`, and `replay` checks them against the earlier approval event.
- `redaction: {enabled: true}` turns an otherwise-allowed I2 secret-egress call into `redact`: literal registered values in the tool name and arguments are replaced with `<vref_...>` placeholders before forwarding. Hard I1/I4 checks and default-deny still win.
- `rules[].when` are CEL expressions over the normalized `facts` document. They run in order after I1/I2/I4 and before the tool table and I3/default handling. Compile errors reject the policy; runtime errors fail closed as `policy.rule_error`.
- `wrap --transcript-store PATH [--transcript-key PATH]` writes one AES-256-GCM encrypted record per receipt. `replay --recompute-facts --lock mcp.lock` decrypts the store, re-extracts facts from each raw frame with the gate's extraction code, compares digests, then replays. Wrong keys, tampered records and missing entries fail closed.
- Streamable HTTP mode uses `wrap --policy ... --http-listen 127.0.0.1:8765 --upstream URL`. It serves `/mcp` for single JSON-RPC POSTs, JSON responses and GET SSE streams through the same gate, receipts, ledger and optional transcript store. Batch requests are rejected and loopback binding is required unless `--http-allow-remote` is passed.

The full flag and file reference is in [docs/CLI.md](docs/CLI.md).

## Audit commands

| Command | Purpose |
| --- | --- |
| `mcpproof lock` | Pin a live stdio server's identity and tool manifest in `mcp.lock` after approval. |
| `mcpproof verify` | Check lock integrity and compare a live server with its pin. Exits `1` on drift. |
| `mcpproof diff` | Same comparison as `verify`, but informational with per-drift severity. |
| `mcpproof import --format yash-snapshot` | Experimental importer for `yash161004/mcplock` snapshots. |
| `mcpproof wrap` | Pass-through relay, policy gate, or Streamable HTTP proxy. |
| `mcpproof verify-receipt` | Verify one Ed25519/DSSE receipt offline. |
| `mcpproof verify-ledger` | Verify receipt signatures, chain order, Merkle root and optional pinned checkpoint. |
| `mcpproof checkpoint pin` | Sign a Merkle checkpoint of the current decision log. |
| `mcpproof replay` | Recompute decisions from recorded facts; optionally re-extract them from transcripts first. |
| `mcpproof analyze` | Run the built-in scanner, Semgrep, or another advisory analyzer. |
| `mcpproof eval` | Run the embedded 23-case evaluation corpus and report measured results. |
| `mcpproof version`, `mcpproof help` | Version and usage. |

Every tool in `mcp.lock` has separate RFC 8785 canonical SHA-256 hashes for its description, input schema, output schema, annotations and full object. Server identity and protocol version are pinned alongside them. Drift is graded `critical`, `high`, `medium` or `low` for review.

## Evaluation and analyzers

The corpus in `eval/corpus/v1.json` runs 19 attack cases and 4 benign cases against a fresh in-process gate. The latest measured run passed 23/23 cases with 19/19 attack expectations met, 0/4 benign false positives and 0 raw registered-value leaks in the log. Decision handling measured p50 8.364 ms, p95 57.643 ms and p99 74.476 ms on the recorded host; the pre-registered p99 target of 25 ms was missed and is published that way in [RESULTS.md](RESULTS.md). Thresholds are in [PREREG.md](PREREG.md), and raw per-case output is under `eval/results/v1/raw/`.

Analyzers produce advisory evidence only, never an allow decision. The AuditScan adapter under `adapters/auditscan/` is a separate process boundary with its own license; it uses the account-free `attest`/`verify` path, never runs `auditscan scan`, and reports `producer_verified` only when a pinned public key verifies.

```sh
mcpproof analyze --json fixtures/servers/notes
mcpproof analyze --analyzer semgrep fixtures/servers/notes
```

## Limits

- Only literal registered values in protocol-visible fields are matched. Paraphrased, encoded, transformed or unregistered data is outside the guarantee.
- Only `tools/call` arguments and tool names plus `initialize`/`tools/list` responses are inspected for decisions. Resource, prompt, sampling and elicitation payloads only raise the trust watermark.
- The trust watermark tracks exposure in a session, not semantic dataflow through model output.
- A local approval records the approval method (`tty:local-user`, `--yes`), not a person's identity.
- The ledger is locally signed. Integrity and order of present entries are provable; truncation and rollback detection need a checkpoint pinned outside the ledger's write scope. A key holder can sign a rewritten history.
- `replay` proves the decision step. `--recompute-facts` additionally checks extraction from stored encrypted transcripts, using context recorded with each transcript record.
- Redaction covers literal registered values in outbound `tools/call` name and arguments on otherwise-allowed I2 calls. CEL rules see only the normalized facts document.
- HTTP mode rejects JSON-RPC batches, runs one gate session per proxy instance and adds no authentication. Non-loopback binding requires `--http-allow-remote`.
- The evaluation corpus is an in-process fixture harness, not a throughput benchmark or a survey of real servers.
- Pass-through `wrap` and audit-only commands do not enforce policy. Only `wrap --policy` does, and `--observe` never blocks.

The longer argument and threat analysis are in [docs/THESIS.md](docs/THESIS.md) and [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

## Development

> Run the test suite and the repository checks before sending a PR. Schema validation needs Python `jsonschema`; the fixture smoke test needs Python 3.10+ and Node 20.

```sh
go test ./...
go test -race ./...
python scripts/validate_schemas.py
python scripts/fixture_smoke.py
python adapters/auditscan/test_adapter.py
```

CI runs the same checks plus `go vet`, `gofmt`, CodeQL, the evaluation corpus and a short fuzz smoke on the frame decoder.

## Documentation

| Document | Contents |
| --- | --- |
| [Status](docs/STATUS.md) | What is implemented and what is still open |
| [CLI reference](docs/CLI.md) | Commands, flags, policy/registry formats, state files and exit codes |
| [Facts spec](docs/FACTS.md) | Labels, extraction rules, approvals and normalized decision facts |
| [Thesis](docs/THESIS.md) | Why the boundary is deterministic and what it claims |
| [Threat model](docs/THREAT_MODEL.md) | Boundaries, adversaries, guarantees and failure behavior |
| [Related work](docs/RELATED_WORK.md) | Prior art, license checks and the narrow working claim |
| [ADRs](docs/adr/) | Architecture decisions 0001–0011 |
| [Review packet](docs/REVIEW_PACKET.md) | Scope and test commands for independent reviewers |
| [Schemas](schemas/README.md) | Draft v1 contracts and examples |
| [Fixtures](fixtures/README.md) | Reference MCP servers, example policy and canary registry |
| [Evaluation](RESULTS.md) | Measured corpus v1 results with raw outputs |
| [Contributing](CONTRIBUTING.md) | Issues, PRs, tests, formatting and commits |
| [Security](SECURITY.md) | Private vulnerability reporting and scope |

## Contributing

Small, focused pull requests are welcome. Open an issue first if you want to change a schema, policy semantics, receipt format or a claim in the threat model. Security reports go through GitHub private vulnerability reporting, never a public issue. See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

Apache-2.0, copyright 2026 AuditScan.sh. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
