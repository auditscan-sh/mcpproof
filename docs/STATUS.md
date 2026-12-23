# MCPProof status

Status as of the ledger and replay milestone. MCPProof is pre-alpha and interfaces will change.

## Implemented

- Go module (Go 1.26, standard library plus `gopkg.in/yaml.v3` for policy files) with a `mcpproof` CLI:
  - `version [--json]`, `help [topic]`
  - `wrap [--max-message-bytes N] -- <command>`: pass-through stdio relay with a message cap (`-32010` on oversize)
  - `wrap --policy <yaml> [--registry <json>] [--lock <path>] [--server <id>] [--state-dir <dir>] [--observe] -- <command>`: deterministic policy gate over stdio
  - `lock`, `verify`, `diff`: live manifest pinning, integrity checks, drift verification with severity
  - `import --format yash-snapshot`: experimental importer for `yash161004/mcplock` snapshots
  - `verify-receipt [--public-key PATH | --state-dir DIR] [--json] <file>`: offline Ed25519/DSSE receipt verification
  - `verify-ledger`: verifies receipt signatures, contiguous sequence, `prev_hash` chain, and Merkle root; optional `--pinned-checkpoint` detects truncation and rewritten prefixes
  - `checkpoint pin --state-dir DIR --out FILE`: signs an Ed25519/DSSE Merkle checkpoint over the current decision log for storage outside the ledger's write scope
  - `replay --state-dir DIR --policy FILE [--registry FILE] [--json]`: recomputes decisions from recorded facts and compares them with signed receipts, including approval-backed allows
- Policy runtime v1 (built-in evaluator):
  - I1: manifest drift denied. `initialize` server identity mismatch, `tools/list` drift, and calls to tools absent from `mcp.lock` are denied in enforce mode and recorded in observe mode.
  - I2: registered value paired with an extracted egress destination is denied unless a local declassification approval is recorded (`declassify` + `allow` receipts with `approval_ref`).
  - I3: after untrusted output is observed, privileged or gated tools require local approval (`approve` + `allow`). No approval channel blocks.
  - I4: egress outside allowlist, private-range IP destinations, markdown link previews, shell redirections, and email/mailto domains outside the allowlist are denied.
- Registered value registry with opaque `vref_` ids, keyed HMAC value commitments and keyed registry digest, literal matching, redaction helper. Raw values never enter facts, receipts, or the decision log.
- Normalized decision facts (`mcpproof/facts/v1`) recorded beside each receipt; `event_hash` in the receipt is the canonical facts digest, binding the two together.
- Receipts (`mcpproof/receipt/v1`): Ed25519 over DSSE PAE, canonical JSON hash, `prev_hash` chain, embedded limitations; write-ahead append + fsync before protected decisions; append failure blocks with `LEDGER_UNAVAILABLE` (`-32022`) in enforce mode.
- Merkle ledger (RFC 9162 shape): leaf hash `SHA-256(0x00 || receipt_hash)`, balanced MTH nodes `SHA-256(0x01 || left || right)`, signed checkpoints (`mcpproof/checkpoint/v1`), prefix-root verification for pinned size; explicit `no_anti_truncation_without_pinned_checkpoint` limitation when no pin is supplied.
- Replay: verifies the ledger, checks each receipt's `policy_digest`, `registry_digest`, and facts `event_hash`, re-evaluates recorded facts under the provided policy, and accepts approval-backed allows only with an earlier matching `approve`/`declassify` event inside the policy's method and clock window.
- Executable evaluation corpus v1 (`eval/corpus/v1.json`, 23 cases: 19 attack + 4 benign), `mcpproof eval`, `RESULTS.md`, raw per-case outputs under `eval/results/v1/raw/`, and `PREREG.md`. Latest run: 23/23 pass, 0 benign false positives, 0 raw-value leaks; in-process p50/p95/p99 decision latency is published in `RESULTS.md` (pre-registered 25 ms p99 target was missed on the recorded host and reported as missed).
- Optional advisory analyzers: `mcpproof analyze` with the built-in light static scanner and Semgrep adapter, plus a separate `adapters/auditscan` external-process adapter (account-free `attest --sign-key` + `verify --public-key` path only; never `auditscan scan`; producer verification only with a pinned key). Evidence is advisory/review_only and never auto-allows.
- Draft v1 schemas/examples (field names frozen; additive optional fields allowed), fixture policy/registry, design docs (`THESIS`, `THREAT_MODEL`, `FACTS`, `RELATED_WORK`, `REVIEW_PACKET`), and ADRs 0001 to 0008.
- CI covering schema validation, fixture smoke tests, Go formatting, `go vet`, race tests, build, and a frame-decoder fuzz run.

## Not implemented yet

- Optional CEL `rules[].when` evaluator; policies with rules are refused by the built-in evaluator.
- Optional encrypted raw-transcript store and `replay --recompute-facts`.
- Persistent cross-call approval store inside `wrap`; interactive approvals apply to the current decision, while replay validates recorded approval events.
- Resource, prompt, sampling, and elicitation content extraction (they currently only raise the trust watermark).
- Streamable HTTP transport or proxy.
- External human security review, signed `v1.0.0` release, and launch.
- Adaptive-attacker evaluation round (not included in the corpus-v1 headline numbers).

## How to check the tree

From the repository root:

```sh
go test ./...
go test -race ./...
python scripts/validate_schemas.py
python scripts/fixture_smoke.py
```

`validate_schemas.py` requires `jsonschema` (`python -m pip install "jsonschema>=4.20,<5"`). `fixture_smoke.py` requires Python 3.10+ and Node 20.

Try the audit, gate, ledger, and replay flows:

```sh
go run ./cmd/mcpproof lock --id notes --yes -- python fixtures/servers/notes/server.py
go run ./cmd/mcpproof verify

# Record decisions in observe mode (stdin/stdout are MCP stdio)
go run ./cmd/mcpproof wrap --observe --policy fixtures/policy/example.yaml \
  --registry fixtures/registry/canary.json --lock mcp.lock --server notes \
  --state-dir .mcpproof -- python fixtures/servers/notes/server.py

go run ./cmd/mcpproof verify-ledger --state-dir .mcpproof
go run ./cmd/mcpproof checkpoint pin --state-dir .mcpproof --out /tmp/mcpproof-checkpoint.json
go run ./cmd/mcpproof verify-ledger --state-dir .mcpproof --pinned-checkpoint /tmp/mcpproof-checkpoint.json
go run ./cmd/mcpproof replay --state-dir .mcpproof --policy fixtures/policy/example.yaml --registry fixtures/registry/canary.json
```

## Known limits

- Registered values in protocol-visible fields only; literal matching with no normalization. Paraphrased, encoded, transformed, or unregistered data is outside the claim.
- MCP traffic only. A server without a sandbox can exfiltrate through channels MCPProof never sees.
- Local approvals record the approval method (`tty:local-user`, `--yes`), not the identity of a person.
- A local hash chain and Merkle checkpoint prove integrity and order of entries present, and detect rollback/truncation relative to a pinned checkpoint only. Without a pin, completeness is not claimed.
- I2/I4 inspect `tools/call` arguments and tool names only; server metadata is checked only through `initialize` and `tools/list` responses. Resource, prompt, sampling, and elicitation payloads only raise the trust watermark.
- Trust labels use a per-session exposure watermark, not semantic dataflow through model output.
- Replay recomputes decisions from recorded normalized facts; it does not prove extraction from raw wire bytes was correct. Raw transcripts are not stored.
- Ledger append is synchronous for every decision; latency numbers have not been measured or published yet.

See `README.md` and `docs/THREAT_MODEL.md` for the full claim and its bounds, and `docs/REVIEW_PACKET.md` for the review scope.
