# MCPProof status

Status as of the post-month-5 runtime feature set. MCPProof is pre-alpha and interfaces will change.

## Implemented

- Go module (Go 1.26, standard library plus `gopkg.in/yaml.v3` for policy files and `github.com/google/cel-go` for policy `rules[].when`) with a `mcpproof` CLI:
  - `version [--json]`, `help [topic]`
  - `wrap [--max-message-bytes N] -- <command>`: pass-through stdio relay with a message cap (`-32010` on oversize)
  - `wrap --policy <yaml> [--registry <json>] [--lock <path>] [--server <id>] [--state-dir <dir>] [--observe] [--transcript-store PATH] [--transcript-key PATH] -- <command>`: deterministic policy gate over stdio
  - `wrap --policy ... --http-listen ADDR --upstream URL [--http-allow-remote]`: Streamable HTTP proxy for POST JSON-RPC, JSON responses, and GET SSE streams through the same gate, receipts, ledger, approvals, and optional transcript store; loopback required by default
  - `lock`, `verify`, `diff`: live manifest pinning, integrity checks, drift verification with severity
  - `import --format yash-snapshot`: experimental importer for `yash161004/mcplock` snapshots
  - `verify-receipt [--public-key PATH | --state-dir DIR] [--json] <file>`: offline Ed25519/DSSE receipt verification
  - `verify-ledger`: verifies receipt signatures, contiguous sequence, `prev_hash` chain, and Merkle root; optional `--pinned-checkpoint` detects truncation and rewritten prefixes
  - `checkpoint pin --state-dir DIR --out FILE`: signs an Ed25519/DSSE Merkle checkpoint over the current decision log for storage outside the ledger's write scope
  - `replay --state-dir DIR --policy FILE [--registry FILE] [--json] [--recompute-facts --lock FILE --transcript-store FILE --transcript-key FILE --server ID]`: recomputes decisions from recorded facts and compares them with signed receipts, including approval-backed allows; with `--recompute-facts`, decrypts the transcript store, re-extracts facts from raw frames with the gate's extraction code, compares digests, then replays
- Policy runtime v1:
  - I1: manifest drift denied. `initialize` server identity mismatch, `tools/list` drift, and calls to tools absent from `mcp.lock` are denied in enforce mode and recorded in observe mode.
  - I2: registered value paired with an extracted egress destination is denied unless a local declassification approval is recorded (`declassify` + `allow` receipts with `approval_ref`) or `redaction.enabled` turns an otherwise-allowed call into `redact` (forwarded frame has literal registered values replaced with `<vref_...>` placeholders).
  - I3: after untrusted output is observed, privileged or gated tools require local approval (`approve` + `allow`). No approval channel blocks. An approval reused from the store appends an `allow` with the original `approval_ref`.
  - I4: egress outside allowlist, private-range IP destinations, markdown link previews, shell redirections, and email/mailto domains outside the allowlist are denied. I4 and default-deny still override redaction.
  - CEL rules: `rules[].when` compiled against variable `facts` (must return bool), first match wins after hard I1/I2/I4 and before the tool table/I3/default path; rule `allow` cannot bypass an active I2 redaction; compile errors refuse the policy and runtime errors fail closed as `policy.rule_error`.
- Persistent cross-call approval store (`<state-dir>/approvals.jsonl`, fsynced, 0600): records `approve`/`declassify` events and reuses approvals within policy scope (`call`/`session`/`value`), local method, and TTL; expired/other-subject/wrong-method records are ignored.
- Registered value registry with opaque `vref_` ids, keyed HMAC value commitments and keyed registry digest, literal matching, redaction helper. Raw values never enter facts, receipts, or the decision log.
- Optional encrypted raw-transcript store (`--transcript-store`, AES-256-GCM per record with random nonce, local key `transcript.key`/`--transcript-key`, 0600, fsynced, separate from receipts/facts/logs). Records bind receipt id/seq/session, raw frame, direction/operation, clock, mode, watermark, pending method, and prior approvals; tampering/wrong key/missing records are detected by `replay --recompute-facts`.
- Normalized decision facts (`mcpproof/facts/v1`) recorded beside each receipt; `event_hash` in the receipt is the canonical facts digest, binding the two together.
- Receipts (`mcpproof/receipt/v1`): Ed25519 over DSSE PAE, canonical JSON hash, `prev_hash` chain, embedded limitations; write-ahead append + fsync before protected decisions; append failure blocks with `LEDGER_UNAVAILABLE` (`-32022`) in enforce mode.
- Merkle ledger (RFC 9162 shape): leaf hash `SHA-256(0x00 || receipt_hash)`, balanced MTH nodes `SHA-256(0x01 || left || right)`, signed checkpoints (`mcpproof/checkpoint/v1`), prefix-root verification for pinned size; explicit `no_anti_truncation_without_pinned_checkpoint` limitation when no pin is supplied.
- Replay: verifies the ledger, checks each receipt's `policy_digest`, `registry_digest`, and facts `event_hash`, re-evaluates recorded facts under the provided policy, and accepts approval-backed allows only with an earlier matching `approve`/`declassify` event inside the policy's method and clock window.
- Executable evaluation corpus v1 (`eval/corpus/v1.json`, 23 cases: 19 attack + 4 benign), `mcpproof eval`, `RESULTS.md`, raw per-case outputs under `eval/results/v1/raw/`, and `PREREG.md`. Latest run: 23/23 pass, 0 benign false positives, 0 raw-value leaks; in-process p50/p95/p99 decision latency is published in `RESULTS.md` (pre-registered 25 ms p99 target was missed on the recorded host and reported as missed).
- Optional advisory analyzers: `mcpproof analyze` with the built-in light static scanner and Semgrep adapter, plus a separate `adapters/auditscan` external-process adapter (account-free `attest --sign-key` + `verify --public-key` path only; never `auditscan scan`; producer verification only with a pinned key). Evidence is advisory/review_only and never auto-allows.
- Draft v1 schemas/examples (field names frozen; additive optional fields allowed; policy schema now includes optional `redaction`), fixture policy/registry, design docs (`THESIS`, `THREAT_MODEL`, `FACTS`, `RELATED_WORK`, `REVIEW_PACKET`), and ADRs 0001 to 0011.
- CI covering schema validation, fixture smoke tests, Go formatting, `go vet`, race tests, build, adapter tests, the evaluation corpus, and a frame-decoder fuzz run.

## Not implemented yet

- External human security review, signed `v1.0.0` release, and launch.
- Adaptive-attacker evaluation round (not included in the corpus-v1 headline numbers).
- Resource, prompt, sampling, and elicitation content extraction (they currently only raise the trust watermark).
- Multi-message/JSON-RPC batch HTTP requests, HTTP authentication/multi-tenant session isolation, and non-loopback listener hardening beyond the explicit `--http-allow-remote` opt-in.
- Redaction of server responses, non-`tools/call` payloads, or non-literal/encoded/unregistered values.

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
- Local approvals record the approval method (`tty:local-user`, `--yes`), not the identity of a person. Persistent reuse is limited to the policy scope, method, subject, and TTL.
- A local hash chain and Merkle checkpoint prove integrity and order of entries present, and detect rollback/truncation relative to a pinned checkpoint only. Without a pin, completeness is not claimed.
- I2/I4 inspect `tools/call` arguments and tool names only; server metadata is checked only through `initialize` and `tools/list` responses. Resource, prompt, sampling, and elicitation payloads only raise the trust watermark.
- Trust labels use a per-session exposure watermark, not semantic dataflow through model output.
- Replay without `--recompute-facts` recomputes decisions from recorded normalized facts; `--recompute-facts` re-extracts facts from optional encrypted transcript records using context stored in each record. Transcripts are opt-in and not needed for ordinary replay; missing/tampered/wrong-key records fail closed.
- Ledger append and transcript append are synchronous with fsync for every decision; measured in-process latency is published in `RESULTS.md` (p99 target missed on the recorded host and reported as missed).

See `README.md` and `docs/THREAT_MODEL.md` for the full claim and its bounds, and `docs/REVIEW_PACKET.md` for the review scope.
