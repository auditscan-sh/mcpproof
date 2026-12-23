# MCPProof status

Status as of the policy-enforcement milestone. MCPProof is pre-alpha and interfaces will change.

## Implemented

- Go module (Go 1.26, standard library plus `gopkg.in/yaml.v3` for policy files) with a `mcpproof` CLI:
  - `version [--json]`, `help [topic]`
  - `wrap [--max-message-bytes N] -- <command>`: pass-through stdio relay with a message cap (JSON-RPC error `-32010` on oversize)
  - `wrap --policy <yaml> [--registry <json>] [--lock <path>] [--server <id>] [--state-dir <dir>] [--observe] -- <command>`: deterministic policy gate over stdio
  - `lock`, `verify`, `diff`: live manifest pinning, integrity checks, drift verification with severity
  - `import --format yash-snapshot`: experimental importer for `yash161004/mcplock` snapshots
  - `verify-receipt [--public-key PATH | --state-dir DIR] [--json] <file>`: offline Ed25519/DSSE receipt verification
- Policy runtime v1 (built-in evaluator):
  - I1: manifest drift denied. `initialize` server identity mismatch, `tools/list` drift (description, input/output schema, annotations, added/removed tools), and calls to tools absent from `mcp.lock` are denied in enforce mode and recorded in observe mode.
  - I2: a registered value paired with an extracted egress destination is denied unless a local declassification approval is recorded (interactive approval in enforce mode; `declassify` + `allow` receipts with `approval_ref`).
  - I3: after untrusted tool output is observed, a privileged tool or gated tool requires local approval. Approval records an `approve` decision plus an `allow` with `approval_ref`; without an approval channel the call is blocked.
  - I4: egress destinations outside the allowlist, private-range IP destinations, markdown link previews, shell redirections, and email/mailto domains outside the allowlist are denied.
- Registered value registry: local JSON with opaque `vref_` identifiers, per-install keyed HMAC commitments and keyed registry digest, literal substring matching, redaction for event hashes. Raw values never appear in facts, receipts, or the decision log.
- Normalized decision facts (`mcpproof/facts/v1`): tools/call argument strings, tool name, trust watermark, registered value refs/classes, egress extractions, effect class, drift, approvals, clock fact, pinned digests. Recorded beside each receipt.
- Receipts and decision log: `mcpproof/receipt/v1` Ed25519 signatures over DSSE PAE of canonical JSON; dsse_pae encoding; SHA-256 chain via `prev_hash`; limitations entries embedded. Decision log is append-only JSONL, write-ahead appended and fsynced before a protected action; ledger append failure blocks protected actions with `LEDGER_UNAVAILABLE` (exit/error code `-32022`) in enforce mode.
- Observe mode: evaluates and records receipts with `enforcing: false` without blocking or prompting; ledger failures warn and still relay.
- v1 schemas and examples under `schemas/` (field names frozen; additive optional fields allowed), reference fixtures under `fixtures/`, and design docs (`THESIS`, `THREAT_MODEL`, `FACTS`, `RELATED_WORK`), and ADRs 0001 to 0007.
- Smoke-tested against six public npm MCP servers (filesystem, memory, sequential-thinking, everything, postgres, puppeteer) for lock/verify, and the included Notes fixture for observe/enforce gate flows.
- CI covering schema validation, fixture smoke tests, Go formatting, `go vet`, race tests, build, and a short frame-decoder fuzz run.

## Not implemented yet

- Full Merkle ledger/checkpoints, checkpoint pinning, deterministic replay from recorded facts, and incident reports (next milestone).
- Persistent prior-approval store. Interactive approvals cover the current decision; facts carry `approval_state.prior_approvals` and the evaluator honors valid prior approvals, but no cross-call approval store is wired into `wrap` yet.
- Resource/prompt/server-request content extraction (their server-originated payloads only raise the trust watermark; tools/call arguments and manifest responses are inspected).
- Streamable HTTP transport or proxy.
- Analyzer plugin host, built-in scanner, Semgrep adapter, and the AuditScan adapter.
- CEL `rules[].when` evaluation (policies with rules are refused by the built-in evaluator).
- Redaction of registered values in forwarded traffic (`redact` decision exists in schema and evaluator; built-in gates deny rather than rewrite).
- `import` formats other than the yash snapshot reader.

## How to check the tree

From the repository root:

```sh
go test ./...
go test -race ./...
python scripts/validate_schemas.py
python scripts/fixture_smoke.py
```

`validate_schemas.py` requires `jsonschema` (`python -m pip install "jsonschema>=4.20,<5"`). `fixture_smoke.py` requires Python 3.10+ and Node 20.

Try the audit and enforcement flows:

```sh
go run ./cmd/mcpproof lock --id notes --yes -- python fixtures/servers/notes/server.py
go run ./cmd/mcpproof verify

# Then run the gate in observe mode (stdin/stdout are MCP stdio)
go run ./cmd/mcpproof wrap --observe --policy fixtures/policy/example.yaml \
  --registry fixtures/registry/canary.json --lock mcp.lock --server notes \
  --state-dir .mcpproof -- python fixtures/servers/notes/server.py

# Verify a line from .mcpproof/decisions.jsonl offline
go run ./cmd/mcpproof verify-receipt --state-dir .mcpproof --json <receipt-file>
```

## Known limits

- The design covers registered values in protocol-visible fields only. It does not interpret arbitrary model text; paraphrased, encoded, or unregistered data is outside the claim.
- Mediation covers MCP traffic only. A server without a sandbox can exfiltrate through channels MCPProof never sees.
- Local approval records the approval method (`tty:local-user`, `--yes`) and tool identity, not the identity of a person.
- A locally signed chain and Merkle checkpoint do not prove completeness or prevent truncation without a checkpoint pinned somewhere the subject cannot rewrite.
- The lock checksum is self-integrity only: it detects accidental edits, not a malicious editor.
- I2/I4 inspect `tools/call` arguments and tool names only; resource, prompt, sampling, and elicitation content only raises the trust watermark. Manifest/list drift is checked on `initialize` and `tools/list` responses.
- Trust labels use a per-session watermark (exposure tracking), not semantic data-flow tracking through model output.
- Ledger append is synchronous for every decision in the current build; latency numbers have not been measured or published yet.

See `README.md` and `docs/THREAT_MODEL.md` for the full claim and its bounds.
