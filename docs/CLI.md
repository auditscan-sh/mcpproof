# CLI reference

Pre-alpha reference. Flags and JSON output may change before `v1`.

Exit codes: `0` success (and no drift for `verify`), `1` runtime failure or drift, `2` usage error. Diagnostics go to stderr. `--json` prints one JSON object to stdout; failures after argument parsing try to emit `{"ok":false,"error":"..."}`. The default lock file is `mcp.lock` in the current directory.

A distroless image can be built with `docker build -t mcpproof .`. It contains only the binary, so it can run `version` and `verify --no-live`; use a derivative image with the needed runtime to launch real servers.

## lock

```text
mcpproof lock [flags] -- <command> [args...]
```

Starts a stdio MCP server, performs `initialize` and `notifications/initialized`, collects all `tools/list` pages, hashes each tool, and records the server in `mcp.lock`.

| Flag | Meaning |
| --- | --- |
| `--lock PATH` | Lock file to create or update (default `mcp.lock`). |
| `--id ID` | Server id. Defaults to `serverInfo.name`. |
| `--yes` | Approve without prompting; recorded as `flag:yes`. |
| `--update` | Replace a changed entry after approval. Without it, drift exits `1`. |
| `--timeout DURATION` | Live fetch deadline (default `15s`). |
| `--protocol-version VERSION` | Protocol revision offered in `initialize` (default `2025-06-18`). |
| `--json` | Print one JSON result object. |

First lock requires `--yes` or an interactive TTY confirmation (`tty-confirm`). Re-locking the same manifest is a no-op and does not rewrite the file. Existing locks are validated and integrity-checked before modification. Approval records use `by: "local-operator"`, which is a tool identity, not a person.

## verify

```text
mcpproof verify [flags] [-- <command> [args...]]
```

| Flag | Meaning |
| --- | --- |
| `--lock PATH` | Lock file to check (default `mcp.lock`). |
| `--server ID` | Entry to check when the lock has several servers. |
| `--no-live` | Check lock structure and integrity only; start no server. |
| `--timeout DURATION` | Live fetch deadline (default `15s`). |
| `--protocol-version VERSION` | Revision offered in `initialize`. |
| `--json` | Print one JSON result object. |

With multiple servers, live mode requires `--server`. Without a command after `--`, the stored command is used; a command after `--` overrides it for that run. Exit `0` with no drift, `1` with drift. `verify` never writes the lock.

## diff

```text
mcpproof diff [flags] [-- <command> [args...]]
```

Same live comparison as `verify`, always live, with the same command and server flags plus `--json`. It is informational: exit `0` when the comparison completes, `1` on operational failure. JSON adds `drift_count` and `drifts[]`, each with `kind`, `severity`, `summary` and `tool`.

| Kind | Severity | Meaning |
| --- | --- | --- |
| `server_identity_changed` | critical | name, version or protocol version changed |
| `description_changed` | high | tool description changed |
| `input_schema_changed` | high | input schema changed |
| `output_schema_changed` | high | output schema changed |
| `annotations_changed` | critical / medium | a behavior hint flipped (`critical`) or annotations changed otherwise (`medium`) |
| `tool_added` | high | unlocked tool appeared |
| `tool_removed` | medium | locked tool disappeared |
| `tool_metadata_changed` | low | title or other metadata changed |

## import

```text
mcpproof import --format yash-snapshot --input <file> [flags]
```

Experimental importer for `yash161004/mcplock` snapshot v1 files (MIT). Flags: `--format` (only `yash-snapshot`), `--input`, `--lock`, `--id`, `--yes`, `--json`. It reads raw `description`, `inputSchema` and `annotations` and recomputes hashes with the MCPProof model; snapshot hashes are ignored. Identity placeholders are `server_version: "imported"` and `protocol_versions: ["unknown"]`. Requires approval, refuses existing server ids and corrupt locks, and supports stdio snapshots only.

## wrap

```text
mcpproof wrap [flags] [--] <command> [args...]
mcpproof wrap --policy FILE --http-listen ADDR --upstream URL [flags]
```

Without gate flags, `wrap` relays stdio frames byte for byte in both directions, including CRLF and unknown fields. A frame over `--max-message-bytes` (default 4 MiB) is drained and replaced by JSON-RPC error `-32010`.

With `--policy`, `wrap` runs the gate over stdio. With `--http-listen` and `--upstream` it serves Streamable HTTP instead.

| Flag | Meaning |
| --- | --- |
| `--policy PATH` | Policy file, YAML or JSON (`mcpproof/policy/v1`). Required for gate/HTTP mode. |
| `--registry PATH` | Registered values JSON. Defaults to an empty registry with the policy's `secrets.registry_id`. |
| `--lock PATH` | Lock file (default `mcp.lock`), integrity-checked before startup. |
| `--server ID` | Locked server to enforce. Defaults to the only entry. |
| `--state-dir DIR` | State directory (default `.mcpproof`): keys, `decisions.jsonl`, `approvals.jsonl`, optional `transcript.key`. |
| `--observe` | Record decisions without blocking or prompting. |
| `--max-message-bytes N` | Frame/body cap, also applied to HTTP POST bodies and upstream JSON/SSE payloads. |
| `--transcript-store PATH` | Opt-in encrypted raw-transcript store (AES-256-GCM per record, fsynced, separate from receipts and ledger). |
| `--transcript-key PATH` | Transcript key file (default `<state-dir>/transcript.key`, created `0600`). Requires `--transcript-store`. |
| `--http-listen ADDR` | HTTP mode listen address (for example `127.0.0.1:8765`). |
| `--upstream URL` | HTTP mode upstream MCP endpoint (`http://` or `https://`). |
| `--http-allow-remote` | Permit a non-loopback `--http-listen` address. The proxy adds no authentication. |

Keep `signing.key`, `commit.key` and `transcript.key` private (all `0600`). `signing.pub` is what `verify-receipt` needs. Do not commit `.mcpproof/` or transcript stores.

### Enforce and observe

In enforce mode:

- I1 denies `initialize` identity mismatches, `tools/list` drift and calls to tools absent from the lock (`-32020`).
- I2 denies a registered value paired with an extracted destination unless an approval declassifies it, or redaction applies. A declassification records `declassify` and `allow` receipts with `approval_ref` and `declassified_rule: "I2.secret_egress"`.
- I3 raises the session trust watermark from `system` as results and external content are seen. A privileged or `require_approval_when_untrusted` tool at an untrusted watermark asks the local approver (`tty:local-user` on a terminal). Approval records `approve` then `allow` with `approval_ref`; refusal or no terminal records `require_approval` and returns `-32021`.
- I4 denies egress outside the allowlist, markdown link previews, shell redirections and private-range IP hosts (`-32020`).
- Every decision is appended with fsync to `<state-dir>/decisions.jsonl` before forwarding or replying. A ledger failure blocks protected actions with `-32022` (`LEDGER_UNAVAILABLE`).

Observe mode records the same receipts with `enforcing:false` and forwards every frame. A ledger failure prints a warning and traffic continues. See [FACTS.md](FACTS.md) for exact rules.

### Approvals, redaction and CEL rules

- Approvals persist in `<state-dir>/approvals.jsonl` (fsynced, `0600`) and appear in later decisions as `approval_state.prior_approvals`. Policy `approvals.scope` selects the subject: `call` uses the canonical digest of `params` (`call_digest`), `session` uses the session id (`session_id`), and `value` uses the first matched value ref or the tool name when none matched. Records are valid while `approved_at <= clock_ts < expires_at` and the method matches `require_local_method`.
- A reused approval appends an `allow` receipt with the original `approval_ref`. Replay checks it against the earlier `approve`/`declassify` event, including scope subject, method and clock. `default_ttl_seconds: 0` yields a zero-lifetime approval valid only at the recorded approval instant; it is not persisted or reused.
- `redaction: {enabled: true}` changes an otherwise-allowed I2 denial into `redact`. The gate recursively replaces literal registered values in the tool name and arguments with `<vref_...>` placeholders before forwarding and records a `redact` receipt. I1, I4, rule/default deny and I3 approval requirements still win; a call needing both I3 approval and secret egress fails closed as `deny I2`. Observe mode records `redact` but forwards the original frame.
- `rules[].when` are CEL expressions compiled with `cel-go` against variable `facts` (a dynamic map of the facts document; result must be bool). I1, I2 and I4 run first; rules run in order before the tool table/I3/default path. Rule `allow` cannot bypass an active I2 redaction (it becomes `redact`); `deny`, `redact` and `require_approval` return as written. Compile errors reject the policy; runtime errors or non-bool results fail closed as `policy.rule_error`. The environment exposes no clock, network, randomness or environment functions.

### Streamable HTTP mode

`wrap --policy ... --http-listen ADDR --upstream URL` serves `http://<listen>/mcp` and relays to the upstream endpoint through the same gate, receipts, ledger, approvals and transcript store.

- `POST /mcp` accepts one JSON-RPC 2.0 message. Batches, malformed JSON, non-JSON-RPC bodies and oversize bodies are rejected with `400`/`413` and never forwarded. Gate denials return HTTP `200` with a JSON-RPC error body; redacted calls send the redacted body upstream.
- Upstream `application/json` responses pass through `HandleServer` before relay. Gate replacements become the returned JSON-RPC error.
- Upstream `text/event-stream` responses stream event by event. Each event whose `data:` payload is a JSON-RPC message passes through `HandleServer`; gate replacements emit a new `event: message` SSE event and suppress the original event. Non-JSON and comment-only events relay unchanged. The same applies to `GET /mcp` SSE streams.
- Client request headers (session id, protocol version, authorization) are forwarded upstream minus hop-by-hop headers and `Accept-Encoding`, which the proxy manages so bodies can be inspected. Upstream response headers, including `Mcp-Session-Id`, are returned to the client.
- Non-200 upstream statuses (for example `202` for notifications) and `DELETE /mcp` relay without policy decisions. Other paths return `404`; other methods return `405`.
- Binding is loopback unless `--http-allow-remote` is passed; `:PORT` normalizes to `127.0.0.1`. One proxy instance runs one gate session. JSON-RPC ids are assumed unique among active requests.

### Policy and registry files

Example policy (`fixtures/policy/example.yaml`):

```yaml
schema: mcpproof/policy/v1
policy_version: 1
name: example-notes
defaults: {decision: allow, on_error: deny, on_ledger_failure: deny}
egress:
  allow_hosts: ["api.example.com", "*.example.com"]
  deny_private_ranges: true
  deny_link_previews: true
  deny_shell_redirects: true
secrets:
  registry_id: example-registry
  registry_digest: auto
  value_ref_mode: opaque_id
tools:
  echo: {effect: read, privileged: false, require_approval_when_untrusted: false}
  notes.write: {effect: write, privileged: true, require_approval_when_untrusted: true}
approvals:
  scope: call
  default_ttl_seconds: 60
  require_local_method: "tty:local-user"
```

`secrets.registry_digest: auto` is filled at load time with the keyed digest of the loaded registry; a policy pinning a different digest is refused. A tool omitted from `tools` is `unclassified` and `privileged` for classification purposes and follows `defaults.decision`.

Registry file (synthetic canary only):

```json
{
  "schema": "mcpproof/registry/v1",
  "registry_id": "example-registry",
  "secrets": [{"id": "example-canary", "value": "CANARY-EXAMPLE-0001", "class": "canary"}]
}
```

Entries may set an explicit `ref` (`vref_` plus 12–64 lowercase hex characters); otherwise one is derived from registry id and entry id. Values are matched literally in inspected strings. Facts and receipts carry only opaque refs; raw values never enter the decision log.

### verify-receipt

```text
mcpproof verify-receipt [--public-key PATH | --state-dir DIR] [--json] <file>
```

Verifies one standalone `mcpproof/receipt/v1` JSON object or one `decisions.jsonl` line. Default public key is `<state-dir>/signing.pub` (`--state-dir .mcpproof`). The receipt hash covers RFC 8785 canonical JSON with `hash` and `signatures` omitted; the Ed25519 signature covers DSSE PAE (`application/vnd.mcpproof.receipt.v1+json`). `--json` prints `{ok, receipt_id, session_id, seq, decision, keyid}` or `{ok:false,error}`. Exit `0` valid, `1` invalid, `2` usage error.

Receipts carry `registered_values_only`, `protocol_visible_fields_only`, `mediation_only_mcp_traffic`, `local_approval_not_identity` and `no_anti_truncation_without_pinned_checkpoint`. `event_hash` is the canonical digest of the recorded facts document (ADR 0008).

### verify-ledger

```text
mcpproof verify-ledger [--state-dir DIR] [--ledger PATH] [--public-key PATH]
                       [--pinned-checkpoint PATH] [--json]
```

Loads `<state-dir>/decisions.jsonl` or `--ledger`, verifies every receipt, contiguous `seq` from 1 and `prev_hash` links, and computes the RFC 9162-shape Merkle root over receipt hashes (`SHA-256(0x00 || hash)` leaves, `SHA-256(0x01 || left || right)` nodes). With `--pinned-checkpoint` it verifies the checkpoint signature and compares the root of the first `pinned.size` entries with `pinned.root_hash`; a shorter ledger fails as truncated and a differing prefix fails as rollback. Without a pin the result includes `limitations: ["no_anti_truncation_without_pinned_checkpoint"]`.

### checkpoint pin

```text
mcpproof checkpoint pin --state-dir DIR --out FILE [--ledger PATH] [--json]
```

Signs a `mcpproof/checkpoint/v1` head with the local Ed25519 key. The signature covers DSSE PAE (`application/vnd.mcpproof.checkpoint.v1+json`) of the canonical payload (`schema`, `size`, `root_hash`, `timestamp`, `keyid`). `--out` is required, written atomically, and should be stored outside the ledger's write scope.

### replay

```text
mcpproof replay --state-dir DIR --policy PATH [--registry PATH]
                [--ledger PATH] [--public-key PATH] [--json]
                [--recompute-facts [--transcript-store PATH] [--transcript-key PATH]
                 [--lock PATH] [--server ID]]
```

Recomputes decisions offline from the recorded facts. It verifies the ledger, loads and binds policy/registry, checks receipt/facts digests and `event_hash`, re-evaluates facts, and compares the decision and matched rules. `approve` and `declassify` are events; an `allow` with `approval_ref` matches only when an earlier event has the same id and compatible scope, subject, method and clock. Per-entry status is `match`, `event`, `mismatch` or `unverifiable`; exit `0` only when all entries match or are events.

With `--recompute-facts`, replay also loads the lock (`--lock`, default `mcp.lock`, integrity-checked), selects `--server`, decrypts `--transcript-store` (default `<state-dir>/transcripts.enc`) using `--transcript-key` (default `<state-dir>/transcript.key`), and checks each record against its receipt (`receipt_id`, `session_id`, `clock_ts`). It re-extracts facts from the decrypted raw frame with the gate's extraction code and compares digests; results are reported as `match`, `mismatch`, `missing` or `error` under `"recompute"`. Wrong key, tampered ciphertext, duplicate or malformed records, missing records and altered frames fail closed. Exit `0` only when both recompute and replay succeed.

Transcript records are AES-256-GCM under a local 32-byte key (`transcript.key`, 64 hex chars, `0600`), written per decision before the ledger append. They are optional and never needed for ordinary replay. A record with no ledger entry is ignored; rotate by starting a new store and key.

## analyze

```text
mcpproof analyze [flags] <artifact-dir> [-- <external-command> [args...]]
```

Runs an optional analyzer and writes `mcpproof-analyzer/v1` JSON (`--json`, `--out PATH`). Flags: `--analyzer builtin|semgrep|external` (default `builtin`), `--semgrep-config`, `--timeout`, `--out`, `--json`. External commands get the analyzer input JSON on stdin. Evidence is `advisory` or `review_only`; failures produce `status: "failed"` and exit `1` and never count as an allow or pass. `adapters/auditscan/` is a separate adapter using the account-free `attest`/`verify` path and pinned producer keys only.

## eval

```text
mcpproof eval [--out RESULTS.md] [--raw-dir DIR] [--json]
```

Runs the embedded 23-case corpus (`eval/corpus/v1.json`) through fresh in-process gates, verifies receipts and reports pass rates plus in-process decision latency. `--out` writes `RESULTS.md`; `--raw-dir` writes deterministic per-case JSON. Thresholds are in `PREREG.md` and measured values, including misses, in `RESULTS.md`. Exit `0` only when every case passes with no raw-value leaks.

## version and help

```text
mcpproof version [--json]
mcpproof help [command]
```

`version --json` prints `name`, `version`, `go`, `os` and `arch`.

## CI

`action.yml` provides a draft composite action:

```yaml
- uses: auditscan-sh/mcpproof@v0.1.0-alpha
  with:
    lockfile: mcp.lock
    server: notes
```

A live check needs the stored server command on the runner. Use `verify --no-live` for lock-integrity checks only.
