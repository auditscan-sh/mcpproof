# MCPProof CLI reference

Pre-alpha command reference. Flags and JSON shapes may change until `v1`.

Exit codes for every command:

| Code | Meaning |
| --- | --- |
| `0` | Success. For `verify`, no drift was found. |
| `1` | Runtime failure, approval refused, lock integrity failure, or (for `verify`) manifest drift. |
| `2` | Usage error. |

All commands write diagnostics to stderr. With `--json`, one JSON object is written to stdout; errors also try to emit `{"ok":false,"error":"..."}` when the failure happens after argument parsing. The default lock file is `mcp.lock` in the current directory.

A distroless image can be built with `docker build -t mcpproof .`. It contains only the static binary and can run `version` and `verify --no-live` (mount the lock file) plus audit checks against server runtimes available inside the image; build a small derivative image if you need Node, Python, or other server runtimes.

## lock

```text
mcpproof lock [flags] -- <command> [args...]
```

Starts an MCP stdio server, performs `initialize` and `notifications/initialized`, collects every `tools/list` page, hashes each tool, and records the server in `mcp.lock`.

Flags:

| Flag | Meaning |
| --- | --- |
| `--lock PATH` | Lock file to create or update (default `mcp.lock`). |
| `--id ID` | Server id in the lock map. Defaults to the server's `serverInfo.name`. |
| `--yes` | Approve without prompting. Recorded as method `flag:yes`. |
| `--update` | Replace a changed existing entry after approval. Without it, drift is refused. |
| `--timeout DURATION` | Deadline for the live fetch (default `15s`). |
| `--protocol-version VERSION` | Revision offered in `initialize` (default `2025-06-18`). |
| `--json` | Print one JSON result object. |

Behavior:

- First lock of a server requires approval: `--yes`, or an interactive TTY `y/yes` confirmation recorded as `tty-confirm`. Non-interactive use without `--yes` exits `1`.
- Re-locking the same manifest is a no-op: the file is not rewritten (`action: "unchanged"`).
- If the live manifest differs from the locked entry, `lock` exits `1` and lists drift. Rerun with `--update` (and approval) to accept the new manifest.
- Existing locks are loaded, validated, and integrity-checked before any modification. A corrupt or tampered lock is refused untouched.
- Approval records use `by: "local-operator"`. That is a tool identity, not a person.

## verify

```text
mcpproof verify [flags] [-- <command> [args...]]
```

Checks `mcp.lock` integrity, then compares the live server manifest with the locked entry.

Flags:

| Flag | Meaning |
| --- | --- |
| `--lock PATH` | Lock file to check (default `mcp.lock`). |
| `--server ID` | Entry to check when the lock has more than one server. |
| `--no-live` | Integrity and structure only. No server is started. |
| `--timeout DURATION` | Live fetch deadline (default `15s`). |
| `--protocol-version VERSION` | Revision offered in `initialize`. |
| `--json` | Print one JSON result object. |

Behavior:

- With one server entry, no `--server` is needed. With several, live mode requires `--server`; omitting it is a usage error (`2`).
- Without a command after `--`, `verify` uses the `command` and `args` stored in the lock entry. A command after `--` overrides the stored one for this run only.
- Exit `0` when there is no drift; exit `1` when drift is found. Each drift includes `kind`, `severity`, `summary`, and `tool` when applicable.
- `verify` never writes to the lock.

Example JSON:

```json
{
  "ok": true,
  "lock": "mcp.lock",
  "server": "notes",
  "live": true,
  "integrity": "ok",
  "drifts": []
}
```

## diff

```text
mcpproof diff [flags] [-- <command> [args...]]
```

Same live comparison as `verify`, always live. Flags are `--lock`, `--server`, `--timeout`, `--protocol-version`, `--json`.

`diff` is informational: exit `0` when the comparison completes, whether or not drift was found; exit `1` on operational failure. JSON output includes `drift_count` and `drifts[]`. Each entry carries `kind`, `severity`, `summary`, and `tool`:

| Kind | Severity | Meaning |
| --- | --- | --- |
| `server_identity_changed` | `critical` | name, version, or protocol version changed |
| `description_changed` | `high` | tool description hash changed |
| `input_schema_changed` | `high` | input schema hash changed |
| `output_schema_changed` | `high` | output schema hash changed |
| `annotations_changed` | `critical` / `medium` | a behavior hint changed (`critical`), or annotations changed without a hint flip (`medium`) |
| `tool_added` | `high` | a tool not in the lock appeared |
| `tool_removed` | `medium` | a locked tool is gone |
| `tool_metadata_changed` | `low` | title or other metadata changed |

## import

```text
mcpproof import --format yash-snapshot --input <file> [flags]
```

Experimental importer for snapshot files written by `yash161004/mcplock` (MIT; snapshot format v1). Flags: `--format` (only `yash-snapshot`), `--input`, `--lock`, `--id` (override server id), `--yes`, `--json`.

- Reads raw `description`, `inputSchema`, and `annotations` from the snapshot and recomputes hashes with the MCPProof hash model. The snapshot's own hashes are ignored because they use different inputs.
- The snapshot has no server version or protocol revision and omits `title`/`outputSchema`. Imported identity placeholders are `server_version: "imported"` and `protocol_versions: ["unknown"]`. Re-lock from the live server after review if you need exact identity.
- Requires approval (`--yes` or TTY). Refuses to overwrite an existing server id. Refuses corrupt or tampered existing locks.
- Only `stdio` snapshots are supported.

## wrap

```text
mcpproof wrap [flags] [--] <command> [args...]
```

Without gate flags, `wrap` is a pass-through stdio relay: frames are copied byte for byte in both directions, including CRLF and unknown fields.

A frame whose content exceeds `--max-message-bytes` (default `4 MiB`) is drained and never forwarded. The sender receives JSON-RPC error `-32010`; the next frame is read normally.

### Observe and enforce mode

With `--policy`, the proxy becomes a deterministic policy gate:

```text
mcpproof wrap --policy policy.yaml [--registry registry.json] [--lock mcp.lock]
              [--server ID] [--state-dir .mcpproof] [--observe]
              [--transcript-store PATH] [--transcript-key PATH]
              [--max-message-bytes N] -- <command> [args...]

mcpproof wrap --policy policy.yaml [--registry registry.json] [--lock mcp.lock]
              [--server ID] [--state-dir .mcpproof] [--observe]
              [--transcript-store PATH] [--transcript-key PATH]
              --http-listen 127.0.0.1:PORT --upstream URL
```

| Flag | Meaning |
| --- | --- |
| `--policy PATH` | Policy file, YAML or JSON, schema `mcpproof/policy/v1`. Required for gate mode. |
| `--registry PATH` | Registered values JSON. If omitted, an empty registry is used with the policy's `secrets.registry_id`. |
| `--lock PATH` | Lock file (default `mcp.lock`). Integrity-checked before starting. |
| `--server ID` | Locked server to enforce. Defaults to the only entry in the lock. |
| `--state-dir DIR` | Local state directory (default `.mcpproof`). Holds `signing.key`, `signing.pub`, `commit.key`, `decisions.jsonl`, and `approvals.jsonl`; also the default `transcript.key` when a transcript store is enabled. |
| `--transcript-store PATH` | Opt-in encrypted raw-transcript store file (AES-256-GCM, one encrypted record per receipt, fsynced; separate from receipts/facts/logs). |
| `--transcript-key PATH` | Transcript encryption key file; default `<state-dir>/transcript.key`, created `0600` when absent. Requires `--transcript-store`. |
| `--http-listen ADDR` | Run the Streamable HTTP proxy listener on ADDR (e.g. `127.0.0.1:8765`). Loopback is required unless `--http-allow-remote` is also passed. |
| `--upstream URL` | HTTP mode: upstream MCP Streamable HTTP endpoint (`http://` or `https://`). |
| `--http-allow-remote` | Permit a non-loopback `--http-listen` address. No authentication is added by the proxy. |
| `--observe` | Record decisions and receipts without blocking or prompting. |
| `--max-message-bytes N` | Frame/body cap as in pass-through mode (also applies to HTTP POST bodies and upstream JSON/SSE event payloads). |

State directory files are created on first use. Keep `signing.key`, `commit.key`, and `transcript.key` private (they are written `0600`); `signing.pub` is the key `verify-receipt` needs. Do not commit `.mcpproof/` or transcript stores.

Gate behavior in **enforce** mode:

- **I1 manifest drift is denied.** `initialize` responses must report the locked `serverInfo.name` and `serverInfo.version`; `tools/list` responses are hashed and compared using `lock.Classify`; calls to tools absent from the lock are denied. Violations are answered with JSON-RPC error `-32020`.
- **I2 secret to egress is denied.** A registered value in tool arguments or the tool name paired with an extracted destination in the same call is denied unless a local approval is granted. An approved I2 call records a `declassify` receipt followed by an `allow` receipt, both carrying `approval_ref` with `declassified_rule: "I2.secret_egress"`.
- **I3 untrusted output into a privileged tool requires approval.** The session trust watermark starts at `system`; after a `tools/call` result it joins `tool_output`, and after a resource/prompt result or server-initiated request/notification it joins `external_content`. A tool with `privileged: true` or `require_approval_when_untrusted: true` called at an untrusted watermark asks the local approver (`tty:local-user` on a terminal). Approval records an `approve` receipt plus an `allow` receipt with `approval_ref`; refusal or no terminal appends a `require_approval` receipt and answers with JSON-RPC error `-32021`.
- **I4 egress outside the allowlist is denied.** Extracted URLs, markdown links/images, email/mailto destinations, shell redirections, and private-range IP hosts are checked against `egress` policy. Denials answer with JSON-RPC error `-32020`.
- **No `tools/call` decision reaches the server without a receipt.** Every decision is appended (receipt plus normalized facts) to `<state-dir>/decisions.jsonl` with fsync before the call is forwarded or refused. If the append fails, the action is blocked with JSON-RPC error `-32022` (`LEDGER_UNAVAILABLE`).

In **observe** mode the same decisions and receipts are recorded with `enforcing: false` and `mode: "observe"`, but all frames are forwarded and no approval prompt or denial is emitted. If the decision log cannot be appended in observe mode, a warning is printed and traffic continues.

### Approvals, redaction, and CEL rules

- **Persistent approvals.** When `approvals` creates a stored record (`approvals.jsonl`, appended with fsync before the action proceeds), later decisions in the same state directory see it in `facts.approval_state.prior_approvals`. The store is scoped by policy `approvals.scope`:
  - `call`: subject is the canonical digest of `params` (`facts.call_digest`); identical calls can reuse the approval.
  - `session`: subject is the session id (`facts.session_id`); any call in the session can reuse the approval.
  - `value`: subject is the first matched registered-value ref (or tool name when no ref matched).
  - Approvals are honored while `approved_at <= clock_ts < expires_at`, with the policy's `require_local_method`. `default_ttl_seconds: 0` produces zero-lifetime approvals: they are valid only at the recorded approval instant (the same decision's `allow` receipt) and are not persisted or reused by later calls. Use a positive TTL for cross-call reuse.
  - A reused approval appends an `allow` receipt carrying the original `approval_ref`; replay accepts it only when an earlier `approve`/`declassify` event in the verified ledger has the same ref and validates against the policy clock.
- **Redaction (`redaction.enabled: true`).** I2 registered-value egress is changed from `deny` to `redact` only when the rest of the policy would otherwise allow the call. On `redact`, the gate recursively replaces literal registered values in the tool name and arguments with `<vref_...>` placeholders before forwarding, appends a `redact` receipt (`matched_rules: ["I2.secret_egress"]`), and still never writes raw values to facts, receipts, or the ledger. Redaction does not override I1, I4, a rule/default `deny`, or an I3 approval requirement (combined I3 + secret egress fails closed as `deny I2`). Observe mode records `redact` but forwards the original frame. Server responses and other primitives are not rewritten.
- **CEL `rules[].when`.** Rules are compiled with `github.com/google/cel-go` (variable `facts`, a dynamic map of the normalized facts document; expressions must return bool). Hard I1, I2 (deny unless redaction applies), and I4 checks run first; the first matching rule in order wins before the tool table/I3/default handling. A rule `allow` cannot bypass an active I2 redaction (it becomes `redact`); a rule `deny`/`redact`/`require_approval` is returned as written. Compile errors fail policy loading; runtime errors or non-bool results fail closed as `deny` with rule `policy.rule_error`. Rules must be pure: they read only `facts` (no clock, network, randomness, or environment provided by the CEL environment).

Limits of this build:

- Only `tools/call` arguments/name and `initialize`/`tools/list` responses are inspected for invariant decisions. Resource, prompt, sampling, and elicitation payloads update the trust watermark but are not parsed for registered values or destinations.
- Redaction covers literal registered values in outbound `tools/call` name and arguments only; it does not prevent unregistered, encoded, paraphrased, or server-side exfiltration, and it does not rewrite server responses.
- CEL rules see only the normalized facts document; they cannot call external functions or inspect raw traffic.

### Streamable HTTP mode

With `--http-listen` and `--upstream` (no server command), `wrap` starts a local MCP Streamable HTTP endpoint at `http://<listen>/mcp` and relays to the upstream URL through the same gate, receipts, ledger, approvals, and optional transcript store:

- `POST /mcp` accepts a single JSON-RPC 2.0 message (batch arrays, malformed JSON, and non-JSON-RPC bodies are rejected with `400` and never forwarded). Client messages pass through `HandleClient`; gate denials/approval requirements return HTTP `200` with a JSON-RPC error body, and redacted calls forward the redacted body upstream.
- Upstream `application/json` responses pass through `HandleServer` before relay; gate replacement errors become the returned JSON-RPC error.
- Upstream `text/event-stream` responses are streamed event-by-event; each event whose `data:` payload parses as a JSON-RPC message passes through `HandleServer` before forwarding. Gate replacement replies replace that event as a new `event: message` SSE event; non-JSON/comment-only events relay unchanged. The same handling applies to `GET /mcp` SSE streams.
- Upstream response headers (including `Mcp-Session-Id`) are relayed to the client; client request headers (session id, protocol version, authorization) are relayed upstream except hop-by-hop headers and `Accept-Encoding`, which the proxy manages so JSON/SSE bodies can be inspected.
- Non-200 upstream statuses (for example `202 Accepted` for notifications) and `DELETE /mcp` are relayed without policy decisions. Other local paths return `404`; methods other than `GET`/`POST`/`DELETE` return `405`.
- The listener binds loopback by default (`:PORT` normalizes to `127.0.0.1`); non-loopback binding is refused unless `--http-allow-remote` is passed. The proxy adds no authentication of its own, and one proxy instance runs one gate/session shared across its HTTP requests.
- Limits: single JSON-RPC message per POST (no batches), JSON-RPC ids are assumed unique per active request, and SSE replacement events use `event: message` framing.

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

`secrets.registry_digest: auto` is replaced at load time by the keyed digest of the loaded registry; a policy with an explicit mismatched digest is refused. A tool omitted from `tools` is `unclassified`/`privileged` and follows `defaults.decision`.

Registry file (synthetic canary only; never commit real secrets):

```json
{
  "schema": "mcpproof/registry/v1",
  "registry_id": "example-registry",
  "secrets": [{"id": "example-canary", "value": "CANARY-EXAMPLE-0001", "class": "canary"}]
}
```

Entries may set an explicit `ref` (`vref_` followed by 12 to 64 lowercase hex characters); otherwise one is derived from the registry id and entry id. Registered values are matched literally in inspected strings. Fact and receipt `value_refs` use opaque `vref_` ids, and event hashes are computed over redacted messages, so raw registered values never enter the decision log.

### verify-receipt

```text
mcpproof verify-receipt [--public-key PATH | --state-dir DIR] [--json] <file>
```

Verifies a signed receipt offline. `<file>` may be a standalone `mcpproof/receipt/v1` JSON object or one line of `decisions.jsonl` (`{"receipt": ..., "facts": ...}`).

- Default public key: `<state-dir>/signing.pub` with `--state-dir .mcpproof` unless overridden.
- The receipt hash is computed over RFC 8785 canonical JSON with `hash` and `signatures` omitted. The Ed25519 signature covers DSSE PAE of the same payload (`application/vnd.mcpproof.receipt.v1+json`).
- Exit `0` when schema, hash, key id, and signature verify; `1` on verification failure; `2` on usage error.
- `--json` prints `{ok, receipt_id, session_id, seq, decision, keyid}` or `{ok:false,error}`.

Receipts carry the required limitation entries: `registered_values_only`, `protocol_visible_fields_only`, `mediation_only_mcp_traffic`, `local_approval_not_identity`, and `no_anti_truncation_without_pinned_checkpoint`. The receipt `event_hash` is the canonical digest of the recorded facts entry, binding the signed receipt to that facts document (ADR 0008).

### verify-ledger

```text
mcpproof verify-ledger [--state-dir DIR] [--ledger PATH] [--public-key PATH]
                       [--pinned-checkpoint PATH] [--json]
```

Verifies the decision log offline:

- loads entries from `<state-dir>/decisions.jsonl` (or `--ledger`);
- verifies every receipt signature, contiguous `seq` starting at 1, and `prev_hash` links;
- computes the RFC 9162-shape Merkle root over receipt hashes (`SHA-256(0x00 || receipt_hash)` leaves; `SHA-256(0x01 || left || right)` nodes);
- with `--pinned-checkpoint`, verifies the checkpoint signature and compares the root of the first `pinned.size` entries with `pinned.root_hash`. A ledger shorter than the pin fails as truncated; a mismatched prefix fails as rollback/rewritten.

Without a pinned checkpoint the result carries `limitations: ["no_anti_truncation_without_pinned_checkpoint"]`. Exit `0` when verification passes, `1` otherwise.

### checkpoint pin

```text
mcpproof checkpoint pin --state-dir DIR --out FILE [--ledger PATH] [--json]
```

Signs a `mcpproof/checkpoint/v1` Merkle checkpoint for the current log with the local Ed25519 signer. The signature covers DSSE PAE (`application/vnd.mcpproof.checkpoint.v1+json`) of the canonical checkpoint payload (`schema`, `size`, `root_hash`, `timestamp`, `keyid`). Store the pinned file outside the ledger's write scope; it is what makes later truncation or prefix rewrites detectable. `--out` is required and the file is written atomically.

### replay

```text
mcpproof replay --state-dir DIR --policy PATH [--registry PATH]
                [--ledger PATH] [--public-key PATH] [--json]
                [--recompute-facts [--transcript-store PATH] [--transcript-key PATH]
                 [--lock PATH] [--server ID]]
```

Recomputes every decision offline from the recorded facts:

1. Verifies the ledger (receipt signatures, sequence, `prev_hash` chain).
2. Loads the policy and registry, binds the registry digest, and computes the policy digest.
3. For each entry, checks that receipt and facts digests match the loaded policy/registry, checks `event_hash` against the canonical facts digest, then re-evaluates the facts with the deterministic policy evaluator.
4. Compares the recomputed decision and matched rules with the receipt. `approve` and `declassify` entries are approval events; an `allow` backed by `approval_ref` matches only when an earlier event in the same ledger has the same approval id and the policy method and clock window validate.
5. Reports `match`, `event`, `mismatch`, or `unverifiable` per entry. Exit `0` only when all entries match or are valid events.

Replay proves that decisions follow from the recorded normalized facts under the pinned policy and registry. It does not prove that extraction from raw MCP traffic was correct unless the optional encrypted transcript store is supplied with `--recompute-facts`.

With `--recompute-facts`, replay also:

1. Loads the lock (`--lock`, default `mcp.lock`; must pass `VerifyIntegrity`) and picks the server (`--server`, default the only entry).
2. Reads and decrypts the transcript store (`--transcript-store`, default `<state-dir>/transcripts.enc`) using `--transcript-key` (default `<state-dir>/transcript.key`; wrong key, missing store, corrupt/tampered ciphertext, duplicate seq, or malformed records fail closed).
3. For each ledger entry, matches the transcript record by receipt sequence and checks its binding (`receipt_id`, `session_id`, `clock_ts` must equal the receipt). It then re-extracts facts from the decrypted raw frame using the same extraction code as the gate (`operation=tools/call` client frames and `initialize`/`tools/list` server frames, with the record's watermark, prior approvals, clock, policy/registry/lock/manifest digests) and compares the recomputed facts digest with the recorded facts digest.
4. Reports per-entry `match`, `mismatch`, `missing`, or `error` under `"recompute"` and replays the recomputed facts. Exit `0` only when both recompute and replay succeed.

Transcript records are optional, encrypted with AES-256-GCM under a local 32-byte key (`transcript.key`, 64 hex chars, `0600`), written before the ledger append for each decision, and never needed for ordinary `replay`. A record with no matching ledger entry is ignored; a ledger entry with no record is reported `missing`. Deleting or rotating the key makes the transcript unreadable; rotate by starting a new store/key for new sessions.

## analyze

```text
mcpproof analyze [flags] <artifact-dir> [-- <external-command> [args...]]
```

Runs an optional analyzer and writes `mcpproof-analyzer/v1` JSON (`--json` or `--out PATH`). `--analyzer` selects `builtin` (default), `semgrep`, or `external`. Semgrep uses `--semgrep-config` (default `auto`). External commands receive the analyzer input JSON on stdin. Evidence grades are `advisory` or `review_only`; analyzer failure yields `status: "failed"` and exit `1`, recorded as `analyzer_failure` and never treated as a pass or an allow. `adapters/auditscan/` is a separate external adapter implementing the same contract with the account-free `attest`/`verify` path and pinned producer keys only.

## eval

```text
mcpproof eval [--out RESULTS.md] [--raw-dir DIR] [--json]
```

Runs the embedded 23-case corpus (`eval/corpus/v1.json`) through fresh in-process gates, verifies every receipt, and reports pass rates plus measured decision-handling latency. `--out` writes `RESULTS.md`; `--raw-dir` writes deterministic per-case JSON. See `PREREG.md` for the frozen thresholds and `RESULTS.md` for the measured values (including any missed target). Exit `0` only when every case passes with no raw registered-value leaks.

## version / help

```text
mcpproof version [--json]
mcpproof help [command]
```

`version --json` prints `name`, `version`, `go`, `os`, and `arch`.

## CI

A draft composite action lives in `action.yml`:

```yaml
- uses: auditscan-sh/mcpproof@v0.1.0-alpha
  with:
    lockfile: mcp.lock
    server: notes
```

For a live check in CI, the server command stored in `mcp.lock` must be available on the runner. Use `verify --no-live` if you only want lock-file integrity checks.
