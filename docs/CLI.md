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
              [--max-message-bytes N] -- <command> [args...]
```

| Flag | Meaning |
| --- | --- |
| `--policy PATH` | Policy file, YAML or JSON, schema `mcpproof/policy/v1`. Required for gate mode. |
| `--registry PATH` | Registered values JSON. If omitted, an empty registry is used with the policy's `secrets.registry_id`. |
| `--lock PATH` | Lock file (default `mcp.lock`). Integrity-checked before starting. |
| `--server ID` | Locked server to enforce. Defaults to the only entry in the lock. |
| `--state-dir DIR` | Local state directory (default `.mcpproof`). Holds `signing.key`, `signing.pub`, `commit.key`, and `decisions.jsonl`. |
| `--observe` | Record decisions and receipts without blocking or prompting. |
| `--max-message-bytes N` | Frame cap as in pass-through mode. |

State directory files are created on first use. Keep `signing.key` and `commit.key` private (they are written `0600`); `signing.pub` is the key `verify-receipt` needs. Do not commit `.mcpproof/`.

Gate behavior in **enforce** mode:

- **I1 manifest drift is denied.** `initialize` responses must report the locked `serverInfo.name` and `serverInfo.version`; `tools/list` responses are hashed and compared using `lock.Classify`; calls to tools absent from the lock are denied. Violations are answered with JSON-RPC error `-32020`.
- **I2 secret to egress is denied.** A registered value in tool arguments or the tool name paired with an extracted destination in the same call is denied unless a local approval is granted. An approved I2 call records a `declassify` receipt followed by an `allow` receipt, both carrying `approval_ref` with `declassified_rule: "I2.secret_egress"`.
- **I3 untrusted output into a privileged tool requires approval.** The session trust watermark starts at `system`; after a `tools/call` result it joins `tool_output`, and after a resource/prompt result or server-initiated request/notification it joins `external_content`. A tool with `privileged: true` or `require_approval_when_untrusted: true` called at an untrusted watermark asks the local approver (`tty:local-user` on a terminal). Approval records an `approve` receipt plus an `allow` receipt with `approval_ref`; refusal or no terminal appends a `require_approval` receipt and answers with JSON-RPC error `-32021`.
- **I4 egress outside the allowlist is denied.** Extracted URLs, markdown links/images, email/mailto destinations, shell redirections, and private-range IP hosts are checked against `egress` policy. Denials answer with JSON-RPC error `-32020`.
- **No `tools/call` decision reaches the server without a receipt.** Every decision is appended (receipt plus normalized facts) to `<state-dir>/decisions.jsonl` with fsync before the call is forwarded or refused. If the append fails, the action is blocked with JSON-RPC error `-32022` (`LEDGER_UNAVAILABLE`).

In **observe** mode the same decisions and receipts are recorded with `enforcing: false` and `mode: "observe"`, but all frames are forwarded and no approval prompt or denial is emitted. If the decision log cannot be appended in observe mode, a warning is printed and traffic continues.

Limits of this build:

- Only `tools/call` arguments/name and `initialize`/`tools/list` responses are inspected for invariant decisions. Resource, prompt, sampling, and elicitation payloads update the trust watermark but are not parsed for registered values or destinations.
- Policies containing `rules[].when` are refused; only the built-in invariant and tool table evaluation is implemented.
- Approvals are per decision in the running proxy; there is no cross-call approval store yet. `approval_state.prior_approvals` exists in facts and the evaluator honors valid prior approvals.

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
```

Recomputes every decision offline from the recorded facts:

1. Verifies the ledger (receipt signatures, sequence, `prev_hash` chain).
2. Loads the policy and registry, binds the registry digest, and computes the policy digest.
3. For each entry, checks that receipt and facts digests match the loaded policy/registry, checks `event_hash` against the canonical facts digest, then re-evaluates the facts with the deterministic policy evaluator.
4. Compares the recomputed decision and matched rules with the receipt. `approve` and `declassify` entries are approval events; an `allow` backed by `approval_ref` matches only when an earlier event in the same ledger has the same approval id and the policy method and clock window validate.
5. Reports `match`, `event`, `mismatch`, or `unverifiable` per entry. Exit `0` only when all entries match or are valid events.

Replay proves that decisions follow from the recorded normalized facts under the pinned policy and registry. It does not prove that extraction from raw MCP traffic was correct; raw transcripts are not stored.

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
