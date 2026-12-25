# CLI reference

v1.0.0 reference. Flags and JSON output follow the v1 contracts in `schemas/` and `docs/`; breaking changes require a new major version.

Exit codes: `0` success (and no drift for `verify`), `1` runtime failure or drift, `2` usage error. Diagnostics go to stderr. `--json` prints one JSON object to stdout; failures after argument parsing try to emit `{"ok":false,"error":"..."}`. The default lock file is `mcp.lock` in the current directory.

A distroless image can be built with `docker build -t mcpproof .`. It contains only the binary, so it can run `version` and `verify --no-live`; use a derivative image with the needed runtime to launch real servers.

## lock

```text
mcpproof lock [flags] -- <command> [args...]
mcpproof lock --url URL [--header "Name: Value"]... [flags]
```

Starts a stdio MCP server, or connects to a Streamable HTTP MCP endpoint with `--url`, performs `initialize` and `notifications/initialized`, collects all `tools/list` pages, hashes each tool, and records the server in `mcp.lock`.

| Flag | Meaning |
| --- | --- |
| `--lock PATH` | Lock file to create or update (default `mcp.lock`). |
| `--id ID` | Server id. Defaults to `serverInfo.name`. |
| `--url URL` | Streamable HTTP MCP endpoint instead of a stdio command. Stored as transport `http_streamable`. |
| `--header "Name: Value"` | Repeatable HTTP request header for `--url` (for example authorization). Headers are not stored in the lock. |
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
| `--header "Name: Value"` | Repeatable HTTP header for live checks against `http_streamable` entries. |
| `--json` | Print one JSON result object. |

With multiple servers, live mode requires `--server`. Without a command after `--`, the stored command is used; a command after `--` overrides it for that run. For `http_streamable` entries the stored URL is fetched with supplied `--header` values; a command override is refused. Exit `0` with no drift, `1` with drift. `verify` never writes the lock.

## diff

```text
mcpproof diff [flags] [-- <command> [args...]]
```

Same live comparison as `verify`, always live, with the same command, HTTP header and server flags plus `--json`. It is informational: exit `0` when the comparison completes, `1` on operational failure. JSON adds `drift_count` and `drifts[]`, each with `kind`, `severity`, `summary` and `tool`.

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
| `--policy PATH` | Policy file, YAML or JSON (`mcpproof/policy/v1`). Required for gate/HTTP mode unless a policy pack flag is used; a local policy always overrides policy pack flags. |
| `--policy-pack FILE` | Verified `mcp-policy` pack used when `--policy` is absent. |
| `--policy-pack-dir DIR` | Directory of signed packs; selects the newest verified pack matching the locked server name and tool set. |
| `--policy-pack-key PATH` | Trusted Ed25519 public key file (PEM, base64, or hex) used to verify `--policy-pack`/`--policy-pack-dir`; required with pack flags. |
| `--policy-pack-digest DIGEST` | Optional `sha256:<64 hex>` target identity digest filter for pack selection. |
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
| `--http-allow-remote` | Permit a non-loopback `--http-listen` address. Optional Bearer token auth is available with `--http-token`. |
| `--http-token TOKEN` | Require `Authorization: Bearer TOKEN` on local HTTP requests; the matching header is consumed and not forwarded upstream. Prefer the `MCPPROOF_HTTP_TOKEN` environment variable so the token is not visible in process arguments. |
| `--sandbox BACKEND` | Run the stdio server in `docker`, `podman`, or `none`. Optional container isolation; requires the matching runtime on PATH. |
| `--sandbox-image IMAGE` | Container image for `--sandbox` (required for docker/podman; operator pins the image). |
| `--sandbox-mount SRC=DST[:ro]` | Repeatable bind mount; `:ro` makes the mount read-only. |
| `--sandbox-env NAME` | Repeatable env variable name passed to the container as bare `--env NAME`; values are inherited, never placed on argv. |
| `--sandbox-network MODE` | Container network mode (default `none`). |
| `--sandbox-memory SIZE`, `--sandbox-cpus N`, `--sandbox-pids N` | Optional container resource limits. |

Sandbox mode launches the server inside the container with `--rm -i`, read-only root, `--cap-drop ALL`, `no-new-privileges`, tmpfs `/tmp`, explicit mounts/env names, and no network by default. It is optional and does not replace policy enforcement; lock/verify still use the stored server command. See [internal/sandbox/README.md](../internal/sandbox/README.md) for Windows/macOS runtime guidance.

Policy packs at runtime: when `--policy` is absent, `wrap` verifies `--policy-pack FILE` or scans `--policy-pack-dir DIR` with `--policy-pack-key`. A pack is accepted only when its signature, expiry, conservative-policy rules, target `server_name` and (when listed) exact lock tool names all match; `--policy-pack-digest` additionally filters by target identity digest. The matched pack's `mcpproof/policy/v1` document becomes the runtime policy and is recorded as the policy digest in receipts. Missing, expired, tampered, mismatched or invalid packs are rejected with a warning and `wrap` falls back to the conservative deny-by-default baseline (empty tools, empty egress allowlist, no approval channel); an unreadable trust key file exits with failure. If `--policy` and pack flags are both given, the local policy wins and the pack is ignored with a notice.

Keep `signing.key`, `commit.key` and `transcript.key` private (all `0600`). `signing.pub` is what `verify-receipt` needs. Do not commit `.mcpproof/` or transcript stores. `wrap` takes an exclusive lock on the state directory (`<state-dir>/state.lock`, recording PID, timestamp and a random token) before creating or loading keys, so two gate processes cannot share a state directory. A lock left by a crashed process is not stolen automatically; verify the recorded PID is gone and remove the file manually.

For GUI clients without a TTY, set `MCPPROOF_APPROVER_CMD` to a local helper executable. It receives the approval request JSON on stdin and must print `{"approved":true,"method":"..."}`; the method still has to match policy `approvals.require_local_method`. The helper is trusted local configuration and is never invoked by the repo itself.

### Enforce and observe

In enforce mode:

- I1 denies `initialize` identity mismatches, `tools/list` drift and calls to tools absent from the lock (`-32020`).
- I2 denies a registered value paired with an extracted destination unless an approval declassifies it, or redaction applies. I4, rules, default deny and I3 requirements are evaluated before declassification is offered; a declassification records `declassify` and `allow` receipts with `approval_ref` and `declassified_rule: "I2.secret_egress"`.
- I3 raises the session trust watermark from `system` as results and external content are seen. A privileged or `require_approval_when_untrusted` tool at an untrusted watermark asks the local approver (`tty:local-user` on a terminal, or `MCPPROOF_APPROVER_CMD`). Approval records `approve` then `allow` with `approval_ref`; refusal or no approver records `require_approval` and returns `-32021`.
- I4 denies egress outside the allowlist, markdown link previews, shell redirections and private-range IP hosts (`-32020`).
- Content extraction covers `resources/read` results, `prompts/get` arguments/results, `sampling/createMessage` requests and client responses, and `elicitation/create` requests and client responses. These messages produce signed receipts, run I4/I2 and CEL rules, and are not governed by the tool table/defaults. Denied client requests or server responses return `-32020` to the client; denied client responses or server requests return `-32020` to the server (stdio pipe or an upstream HTTP POST). Raw content is never rewritten; I2 on content always denies.
- Malformed, mixed or unparseable JSON-RPC frames (including batches) are rejected in enforce mode instead of forwarded; observe mode still forwards them and records warnings. Invalid `tools/call` payloads produce a deny receipt.
- `tools/list` pagination is accumulated and checked against all locked tools; unknown/changed tool entries are denied immediately, cursor loops and excessive pages are denied.
- Every decision is appended with fsync to `<state-dir>/decisions.jsonl` before forwarding or replying. A ledger failure blocks protected actions with `-32022` (`LEDGER_UNAVAILABLE`).

Observe mode records the same receipts with `enforcing:false` and forwards every frame. A ledger failure prints a warning and traffic continues. See [FACTS.md](FACTS.md) for exact rules.

### Approvals, redaction and CEL rules

- Approvals persist in `<state-dir>/approvals.jsonl` (fsynced, `0600`) and appear in later decisions as `approval_state.prior_approvals`. Policy `approvals.scope` selects the subject: `call` uses the canonical digest of `params` (`call_digest`), `session` uses the session id (`session_id`), and `value` uses the first matched value ref or the tool name when none matched. Records are valid while `approved_at <= clock_ts < expires_at` and the method matches `require_local_method`.
- A reused approval appends an `allow` receipt (carrying the original `approval_ref` on explicit approval-backed paths). Replay validates every prior approval in facts against the earlier event (id, scope, method, timestamps, declassified rule, subject) and checks scope subjects for allows. `default_ttl_seconds: 0` yields a zero-lifetime approval valid only at the recorded approval instant; it is not persisted or reused.
- `redaction: {enabled: true}` changes an otherwise-allowed I2 denial into `redact`. The gate recursively replaces literal registered values in the tool name and arguments with `<vref_...>` placeholders before forwarding and records a `redact` receipt. I1, I4, rule/default deny and I3 approval requirements still win; a call needing both I3 approval and secret egress fails closed as `deny I2`. Observe mode records `redact` but forwards the original frame.
- `rules[].when` are CEL expressions compiled with `cel-go` against variable `facts` (a dynamic map of the facts document; result must be bool). I1, I2 and I4 run first; rules run in order before the tool table/I3/default path. Rule `allow` cannot bypass an active I2 redaction (it becomes `redact`); `deny`, `redact` and `require_approval` return as written. Compile errors reject the policy; runtime errors or non-bool results fail closed as `policy.rule_error`. The environment exposes no clock, network, randomness or environment functions.

### Streamable HTTP mode

`wrap --policy ... --http-listen ADDR --upstream URL` serves `http://<listen>/mcp` and relays to the upstream endpoint through the same gate, receipts, ledger, approvals and transcript store. The matched lock entry must be `http_streamable` (created with `mcpproof lock --url URL ...`); stdio and HTTP modes refuse the wrong transport kind.

- `POST /mcp` requires `Content-Type: application/json` and accepts one JSON-RPC 2.0 message. Batches, malformed JSON, non-JSON-RPC bodies and oversize bodies are rejected with `400`/`413`/`415` and never forwarded. Requests carrying an `Origin` header must have a loopback HTTP origin, otherwise they are rejected with `403`. POST exchanges are serialized so concurrent clients cannot collide on JSON-RPC ids in the shared pending table. Gate denials return HTTP `200` with a JSON-RPC error body; redacted calls send the redacted body upstream.
- Upstream `application/json` responses pass through `HandleServer` before relay. Gate replacements become the returned JSON-RPC error. Upstream 200 JSON bodies that fail JSON-RPC parsing (including batch arrays) are replaced with a `502` JSON-RPC error instead of being relayed.
- Upstream `text/event-stream` responses stream event by event. Each event whose `data:` payload is a JSON-RPC message passes through `HandleServer`; gate replacements emit a new `event: message` SSE event and suppress the original event. JSON-like event payloads that fail JSON-RPC parsing are replaced with an SSE error event; non-JSON/comment-only events relay unchanged. The same applies to `GET /mcp` SSE streams.
- With `--http-token` (or `MCPPROOF_HTTP_TOKEN`), every request must carry a matching `Authorization: Bearer <token>` checked in constant time; missing/wrong tokens get `401` with `WWW-Authenticate: Bearer`, and the matching header is removed before forwarding upstream.
- Client request headers (session id, protocol version, authorization) are forwarded upstream minus hop-by-hop headers and `Accept-Encoding`, which the proxy manages so bodies can be inspected; when `--http-token` is set the matched proxy authorization is consumed. Upstream response headers, including `Mcp-Session-Id`, are returned to the client.
- Non-200 upstream statuses (for example `202` for notifications) and `DELETE /mcp` relay without policy decisions. Other paths return `404`; other methods return `405`.
- Binding is loopback unless `--http-allow-remote` is passed; `:PORT` normalizes to `127.0.0.1`. Each `initialize` POST creates an independent forked gate (own session id, pending tables, pagination tracker and trust watermark) and is bound to the upstream-issued `Mcp-Session-Id` returned in the response headers. Later POST/GET/DELETE requests with that session header route to the same gate; an unknown non-empty session id is rejected with `404` rather than resetting trust state. Requests without a session header fall back to the base gate. POST exchanges are still serialized, and gate/ledger operations across sessions are serialized so shared decision-log sequence updates stay atomic. JSON-RPC ids are assumed unique among active requests within one session. Server-originated requests denied by policy return a synthesized error response via an upstream POST using the request headers; SSE client replies stay on the same stream.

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

Recomputes decisions offline from the recorded facts. It verifies the ledger, loads and binds policy/registry, checks receipt/facts digests and `event_hash`, cross-checks receipt fields copied from facts (`mode`, `timestamp`/`clock_ts`, `labels_summary.trust`, `lock_digest`, `manifest_digest`, `value_refs`/`sensitivity_refs`, `egress_extractions` and `approval_ref`), re-evaluates facts, and compares the decision and matched rules. `approve` and `declassify` are events; every `approval_state.prior_approvals` fact must be backed by an earlier event with matching id, scope, method, timestamps, declassified rule and subject, and an `allow` with `approval_ref` matches only when an earlier event has the same id and compatible scope, subject, method and clock. Approval events must have a valid policy scope, method, RFC 3339 timestamps with `expires_at > approved_at`, a non-empty unique `approval_id`, and (for `declassify`) `declassified_rule`. Per-entry status is `match`, `event`, `mismatch` or `unverifiable`; exit `0` only when all entries match or are events.

With `--recompute-facts`, replay also loads the lock (`--lock`, default `mcp.lock`, integrity-checked), selects `--server`, decrypts `--transcript-store` (default `<state-dir>/transcripts.enc`) using `--transcript-key` (default `<state-dir>/transcript.key`), verifies the receipt signatures and chain with the loaded public key, and checks each record against its receipt (`receipt_id`, `session_id`, `clock_ts`, `mode`) and the recorded entry facts mode. It re-extracts facts from the decrypted raw frame with the gate's extraction code and compares digests; results are reported as `match`, `mismatch`, `missing` or `error` under `"recompute"`. Wrong key, tampered ciphertext, duplicate or malformed records, missing records and altered frames fail closed. Exit `0` only when both recompute and replay succeed.

Transcript records are AES-256-GCM under a local 32-byte key (`transcript.key`, 64 hex chars, `0600`), appended per receipt after the decision-log append so a ledger failure leaves no orphan transcript. They are optional and never needed for ordinary replay. A record with no ledger entry is ignored; rotate by starting a new store and key.

## analyze

```text
mcpproof analyze [flags] <artifact-dir> [-- <external-command> [args...]]
```

Runs an optional analyzer and writes `mcpproof-analyzer/v1` JSON (`--json`, `--out PATH`). Flags: `--analyzer builtin|semgrep|external` (default `builtin`), `--semgrep-config`, `--timeout`, `--out`, `--json`. External commands get the analyzer input JSON on stdin. Evidence is `advisory` or `review_only`; failures produce `status: "failed"` and exit `1` and never count as an allow or pass. `adapters/auditscan/` is a separate adapter using the account-free `attest`/`verify` path and pinned producer keys only.

## eval

```text
mcpproof eval [--out RESULTS.md] [--raw-dir DIR] [--json]
```

Runs the embedded 23-case corpus (`eval/corpus/v3.json`; v1/v2 archived) through fresh in-process gates, verifies receipts and reports pass rates plus in-process decision latency. `--out` writes `RESULTS.md`; `--raw-dir` writes deterministic per-case JSON. Thresholds are in `PREREG.md` and measured values, including misses, in `RESULTS.md`. Exit `0` only when every case passes with no raw-value leaks.

## inspect

```text
mcpproof inspect [--json] [--out PATH] [--auditscan-url URL] [--api-key KEY]
                 [--cache-dir DIR] [--public-key PATH] [--policy-out PATH]
                 [--kind skill|mcp-server] <skill-or-mcp-dir>
```

Statically scans a local skill or MCP directory without executing code or contacting the network. Writes an unsigned `auditscan/skill-report/v1` report by default; `--json` prints it, `--out` writes it, `--policy-out` writes a conservative `mcpproof/skill-policy/v1` suggestion. The report lists capabilities (`env_read`, `credential_file_access`, `shell_exec`, `network_egress`, `filesystem_write`, `package_install`, `process_spawn`, `hidden_instructions`, `obfuscated_content`, `other`), file:line:column evidence, a coarse `low|medium|high|unknown` risk band, and limitations. It never prints a malicious/safe verdict.

With `--auditscan-url` (or `MCPPROOF_AUDITSCAN_URL` / `AUDITSCAN_INSPECT_URL`), a deterministic zip of the directory is uploaded to AuditScan `POST /v1/inspect` as multipart fields `schema`, `kind`, `name`, and file part `archive`. Production inspection requires a Bearer key via `--api-key` or `AUDITSCAN_INSPECT_KEY`; the key is sent only to `/v1/inspect` and `/v1/inspect/jobs/...` (never to public key/digest/pack endpoints) and is never printed. Signed production reports are verified against `--public-key` or keys fetched from `GET /v1/keys`, and asynchronous 202 job responses are polled to completion. `--out` preserves the production signature object, `meta`, and `rules_version`. Remote failures (including a missing/expired key returning 401) fall back to the local report with an `auditscan_unavailable` limitation and exit `0`; an invalid directory exits `1`.

## policy

```text
mcpproof policy init --lock PATH --server ID [--registry-id local] [--out PATH]
mcpproof policy pack pull --kind mcp-policy|skill-policy --digest sha256:... [flags]
mcpproof policy pack pull --pack-id ID --version VERSION [flags]
mcpproof policy pack verify --pack PATH --public-key PATH
mcpproof policy pack list --dir PATH --public-key PATH
mcpproof policy pack policy --pack PATH --public-key PATH [--out PATH] [--force]
```

- `policy init` reads a verified lock entry and writes a conservative starter policy: read-like tools are allowed, write/exec/net/delete and unknown tools require approval or are denied via CEL rules, defaults deny, egress empty. `--force` is required to overwrite.
- `policy pack pull` fetches `GET /v1/policy-packs/by-target/{kind}/{digest}` from AuditScan (newest active), or with `--pack-id ID --version 1` fetches the exact immutable active pack from `GET /v1/policy-packs/{pack_id}/{version}` (404 when missing/expired/revoked; no cache fallback). It verifies the Ed25519 signature under the production `json-sorted-utf8-v1` canonicalization (or legacy DSSE), target digest/kind, expiry and conservative-policy rules, and caches target-based pulls (default `.mcpproof/cache`). Pinned keys (`--public-key`) are tried before `GET /v1/keys`; offline fallback uses cached verified packs only on transport/5xx failures and still rejects expired/mismatched/tampered packs.
- `policy pack verify` verifies a local `mcpproof/policy-pack/v1` JSON file. `policy pack list` lists verified packs in a directory. `policy pack policy` verifies a signed `skill-policy` pack and extracts its checked `mcpproof/skill-policy/v1` policy document (stdout or `--out`) for local review or for the OpenCode guard plugin's `skillPolicyFile` option.
- Pack schemas: `mcpproof/policy-pack/v1`, `mcpproof/skill-policy/v1`, `mcpproof/policy/v1`. Downloaded packs never auto-allow: `defaults.decision: allow`, per-capability `allow`, non-empty egress allowlists, and unknown verdicts are rejected; local overrides win, and expired/revoked packs are not served as active. See `docs/AUDITSCAN_API.md` and `internal/policypack/README.md` for exact wire fields, live production fixtures, and compatibility aliases.

## version and help

```text
mcpproof version [--json]
mcpproof help [command]
```

`version --json` prints `name`, `version`, `go`, `os` and `arch`.

## CI

`action.yml` provides a draft composite action:

```yaml
- uses: auditscan-sh/mcpproof@v1.0.0
  with:
    lockfile: mcp.lock
    server: notes
```

A live check needs the stored server command on the runner. Use `verify --no-live` for lock-integrity checks only.
