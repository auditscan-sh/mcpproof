# CLI reference

v1.0.0 reference. Flags and JSON output follow the v1 contracts in `schemas/` and `docs/`; breaking changes require a new major version.

Exit codes: `0` success (and no drift for `verify`), `1` runtime failure or drift, `2` usage error. Diagnostics go to stderr. `--json` prints one JSON object to stdout; failures after argument parsing try to emit `{"ok":false,"error":"..."}`. The default lock file is `mcp.lock` in the current directory.

A distroless image can be built with `docker build -t mcpproof .`. It contains only the binary, so it can run `version` and `verify --no-live`; use a derivative image with the needed runtime to launch real servers.

## doctor

```text
mcpproof doctor [--home DIR] [--project DIR] [--json]
```

Read-only diagnostic for a new machine or project: checks local MCP client configs, counts configured and wrapped servers and reported issues, inspects whether `mcp.lock`, `policy.yaml` and `.mcpproof` exist, and prints concrete next steps. It never executes a server or writes files. `--json` prints the same data as one object with `configs`, `totals`, `issue_counts`, `project_state`, `result` and `next_steps`.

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

## inventory

```text
mcpproof inventory [--client NAME] [--home DIR] [--project DIR] [--json]
```

Read-only discovery of local MCP client configurations. It never starts servers, downloads anything, or writes files. Flags: `--client` (restrict to one client), `--home` (override the user home used for user-level paths), `--project` (override the project directory, default current directory), `--json`.

| Client | Paths (read-only) | Server shape |
| --- | --- | --- |
| `claude-desktop` | Windows: `%APPDATA%\Claude\claude_desktop_config.json` (with `--home`: `<home>/AppData/Roaming/Claude/claude_desktop_config.json`); macOS: `~/Library/Application Support/Claude/claude_desktop_config.json`; Linux: `~/.config/Claude/claude_desktop_config.json` | `mcpServers` |
| `claude-code` | `<home>/.claude.json`, `<project>/.mcp.json` | `mcpServers` |
| `cursor` | `<home>/.cursor/mcp.json`, `<project>/.cursor/mcp.json` | `mcpServers` |
| `vscode` | `<project>/.vscode/mcp.json` | `servers` (or `mcpServers`) |
| `copilot` | `<home>/.copilot/mcp-config.json`, `<project>/.mcp.json` | `mcpServers` |
| `opencode` | `<home>/.config/opencode/opencode.json`, `<project>/opencode.json` | `mcp.servers` (`type: "local"` with `command` array, or `type: "remote"` with `url`) |
| `gemini` | `<home>/.gemini/settings.json` | `mcpServers` |
| `codex` | `<home>/.codex/config.toml` | `[mcp_servers.<name>]` (`command`/`args` or `url`) |

`<project>/.mcp.json` is shared by `claude-code` and `copilot`; a full inventory reports that file once under `claude-code`, while `--client copilot` reports it under `copilot`. Missing files are listed as `skipped` in JSON; unreadable or malformed files (and malformed individual entries) are skipped with a warning on stderr and do not fail the inventory. Individual entries with neither a command nor a URL are skipped. `codex` TOML is parsed by a minimal read-only parser for `[mcp_servers.<name>]` tables, strings, string arrays, and inline tables.

Human output prints one block per server plus totals. When no servers are found, it lists readable configs, checked paths and suggested next steps. `--json` prints one object with `ok`, `home`, `project`, `configs[]` (`client`, `path`, `servers`), `servers[]`, `skipped[]` (`client`, `path`, optional `name`, `reason`), and `totals` (`total_servers`, `stdio_servers`, `remote_servers`, `wrapped_servers`, `unwrapped_servers`). Each server entry has `client`, `name`, `source`, `transport` (`stdio` or `http`), `command`/`args` or `url`, `env_keys` (names only), `header_names` (names only), `wrapped`, and `issues`. Environment/header values are never printed; URL userinfo and secret-like query parameters, and values following secret-like CLI flags (for example `--api-key`, `--token`, `--password`, `--secret`, `--auth`), are redacted as `REDACTED` in both human and JSON output.

`wrapped` is true when a stdio command's basename is `mcpproof`/`mcpproof.exe` and its args include `wrap`. Issues:

| Issue | Meaning |
| --- | --- |
| `unwrapped` | Entry is not wrapped with `mcpproof wrap` (includes remote/HTTP entries). |
| `unpinned_package` | Unwrapped stdio `npx` with `-y`/`--yes` whose package has no explicit version (`pkg`, `@scope/pkg`, `pkg@latest`), or unwrapped `uvx` whose package/`--from` has no explicit version. Explicit versions such as `pkg@1.2.3`, `@scope/pkg@1.2.3`, `pkg==1.2.3` are not flagged. |
| `plaintext_secret_env` | An `env`/`environment` key matching `TOKEN`, `SECRET`, `PASSWORD`, `PASSWD`, `API_KEY`, `ACCESS_KEY`, `PRIVATE_KEY`, `AUTH`, or `CREDENTIAL` (case-insensitive) has a non-empty value in the config. |
| `plaintext_secret_header` | A secret-like HTTP header (for example `Authorization`, `X-Api-Key`, `Cookie`) has a non-empty value in the config. |
| `plaintext_secret_url` | A remote URL contains userinfo or a non-empty secret-like query parameter. |
| `plaintext_secret_arg` | A stdio argument follows a secret-like flag (`--api-key`, `--token`, `--password`, etc.) or uses `--flag=value`. |

Exit codes: `0` report produced; `1` when `--client` is given and no readable config is found for it (`no config found for client ...`; an existing but empty config is a successful empty report); `2` usage error or unknown client.

## adopt

```text
mcpproof adopt --client NAME [--config FILE] [--home DIR] [--project DIR]
               [--state-root DIR] [--apply] [--observe|--enforce]
               [--mcpproof PATH] [--timeout DURATION] [--json]
```

Rewrites stdio server entries in one MCP client config so the client runs them through `mcpproof wrap` with a per-server lock and a generated starter policy. Local only: no AuditScan account or network service is required.

| Flag | Meaning |
| --- | --- |
| `--client NAME` | Required. One of `claude-desktop`, `claude-code`, `cursor`, `vscode`, `copilot`, `opencode`, `gemini`, `codex`. |
| `--config FILE` | Explicit config file instead of the first existing path for the client. |
| `--home DIR` | Override the user home directory (paths and default state root). |
| `--project DIR` | Override the project directory (default current directory). |
| `--state-root DIR` | Parent directory for per-server state; each server uses `<state-root>/<client>-<serverid>` (default `<home>/.mcpproof/servers`). |
| `--apply` | Perform changes. Without it, `adopt` is a dry-run: it prints the plan, starts no servers, and writes no files. |
| `--observe` | Wrap entries with `--observe` (default): record decisions without blocking. |
| `--enforce` | Wrap entries without `--observe`. Review the generated policy first; GUI clients need `MCPPROOF_APPROVER_CMD` for approvals. |
| `--mcpproof PATH` | Command written into wrapped entries (default `mcpproof`). |
| `--timeout DURATION` | Live fetch deadline per server (default `15s`). |
| `--json` | Print one JSON plan/result object. |

Behavior:

- Config selection uses `--config`, or the first existing path in the `inventory` path order for the client. Supported shapes: `mcpServers`, VS Code `servers` (or `mcpServers`), and OpenCode `mcp.servers`. `codex` uses TOML and is not supported for adoption: `adopt --client codex` exits `1` with a clear message and never modifies the file.
- Entries are processed in sorted name order. Remote/HTTP entries (`url`/`httpUrl`, `type: "http"|"sse"|"remote"`, OpenCode `type: "remote"`) and entries already wrapped with `mcpproof wrap` are skipped and left unchanged. Malformed entries are reported as failed and left unchanged.
- Server id: the server name sanitized to ASCII letters, digits, `-`, and `_`, trimmed, with `-2`, `-3`, ... appended on case-insensitive collisions. State directory: `<state-root>/<client>-<serverid>` (default `<home>/.mcpproof/servers/<client>-<serverid>`, absolute). Lock: `<state>/mcp.lock`; policy: `<state>/policy.yaml`.
- If `mcp.lock` or `policy.yaml` is missing, `adopt` runs the original command and args once with the config's env values merged over the process environment (15s default timeout; server stderr is captured and shown only on failure). On success it writes a single-server lock (`transport: "stdio"`, original command/args, identity from the live manifest, `approved.by: "mcpproof adopt"`, `approved.method: "flag:--yes"`, tool hashes) and a conservative starter policy generated by the same code as `policy init` (saved `0644`). If both files exist, valid state is reused without starting the server. Failures leave that entry unchanged and processing continues.
- Wrapped JSON entry: `command` is the `--mcpproof` value (default `mcpproof`) and `args` are `wrap` `[--observe]` `--lock <lock>` `--server <serverid>` `--state-dir <state>` `--policy <policy>` `-- <original command> <original args...>`. OpenCode local entries keep `type: "local"` and store the same invocation as a `command` array (`["mcpproof", "wrap", ...]`). The original env field (`env`/`environment`) and all other fields are preserved; JSON formatting and key order are normalized.
- On `--apply`, when at least one entry is prepared, the original bytes are backed up to `<config>.mcpproof.<UTC timestamp>.bak` (mode `0600`, never overwritten; an extra `.2`, `.3`, ... suffix is added on collision) and the backup path is printed. The rewritten JSON is written atomically. If some entries failed, the successful ones are still written and the command exits `1` with a summary; if none succeeded (or no stdio entries exist), the config is left untouched, no backup is written, and the command exits `1`.
- `--json` result: `ok`, `client`, `config`, `mode` (`observe`/`enforce`), `dry_run`, `apply`, optional `backup`, `entries[]` (`name`, `server_id`, `action` = `adopt` in dry-run or `adopted`/`skip`/`failed`, `reason`, `error`, `state_dir`, `lock_path`, `policy_path`, `command`, `args`, `tools`, `reused_state`), counts `adopted`, `skipped`, `failed`, and optional `error`.

Exit codes: `0` success (dry-run with target entries, or all target entries adopted); `1` operational failure, no target entries, or partial failure; `2` usage error.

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

For GUI clients without a TTY, set `MCPPROOF_APPROVER_CMD` to a local helper executable. It receives the approval request JSON on stdin and must print `{"approved":true,"method":"..."}`; the method still has to match policy `approvals.require_local_method`. A single existing helper path is used as-is even if it contains spaces; paths with spaces plus arguments must be quoted (for example `"C:\Program Files\MCPProof\mcpproof.exe" approve-helper`). Helper failures are logged to `wrap`'s diagnostic stderr. The request includes the summary, tool, rule, reason, effect class, required method, approval scope/TTL, call digest, extracted destinations and a redacted, size-capped preview of `tools/call` arguments (`arguments`; oversized payloads become `{"_truncated":true,"bytes":N,"preview":"..."}` with `arguments_note`). The preview is computed from the local registry redaction and is never written to receipts, facts or approvals. The helper is trusted local configuration and is never invoked by the repo itself.

MCPProof ships a reference helper: `mcpproof approve-helper`. It reads the same request JSON on stdin, prompts on the controlling terminal, then falls back to a native message box (Windows MessageBox, macOS dialog, or `zenity` on Linux), and fails closed when no UI is available. On approval it attests `--method` if given, else the request's `required_method`, else `tty:local-user`; the gate still validates the method against policy. PowerShell example:

```powershell
$env:MCPPROOF_APPROVER_CMD = "C:\path\to\mcpproof.exe approve-helper"
```

Use `mcpproof approve-helper --no-dialog` or `--no-tty` to restrict the UI surface; `mcpproof approve-helper --help` documents the flags. Helpers cannot bypass policy: they only answer the approval prompt, and every decision still produces signed receipts.

### Enforce and observe

In enforce mode:

- I1 denies `initialize` or 2026-07-28 `server/discover` identity mismatches, `tools/list` drift and calls to tools absent from the lock (`-32020`).
- I2 denies a registered value paired with an extracted destination unless an approval declassifies it, or redaction applies. I4, rules, default deny and I3 requirements are evaluated before declassification is offered; a declassification records `declassify` and `allow` receipts with `approval_ref` and `declassified_rule: "I2.secret_egress"`.
- I3 raises the session trust watermark from `system` as results and external content are seen. A privileged or `require_approval_when_untrusted` tool at an untrusted watermark asks the local approver (`tty:local-user` on a terminal, or `MCPPROOF_APPROVER_CMD`). Approval records `approve` then `allow` with `approval_ref`; refusal or no approver records `require_approval` and returns `-32021`.
- I4 denies egress outside the allowlist, markdown link previews, shell redirections and private-range IP hosts (`-32020`).
- Content extraction covers `resources/read` results, `prompts/get` arguments/results, `sampling/createMessage` requests and client responses, and `elicitation/create` requests and client responses. These messages produce signed receipts, run I4/I2 and CEL rules, and are not governed by the tool table/defaults. Denied client requests or server responses return `-32020` to the client; denied client responses or server requests return `-32020` to the server (stdio pipe or an upstream HTTP POST). Raw content is never rewritten; I2 on content always denies.
- MCP `2026-07-28` MRTR: a server `InputRequiredResult` (`resultType: "input_required"`) is inspected as a content event with operation `input_required` (its `inputRequests` strings are checked for registered values, destinations and CEL rules; `requestState` is opaque and not inspected). A client retry carrying `inputResponses` is inspected as user-origin input: on `tools/call` together with the call arguments, and on `prompts/get`/`resources/read` as an outbound content event before forwarding. `tools/list`/`resources/read`/`prompts/get` and `initialize` behavior for legacy revisions is unchanged. `subscriptions/listen` is relayed as a normal request stream; server notifications on it are treated as external content.
- `lock`, `verify`, and `diff` try the legacy `initialize` handshake first. If a server rejects it (for example a stateless 2026-07-28-only server), they fall back to `server/discover` with 2026-07-28 `_meta` and list tools with per-request `_meta`; the lock records the advertised protocol versions. Legacy servers keep the original initialize error if discover also fails.
- Malformed, mixed or unparseable JSON-RPC frames (including batches) are rejected in enforce mode instead of forwarded; observe mode still forwards them and records warnings. Invalid `tools/call` payloads produce a deny receipt.
- `tools/list` pagination is accumulated and checked against all locked tools; unknown/changed tool entries are denied immediately, cursor loops and excessive pages are denied.
- Every decision is appended with fsync to `<state-dir>/decisions.jsonl` before forwarding or replying. A ledger failure blocks protected actions with `-32022` (`LEDGER_UNAVAILABLE`).

Observe mode records the same receipts with `enforcing:false` and forwards every frame. A ledger failure prints a warning and traffic continues. See [FACTS.md](FACTS.md) for exact rules.

### Approvals, redaction and CEL rules

- Approvals persist in `<state-dir>/approvals.jsonl` (fsynced, `0600`) and appear in later decisions as `approval_state.prior_approvals`. Policy `approvals.scope` selects the subject: `call` uses the canonical digest of `params` (`call_digest`), `session` uses the session id (`session_id`), and `value` uses the first matched value ref or the tool name when none matched. Records are valid while `approved_at <= clock_ts < expires_at` and the method matches `require_local_method`. A `call` approval is bound to the exact canonical params, so changed arguments do not reuse it.
- The local approver request includes the redacted argument preview, extracted destinations and call digest described above; the terminal approver prints the same formatted record before asking `[y/N]`. Approver input is transient display data and is never appended to the ledger or approvals file.
- A reused approval appends an `allow` receipt (carrying the original `approval_ref` on explicit approval-backed paths). Replay validates every prior approval in facts against the earlier event (id, scope, method, timestamps, declassified rule, subject) and checks scope subjects for allows. `default_ttl_seconds: 0` yields a zero-lifetime approval valid only at the recorded approval instant; it is not persisted or reused.
- `redaction: {enabled: true}` changes an otherwise-allowed I2 denial into `redact`. The gate recursively replaces literal registered values in the tool name and arguments with `<vref_...>` placeholders before forwarding and records a `redact` receipt. I1, I4, rule/default deny and I3 approval requirements still win; a call needing both I3 approval and secret egress fails closed as `deny I2`. Observe mode records `redact` but forwards the original frame.
- `rules[].when` are CEL expressions compiled with `cel-go` against variable `facts` (a dynamic map of the facts document; result must be bool). I1 and I4 run first; limits and CEL rules run in order before the tool table/I3/default path; the I2 secret-egress check with declassification/redaction runs around the base decision. Rule `allow` cannot bypass an active I2 redaction (it becomes `redact`); `deny`, `redact` and `require_approval` return as written. Compile errors reject the policy; runtime errors or non-bool results fail closed as `policy.rule_error`. The environment exposes no clock, network, randomness or environment functions.
- `limits[]` are session-scoped cumulative caps checked in `evaluateAfterEgress` before CEL rules and the tool table. `metric: calls` checks projected call count; `metric: sum` checks the projected numeric sum of a dotted `argument` path; `group_by` partitions counters by argument values. `deny` dominates `require_approval`. The projected usage is written to facts (`limit_usage`) before evaluation, so replay reproduces decisions and `replay --recompute-facts` restores prior usage from the encrypted transcript record. Counters update only for forwarded/allowed calls (all forwarded calls in observe mode); they reset per gate session and restart.
- `session_history: {max_events: N}` opts in to `facts.session_history`, a bounded list of compact summaries of previously forwarded tools/call and content operations in the current gate session (`operation`, `tool_name`, `effect_class`, `privileged`, `decision`, `trust`, `egress_hosts`; no raw arguments/content). Use it from CEL for simple cross-call sequence rules, for example `facts.session_history.exists(e, e.operation == "tools/call" && e.tool_name == "read_private")`. History is per gate session (reset on restart, independent per forked HTTP client gate) and stored in encrypted transcript records so `--recompute-facts` reproduces it. Policies without `session_history` keep their existing facts and digests unchanged.
- `argument_facts` maps safe fact names to dotted (numeric-indexed) paths inside `tools/call` `params.arguments`. Selected scalar values (or arrays of scalars) are projected into `facts.argument_facts`, with registered values replaced by `<vref_...>` placeholders; objects and null are omitted. Use them from CEL, for example `facts.argument_facts.path.startsWith("/workspace/")` or `facts.argument_facts.repo == "acme/app"`. The projection is recorded in facts so replay and `--recompute-facts` reproduce it deterministically. Only selected fields are stored; do not select secret fields unless their values are registered in the local registry.
- Limits and argument facts are conventional policy checks: they do not override I1/I4 hard denies (which evaluate first) and limits are session-scoped, not a distributed ledger of spending.

### Streamable HTTP mode

`wrap --policy ... --http-listen ADDR --upstream URL` serves `http://<listen>/mcp` and relays to the upstream endpoint through the same gate, receipts, ledger, approvals and transcript store. The matched lock entry must be `http_streamable` (created with `mcpproof lock --url URL ...`); HTTP mode rejects a `stdio` lock entry and stdio mode rejects `http_streamable`.

- `POST /mcp` requires `Content-Type: application/json` and accepts one JSON-RPC 2.0 message. Batches, malformed JSON, non-JSON-RPC bodies and oversize bodies are rejected with `400`/`413`/`415` and never forwarded. Requests carrying an `Origin` header must have a loopback HTTP origin, otherwise they are rejected with `403` on all methods. Gate admission is serialized through `Gate.HandleClient`; the upstream exchange itself is not serialized, so concurrent requests on the same gate must use distinct JSON-RPC ids (assumed unique among active requests). Gate denials return HTTP `200` with a JSON-RPC error body; redacted calls send the redacted body upstream.
- Upstream `application/json` responses pass through `HandleServer` before relay. Gate replacements become the returned JSON-RPC error. Upstream 200 JSON bodies that fail JSON-RPC parsing (including batch arrays) are replaced with a `502` JSON-RPC error instead of being relayed.
- Upstream `text/event-stream` responses stream event by event. Each event whose `data:` payload is a JSON-RPC message passes through `HandleServer`; gate replacements emit a new `event: message` SSE event and suppress the original event. JSON-like event payloads that fail JSON-RPC parsing are replaced with an SSE error event; non-JSON/comment-only events relay unchanged. The same applies to `GET /mcp` SSE streams.
- With `--http-token` (or `MCPPROOF_HTTP_TOKEN`), every request must carry a matching `Authorization: Bearer <token>` checked in constant time; missing/wrong tokens get `401` with `WWW-Authenticate: Bearer`, and the matching header is removed before forwarding upstream.
- Client request headers (session id, protocol version, authorization, `Mcp-Method`, `Mcp-Name`) are forwarded upstream minus hop-by-hop headers and `Accept-Encoding`, which the proxy manages so bodies can be inspected; when `--http-token` is set the matched proxy authorization is consumed. Upstream response headers, including `Mcp-Session-Id` and `WWW-Authenticate` when present, are returned to the client.
- `--upstream-bearer-env NAME` reads a Bearer token from environment variable `NAME` at startup and sets `Authorization: Bearer <token>` on upstream requests, replacing any client Authorization header. Use it when a remote endpoint needs a static service token while the local proxy uses `--http-token`; the token is never logged. The local server does not act as an OAuth authorization server or proxy OAuth discovery (`/.well-known/*`) metadata; OAuth-only endpoints that require discovery against the local origin are a documented limitation, while static Bearer tokens work.
- MCP `2026-07-28` stateless requests have no `Mcp-Session-Id` or `initialize`. When `--upstream` is used with the per-session gate factory, requests declaring protocol version `2026-07-28` (in `_meta.io.modelcontextprotocol/protocolVersion` or the `MCP-Protocol-Version` header) get a hashed gate key derived from version + `clientInfo` (`name`/`version`, using `unknown` for missing fields and capping each component at 256 bytes). Ordinary legacy `_meta` (for example `progressToken`) stays on the base gate. This isolates different client identities but is not per-user authentication: clients presenting the same `clientInfo` share watermark and limits. Legacy `Mcp-Session-Id` sessions keep their existing behavior, cannot reference `modern:` keys, and upstream session ids beginning with `modern:` are ignored. Idle gates expire after 30 minutes and the oldest gate is evicted at the 1024-session cap (clients using evicted sessions receive 404). POST admission is serialized only through `Gate.HandleClient`; long-lived POST streams such as `subscriptions/listen` do not block other requests. A 30-second server read timeout applies to request headers/bodies; SSE responses have no write timeout.
- Non-200 upstream statuses (for example `202` for notifications) and `DELETE /mcp` relay without policy decisions. Other paths return `404`; other methods return `405`.
- Binding is loopback unless `--http-allow-remote` is passed; `:PORT` normalizes to `127.0.0.1`. Each `initialize` POST creates an independent forked gate (own session id, pending tables, pagination tracker and trust watermark) and is bound to the upstream-issued `Mcp-Session-Id` returned in the response headers; duplicate upstream session ids do not overwrite an existing gate. Later POST/GET/DELETE requests with that session header route to the same gate; an unknown non-empty session id is rejected with `404` rather than resetting trust state. Gate/ledger operations across sessions are serialized so shared decision-log sequence updates stay atomic. JSON-RPC ids are assumed unique among active requests within one session. Server-originated requests denied by policy return a synthesized error response via an upstream POST using the request headers; SSE client replies stay on the same stream.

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
- `policy validate FILE` (or `--policy FILE`) parses and validates a policy offline and prints its digest and rule/limit/argument_facts counts; it exits 1 on any policy error. `policy test --policy FILE --cases FILE` evaluates YAML/JSON cases containing a facts document and expected `decision`, optional `matched_rules` (exact order) and optional `reason_contains`; it exits 1 if any case fails. Both are suited to CI; see `policy test --help` for the fixture shape.
- `policy suggest --state-dir DIR` reads the decision ledger and derives a conservative policy from recorded allow/redact facts: only tools/call tools observed as allowed/redacted are included (read-like allowed; write/delete/exec/net require approval; unknown/unobserved tools omitted so default deny applies), and observed allowed egress hosts become `egress.allow_hosts`. It is a suggestion only; review before enforcing.
- `report --state-dir DIR [--json] [--out FILE]` summarizes the ledger offline: counts by decision/tool/matched rule, approval counts and rate `(approve+declassify)/(approve+declassify+require_approval)`, registered-value hits and egress hosts. It does not verify signatures; use `verify-ledger` for that.
- `export-bundle --state-dir DIR --out FILE` verifies the ledger with `signing.pub` and writes a portable ZIP containing `decisions.jsonl`, `signing.pub`, a signed Merkle checkpoint (or the passed `--pinned-checkpoint`), per-receipt JSON, a redacted `report.json`, `manifest.json` and offline verification instructions. No private keys, transcript keys or encrypted transcripts are included.
- `policy pack pull` fetches `GET /v1/policy-packs/by-target/{kind}/{digest}` from AuditScan (newest active), or with `--pack-id ID --version 1` fetches the exact immutable active pack from `GET /v1/policy-packs/{pack_id}/{version}` (404 when missing/expired/revoked; no cache fallback). It verifies the Ed25519 signature under the production `json-sorted-utf8-v1` canonicalization (or legacy DSSE), target digest/kind, expiry and conservative-policy rules, and caches target-based pulls (default `.mcpproof/cache`). Pinned keys (`--public-key`) are tried before `GET /v1/keys`; offline fallback uses cached verified packs only on transport/5xx failures and still rejects expired/mismatched/tampered packs.
- `policy pack verify` verifies a local `mcpproof/policy-pack/v1` JSON file. `policy pack list` lists verified packs in a directory. `policy pack policy` verifies a signed `skill-policy` pack and extracts its checked `mcpproof/skill-policy/v1` policy document (stdout or `--out`) for local review or for the OpenCode guard plugin's `skillPolicyFile` option.
- Pack schemas: `mcpproof/policy-pack/v1`, `mcpproof/skill-policy/v1`, `mcpproof/policy/v1`. Downloaded packs never auto-allow: `defaults.decision: allow`, per-capability `allow`, non-empty egress allowlists, and unknown verdicts are rejected; local overrides win, and expired/revoked packs are not served as active. See `docs/AUDITSCAN_API.md` and `internal/policypack/README.md` for exact wire fields, live production fixtures, and compatibility aliases.

## version, about and help

```text
mcpproof about [--json]
mcpproof version [--json]
mcpproof help [command]
```

`about` prints the project description, version/platform, author (`AuditScan.sh`), website (`https://auditscan.sh`), source URL, Apache-2.0 license and copyright. `about --json` prints the same metadata as one object. `version` prints the binary version plus author, website, license and source lines; `version --json` adds `name`, `version`, `go`, `os`, `arch`, `product`, `description`, `author`, `url`, `source`, `license`, `license_url` and `copyright`. `-v` / `--version` are aliases for `version`.

## CI

`action.yml` provides a draft composite action:

```yaml
- uses: auditscan-sh/mcpproof@v1.0.0
  with:
    lockfile: mcp.lock
    server: notes
```

A live check needs the stored server command on the runner. Use `verify --no-live` for lock-integrity checks only.
