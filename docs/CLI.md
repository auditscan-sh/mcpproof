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
mcpproof wrap [--max-message-bytes N] [--] <command> [args...]
```

Pass-through stdio relay. Frames are copied byte for byte in both directions, including CRLF and unknown fields.

- A frame whose content exceeds `--max-message-bytes` (default `4 MiB`) is drained and never forwarded. The sender receives JSON-RPC error `-32010`; the next frame is read normally.
- `wrap` enforces no policy. It is the transport foundation for enforcement mode.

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
