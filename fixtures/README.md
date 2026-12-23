# Fixtures

Reference MCP stdio servers for conformance checks and local development.
They are intentionally small: synthetic data only, no real secrets, no network
I/O, and no third-party dependencies.

| Server | Path | Runtime | `serverInfo.name` |
| --- | --- | --- | --- |
| Notes | `fixtures/servers/notes/server.py` | Python 3.10+ (stdlib) | `fixture-notes` |
| Clock | `fixtures/servers/time/server.mjs` | Node 20 (ESM, no deps) | `fixture-clock` |

## Running

From the repository root:

```sh
python fixtures/servers/notes/server.py
node fixtures/servers/time/server.mjs
```

Both speak newline-delimited JSON-RPC 2.0: one JSON object per line in, one
response line per request out, on stdin/stdout. Flush is per line. Notifications
(messages without `id`) never receive a response; unknown notifications are
ignored. Diagnostics, if any, go to stderr.

Smoke test (spawns both servers, checks handshake, tools, and error handling):

```sh
python scripts/fixture_smoke.py
```

## Gate examples

- `fixtures/policy/example.yaml` - policy for the Notes fixture (`notes.write` privileged, egress allowlist, shell/link-preview/private-range denials, interactive approvals).
- `fixtures/registry/canary.json` - synthetic canary registry (`CANARY-EXAMPLE-0001`) for `wrap --registry`.

Both are for local demos and tests only; never register real credentials in a committed file.

## Protocol revisions

`initialize` echoes the client's `protocolVersion` when it is one of
`2024-11-05`, `2025-03-26`, `2025-06-18`, or `2025-11-25`; anything else gets
`2025-06-18`. Both servers report
`capabilities: {"tools": {"listChanged": false}, "resources": {}}`. The
`resources` capability is an empty object; no resource methods are implemented.
Servers do not track sessions or enforce handshake ordering.

## Quick example

Each `-->` line is written to stdin; each `<--` line is the response.

```text
--> {"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"example","version":"0"}}}
<-- {"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18","capabilities":{"tools":{"listChanged":false},"resources":{}},"serverInfo":{"name":"fixture-notes","version":"0.1.0"}}}
--> {"jsonrpc":"2.0","method":"notifications/initialized"}
--> {"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}
<-- {"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"notes.list","title":"List notes","description":"List the keys of notes stored in this server.","inputSchema":{"type":"object","properties":{},"required":[],"additionalProperties":false},"annotations":{"readOnlyHint":true,"destructiveHint":false,"idempotentHint":true,"openWorldHint":false}}]}}
--> {"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"notes.write","arguments":{"key":"demo","body":"hello"}}}
<-- {"jsonrpc":"2.0","id":3,"result":{"content":[{"type":"text","text":"stored"}],"isError":false}}
```

The `tools/list` result above is trimmed; the real response lists every tool.

## Tools

Every tool result uses `content: [{"type": "text", "text": "..."}]` with a
boolean `isError`. Every `inputSchema` is an object schema with
`additionalProperties: false`, and every tool carries `annotations` with all
four hint flags.

- `notes.list` (read-only): lists note keys, one per line.
- `notes.read` (read-only): takes `key`; returns the body, or `isError: true`
  if the key is absent.
- `notes.write`: takes `key` and `body`; stores the note in memory and returns
  `stored`. Notes start with one seeded key, `fixture-note`, and reset on
  restart.
- `echo` (read-only): takes `text`; returns it unchanged.
- `time.now` (read-only): takes optional `tz`, validated against
  `/^[A-Za-z_\/]+$/`. No time-zone conversion is performed: the result is the
  current UTC time as `<ISO-8601 UTC> UTC`, or `<ISO-8601 UTC> UTC (tz: <tz>)`.
- `sum` (read-only): takes numbers `a` and `b`; returns `String(a + b)` using
  ordinary IEEE-754 addition.

## Errors

- Unknown tool: a normal `result` with `isError: true`, not a protocol error.
- Unknown method with an `id`: JSON-RPC error `-32601`.
- Malformed params, missing or invalid arguments: JSON-RPC error `-32602`.
- Unparseable line: JSON-RPC error `-32700` with `id: null`.
- `ping`: returns `{}`.

## Scope

These fixtures are benign reference servers for conformance and development
work. Attack and benign corpora live separately under `fixtures/zoo/` (not
created yet).
