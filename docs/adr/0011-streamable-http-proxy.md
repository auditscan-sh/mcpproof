# ADR 0011: Streamable HTTP transport proxy

- Status: accepted
- Date: 2026-12-23

## Context

MCP servers increasingly expose Streamable HTTP (JSON responses and SSE streams) instead of stdio. The four invariants, receipts, ledger, approvals, redaction, transcript store, and replay must apply identically on that transport without creating a bypass.

## Decision

- Add an optional local HTTP proxy mode in `wrap`: `--http-listen ADDR --upstream URL` (no server command). `internal/httpwrap` serves `/mcp`:
  - POST accepts one JSON-RPC 2.0 object per request. Batch arrays, malformed JSON, non-JSON-RPC bodies, and bodies over `--max-message-bytes` are rejected (`400`/`413`) before forwarding (fail closed). The frame passes `Gate.HandleClient`; gate errors return HTTP `200` with a JSON-RPC error body, redacted/forwarded frames go upstream.
  - Upstream `application/json` 200 responses are read bounded, passed through `Gate.HandleServer`, and relayed (or replaced by gate replies on manifest drift).
  - Upstream `text/event-stream` 200 responses (POST responses or GET streams) are relayed event-by-event; each event whose `data:` payload parses as a JSON-RPC message passes through `Gate.HandleServer`. Gate replies replace that event as `event: message` SSE events; non-JSON/comment-only events relay unchanged. SSE event data size is bounded.
  - Non-200 upstream responses (for example `202 Accepted` for notifications) and `DELETE` are relayed without policy decisions. Other paths return `404`; other methods return `405`.
- Headers: upstream response headers (including `Mcp-Session-Id`) are relayed to the client. Client headers are relayed upstream minus hop-by-hop headers, `Content-Length`, and `Accept-Encoding` (the proxy's HTTP client negotiates compression so JSON/SSE bodies can be inspected).
- Binding: loopback is required by default; `:PORT` normalizes to `127.0.0.1:PORT`. Non-loopback addresses require explicit `--http-allow-remote`. The proxy adds no authentication and runs one gate/session per proxy instance.

## Consequences

- HTTP JSON and SSE traffic use the same gate code, facts, receipts, ledger, approvals, and transcript recording as stdio.
- Limitations are explicit: no JSON-RPC batches, single shared gate/session per proxy, no proxy-level auth/multi-tenant isolation, SSE gate replacements use `event: message`, and upstream non-200/delete paths are relayed unmediated.
- Tests cover JSON and SSE upstream responses, redaction/deny/approval flows, watermark propagation from SSE results, tools/list drift replacement on JSON and SSE, malformed/batch/oversize rejection, session header relay, GET/DELETE relay, and loopback binding restrictions.
