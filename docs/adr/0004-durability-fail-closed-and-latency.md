# ADR 0004: Durability, fail-closed behavior, and latency measurement

- Status: accepted
- Date: 2026-12-23

## Context

A protected decision that takes effect before its receipt is durable can be repudiated after a crash. A proxy that fails open on storage errors produces no evidence of what happened. Latency claims are easy to assert and need measurement on a named host and workload.

## Decision

Every gate decision is appended to `<state-dir>/decisions.jsonl` with a receipt and its normalized facts, and fsynced before the call is forwarded or a successful reply is returned.

In enforce mode, if the append or fsync fails, the action blocks with JSON-RPC error `-32022` (`LEDGER_UNAVAILABLE`). A crash between fsync and forwarding leaves a recorded decision for a call that may not have reached the server; over-recording is accepted, the reverse order is not.

Observe mode records decisions with `enforcing:false` and forwards traffic. If a ledger append fails in observe mode, a warning is printed to stderr and traffic continues; observe receipts are not enforcement evidence. There is no degraded mode.

Oversize frames receive JSON-RPC error `-32010` and are drained, never partially forwarded. The default cap is 4 MiB (`--max-message-bytes`). Optional analyzer failures are the only fail-open path, are recorded as `analyzer_failure`, and never authorize an action.

Latency is measured by `mcpproof eval` as in-process decision handling: policy evaluation, Ed25519 signing, and the synchronous JSONL append with fsync. It excludes process startup, pipe I/O and network throughput. Measured values, including a missed pre-registered target, are published in `RESULTS.md`. The recorded corpus-v1 run measured p50 8.364 ms, p95 57.643 ms and p99 74.476 ms on a Windows host, missing the p99 <= 25 ms target; that miss is published as missed.

## Consequences

- Protected actions pay signing and fsync latency before effect.
- A storage failure turns a denial or approval into `LEDGER_UNAVAILABLE`; both still block the call.
- No latency claim is made beyond the published measurement on the recorded host.
- There is no background writer or degraded queue; behavior is simpler and fail-closed.
