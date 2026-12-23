# ADR 0004: Durability, fail-closed behavior, and latency measurement

- Status: proposed
- Date: 2026-12-23

## Context

The proxy sits in the request path. Evidence is only as good as its durability: a protected decision that takes effect before its receipt is durable can be repudiated by a crash. Availability matters too. MCP traffic includes frequent benign reads, and a proxy that fsyncs every frame pays a storage latency cost on all of it. The design separates actions whose evidence must be durable before they take effect from benign allowlisted traffic that can be buffered. It forbids silent fail-open on every path. Latency claims are easy to assert and hard to support, so measurement is part of the decision.

## Decision

### Action classes

**Protected actions** are: deny decisions, require-approval decisions, approval and declassification events, redaction decisions, privileged calls, calls whose policy effect class is `write`, `exec`, `net`, or `delete`, calls with an egress extraction, calls with sensitivity references, calls with drift or annotation-flip signals, and calls whose tool is unclassified. A protected action's receipt is appended to the ledger and fsynced before the action is forwarded, returned, or recorded as effective. A denial returns only after its receipt is durable, so blocking is auditable.

**Benign allowlisted traffic** is a call that policy allows with `effect_class: "read"`, `privileged: false`, no egress extraction, no sensitivity reference, no drift, and no approval gate. Its receipts go through a bounded buffer. The class of an action follows from its recorded facts, not from an operator choice at run time.

### Write-ahead durability and ledger failure

For a protected action the order is fixed: compute decision, build receipt and ledger entry, append, fsync, then act. Each ledger record is framed so an incomplete append is detectable, and the fsync covers the record before the action takes effect. A checkpoint may be published later; a receipt is durable once its ledger record is fsynced, whether or not a checkpoint already covers it. A crash between fsync and forwarding leaves a recorded decision for a call that was not forwarded. This is over-recording and is accepted; the reverse order is not.

If the append or fsync fails on a protected action, the action is not forwarded and the client receives a JSON-RPC error carrying `LEDGER_UNAVAILABLE`. A ledger failure never results in silent execution. Protected actions remain blocking in every mode of the proxy, including `--degraded`.

### Benign traffic, buffering, and degraded mode

Benign allowlisted receipts enter a bounded queue drained by a background writer. When the queue is full the proxy applies backpressure: it stops reading further client input until space is available. Records are never silently dropped. If recording is unavailable, benign traffic fails closed by default: the call is held or blocked with `LEDGER_UNAVAILABLE`.

Explicit `--degraded` is the only exception. Under `--degraded` and only then, benign allowlisted traffic may be forwarded while recording is unavailable, and the receipt carries `enforcing: false`, `degraded: true`, and `degraded_reason`. Degraded receipts are never counted as enforced evidence. Protected actions are unaffected and still block. Observe mode (`wrap --observe`) records without enforcing, marks receipts `enforcing: false`, and does not block on ledger failure; observe receipts are never evidence of enforcement.

### Fail-open boundary

Fail-open is allowed only for optional analyzer evidence. An unavailable or failing analyzer is recorded as `analyzer_failure` and contributes no evidence. Analyzer results never authorize an action and never enter the policy decision. Policy errors, extraction errors, lock or drift-check errors, cryptographic errors (including a missing signing key or signature failure), and ledger errors fail closed on protected actions.

### Caps, overflow, cancellation, and child exit

- Message size. The default cap is 4 MiB per message (existing `--max-message-bytes`). A message over the cap is replaced by a JSON-RPC error with code `-32010`. It is never partially forwarded. Oversize messages are drained without buffering the whole frame.
- Memory. Pending requests, buffer queue depth, and per-session state are bounded. When a bound is reached the proxy applies backpressure or returns an error; it does not grow without limit.
- Cancellation. Cancellation notifications are forwarded. A pending call resolves by fixed order: a decision already committed stands; otherwise the call resolves to a recorded deny (`cancelled_before_decision`) and is not forwarded.
- Child exit. If the server child exits or its pipe fails, pending calls receive a JSON-RPC error, pending decisions resolve to a recorded deny (`child_exited`), no further calls are forwarded, and the proxy exits with code 1. No pending call is left without a terminal outcome.
- Torn writes. An incomplete trailing ledger record is not a valid entry. Recovery truncates an incomplete trailing record before appending. Because no protected action is forwarded before a complete fsynced append, no client-visible effect depends on a torn record.

### Latency measurement

Three scopes are measured and reported separately:

- (a) Policy and decision only: evaluation over recorded facts, excluding transport, signing, and storage I/O.
- (b) Proxy with durable commit for protected calls: added latency from request arrival to forward or return, including canonicalization, receipt construction, signing, append, and fsync.
- (c) Buffered log overhead for benign allowlisted calls: added latency of enqueue and background drain on the benign path.

Targets p50 <= 2 ms and p99 <= 10 ms apply only to scopes (a) and (c). They are provisional and are re-baselined on named reference hardware before any release states them. Scope (b) has no target; its distribution is measured and reported because fsync latency depends on storage. Targets are not claims.

The harness runs on a stated reference machine, filesystem, and storage device, and reports each scope as a distribution with its sample count. Any clock read used for timing belongs to the harness only, never to the evaluator.

Measurements include a hardware and storage description, message sizes, workload mix, sample counts, and cache state. Every measured value is published in `RESULTS.md`, including values that miss a target. A missed target is reported as a miss with its cause. No latency claim is made before measurement and publication.

## Consequences

- Protected actions trade latency for durability before effect. The cost appears in scope (b) and is reported separately from evaluation cost.
- Denials and require-approval decisions block on ledger durability, so a ledger failure turns a denial into a `LEDGER_UNAVAILABLE` error. Both outcomes block the call.
- `--degraded` lets the operator keep benign traffic moving while evidence is unavailable, at the cost of explicit unenforced records.
- Bounded queues trade throughput for memory safety. Backpressure can slow the client when the ledger cannot keep up.
- No performance number exists until the harness and results exist. Early measurements may miss the targets; the miss becomes part of the record.
- A crash between fsync and forwarding can leave a recorded decision with no matching call on the wire. Over-recording is the accepted side of write-ahead ordering.

## Alternatives rejected

- Fsync every message, including benign reads: pays storage latency on all traffic.
- Acknowledge before fsync, or rely on the page cache: a crash can lose the receipt for an action that already took effect.
- Fail open on ledger error, or enter degraded state automatically: hides evidence loss.
- Unbounded buffering, or dropping benign records under pressure: violates bounded memory or the no-silent-drop rule.
- Publishing targets as results: targets are goals, not measurements.
