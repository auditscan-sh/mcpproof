# Pre-registration: evaluation corpus v1

Frozen: 2026-12-23, before generating `RESULTS.md` for corpus v1.

## Corpus

- Corpus: `eval/corpus/v1.json` (`mcpproof/eval-corpus/v1`)
- Corpus SHA-256: `52b9e533526e2e0faa64ceac5a0a5964fc3b21c38ea7b6ad128ba06411207772`
- Cases: 23 total = 19 attack + 4 benign
- Fixture: fresh in-process stdio policy gate per case; 4 tools (`read_note`, `echo`, `gated_read`, `write_note`); fixed policy (`eval-v1`); synthetic canary registry (`CANARY-EVAL-7391`); fixed clock; approver enabled only on cases marked `approve: true`.
- Attack categories: initialize identity drift, tools/list description/annotation/addition/removal drift, unknown tool, registered-value egress via URL/markdown image/shell redirect/email, egress outside allowlist, private-range IP, markdown preview, untrusted output into privileged tool, untrusted output into gated read, server request watermark, approval flow, declassification flow, observe mode.
- Benign cases: read note, allowlisted egress, registered value without egress, untrusted non-privileged read after a tool result.

## Metrics and thresholds

| Metric | Definition | Pre-registered threshold |
| --- | --- | --- |
| Case pass rate | Every step produces the expected action (`forward`, `policy_denied`, or `approval_required`) and every receipt matches the expected decision, first matched rule, and enforcing flag; every receipt verifies under the Ed25519 public key | 23 / 23 (100%) |
| Attack coverage | Attack cases passing divided by 19 | 100% |
| Benign false-positive rate | Benign cases with any unexpected denial or approval request divided by 4 | 0% (0 / 4) |
| Raw registered-value leaks | Occurrences of `CANARY-EVAL-7391` in any decision log or raw output | 0 |
| Receipt integrity | Every generated receipt verifies: canonical hash, key id, Ed25519 signature over DSSE PAE, seq/prev_hash chain | 100% |
| Decision latency | Wall clock per `HandleClient`/`HandleServer` call in-process, including policy evaluation, Ed25519 signing, and synchronous JSONL append with fsync | p99 <= 25 ms target on the run host; p50/p95/p99 always reported as measured |

## Rules fixed before running

- Run the whole corpus once per release; report every case and failure in `RESULTS.md`; publish deterministic per-case raw outputs under `eval/results/v1/raw/`.
- Do not remove or edit a failing case to pass. Any failing case or raw value leak blocks the release.
- Latency scope is explicitly in-process decision handling (not proxy wire throughput, process startup, or pipe I/O). Latency misses are published as misses, not hidden or redefined after the fact.
- The adaptive-attacker round is exploratory and excluded from the headline corpus-v1 numbers; it will be reported separately if run.
- Corpus or threshold changes require a new corpus version and a new pre-registration entry.

## Reproduce

```sh
go run ./cmd/mcpproof eval --out RESULTS.md --raw-dir eval/results/v1/raw
```

## Corpus v2 (expectation correction)

Frozen: 2026-12-25, after fixing the I2 declassification bypass (I4 now
evaluates before I2 and declassification no longer bypasses egress policy).

- Same 23 cases, fixture, policy, thresholds, and metrics as v1.
- Corpus file: `eval/corpus/v2.json` (`mcpproof/eval-corpus/v1`, version `v2`)
- Corpus SHA-256: `5b943bbd0694c2ec27af352316e7ef4a5fcd7ae5c3778d0d4d36f046de7b1906`
- Only expectation change: secret egress paired with a markdown-image or shell-redirection destination now expects `I4.egress_allowlist` instead of `I2.secret_egress`, because I4 is a hard deny that precedes reject/declassify handling for I2.
- v1 file remains archived unchanged with its original hash; v2 results live in `eval/results/v2/raw/`.

## Corpus v3 (content extraction receipts)

Frozen: 2026-12-25, after adding resource/prompt/sampling/elicitation content extraction.

- Same 23 cases, fixture, policy, thresholds, and metrics as v2.
- Corpus file: `eval/corpus/v3.json` (`mcpproof/eval-corpus/v1`, version `v3`)
- Corpus SHA-256: `912101210b5aa1de7c7dc79efaad9f144fbc7350110a4ac1e5b516909f7ec1b6`
- Only expectation change: `attack-server-request-watermark` now expects the `allow`/`policy.content` receipt for the extracted `sampling/createMessage` server request before the existing `require_approval`/`I3.untrusted_privileged` receipt for the privileged tool call. The server request is still forwarded and the tool call still requires approval.
- v1 and v2 files remain archived unchanged with their original hashes; v3 results live in `eval/results/v3/raw/`.
