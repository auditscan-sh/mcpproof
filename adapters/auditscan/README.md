# AuditScan adapter for MCPProof analyzers

A separate external-process adapter implementing the `mcpproof-analyzer/v1` contract.

- License: Apache-2.0. No AuditScan code is copied or imported; the adapter only invokes a local `auditscan` executable.
- Uses only the account-free attestation path: `attest --out ... --sign-key ...` and `verify ... --public-key ... --json`.
- Never invokes `auditscan scan` (it requires a linked dashboard account and pushes reports).
- Capability-detects `--sign-key`, `--public-key`, and `--integrity-only` from the installed CLI's help output.
- `producer_verified` in limitations is true only when verification succeeds with a pinned public key; otherwise it is false (self-attested or unverified).
- Mapping uses bounded `findings`, `review_finding_ids`, and `review_candidates`. Confirmed/supported findings become `advisory`; review candidates become `review_only`. Analyzer evidence never authorizes a tool call, and a failure is recorded as `analyzer_failure` by the harness.

## Invoke

```sh
printf '%s' '{"artifact_dir":"./server","options":{"sign_key":"producer.pem","public_key":"producer.pub.pem"}}' \
  | python adapters/auditscan/auditscan_analyzer.py
```

`auditscan_bin` may be an executable name/path or an argv list. `AUDITSCAN_BIN` and `AUDITSCAN_ATTEST_SIGN_KEY` are also honored.

## Test

```sh
python adapters/auditscan/test_adapter.py
```
