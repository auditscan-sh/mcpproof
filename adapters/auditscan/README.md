# AuditScan adapter for MCPProof analyzers

A separate process-boundary adapter that implements the `mcpproof-analyzer/v1` contract for a local `auditscan` executable. Apache-2.0; it does not copy or import AuditScan code and never invokes `auditscan scan`.

- Uses only the account-free attestation path: `attest --out ... --sign-key ...` and `verify ... --public-key ... --json`.
- Capability-detects `--sign-key`, `--public-key` and `--integrity-only` from the installed CLI's help output.
- `producer_verified` is true only when verification succeeds with a pinned public key; self-attested or unverified runs report false.
- Maps bounded `findings`, `review_finding_ids` and `review_candidates`: confirmed or supported findings become `advisory`, review candidates become `review_only`. Evidence never authorizes a call; a failure is recorded as `analyzer_failure`.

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
