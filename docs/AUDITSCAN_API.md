# AuditScan API wire contract for MCPProof integration

This is the contract implemented by `internal/policypack` and the CLI, verified live against the AuditScan production deployment. Production base URL: `https://app.auditscan.sh/v1` (the client also accepts the origin `https://app.auditscan.sh`, and a path ending in `/v1` is normalized). Public contract/pre-production origin with the same live deployment: `https://auditscan.sh/v1`.

## Authentication

- `GET /keys`, `GET /inspect/by-digest/{sha256}`, and all `GET /policy-packs/...` endpoints are public.
- `POST /inspect` and `GET /inspect/jobs/{job_id}` require `Authorization: Bearer <api-key>`.
- Set the key in `AUDITSCAN_INSPECT_KEY` or pass `mcpproof inspect --api-key`. The client sends the Bearer token only to `/v1/inspect` and `/v1/inspect/jobs/...`, never to public endpoints, and never logs it. Do not commit keys.
- Error responses use HTTP 4xx/5xx with JSON `{"schema":"auditscan/inspect-error/v1","error":"...","code":"...","details":{}}`; stable codes include `authentication_required`, `rate_limited`, `artifact_too_large`, and `invalid_request`.
- Production limits: 10 MB default artifact size, 30 s synchronous inspect budget, inspect rate 30/min/IP, reads 120/min/IP.

## Signing

Production AuditScan reports and policy packs are Ed25519-signed over `json-sorted-utf8-v1` canonical JSON: object keys sorted by UTF-8 bytes, compact separators, literal UTF-8 strings, and the top-level `signature` member excluded. There is no DSSE wrapper in production.

- **Policy packs** (`mcpproof/policy-pack/v1`): top-level `keyid`, `alg: "ed25519"`, and `signature` (standard base64 of the 64-byte Ed25519 signature). `alg` and `keyid` are part of the signed payload because only `signature` is removed.
- **Reports** (`auditscan/skill-report/v1`): `signature` is an object `{"keyid":"...","alg":"ed25519","canonicalization":"json-sorted-utf8-v1","signature":"<base64>"}`. The signed payload is the report object with the whole `signature` member removed.
- **Key id**: first 16 bytes of SHA-256 of the raw 32-byte Ed25519 public key, as 32 lowercase hex characters (for example `d2b9e500abe14fc371f8d1e4639d7101`). Verifiers reject unknown key ids and never trust keys embedded in a report or pack.
- **Trust**: verify with the current and previous keys returned by `GET /keys`. The checked-in AuditScan fixture key is test-only; production trust comes from `GET /keys` or an operator-pinned production PEM.
- **Legacy compatibility**: `internal/policypack` also accepts the earlier MCPProof fixture form (key id `k_` + 8-byte SHA-256 prefix, Ed25519 over DSSE PAE of RFC 8785 canonical JSON). Production and legacy objects are distinguished by `alg` on packs and `canonicalization` on report signatures. Unsigned/empty string signatures remain valid only for local reports and are rejected by `VerifyReport`.

## `GET /keys`

Public. Production response (`auditscan/signing-keys/v1`):

```json
{
  "schema": "auditscan/signing-keys/v1",
  "current": {
    "keyid": "d2b9e500abe14fc371f8d1e4639d7101",
    "alg": "ed25519",
    "generation": 1,
    "status": "current",
    "not_before": "2026-12-25T15:50:39.661410+00:00",
    "not_after": null,
    "public_key_pem": "-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----\n"
  },
  "previous": {
    "keyid": "20c397e9ab53c4f03a459b372200b38a",
    "alg": "ed25519",
    "generation": 0,
    "status": "previous",
    "not_before": "2026-12-25T15:50:39.661410+00:00",
    "not_after": null,
    "public_key_pem": "-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----\n"
  },
  "keys": [
    {"keyid": "d2b9e500abe14fc371f8d1e4639d7101", "alg": "ed25519", "generation": 1, "status": "current", "not_before": "2026-12-25T15:50:39.661410+00:00", "not_after": null, "public_key_pem": "..."},
    {"keyid": "20c397e9ab53c4f03a459b372200b38a", "alg": "ed25519", "generation": 0, "status": "previous", "not_before": "2026-12-25T15:50:39.661410+00:00", "not_after": null, "public_key_pem": "..."}
  ],
  "rotation": {
    "current_generation": 1,
    "previous_generation": 0,
    "rotation_interval_days": 180,
    "policy": "Current key signs new reports and policy packs; previous key stays verifiable during overlap."
  }
}
```

The client reads every entry in `keys`, supports `public_key_pem` (PEM) and the legacy `public_key` (base64/hex/PEM), accepts `keyid` or `key_id`, and indexes each trusted key under both derived key id forms. Keys fetched from `/keys` are cached under `<cache-dir>/keys.json` for offline verification.

## `POST /inspect`

Auth required. Static-only analysis; no uploaded code is executed or installed.

### Archive upload as JSON

`Content-Type: application/json`:

```json
{
  "kind": "skill",
  "source": {
    "type": "archive",
    "filename": "hello-skill.zip",
    "content_base64": "<base64 of zip/tar/tar.gz/tgz, <= 10 MB>"
  }
}
```

### Archive upload as multipart

`Content-Type: multipart/form-data` with fields `schema=auditscan/inspect-request/v1`, `kind=skill` or `mcp-server`, optional `name`, and file part `archive` containing the archive. This is what `mcpproof inspect --auditscan-url` uses with a deterministic zip of the local directory.

### Package and git references

`source.type` may instead be `npm` (package `name` + `version`) or `git` (`url` + full 40/64-hex `commit`); the client's `InspectSource` struct carries these fields. All analysis is static.

### Responses

- `200 OK`: signed `auditscan/skill-report/v1` report JSON. The client verifies the signature before returning it.
- `202 Accepted`: `{"job_id":"...","status_url":"/v1/inspect/jobs/..."}` when the 30 s synchronous budget is exceeded. The client polls `GET /v1/inspect/jobs/{job_id}` with the Bearer key until `status` is `done` (report included) or `error`.

### Legacy reference JSON

The client still accepts `{"schema":"auditscan/inspect-request/v1","path":"...","target":"..."}` for older self-hosted/contract fixtures. Production expects `kind` + `source`.

## `GET /inspect/by-digest/{sha256}`

Public. `{sha256}` is 64 lowercase hex characters (without the `sha256:` prefix). Returns the cached signed report or `404`. The client caches verified reports and falls back to a stale cached copy only on transport errors or HTTP 5xx.

## `GET /inspect/jobs/{job_id}`

Auth required. Poll until `status` is `done` (with the report) or `error`. The client uses `status_url` only when it is a same-origin path under `/v1/`; otherwise it derives `/v1/inspect/jobs/{job_id}` from the returned job id, so the API key is never sent to another origin. Polling is bounded to 2 minutes by default.

## `GET /policy-packs/by-target/{kind}/{target_digest}`

Public. `kind` is `mcp-policy` or `skill-policy`; `target_digest` is `sha256:<64 lowercase hex>`. Returns the newest active signed pack for the target, or `404` when missing, expired, revoked, or disabled. The client verifies signature, target kind/digest, expiry, and conservative-policy rules, and caches verified packs. Offline fallback on transport/5xx still requires a verified, unexpired, target-matching cached pack.

## `GET /policy-packs/{pack_id}/{version}`

Public. Returns the exact immutable active pack or `404` (missing/expired/revoked/disabled packs are never served as active). The client method `FetchPolicyPackExact` verifies the pack and confirms the returned `pack_id` and `version` match the request; no cache fallback is used. CLI: `mcpproof policy pack pull --pack-id ID --version 1`.

## Report: `auditscan/skill-report/v1`

Live production report shape:

```json
{
  "schema": "auditscan/skill-report/v1",
  "report_id": "rpt-74565d5343c1eeac90c264fc",
  "generated_at": "2026-12-25T15:56:59.123456+00:00",
  "scanner_version": "auditscan-mcpproof-inspect/v1",
  "rules_version": "auditscan-mcpproof-rules/v1",
  "target": {
    "kind": "skill",
    "name": "risky-demo",
    "identity_digest": "sha256:<64 hex>",
    "version": "1.0.0"
  },
  "risk": "high",
  "summary": "Short advisory summary.",
  "capabilities": [
    {"id": "network_egress", "present": true, "severity": "medium", "summary": "Makes outbound network requests."}
  ],
  "findings": [
    {"id": "INS-...", "capability": "network_egress", "severity": "medium",
     "file": "run.sh", "line": 2, "column": 0, "rule_id": "INS-NET-EGRESS",
     "message": "Makes outbound network requests.", "evidence_excerpt": "curl ... [redacted]"}
  ],
  "limitations": ["Static inspection cannot prove runtime behavior."],
  "meta": {
    "canonicalization": "json-sorted-utf8-v1",
    "content_digest": "sha256:<64 hex>",
    "files_scanned": 2,
    "verdict": "capability-evidence-only"
  },
  "signature": {
    "keyid": "d2b9e500abe14fc371f8d1e4639d7101",
    "alg": "ed25519",
    "canonicalization": "json-sorted-utf8-v1",
    "signature": "<base64 64-byte signature>"
  }
}
```

- `risk` is only `low | medium | high | unknown`; it is never a `malicious`/`safe` verdict.
- Capability ids: `env_read`, `credential_file_access`, `shell_exec`, `network_egress`, `filesystem_write`, `package_install`, `process_spawn`, `hidden_instructions`, `obfuscated_content`, `other`.
- `findings[].line >= 1`, `column >= 0`; `limitations` is non-empty; `evidence_excerpt` is sanitized (no raw secrets, tokens, keys, or PII).
- `meta.verdict` is only the advisory label `capability-evidence-only`; any unknown top-level or meta verdict is rejected by the client decoder.
- The client retains `meta` and `rules_version` in its `Report` type and marshals signed reports back with the signature object form, preserving signature verification metadata. Legacy/local unsigned reports use `"signature": ""` or a base64 string.
- `target` may alternatively use `digest` for `identity_digest`; `version` and `source_url` are optional. A string target is accepted as `{name: ...}`.
- `findings` and `capabilities` may be empty arrays; `meta.files_scanned` is a non-negative integer.

## Pack: `mcpproof/policy-pack/v1`

Live production pack shape:

```json
{
  "schema": "mcpproof/policy-pack/v1",
  "pack_id": "pp-8e6af3e42b4f7a5ef4743858",
  "version": "1",
  "kind": "skill-policy",
  "target": {
    "kind": "skill",
    "identity_digest": "sha256:<64 hex>",
    "name": "risky-demo"
  },
  "policy": { "...mcpproof/skill-policy/v1 or mcpproof/policy/v1..." },
  "issued_at": "2026-12-25T15:56:59.314520+00:00",
  "expires_at": "2027-06-23T15:56:59.314520+00:00",
  "issuer": "AuditScan.sh",
  "keyid": "d2b9e500abe14fc371f8d1e4639d7101",
  "alg": "ed25519",
  "advisory_note": "Conservative starter policy derived from static capability evidence.",
  "signature": "<base64 64-byte signature>",
  "limitations": ["This pack is advisory and conservative; it grants no permissions."]
}
```

- `version` is a plain positive integer string such as `"1"` in production; legacy `MAJOR.MINOR.PATCH` is also accepted and compared numerically.
- `target.kind` accepts `skill`/`mcp-server` as well as `skill-policy`/`mcp-policy`; it must match the requested policy kind. `keyid` and `key_id` are accepted; `alg` must be `ed25519` when present.
- `expires_at` must be after `issued_at`; expired packs are rejected. Unknown JSON fields and trailing data are rejected.
- `mcp-policy` packs contain a full conservative `mcpproof/policy/v1` policy: `defaults.decision` is not `allow`, egress allowlist is empty, and there are no allow rules.
- `skill-policy` packs must decode as conservative `mcpproof/skill-policy/v1`:
  - Production shape uses `default_decision` (`deny` or `require_approval`), optional `approvals`, optional `egress` (must have an empty `allowed_hosts` and all `deny_*` protections enabled), optional `name`/`policy_version`, and `capabilities.<id>` rules with `decision` `deny` or `require_approval`, optional `reason`, `observed`, `requires_approval`, and `severity`.
  - Legacy shape uses `defaults.decision` with `capabilities.<id>.decision` and optional `reason`.
  - Default and per-capability `allow` are rejected: a downloaded pack never auto-allows.
- Never auto-allow from a pack. MCPProof local policy always wins; reject expired, revoked, malformed, or target-mismatched packs and fall back to the local conservative policy.
- Cache: verified packs are stored under `<cache-dir>/packs/`; offline fallback only on transport/5xx and still verifies signature, target, expiry, and conservative policy.

## CLI environment and flags

- `MCPPROOF_AUDITSCAN_URL` or `AUDITSCAN_INSPECT_URL` sets the AuditScan base URL for `mcpproof inspect` and `policy pack pull`.
- `AUDITSCAN_INSPECT_KEY` supplies the inspection API key for `mcpproof inspect`; `--api-key` overrides it.
- `mcpproof inspect --auditscan-url URL --out report.json path/to/skill` uploads and verifies a signed report; if remote inspection fails (including 401 without a key), it falls back to the local preflight report with an `auditscan_unavailable` limitation and exits 0.
- `mcpproof policy pack pull` fetches either by `--kind/--digest` (newest active, cached) or by `--pack-id/--version` (exact immutable active pack).

## Captured production fixtures

Regression tests use public production captures in `internal/policypack/testdata/live/`: `keys.json`, `report-hello.json`, `report-skill.json`, and `pack-skill.json`. They are replayed offline by `go test ./internal/policypack` and validated against the JSON schemas by `python scripts/validate_schemas.py`. No API key is stored in the repository.
