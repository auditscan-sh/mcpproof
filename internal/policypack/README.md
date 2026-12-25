# policypack

Signed, target-bound policy packs (`mcpproof/policy-pack/v1`), the AuditScan skill report contract (`auditscan/skill-report/v1`), a local pack store, and an AuditScan HTTP client with an offline-capable cache.

## Signing

Production AuditScan documents are signed with Ed25519 over `json-sorted-utf8-v1` canonical JSON: keys sorted by UTF-8 bytes, compact separators, literal UTF-8 strings, and the top-level `signature` member removed.

- **Packs**: top-level `keyid`, `alg: "ed25519"`, and `signature` (standard base64 of the 64-byte Ed25519 signature). `keyid` and `alg` are included in the signed payload.
- **Reports**: the `signature` member is an object `{"keyid":"...","alg":"ed25519","canonicalization":"json-sorted-utf8-v1","signature":"<base64>"}`. The signed payload is the report object with the whole `signature` member removed.
- **Key id**: production key ids are the first 16 bytes of SHA-256 of the raw 32-byte Ed25519 public key, as 32 lowercase hex characters. The client indexes each trusted public key under both this production id and the legacy `evidence.KeyID` (`k_` + first 8 bytes hex).
- **Legacy fixture format**: packs without `alg` and reports without `canonicalization` are verified with the earlier construction (Ed25519 over DSSEv1 PAE of RFC 8785 canonical JSON with `signature` removed). An empty `signature` string is accepted only for local unsigned reports and is rejected by `VerifyReport`.

Production verification rejects unknown key ids instead of blindly trying unrelated keys. Keys come from pinned PEM/key files or `GET /v1/keys`; keys embedded in a report or pack are never trusted.

## Pack schema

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
  "policy": { "schema": "mcpproof/skill-policy/v1", "default_decision": "deny", "capabilities": {} },
  "issued_at": "2026-12-25T15:56:59.314520+00:00",
  "expires_at": "2027-06-23T15:56:59.314520+00:00",
  "issuer": "AuditScan.sh",
  "keyid": "d2b9e500abe14fc371f8d1e4639d7101",
  "alg": "ed25519",
  "advisory_note": "Conservative starter policy derived from static capability evidence.",
  "signature": "<base64 Ed25519>",
  "limitations": ["This pack is advisory and conservative; it grants no permissions."]
}
```

- `version` is a plain positive integer string such as `"1"` in production; legacy `MAJOR.MINOR.PATCH` versions are also accepted and compared numerically.
- `expires_at` is optional in legacy packs and present in production packs; when present it must be after `issued_at`.
- `target.kind` may be `skill`/`mcp-server` (production) or `skill-policy`/`mcp-policy` (legacy) and must match the pack kind. `mcp-policy` targets require `server_name`; `skill-policy` targets require `name`.
- `keyid` and `key_id` are accepted aliases; `alg` must be `ed25519` when present.
- Unknown JSON fields and trailing data are rejected.

## Conservative policy rule

`ValidateConservativePolicy` (also run by `DecodePack`, `SignPack`, `VerifyPack`, and the store/client):

- `mcp-policy`: `policy` must parse as `mcpproof/policy/v1` and `defaults.decision` must not be `allow`; production packs carry a full conservative policy with an empty egress allowlist and no allow rules.
- `skill-policy`: `policy` must strictly decode as `mcpproof/skill-policy/v1`. Legacy shape uses `defaults.decision`; production shape uses `default_decision` plus optional `approvals`, `egress`, `name`, and `policy_version`.

Production skill policy example:

```json
{
  "schema": "mcpproof/skill-policy/v1",
  "default_decision": "deny",
  "approvals": {"scope": "call", "default_ttl_seconds": 60, "require_local_method": "tty:local-user"},
  "egress": {"allowed_hosts": [], "deny_link_previews": true, "deny_private_ranges": true, "deny_shell_redirects": true},
  "name": "auditscan-skill-risky-demo-fdf4855eb1d5",
  "policy_version": 1,
  "capabilities": {
    "shell_exec": {"decision": "require_approval", "observed": true, "requires_approval": true, "severity": "high", "reason": "..."},
    "credential_file_access": {"decision": "deny", "observed": false, "requires_approval": false, "severity": "high", "reason": "..."}
  }
}
```

- The default decision is `deny` or `require_approval`; capability keys must be in the report capability enum; per-capability decisions are only `deny` or `require_approval`. A pack never allows, by default or per capability.
- When `egress` is present it must list no `allowed_hosts` and keep `deny_link_previews`, `deny_private_ranges`, and `deny_shell_redirects` enabled.
- Unknown fields (for example a binary `verdict`) are rejected.

## Report schema

`auditscan/skill-report/v1`: `schema`, `report_id`, `generated_at`, `scanner_version`, `target` (object or string), `risk` (`low|medium|high|unknown`), `summary`, `capabilities[]` (`id` from the capability enum, `present`, `severity`, `summary`), `findings[]` (`id`, `capability`, `severity`, `file`, `line`, `column`, `rule_id`, `message`, `evidence_excerpt`), `limitations` (non-empty), `meta` (production), `rules_version` (production), `signature`.

Production `meta` carries `canonicalization: "json-sorted-utf8-v1"`, `content_digest`, `files_scanned`, and the advisory `verdict: "capability-evidence-only"`. Unknown fields are rejected, so no `malicious`, `safe`, or arbitrary verdict can be smuggled in. `Report.MarshalJSON` keeps production signature objects intact for signed reports and uses the string signature form for legacy or unsigned local reports.

Capability enum: `env_read`, `credential_file_access`, `shell_exec`, `network_egress`, `filesystem_write`, `package_install`, `process_spawn`, `hidden_instructions`, `obfuscated_content`, `other`.

## AuditScan API client

Configured by base URL argument, `MCPPROOF_AUDITSCAN_URL`, or `AUDITSCAN_INSPECT_URL`. Both `https://app.auditscan.sh` and `https://app.auditscan.sh/v1` resolve to the same API root; only http/https are accepted, with no userinfo, query, or fragment. Default HTTP timeout 15 s, response cap 8 MiB. `WithAPIKey` (or `AUDITSCAN_INSPECT_KEY`) supplies the Bearer token sent only to `/v1/inspect` and `/v1/inspect/jobs/...`.

| Method | Endpoint | Notes |
| --- | --- | --- |
| GET | `/v1/keys` | Public. Production `auditscan/signing-keys/v1` with `keys[].keyid`, `alg`, `public_key_pem`, `status`/`generation`/`not_before`/`not_after`, plus `current`/`previous`/`rotation`. Legacy `auditscan/keys/v1` with `key_id` / `public_key` also accepted. |
| POST | `/v1/inspect` | Bearer key. JSON `{kind, source:{type:"archive",filename,content_base64}}` (or npm/git source), or multipart fields `schema`, `kind`, `name` and file part `archive`. Returns 200 signed report or 202 `{job_id,status_url}`. |
| GET | `/v1/inspect/jobs/{job_id}` | Bearer key. Poll until `status` is `done` (report included) or `error`. |
| GET | `/v1/inspect/by-digest/{sha256}` | Public. `{sha256}` is 64 hex characters. |
| GET | `/v1/policy-packs/by-target/{kind}/{digest}` | Public. Newest active pack for `kind` and `sha256:<64 hex>` target digest; 404 when missing/expired/revoked. |
| GET | `/v1/policy-packs/{pack_id}/{version}` | Public. Exact immutable active pack; 404 otherwise. No cache fallback. |

`Client` methods: `FetchKeys`, `Inspect`, `InspectArchive`, `InspectArchiveJSON`, `FetchReportByDigest`/`FetchReportByDigestCached`, `FetchPolicyPack`/`FetchPolicyPackCached`, and `FetchPolicyPackExact`. Asynchronous inspect jobs are polled with `WithPollInterval` (default 500 ms) and bounded to 2 minutes. The client uses `status_url` only when it is a same-origin path under `/v1/`; otherwise it uses `/v1/inspect/jobs/{job_id}` so the API key never goes to another origin.

Packs are always verified: pinned keys are tried first, otherwise keys are fetched from `/v1/keys` (and cached on disk). The returned pack must match the requested kind and target digest. Non-empty report signatures are verified the same way; unsigned reports are accepted only as local reports. Errors never include response bodies, headers, or the API key.

### Cache and offline fallback

`cacheDir/` layout (files 0600, dirs 0700, atomic writes):

- `reports/<sha256hex>.json` + `.meta.json`
- `packs/<kind>-<sha256hex>.json` + `.meta.json`
- `keys.json` + `.meta.json` (keys fetched from `/v1/keys`)

Metadata (`mcpproof/cache-meta/v1`): `schema`, `kind` (`report`, `policy-pack`, `keys`), `digest`, `fetched_at`, `expires_at`, `source`. Report cache expiry is `fetched_at + ReportTTL` (default 24 h); pack expiry is the pack's `expires_at`.

Fallback to cache happens only when the context is live and the failure is a transport error or HTTP 5xx. Cached packs must still decode, verify, match the requested target, and be unexpired at the client clock; cached reports may be stale (metadata marks them stale). 4xx responses (including 401/404), invalid data, and signature failures never fall back.

## Live regression fixtures

`testdata/live/` stores public production captures (`keys.json`, `report-hello.json`, `report-skill.json`, `pack-skill.json`) with no API key. `go test ./internal/policypack` verifies report and pack signatures offline against the captured keys, rejects tampered documents and unknown key ids, exercises the 202 job and exact-pack flows against a local test server, and checks that the API key is sent only to authenticated endpoints. `scripts/validate_schemas.py` validates the fixtures against the checked-in schemas.
