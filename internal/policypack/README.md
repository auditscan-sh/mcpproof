# policypack

Signed, target-bound policy packs (`mcpproof/policy-pack/v1`), the AuditScan
skill report contract (`auditscan/skill-report/v1`), a local pack store, and
an AuditScan HTTP client with an offline-capable cache.

## Signing

- **Packs**: Ed25519 over `DSSEv1` PAE of the RFC 8785 (JCS) canonical JSON of
  the pack with `signature` removed. Payload type (domain separator):
  `application/vnd.mcpproof.policy-pack.v1+json`. `key_id` is
  `evidence.KeyID(pub)` (`k_` + first 8 bytes of SHA-256, hex); `signature` is
  standard base64 of the 64-byte signature.
- **Reports**: same construction with payload type
  `application/vnd.auditscan.skill-report.v1+json`. Reports carry no `key_id`;
  verifiers try trusted keys. An empty `signature` is a valid unsigned local
  report (and `VerifyReport` rejects it).

## Pack schema

```json
{
  "schema": "mcpproof/policy-pack/v1",
  "pack_id": "pack-1",
  "version": "1.2.3",
  "kind": "mcp-policy",
  "target": {
    "kind": "mcp-policy",
    "identity_digest": "sha256:<64 hex>",
    "server_name": "demo",
    "tool_manifest_digest": "sha256:<64 hex>",
    "tool_names": ["read_file"],
    "name": ""
  },
  "policy": { "...": "mcp-policy: mcpproof/policy/v1 JSON; skill-policy: mcpproof/skill-policy/v1 JSON" },
  "issued_at": "2026-12-01T00:00:00Z",
  "expires_at": "2027-01-01T00:00:00Z",
  "issuer": "auditscan",
  "key_id": "k_0123456789abcdef",
  "signature": "<base64 Ed25519>",
  "limitations": ["review_before_enforcing"]
}
```

- `version` is strict `MAJOR.MINOR.PATCH` compared numerically.
- `expires_at` is optional; when present it must be after `issued_at`.
- `target.kind` must equal `kind`. `mcp-policy` targets require `server_name`;
  `skill-policy` targets require `name`.
- Unknown JSON fields and trailing data are rejected.

## Conservative policy rule

`ValidateConservativePolicy` (also run by `DecodePack`, `SignPack`,
`VerifyPack`, and the store/client):

- `mcp-policy`: `policy` must parse as `mcpproof/policy/v1` and
  `defaults.decision` must not be `allow`.
- `skill-policy`: `policy` must strictly decode as
  `mcpproof/skill-policy/v1`:

  ```json
  {
    "schema": "mcpproof/skill-policy/v1",
    "defaults": {"decision": "deny"},
    "capabilities": {
      "shell_exec": {"decision": "require_approval", "reason": "..."},
      "credential_file_access": {"decision": "deny"}
    }
  }
  ```

  `defaults.decision` is `deny` or `require_approval`; capability keys must be
  in the report capability enum; per-capability decisions are `deny`,
  `require_approval`, or `allow`. Unknown fields (for example a binary
  `verdict`) are rejected.

## Report schema

`auditscan/skill-report/v1`: `schema`, `report_id`, `generated_at`,
`scanner_version`, `target` (object or string), `risk` (`low|medium|high|unknown`),
`summary`, `capabilities[]` (`id` from the capability enum, `present`,
`severity`, `summary`), `findings[]` (`id`, `capability`, `severity`, `file`,
`line`, `column`, `rule_id`, `message`, `evidence_excerpt`), `limitations`
(non-empty), `signature`. Unknown fields are rejected, so no `verdict`,
`malicious`, or `safe` member can be smuggled in.

Capability enum: `env_read`, `credential_file_access`, `shell_exec`,
`network_egress`, `filesystem_write`, `package_install`, `process_spawn`,
`hidden_instructions`, `obfuscated_content`, `other`.

## AuditScan API client

Configured by base URL argument or `MCPPROOF_AUDITSCAN_URL` (http/https only,
no userinfo, query, or fragment). Default timeout 15s, response cap 8 MiB.

| Method | Endpoint | Notes |
| --- | --- | --- |
| GET | `/v1/keys` | `{"schema":"auditscan/keys/v1","keys":[{"key_id":"k_...","alg":"Ed25519","public_key":"<base64 raw 32 bytes>"}]}` (`keyid` alias accepted) |
| POST | `/v1/inspect` | **Local upload:** `multipart/form-data` fields `schema=auditscan/inspect-request/v1`, `kind=skill|mcp-server`, `name`, and file part `archive` (deterministic zip) → report JSON. **Reference form (legacy):** JSON `{"schema":"auditscan/inspect-request/v1","path":"...","target":"..."}` |
| GET | `/v1/inspect/by-digest/{sha256}` | `{sha256}` is 64 hex characters |
| GET | `/v1/policy-packs/by-target/{kind}/{digest}` | `{digest}` is `sha256:<64 hex>` |

Compatibility accepted by the client:
- Pack `target.kind` may be `mcp-policy`/`skill-policy` or the source-artifact spelling `mcp-server`/`skill`.
- Pack signing key id may be `key_id` or `keyid`; report target may use `digest` or `identity_digest`, optional `version`/`source_url`; report `signature` may be a base64 string or `{keyid|key_id, alg, signature}` object.
- Report schema is `auditscan/skill-report/v1`; pack schema is `mcpproof/policy-pack/v1`; skill policy inside a `skill-policy` pack is `mcpproof/skill-policy/v1`.

Packs are always verified: pinned keys are tried first, otherwise keys are
fetched from `/v1/keys` (and cached on disk). The returned pack must match the
requested kind and target digest. Non-empty report signatures are verified the
same way; unsigned reports are accepted. Errors never include response bodies
or headers.

### Cache and offline fallback

`cacheDir/` layout (files 0600, dirs 0700, atomic writes):

- `reports/<sha256hex>.json` + `.meta.json`
- `packs/<kind>-<sha256hex>.json` + `.meta.json`
- `keys.json` + `.meta.json` (keys fetched from `/v1/keys`)

Metadata (`mcpproof/cache-meta/v1`): `schema`, `kind` (`report`, `policy-pack`,
`keys`), `digest`, `fetched_at`, `expires_at`, `source`. Report cache expiry is
`fetched_at + ReportTTL` (default 24h); pack expiry is the pack's `expires_at`.

Fallback to cache happens only when the context is live and the failure is a
transport error or HTTP 5xx. Cached packs must still decode, verify, match the
requested target, and be unexpired at the client clock; cached reports may be
stale (metadata marks them stale). 4xx responses, invalid data, and signature
failures never fall back.
