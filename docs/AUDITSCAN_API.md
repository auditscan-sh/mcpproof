# AuditScan API wire contract for MCPProof integration

This is the exact contract implemented by `internal/policypack` and the CLI client. AuditScan endpoints are versioned under `/v1`.

## Signing

- **Packs** (`mcpproof/policy-pack/v1`): Ed25519 over `DSSEv1` PAE of RFC 8785 canonical JSON with `signature` removed. Payload type: `application/vnd.mcpproof.policy-pack.v1+json`. Signature: standard base64 of 64 bytes. Key id (`key_id`, alias `keyid`): `evidence.KeyID(pub)` = `k_` + first 8 bytes of SHA-256 hex.
- **Reports** (`auditscan/skill-report/v1`): same construction with payload type `application/vnd.auditscan.skill-report.v1+json`. Reports carry no key id; verifiers try trusted keys. Empty `signature` is a valid local unsigned report; `VerifyReport` rejects unsigned.

## `GET /v1/keys`

Response:

```json
{
  "schema": "auditscan/keys/v1",
  "keys": [
    {"key_id": "k_0123456789abcdef", "alg": "Ed25519", "public_key": "<base64 raw 32 bytes>"}
  ]
}
```

`alg` may be `Ed25519` (case-insensitive); `public_key` supports base64/base64url/hex/PEM forms accepted by `ParsePublicKeys`.

## `POST /v1/inspect`

### Local directory/archive upload (used by `mcpproof inspect --auditscan-url`)

`Content-Type: multipart/form-data` with fields:

- `schema`: `auditscan/inspect-request/v1`
- `kind`: `skill` or `mcp-server`
- `name`: target name (optional)
- file part `archive`: deterministic zip archive (filename `artifact.zip` or `<name>-artifact.zip`)

Response `200`: report JSON (`auditscan/skill-report/v1`). Non-2xx status fails (4xx does not fall back to cache; transport/5xx may fall back to local report/cache).

### Reference JSON form (legacy/client helper)

`Content-Type: application/json`:

```json
{"schema":"auditscan/inspect-request/v1","path":"/local/path-or-name","target":"demo"}
```

## `GET /v1/inspect/by-digest/{sha256}`

Path digest is 64 lowercase hex characters. Response report JSON or `404`.

## `GET /v1/policy-packs/by-target/{kind}/{digest}`

- `kind`: `mcp-policy` or `skill-policy`
- `digest`: `sha256:` + 64 lowercase hex characters (the target identity digest)
- Response `200`: pack JSON. `404` when missing, expired or revoked.

## Report: `auditscan/skill-report/v1`

```json
{
  "schema": "auditscan/skill-report/v1",
  "report_id": "rep_example_001",
  "generated_at": "2026-12-25T10:00:00Z",
  "scanner_version": "local-preflight/1",
  "target": {
    "kind": "skill",
    "name": "example-skill",
    "identity_digest": "sha256:<64 hex>",
    "version": "1.0.0",
    "source_url": "https://example.test/example-skill"
  },
  "risk": "high",
  "summary": "Short capability summary.",
  "capabilities": [
    {"id": "credential_file_access", "present": true, "severity": "high", "summary": "Reads credential files."}
  ],
  "findings": [
    {"id": "finding-1", "capability": "credential_file_access", "severity": "high",
     "file": "scripts/run.sh", "line": 3, "column": 1, "rule_id": "credential-path",
     "message": "References credential path.", "evidence_excerpt": "cat ~/.ssh/id_rsa"}
  ],
  "limitations": ["Static capability indicators only; not a malicious/safe verdict."],
  "signature": ""
}
```

- `capability` enum: `env_read`, `credential_file_access`, `shell_exec`, `network_egress`, `filesystem_write`, `package_install`, `process_spawn`, `hidden_instructions`, `obfuscated_content`, `other`.
- `risk`: `low | medium | high | unknown`; `severity`: `low | medium | high`.
- `findings[].line >= 1`, `column >= 0`; `limitations` non-empty; no `verdict`/`malicious`/`safe` fields.
- `target` object may also use `digest` instead of `identity_digest`; `version`/`source_url` are optional. A string target is accepted as `{name: ...}`.
- `signature` may be a string or `{ "keyid"|"key_id": "...", "alg":"ed25519", "signature":"<base64>" }`.
- `evidence_excerpt` must be sanitized (no raw secrets/tokens/PII).

## Pack: `mcpproof/policy-pack/v1`

```json
{
  "schema": "mcpproof/policy-pack/v1",
  "pack_id": "pack-example-mcp",
  "version": "1.0.0",
  "kind": "mcp-policy",
  "target": {
    "kind": "mcp-server",
    "identity_digest": "sha256:<64 hex>",
    "server_name": "example-mcp",
    "tool_manifest_digest": "sha256:<64 hex optional>",
    "tool_names": ["read_file", "write_file"]
  },
  "policy": { "...mcpproof/policy/v1..." },
  "issued_at": "2026-12-25T00:00:00Z",
  "expires_at": "2027-01-25T00:00:00Z",
  "issuer": "auditscan",
  "key_id": "k_0123456789abcdef",
  "signature": "<base64 64-byte signature>",
  "limitations": ["review_before_enforcing"]
}
```

- `version` strict `MAJOR.MINOR.PATCH`; `target.kind` accepts both `mcp-policy`/`skill-policy` and `mcp-server`/`skill`; `keyid` accepted alias for `key_id`.
- `mcp-policy`: `target.server_name` required; `policy` must parse as `mcpproof/policy/v1` and `defaults.decision` must not be `allow`.
- `skill-policy`: `target.name` required; `policy` must strictly decode as `mcpproof/skill-policy/v1` (`defaults.decision` deny/require_approval, capabilities map to deny/require_approval/allow).
- `expires_at` optional; when present must be after `issued_at`; expired packs fail. Unknown JSON fields and trailing data are rejected.
- MCPProof client caches verified packs under `cacheDir/packs/`; offline fallback only on transport/5xx and still verifies signature/target/expiry.
