# ADR 0012: Policy packs, skill preflight, guard plugin, and sandbox

- Status: accepted
- Date: 2026-12-25

## Context

Operators need to use MCPProof beyond a single hand-written policy: with their own servers (known tools), unknown third-party servers, and skills. Policies may come from local files or a curated signed feed; runtime protection for skills and secrets needs agent hooks; container isolation is optional.

## Decision

- **Policy packs** (`mcpproof/policy-pack/v1`) are signed with Ed25519 over production `json-sorted-utf8-v1` canonical JSON with the top-level `signature` removed (legacy fixtures used DSSE PAE over RFC 8785). Packs bind `kind` (`mcp-policy`/`skill-policy`), target identity digest (`skill`/`mcp-server` accepted as target kind), server name/tool manifest/tool names (or skill name), issuer, key id (`keyid`), alg, timestamps and limitations. Versions accept production plain integers (`"1"`) and legacy semver. The client rejects bad signatures, unknown key ids, expiry, mismatched target, unknown fields, trailing data, allow-by-default `mcp-policy`, per-capability `allow`, non-empty skill egress allowlists, and binary verdicts. Local policy overrides packs; cached packs still verify offline.
- **AuditScan client** uses production `/v1/keys` (`auditscan/signing-keys/v1` current + previous Ed25519 keys), Bearer-authenticated `POST /v1/inspect` (JSON archive/npm/git source or multipart archive upload; 200 signed report or 202 job polled via `/v1/inspect/jobs/{job_id}`), public `/v1/inspect/by-digest/{sha256}`, `/v1/policy-packs/by-target/{kind}/{digest}`, and exact `/v1/policy-packs/{pack_id}/{version}`. Reports (`auditscan/skill-report/v1`) carry capabilities, findings with file:line evidence, risk band, `meta`, `rules_version`, limitations, and a signature object `{keyid, alg, canonicalization, signature}`; never a malicious/safe verdict. Remote failures fall back to local reports with an explicit limitation.
- **Conservative policy generation** (`mcpproof policy init`) reads a verified lock and creates a starter policy: read-like tools allowed, dangerous tools require approval via CEL rules, unknown tools default deny. `mcpproof inspect` performs static local preflight with no code execution and can optionally publish/upload an archive to AuditScan.
- **OpenCode V2 guard plugin** (`integrations/opencode-plugin`) is an optional defense-in-depth adapter: discovers explicit/env/.env secrets, strips secret-like env vars from shell hooks, blocks/redacts literal secrets in tool inputs, and redacts results before the model sees them. It is not a sandbox or semantic DLP.
- **Sandbox backend** (`internal/sandbox`, `wrap --sandbox`) launches stdio servers in Docker/Podman with `--rm -i`, default `--network none`, read-only root, `--cap-drop ALL`, `no-new-privileges`, tmpfs, explicit mounts/env names, and validated extra flags. It is optional, does not pin images, and never replaces policy enforcement.
- **Non-TTY approval helper**: when no controlling terminal exists, `MCPPROOF_APPROVER_CMD` may return an approval decision; the gate still validates the returned method against policy.
- **Hardening from the audit**: exclusive state-directory lock, state/receipt/checkpoint strictness, I4/rules/default/I3 precedence before I2 declassification, fail-closed malformed frames and URL parse fallbacks, canonical request-id matching, pagination tracking, HTTP Origin/Content-Type validation and serialized POST exchanges, and corpus v2 expectation correction with v1 preserved.

## Consequences

- Operators can use local policy files offline, or opt into signed AuditScan recommendations without vendor lock-in.
- Unknown third-party MCP servers and skills get conservative starter policies and advisory capability evidence, not a false promise of detecting every malicious artifact.
- One live proxy process owns a state directory; GUI deployments need a local approval helper or deny policies for privileged tools.
- OpenCode hooks and container sandbox are optional layers with explicit limits; host hardening and image pinning remain operator responsibilities.
