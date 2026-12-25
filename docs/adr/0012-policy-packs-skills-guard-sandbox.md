# ADR 0012: Policy packs, skill preflight, guard plugin, and sandbox

- Status: accepted
- Date: 2026-12-25

## Context

Operators need to use MCPProof beyond a single hand-written policy: with their own servers (known tools), unknown third-party servers, and skills. Policies may come from local files or a curated signed feed; runtime protection for skills and secrets needs agent hooks; container isolation is optional.

## Decision

- **Policy packs** (`mcpproof/policy-pack/v1`) are signed with Ed25519 over DSSE PAE of RFC 8785 canonical JSON with `signature` removed. Packs bind `kind` (`mcp-policy`/`skill-policy`), target identity digest, server name/tool manifest/tool names (or skill name), issuer, key id, timestamps and limitations. The client rejects bad signatures, expiry, mismatched target, unknown fields, trailing data, and allow-by-default `mcp-policy` or binary-verdict `skill-policy` documents. Local policy overrides packs; cached packs still verify offline.
- **AuditScan client** uses `/v1/keys`, `/v1/inspect` (multipart archive upload for local directories or legacy JSON reference), `/v1/inspect/by-digest/{sha256}`, and `/v1/policy-packs/by-target/{kind}/{digest}`. Reports (`auditscan/skill-report/v1`) carry capabilities, findings with file:line evidence, risk band and limitations; never a malicious/safe verdict. Remote failures fall back to local reports with an explicit limitation.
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
