# Threat model

This is the security reference for MCPProof. It defines the trust boundary, the adversaries considered, the guarantee for each invariant and the limits of receipts and replay.

MCPProof is a local proxy for MCP traffic. In enforce mode it sits between a client and its servers over stdio, or on a local Streamable HTTP endpoint (`wrap --http-listen --upstream`). Observe mode records decisions without enforcing them. Audit-only commands (`lock`, `verify`, `diff`) work on manifests and `mcp.lock` and are not in the request path. The decision path is deterministic and has no model in it.

## Boundary

The enforcement boundary is the proxy process and the protocol-visible fields of the MCP messages it handles. Inside it, MCPProof pins manifests and server identity, extracts labels and destinations, matches registered values, evaluates policy, records receipts and maintains the ledger. Outside it are the model, the client's internals, server internals, host filesystem and network activity, and MCP traffic that never reaches the proxy.

The claim assumes the client is configured to reach servers through MCPProof and that an attacker does not already control the proxy host, policy, registry, signing key or approval channel.

## Assets

- Pinned tool surface: tool definitions, schemas, annotations, server identity and re-approval state in `mcp.lock`.
- Registry values: secrets, canaries and optional PII categories, plus the commitment key used for value references.
- Policy state: rules, allowlists, effect classes and the policy/registry/lock digests pinned into decisions.
- Approval state: scoped, expiring approvals and the local approval method record.
- Evidence: receipts, the append-only ledger, checkpoints and any pinned checkpoint held outside the ledger's write scope.
- Signing keys: the Ed25519 receipt/checkpoint key and commitment key.
- Mediated traffic: messages must not be altered, injected, silently dropped or silently allowed.
- Optional stores: the encrypted transcript store when enabled, and advisory analyzer output. Neither replaces policy.

## Data flow and trust

1. **Client to proxy.** Requests, cancellations and client responses to server-initiated requests arrive from an untrusted caller. The stream may be shaped by a stochastic model that has read hostile content.
2. **Inside the proxy.** Messages are parsed, facts are normalized, labels and destinations extracted, and policy evaluated. Policy, registry, `mcp.lock`, allowlists and approval records are trusted local inputs. Clock and approval facts are injected; the evaluator reads no clock, network, randomness or environment.
3. **Proxy to server.** A call is forwarded only if the decision permits it. Server responses, tool results, resources, notifications and server-initiated requests are untrusted and may be malformed, oversized or replayed.
4. **Server to client.** Mediated output is evaluated and labeled before relay. Results and external content can raise the session trust label for later calls.
5. **Approval boundary.** Approvals and declassifications come from a local method such as a TTY confirmation. They are recorded with scope and expiry. MCP content and model output cannot create an approval.
6. **Evidence.** Protected actions are appended and fsynced before forwarding or returning. Receipts contain no raw registered values and no raw transcripts. The optional transcript store is encrypted and separate from the ledger.

## Adversaries in scope

- **Malicious or compromised MCP server.** Controls declarations, results, resources, notifications and server-initiated requests. This covers tool poisoning via misleading descriptions or annotations, rug pulls through changed definitions or identity, tool shadowing, and sampling/elicitation abuse. Pinning makes changes visible; annotations remain untrusted and privileged effect classes come from policy.
- **Untrusted content in results and resources.** Prompt injection, hostile links or images, and content shaped to trigger extraction or taint rules. It is labeled `tool_output` or `external_content` and gated by I2 to I4.
- **Over-eager or hallucinating agent.** A model may call the wrong tool, repeat calls, embed a registered value, follow a link or combine untrusted output with a privileged call. Its requests are treated as untrusted regardless of intent.
- **Accidental drift.** Server updates or configuration changes alter the tool surface. I1 denies drift until re-approval.
- **Offline tampering without the signing key.** Someone with file write access can edit, reorder, delete or truncate receipts. Signatures and the hash chain detect edits and reordering of present entries. Rollback or truncation is detectable only with a pinned checkpoint outside the ledger's write scope, and only relative to that pin.

## Out of scope

- Model-level jailbreaks, alignment and content policy.
- A compromised host holding the signing key, commitment key or registry.
- A malicious OS-level client or local code that can alter proxy configuration, policy, approvals or transport.
- Servers not behind MCPProof, credential brokering, and host or container sandboxing.
- Package provenance. Hash pins prove consistency with an approved manifest, not that server code is trustworthy.
- External transparency-log anchoring.
- Semantic classification of arbitrary text, paraphrased or encoded exfiltration, and semantic information-flow control over model content.

## Assumptions

- All in-scope traffic passes through MCPProof in enforce mode. Audit-only and observe modes do not enforce.
- The binary, policy, registry, lock file, ledger, receipts and keys are intact and access-controlled by the local OS.
- The signing and commitment keys remain secret from servers and untrusted content. Verifiers obtain the expected public key through a trusted channel.
- The operator supplies a correct policy and registry, including privileged effect classes and allowlists. MCPProof records digests; it does not prove policy soundness.
- Facts needed for a decision are present in protocol-visible fields. Destinations, registered values and trust labels must appear in mediated messages or declared policy.
- Approval facts come from the local approval method and carry scope and expiry. The injected clock is accurate.
- Analyzers are advisory and never change the deterministic policy decision.
- Receipt verifiers use the expected public key. Anti-truncation claims additionally require a pinned checkpoint.

## Guarantees per invariant

The guarantees hold in enforce mode for traffic through MCPProof, under the assumptions above. Each decision pins the policy, registry and lock digests; the receipt also pins the manifest digest.

**I1: manifest drift is denied.** Tool definitions, schemas, annotations and server identity are pinned separately in `mcp.lock`. Changed definitions, new tools or changed identity from legacy `initialize` or 2026-07-28 `server/discover` require re-approval and are denied and recorded until then. Pinning proves consistency with approved bytes, not that a tool is benign or that its annotations are true.

**I2: registered value to egress is denied.** Values registered as secrets, canaries or optional PII classes cannot leave through tool arguments, URLs, markdown links or images, mail destinations or shell destinations unless a recorded, scoped approval declassifies the call, or redaction is enabled and the call is otherwise allowed. Extracted prompt arguments and client responses to sampling/elicitation are also checked; inbound resource/prompt/server-request content with a registered value paired with a destination is denied (content payloads are never rewritten). Raw registered values never enter the ledger or receipts. Only literal registered values in protocol-visible fields are covered; paraphrased, encoded, transformed or unregistered values are not. Value refs are opaque ids or keyed HMAC commitments; salted hashes are not used.

**I3: untrusted output to a privileged tool requires approval.** Labels follow `system < user < tool_output < external_content` with join equal to max. Output from tool results, resources or external content that reaches a write, shell, network or other privileged tool needs approval. Without a valid approval the call is not forwarded. This is a coarse exposure watermark, not semantic dataflow tracking.

**I4: egress outside the allowlist is denied.** Destinations parsed from protocol-visible arguments and from extracted resource, prompt, sampling and elicitation fields must match the policy allowlist. This covers only extracted destinations; opaque arguments that a server resolves internally are outside it. Policy should classify such tools as privileged where needed.

**Evidence.** Every decision produces a signed receipt chained into an append-only ledger. Optional Merkle checkpoints in RFC 9162 shape can be pinned client-side. Receipts and replay prove that decision D followed from recorded facts under policy digest P; they do not prove an action is safe.

## Optional analyzers

The built-in scanner, Semgrep adapter and external adapters are advisory only. They never auto-allow a call, never weaken the four invariants and never enter the deterministic decision. A failed analyzer is recorded as `analyzer_failure` and skipped.

## Receipts and replay: what they prove

Every decision writes a `mcpproof/receipt/v1` receipt with Ed25519/DSSE: receipt id, session, sequence, timestamp, `event_hash`, decision, matched rules, policy/registry/lock/manifest digests, label summary, value refs, egress extractions, approval ref, enforcing flag, previous hash, hash, limitations and signatures. Receipts are chained in `mcpproof/ledger/v1`, with `seq` and `prev_hash`; Merkle checkpoints can be pinned outside the ledger.

Replay runs over recorded normalized facts: rule inputs, labels, value refs, egress extractions, approval and clock facts, digests and mode.

What they prove:

- A receipt verifies under the expected Ed25519 key through DSSE and its fields match the signed payload.
- Receipts are ordered and complete for the entries present in the ledger.
- With a pinned checkpoint, a rollback or truncation after the pinned point is detected.
- Replaying facts under the pinned policy, registry, lock and manifest digests reproduces the decision and matched rules.
- With the optional encrypted transcript store and `--recompute-facts`, facts are re-extracted from raw frames and checked against recorded facts before replay.

What they do not prove:

- That an action is safe, a policy is sound or an approval was wise. Receipts never say "safe".
- That extraction from raw traffic was correct unless `--recompute-facts` is used with a transcript. Recomputation uses context stored in each record and does not establish that omitted non-decision frames were irrelevant.
- Completeness or anti-truncation without a checkpoint pinned outside the ledger's write scope. A signing key holder can sign a rewritten history.
- Semantic intent, coverage of paraphrased or encoded data, or anything about host activity outside mediated MCP traffic.
- That server annotations are truthful.
- The human identity behind an approval. Local approvals attest to the method used on the host.

Receipt limitations at minimum: `registered_values_only`, `protocol_visible_fields_only`, `mediation_only_mcp_traffic`, `local_approval_not_identity`, and `no_anti_truncation_without_pinned_checkpoint` when no pin applies.

## Failure semantics

These apply in enforce mode. Observe and audit modes do not block.

- Protected actions (deny, require-approval, approval, declassification and privileged calls) use write-ahead append and fsync before forwarding or returning.
- If the ledger write fails, the action blocks with `LEDGER_UNAVAILABLE`. It is not forwarded.
- Oversize messages receive a JSON-RPC error and are never silently passed.
- Fail-open is limited to optional analyzer evidence, recorded as `analyzer_failure`.
- Cancellation is forwarded; pending state is resolved deterministically.
- HTTP mode rejects JSON-RPC batches, malformed bodies and oversize bodies before forwarding. Non-200 upstream responses, `GET` and `DELETE` are relayed as documented in `docs/CLI.md`; they do not produce policy decisions. Denied content events return a JSON-RPC error to the requesting side (client or server).

## Known limits

- Persistent approvals are scoped by policy (`call`, `session`, `value`), subject, local method and TTL. They attest to the local approval method, not human identity. Expired or mismatched records are ignored. The operator-facing approval request carries a redacted, size-capped arguments preview and destinations computed at decision time; the preview is not persisted. `MCPPROOF_APPROVER_CMD` and `mcpproof approve-helper` are trusted local configuration; helper UIs must run in the user's local session and fail closed when no human answers. A helper can attest the required local method, so protect the helper path like the signing key.
- Redaction replaces literal registered values in outbound `tools/call` name, arguments and MRTR `inputResponses` on otherwise-allowed I2 calls. It does not rewrite server responses or non-`tools/call` payloads and does not catch encoded, transformed, paraphrased or unregistered values. Hard I1/I4 checks and default-deny still win.
- Content extraction covers the fields listed in `docs/FACTS.md` section 5: text content in resources, prompts, sampling and elicitation messages, plus 2026-07-28 MRTR `inputRequests`/`inputResponses` strings (opaque `requestState` excluded). Resource blobs, non-text content items, notifications/unlisted fields are not inspected; extracted content does not use the tool table (rules, I4 and I2 still apply). `subscriptions/listen` notifications are treated as external content; subscription-filter changes do not reconfirm the lock.
- CEL `rules[].when` see only the normalized facts document. Optional `argument_facts` project policy-selected scalar `tools/call` arguments into facts, redacting registered values; unregistered values in selected fields enter facts and receipts, so policies must not select secret fields unless their values are registered. Objects/null are not projected. Compile errors reject the policy; runtime errors and non-bool results fail closed as `policy.rule_error`. Rules cannot undo hard I1/I2/I4 checks.
- `limits[]` provide session-scoped cumulative call/sum budgets evaluated before rules/tool table and recorded in facts for replay. They are in-process per gate session: restarts reset counters, forked HTTP sessions are independent, and a local operator controlling the state directory/process can reset or bypass them; they are not a durable cross-session or distributed accounting system. Deny/held calls do not consume budget; observe mode counts forwarded calls.
- Retention/growth: decision logs fail closed at the 8 MiB line / 64 MiB file limits (no automatic rotation; archive/rotate the state directory), and projected `argument_facts` strings/arrays are truncated at 1 KiB / 32 items. Transcript/approval stores remain append-only; operators manage retention for long-running deployments.
- Opt-in `session_history` records only compact summaries of previously forwarded operations (operation/tool/effect/privileged/decision/trust/egress hosts), not raw arguments or content; it is reset on restart and per forked HTTP/stateless client gate. It is a sequence hint for deterministic CEL rules, not semantic dataflow, and policies that omit `session_history` keep their existing facts unchanged.
- Encrypted transcripts contain raw frames encrypted with AES-256-GCM under a local key, separate from receipts, facts and logs. Missing, altered, swapped or wrong-key records fail closed during recomputation.
- The Streamable HTTP proxy requires explicit `--http-allow-remote` for non-loopback binding. Optional `--http-token` / `MCPPROOF_HTTP_TOKEN` Bearer authentication is constant-time and consumes the matching Authorization header. Optional `--upstream-bearer-env` adds a separate static upstream Bearer token from the environment and is never logged. Each legacy `initialize` creates an independent forked gate session bound to the upstream-issued `Mcp-Session-Id`; unknown session ids are rejected with 404. Stateless 2026-07-28 requests have no protocol session; requests declaring version `2026-07-28` in `_meta` or `MCP-Protocol-Version` get a hashed gate key derived from version + `clientInfo` (`unknown` when absent), idle gates expire after 30 minutes, and the oldest is evicted at the 1024-session cap. Different client identities are isolated but clients presenting the same clientInfo share watermark/limits, and this is not per-user authentication. Gate/ledger operations across sessions are serialized so the shared decision-log sequence stays atomic; request admission is serialized through `Gate.HandleClient` while long-lived POST streams (for example `subscriptions/listen`) stay open without blocking other requests. Origin and Content-Type are validated, and malformed upstream JSON/SSE is replaced rather than relayed. OAuth discovery endpoints (`/.well-known/*`) are not proxied; OAuth-only upstreams that require discovery through the local origin remain a compatibility limit, while static Bearer injection is supported.
- **I4, rules, default deny, and I3 requirements take precedence over I2 declassification.** I2 denial may be approved only when the rest of the policy would otherwise allow the call.
- **Malformed traffic fails closed in enforce mode.** Batches, unparseable/mixed frames, invalid calls, cursor loops and URL parse fallbacks are denied or replaced; observe mode still forwards.
- **One live gate per state directory.** `wrap` holds an exclusive `state.lock`; stale locks require manual operator confirmation. `MCPPROOF_APPROVER_CMD` may provide a trusted local approval helper for GUI clients and must return the matching local approval method.
- **Policy packs and scan reports are advisory/restrictive only.** AuditScan reports never prove maliciousness or safety; signed packs cannot allow by default or per capability and local policy overrides them. `wrap` can verify a pack with a pinned key at startup and falls back to a conservative deny-by-default baseline when a pack is missing, expired, tampered or target-mismatched.
- **The OpenCode guard plugin is defense in depth.** It strips secret-like env vars from shell hooks, blocks/redacts known literal secrets in tool inputs, redacts results, and optionally enforces a local or pack-extracted conservative `mcpproof/skill-policy/v1` by capability (`deny`, or `require_approval` unless locally approved). It is not a sandbox and does not catch encoded/split secrets or unmediated activity.
- **Container sandbox is optional and operator-managed.** `wrap --sandbox docker|podman` uses explicit mounts/env names, read-only root, dropped caps and default `none` network; image pinning, host hardening and native platform behavior remain deployment responsibilities.
- Approval expiry depends on injected clock facts. A wrong local clock produces wrong expiry decisions.
- Receipts and facts are only as good as the policy and registry supplied by the operator.
