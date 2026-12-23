# MCPProof Threat Model

This document defines the v1.0 threat model for MCPProof. It states the trust boundary, the adversaries considered, the guarantees attached to each invariant, and the limits of receipts and replay. It is the reference for security claims about the project.

MCPProof is a local policy enforcement proxy for the Model Context Protocol (MCP). It sits between an MCP client and its MCP servers. It pins what those servers expose, blocks risky tool actions and egress, and writes signed receipts that can be replayed and verified offline. The decision path is deterministic and contains no LLM. The target artifact is a single Go binary.

## Scope and boundaries

MCPProof v1.0 is a local proxy for MCP traffic. In enforce mode (`wrap`), it sits on the stdio path between one MCP client and its MCP servers, or optionally on a local Streamable HTTP path (`wrap --http-listen --upstream`). In observe mode (`wrap --observe`), it records policy decisions without enforcing them. Audit-only commands (`lock`, `verify`, `diff`) operate on manifests and the lockfile and are not in the request path. The lockfile is always `mcp.lock`.

The enforcement boundary is the proxy process and the protocol-visible fields of the MCP messages it handles. Inside that boundary, MCPProof evaluates policy, pins manifests and server identity, tracks trust labels and registered-value references, parses destinations, records receipts, and maintains the ledger. Outside that boundary are the model, the MCP client's internals, server implementation details, and any host filesystem or network activity that does not pass through the proxy.

The claim is conditional on deployment. The client must be configured to reach MCP servers through MCPProof, and the attacker must not already control the proxy host, policy, registry, signing key, or approval channel. The limits in this document are part of the claim.

## Assets

MCPProof protects the following assets:

- **Approved tool surface.** The `mcp.lock` entries for tool definitions, schemas, annotations (`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`, `title`), server identity, and re-approval state.
- **Sensitive values.** Raw secrets and canaries in the registry, optional registered PII categories, and the per-install commitment key used for value references.
- **Policy state.** Rules, allowlists, privileged effect classes (write, exec, net, delete), mode, and the policy, registry, and lock digests pinned into decisions.
- **Approval state.** Scoped, expiring approvals for declassification and privileged actions, and the record of the local approval method.
- **Decision evidence.** Receipts, the append-only ledger, Merkle checkpoints, and any pinned client-side checkpoints. Integrity, ordering, and availability of this evidence matter.
- **Signing key.** The Ed25519 private key used for receipt signatures. Compromise breaks receipt authenticity.
- **Transport integrity and availability.** Mediated MCP messages must not be altered, injected, silently dropped, or silently allowed; cancellation and buffering must resolve deterministically.
- **Optional stores.** The separate encrypted raw-transcript store, when enabled, which is never part of receipts; and optional analyzer evidence, which is advisory and not a substitute for policy.

## Trust boundaries and data flow

The mediated path is:

```text
MCP client  <-- stdio MCP -->  MCPProof proxy  <-- stdio MCP -->  MCP server
                                     |
              +----------------------+-----------------------+
              |                      |                       |
       policy, registry,       ledger, receipts,      optional analyzers,
       mcp.lock, allowlists    checkpoints, key      raw-transcript store
```

1. **Client -> proxy.** The client sends MCP requests, including tool calls, resource requests, and cancellations, and returns responses to server-initiated sampling or elicitation. The request stream is untrusted input. It may be shaped by a stochastic model that has read hostile content.
2. **Inside the proxy.** The proxy parses messages, normalizes the facts visible in protocol fields, assigns trust labels, extracts value references and destinations, and evaluates policy. Policy, registry, `mcp.lock`, allowlists, clock facts, and approval state are trusted local inputs. The evaluator reads no clock, network, randomness, or environment; those facts are injected.
3. **Proxy -> server.** A call is forwarded only when the decision permits it. Server responses, tool results, resources, notifications, and server-initiated sampling or elicitation requests are untrusted content. They may be malicious, malformed, oversized, or replayed.
4. **Server -> client via proxy.** Mediated output is evaluated and labeled before it returns. Content derived from results, resources, or external content can raise the label on later calls. Registered values and destinations in protocol-visible fields remain subject to the applicable invariant wherever they are extracted from mediated messages.
5. **Approval boundary.** Approval and declassification are local operator actions delivered through the local approval method, such as TTY confirmation by the local OS user. They are recorded as facts with scope and expiry. MCP content and model output do not constitute approval.
6. **Evidence and optional stores.** Protected actions are appended to the ledger and fsynced before forwarding or returning. Receipts contain no raw secret values and no raw transcripts. Optional analyzers and the optional separate encrypted raw-transcript store sit beside the decision path; neither is a substitute for it.

## Adversaries in scope

The in-scope attacker controls untrusted content or an MCP server, not the proxy host, keys, registry, or local approval channel. Capabilities include arbitrary MCP messages, malformed or repeated requests, and timing around legitimate operations.

- **Malicious or compromised MCP server.** Controls tool declarations, results, resources, notifications, and server-initiated requests. It may know the public design and policy shape. Specific behaviors:
  - **Tool poisoning.** Supplies misleading descriptions, schemas, or annotations, such as `readOnlyHint` on a destructive tool, to steer the model or operator. Pinning makes changes visible; annotations stay untrusted and effect classes come from policy.
  - **Rug pull.** Changes a tool definition, schema, or annotation after approval, or changes the server identity. Separate hash pins make the change drift; the call is denied until re-approval.
  - **Shadowing.** Replaces, aliases, or collides a tool so a call reaches a different definition or server than the approved one. Server identity and tool fields are pinned separately; a changed binding is drift.
  - **Sampling and elicitation abuse.** Uses server-initiated requests to obtain model completions, extract user-supplied information, or inject untrusted content toward later calls. The content is treated as untrusted, and protocol content cannot supply an approval.
- **Untrusted content in tool results and resources.** Prompt injection, hostile markdown links or images, instructions to call privileged tools, and data shaped to trigger extraction or taint rules. It is labeled `tool_output` or `external_content` as applicable and gated by I2 to I4.
- **Over-eager or hallucinating agent.** A non-malicious model may call the wrong tool, repeat calls, embed a registered value in arguments, follow a link, or combine untrusted output with a privileged tool. MCPProof treats requests as untrusted regardless of model intent.
- **Accidental drift.** Server updates, configuration changes, or new tools alter the surface. I1 denies drift until re-approval; availability loss is accepted to avoid silent changes.
- **Post-hoc log tampering without the signing key.** A local actor with file write access but no signing key edits, reorders, deletes, or truncates receipts or ledger entries. Signatures and the hash chain detect edits and reordering of present entries; rollback or truncation is detectable only with a pinned checkpoint and only relative to it.

## Adversaries out of scope

- Model-level jailbreaks, alignment failures, and content policy. MCPProof constrains mediated actions, not what the model says or believes.
- A compromised host that holds the signing key, commitment key, or registry. Such an attacker can forge receipts or manipulate registered-value detection.
- A malicious OS-level client, or local code with authority to alter proxy configuration, policy, approvals, or transport.
- Servers not behind MCPProof, and any MCP traffic that bypasses the proxy.
- Credential brokering, secret issuance, rotation, or delegation.
- Full package provenance. Hash pins establish consistency with an approved manifest, not the origin or trustworthiness of server code.
- Host or container sandboxing for MCP servers. This is complementary and outside MCPProof.
- External checkpoint anchoring. Only optional client-side checkpoint pinning is in v1.0.
- Semantic classification of arbitrary text, paraphrased or encoded exfiltration, and semantic information-flow control over model content.

## Assumptions

- All in-scope client-server MCP traffic passes through MCPProof in enforce mode. Audit-only and observe modes are not enforcement.
- The proxy binary and local files for policy, registry, `mcp.lock`, ledger, receipts, and keys are intact and access-controlled. The local OS enforces file permissions, and the filesystem honors append and fsync semantics.
- The signing key and per-install commitment key remain secret from MCP servers and untrusted content. Verifiers obtain the expected public key through a trusted channel.
- Policy and registry are correct for the deployment. The operator assigns privileged effect classes (write, exec, net, delete), allowlists, and registry entries. MCPProof records digests; it does not prove policy soundness.
- Facts needed by policy are present in protocol-visible fields. Destinations, registered values, and taint labels must be carried in MCP messages or declared policy to be evaluated.
- Server annotations are untrusted advisory inputs. They are pinned but never blindly trusted.
- Approval facts come from the local approval method and carry scope and expiry. Clock facts used for expiry are accurate.
- The policy evaluator is pure over injected facts and does not read wall clock, network, randomness, or environment.
- Optional analyzers are advisory. Their availability does not alter the deterministic policy decision.
- Receipt verifiers use the expected signing key and, where anti-truncation is claimed, a pinned checkpoint.

## Guarantees per invariant

The guarantees below hold in enforce mode for MCP traffic routed through MCPProof, under the assumptions above. Each decision pins the policy digest, registry digest, and lock digest; the receipt also pins the manifest digest.

**I1. Manifest drift = deny.**

Guarantee: tool definitions, schemas, annotations (`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`, `title`), and server identity are hash-pinned separately in `mcp.lock`. Changed or new tools require re-approval. Drift is denied, and denied calls are recorded.

Bound: pinning proves consistency with approved bytes, not that the tool is benign or its annotations are true. Privileged effect classes (write, exec, net, delete) come from policy, not inferred solely from annotations. An approved tool can still be misused within policy.

**I2. Secret -> egress = deny.**

Guarantee: values registered as secrets or canaries, and optional registered PII categories, leaving through tool arguments, URLs, markdown links or images, mail destinations, or shell destinations are blocked unless a recorded approval declassifies them. Approvals are scoped and expire. No raw secret value is written to the ledger or receipts.

Bound: only registered identifiers in protocol-visible fields are covered (`registered_values_only`, `protocol_visible_fields_only`). Paraphrased, encoded, transformed, or unregistered values are not detected. Value references are opaque IDs (`vref_...`) and/or keyed HMAC-SHA-256 under the per-install commitment key; salted hashes are not used. Approval records attest to the local approval method, not a verified human identity (`local_approval_not_identity`).

**I3. Untrusted output -> privileged tool = require approval.**

Guarantee: labels follow `system < user < tool_output < external_content`, with join = max. Output derived from tool results, resources, or external content that feeds a write, shell, network, or other privileged tool requires an approval gate. Absent a valid recorded approval, the call is not forwarded. The label summary and approval reference are recorded.

Bound: this is a coarse flow rule over recorded labels and protocol-visible fields, not semantic IFC over arbitrary model content. Untrusted influence that leaves no trace in mediated fields or labels is outside the rule.

**I4. Egress outside allowlist = deny.**

Guarantee: destinations parsed from protocol-visible arguments must match the policy allowlist. A non-matching destination is denied, and the denial is recorded.

Bound: only extracted protocol-visible destinations are governed. Opaque arguments that a server resolves to a destination internally, or destinations held in server-side state, are not checked. Policy is expected to classify such calls as privileged where their effects warrant it.

## Optional analyzers

Optional analyzers include the built-in lightweight static scanner, Semgrep, AuditScan, and other adapters. Analyzers are advisory. They never auto-allow a tool or a call, never weaken or replace the four invariants, and never enter the deterministic policy decision. An analyzer failure does not convert a protected action into an allow; only optional analyzer evidence is skipped, and the failure is recorded as `analyzer_failure`.

## What receipts and replay prove and do not prove

Every decision produces a `mcpproof/receipt/v1` receipt signed with Ed25519 using DSSE. Fields include `receipt_id`, `session_id`, `seq`, `timestamp` (the recorded clock fact), `event_hash`, `decision`, `matched_rules`, `policy_digest`, `registry_digest`, `lock_digest`, `manifest_digest`, `labels_summary`, `value_refs`, `egress_extractions`, `approval_ref`, `enforcing`, `degraded`, `prev_hash`, `hash`, `limitations[]`, and `signatures[]`. Receipts are chained in an append-only JSONL ledger, `mcpproof/ledger/v1`, with `seq` and `prev_hash`, and Merkle checkpoints in RFC 9162 shape. Optional client-side checkpoint pinning detects rollback or truncation relative to a pinned checkpoint.

Replay runs over recorded normalized decision facts: matched rule inputs, label summary, matched registered-value IDs, egress extractions, approval and clock facts, digests, and mode. An optional separate encrypted raw-transcript store can support re-extraction. It is never part of receipts.

### What receipts and replay prove

- **Signature and format integrity.** A valid receipt verifies under the expected Ed25519 key via DSSE, and its fields match the signed payload.
- **Ledger integrity and order for present entries.** `seq` and `prev_hash` link receipts in append order, and Merkle checkpoints in RFC 9162 shape commit to ledger state.
- **Rollback and truncation detection relative to a pinned checkpoint.** With optional client-side checkpoint pinning, a ledger that rolls back or truncates after the pinned point is detected.
- **Decision recomputation.** Replay over the recorded normalized facts and pinned policy, registry, lock, and manifest digests reproduces the recorded decision and matched rules.
- **Extraction check when raw evidence is supplied.** With the raw transcript and `--recompute-facts`, facts can be re-extracted and the classification checked against the recorded decision.

### What receipts and replay do not prove

- They do not prove an action is safe, a policy is sound, or an approval was wise. Receipts never say "safe"; they state decision D was produced under policy digest P over recorded facts, and that registered values did not reach an egress sink without recorded approval.
- Replay proves decision recomputation from recorded facts and receipt/ledger integrity. It does not prove that the extractor classified raw traffic correctly unless the raw transcript is supplied and `--recompute-facts` is used, nor completeness.
- A locally signed hash chain and Merkle checkpoint prove integrity and order of what is present, not completeness or anti-truncation. Only client-side checkpoint pinning (or an external anchor, which is out of scope) can detect rollback or truncation, and only relative to the pinned checkpoint.
- They do not establish semantic intent, semantic understanding of arbitrary model text, or coverage of paraphrased or encoded data outside the registry.
- They do not make pinned server annotations truthful. Annotations remain untrusted advisory inputs.
- They do not establish anything about host filesystem or network activity outside mediated MCP traffic.
- A signature identifies a signing key, not a person. Local approval records attest to the local approval method, such as TTY confirmation by the local OS user, not a verified human identity.

### Receipt `limitations[]` entries

Every receipt carries machine-readable limits in `limitations[]`. At minimum:

- `registered_values_only`, `protocol_visible_fields_only`: no semantic understanding of arbitrary model text; paraphrased or encoded exfiltration is not covered; no semantic IFC over arbitrary model content.
- `mediation_only_mcp_traffic`: MCPProof mediates MCP traffic only. A server with unrestricted host filesystem or network access can exfiltrate outside MCPProof unless separately sandboxed. Host and container sandboxing are complementary and out of scope.
- `local_approval_not_identity`: local approval records attest to the local approval method, such as TTY confirmation by the local OS user, not a verified human identity.
- `no_anti_truncation_without_pinned_checkpoint`: a locally signed hash chain and Merkle checkpoint prove integrity and order of what is present, not completeness or anti-truncation. Only client-side checkpoint pinning, or an external anchor, detects rollback or truncation, and only relative to the pinned checkpoint. External anchoring is out of scope.

## Failure semantics

The following rules apply in enforce mode. Audit-only and observe modes do not block and do not provide these fail-closed guarantees.

- **Write-ahead durability.** Protected actions are deny, require-approval, approval or declassification, privileged calls, write calls, exec calls, net calls, and egress. Each is recorded by write-ahead append and fsync before forwarding or returning.
- **Ledger failure.** If the ledger write fails on a protected action, the action blocks with a clear `LEDGER_UNAVAILABLE` error. It is not forwarded.
- **Benign allowlisted traffic.** Benign allowlisted traffic is buffered in a bounded queue with backpressure. It is never silently dropped.
- **Degraded mode.** Degraded mode is explicit only. Receipts carry `enforcing:false` and `degraded:true`. MCPProof does not silently enter a fail-open state.
- **Fail-open boundary.** Fail-open is allowed only for optional analyzer evidence, recorded as `analyzer_failure`. A protected action is never allowed to fail open.
- **Oversize messages.** Messages above the default 4 MiB cap receive a JSON-RPC error. They are never silently passed.
- **Cancellation.** Cancellation is forwarded, and the pending decision is resolved deterministically.

## Known limitations

- `registered_values_only`, `protocol_visible_fields_only`: no semantic understanding of arbitrary model text; paraphrased or encoded exfiltration is not covered; no semantic IFC over arbitrary model content. Only registered identifiers in protocol-visible fields are tracked.
- `mediation_only_mcp_traffic`: MCPProof mediates MCP traffic only. A server with unrestricted host filesystem or network access can exfiltrate outside MCPProof unless separately sandboxed. Host and container sandboxing are complementary and out of scope.
- `local_approval_not_identity`: local approval records attest to the local approval method, such as TTY confirmation by the local OS user, not a verified human identity.
- `no_anti_truncation_without_pinned_checkpoint`: a locally signed hash chain and Merkle checkpoint prove integrity and order of what is present, not completeness or anti-truncation. Only client-side checkpoint pinning (or an external anchor, which is out of scope) detects rollback or truncation, and only relative to the pinned checkpoint.
- Server annotations are untrusted advisory inputs. They are pinned but never blindly trusted. Privileged effect classes (write, exec, net, delete) come from policy, not inferred solely from annotations.
- Receipt claims are bounded. Receipts never say "safe"; they state decision D was produced under policy digest P over recorded facts, and that registered values did not reach an egress sink without recorded approval.
- Only protocol-visible destinations are governed by I4. Opaque arguments or server-side state that resolve to a destination internally are outside parsing. Policy must cover such tools as privileged where needed.
- Policy and registry correctness belong to the operator. Permissive allowlists, missing effect classes, or unregistered sensitive values weaken enforcement while leaving valid receipts.
- Mediation is mode- and path-dependent. Audit-only and observe modes do not enforce; servers not behind MCPProof are not covered. The Streamable HTTP proxy mediates POST JSON-RPC requests and JSON/SSE upstream responses with loopback binding by default, but rejects JSON-RPC batches, adds no authentication or multi-tenant isolation, and relays `GET`/`DELETE` and non-200 upstream responses without policy decisions.
- Persistent approvals are scoped by policy scope, subject (call digest, session, or value ref), method, and TTL; they attest to the local approval method only and cannot establish human identity. Expired or mismatched approvals are ignored.
- Redaction covers literal registered values in outbound `tools/call` name/arguments on otherwise-allowed I2 calls only; it does not rewrite server responses or non-`tools/call` payloads, and it does not catch encoded, transformed, paraphrased, or unregistered values. Hard I1/I4/default-deny/I3 checks still win.
- CEL `rules[].when` rules see only the normalized facts document. Compile errors reject the policy; runtime evaluation errors and non-bool results fail closed as `policy.rule_error`. Rules cannot undo hard I1/I2/I4 checks.
- Optional encrypted transcripts (`--transcript-store`) contain raw frames encrypted with AES-256-GCM under a local key and are separate from receipts/facts/logs. `replay --recompute-facts` re-extracts facts using context stored in each record (clock, prior approvals, watermark, digests); missing, swapped, tampered, or wrong-key records fail closed. Transcripts are opt-in and not needed for ordinary replay.
- Optional analyzers are advisory and fail open only for their own evidence, recorded as `analyzer_failure`. A missing analyzer result never authorizes an action.
- Approval expiry depends on injected clock facts. A wrong local clock produces wrong expiry decisions.

## Future work

- Additional deterministic extractors for protocol-visible destinations and registered-value forms, without widening the registered-values or protocol-visible claim.
- Additional optional analyzer adapters under the same advisory rule: never auto-allow, never in the decision path, failures recorded as `analyzer_failure`.

Copyright 2026 AuditScan.sh. Licensed under Apache-2.0.
