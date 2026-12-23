# MCPProof Thesis

MCPProof is a local policy enforcement proxy for the Model Context Protocol (MCP). It sits between an MCP client and its MCP servers. It pins what those servers expose, blocks risky tool actions and egress, and writes signed receipts that can be replayed and verified offline. The decision path is deterministic and contains no LLM.

MCPProof v1.0 has three modes: audit-only (`lock`, `verify`, `diff`), observe (`wrap --observe`), and enforce (`wrap`), over stdio or an optional local Streamable HTTP proxy (`wrap --http-listen --upstream`). The lockfile is always `mcp.lock`. The target artifact is a single Go binary.

## The enforcement boundary

"Blocks" means a decision enforced at the MCP proxy. In enforce mode (`wrap`), MCPProof evaluates MCP traffic on stdio before it reaches the server or before a result returns to the client. Audit-only commands (`lock`, `verify`, `diff`) operate on manifests and the lockfile; they are not in the request path. Observe mode (`wrap --observe`) records under policy without enforcement. The optional Streamable HTTP proxy applies the same gate, receipts, and ledger to JSON and SSE MCP traffic, binds loopback by default, and rejects JSON-RPC batches; it adds no authentication of its own.

The claim stops at that boundary:

- MCPProof inspects MCP messages and local policy state, not model weights, hidden reasoning, or server-side implementation.
- MCPProof mediates protocol-visible fields, not host filesystem or network activity that a server performs outside the protocol.
- MCPProof governs only MCP traffic routed through it. Servers reached by another path are outside the guarantee.
- Only enforce mode makes blocking decisions. Audit-only and observe modes produce evidence without protection.

## Prompt injection is a capability and flow problem

Prompt injection is often framed as a classification problem: detect malicious instructions before the model follows them. That framing fails structurally. Untrusted text arrives through tool results, resources, and external content. The model reads it and may act on it. The model is stochastic, and the space of paraphrases and encodings is open-ended. A detector asked to recognize every malicious instruction competes with the generative capacity of the model it is meant to constrain.

The security-relevant event is not what the model believes. It is which tool is called, with which arguments, against which server, and where data is sent. When those facts appear in protocol-visible fields, they are finite and inspectable at the MCP boundary. A prompt injection that steers the model's behavior matters only if the resulting action is permitted.

This reframes the defense. MCPProof does not try to separate good instructions from bad ones. It constrains four things at the boundary:

- the tool surface, so a server cannot change what it offers without re-approval;
- data flow, so registered sensitive values and untrusted content cannot reach egress or privileged effects without a policy gate;
- destinations, so egress outside the allowlist is denied;
- evidence, so every decision is recorded in signed, replayable form.

No step asks a model to judge another model.

## A deterministic boundary around a stochastic model

An MCPProof decision is a pure function of recorded normalized facts. The policy evaluator does not read the wall clock, open network connections, draw random values, or read the process environment. Time, approval state, and digest values are supplied as input facts. The policy digest, registry digest, and lock digest are pinned into each decision, and the manifest digest is pinned into the receipt.

Given the same facts, the decision recomputes to the same result. Determinism does not mean MCPProof knows what the model intended. It means the policy outcome cannot vary with clock skew, network state, random sampling, or ambient environment. That is what makes offline replay meaningful. It is also what separates the model's stochastic behavior from the enforcement mechanism.

This design rejects a model-based policy judge. A second model adds the same stochastic surface as the first, creates an unverifiable decision path, and turns replay into a sampling exercise. A deterministic evaluator over normalized facts can be tested, tied to a policy digest, and replayed offline. The cost is expressiveness: policies can only reason about facts the extractor records and the policy language models. That cost is stated in the limitations rather than hidden behind a classifier.

## What v1 enforces

### I1. Manifest drift = deny

`mcp.lock` hash-pins tool definitions, schemas, annotations, and server identity separately. The pinned annotations are `readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`, and `title`. A changed or new tool requires re-approval. Drift is denied, and denied calls are recorded.

Annotations are untrusted advisory inputs. They are pinned but never blindly trusted; pinning makes changes visible, not annotations true. Privileged effect classes (write, exec, net, delete) come from policy, not from annotations alone.

### I2. Secret -> egress = deny

MCPProof holds a registry of secrets and canaries, with optional registered PII categories. A registered value leaving through tool arguments, URLs, markdown links or images, mail destinations, or shell destinations is blocked unless a recorded approval declassifies it. Declassification approvals are scoped and expire.

Sensitivity applies only to registered identifiers in protocol-visible fields. It is not a judgment about arbitrary text. Value references in evidence are opaque IDs (`vref_...`) and/or keyed HMAC-SHA-256 under a per-install commitment key. Salted hashes are not used. Raw secret values are never written to the ledger or to receipts.

### I3. Untrusted output -> privileged tool = require approval

Content is labeled on a trust lattice: `system < user < tool_output < external_content`, with join = max. Output derived from tool results, resources, or external content that feeds a write, shell, network, or other privileged tool triggers an approval gate. Privileged effect classes come from policy.

This is a coarse flow rule over recorded labels and protocol-visible fields. It is not semantic information-flow control over arbitrary model content.

### I4. Egress outside allowlist = deny

Destinations parsed from protocol-visible arguments must match the policy allowlist. A destination outside the allowlist is denied.

## Why the invariants overlap

Each invariant addresses a failure the others do not:

- Pinning prevents silent changes to the callable surface. It does not stop an approved tool from being misused.
- I2 blocks registered values from leaving through mediated sinks. It does not constrain destinations the policy allows, and it cannot classify unregistered text.
- I3 gates untrusted input that reaches privileged effects. It is a coarse label rule, not a semantic judgment about model content.
- I4 denies destinations outside the allowlist. It does not detect which value is leaving through an allowed destination.
- Receipts bind each decision to the policy, registry, lock, and manifest digests that produced it. They do not make the decision safe.

The overlap is deliberate. An allowed destination can still be the wrong place for a secret. A privileged tool can still be called with untrusted content. A pinned tool can still be dangerous. Policy must answer all four questions before an action is forwarded.

## Threat classes addressed

- Tool poisoning and dishonest annotations: annotations are pinned so they cannot change silently, and policy assigns effect classes instead of trusting `readOnlyHint` or related hints.
- Rug pulls, tool shadowing, and accidental drift: definitions, schemas, annotations, and server identity are hash-pinned separately. Drift is denied until re-approval.
- Registered secret or canary exfiltration: I2 blocks registered values at mediated sinks unless a scoped, expiring approval declassifies the flow.
- Untrusted content steering a privileged call: I3 raises the label of output derived from tool results, resources, or external content and gates privileged tools.
- Unapproved or unrecognized destinations: I4 denies protocol-visible destinations outside the allowlist.
- Retroactive tampering with the record: Ed25519 and DSSE signatures plus the ledger hash chain detect modification or reordering of present entries without the signing key. Detecting rollback or truncation requires a pinned checkpoint.
- Silent fail-open on infrastructure failure: protected actions use write-ahead append and fsync and block with `LEDGER_UNAVAILABLE` when the ledger cannot be written.

Each control has a bounded claim. The next sections state the evidence and the limits.

## Receipts, ledger, and replay

Every decision produces a `mcpproof/receipt/v1` receipt signed with Ed25519 using DSSE. Fields include `receipt_id`, `session_id`, `seq`, `timestamp` (the recorded clock fact), `event_hash`, `decision`, `matched_rules`, `policy_digest`, `registry_digest`, `lock_digest`, `manifest_digest`, `labels_summary`, `value_refs`, `egress_extractions`, `approval_ref`, `enforcing`, `degraded`, `prev_hash`, `hash`, `limitations[]`, and `signatures[]`.

Receipts are chained in an append-only JSONL ledger, `mcpproof/ledger/v1`, with `seq` and `prev_hash`, plus Merkle checkpoints in RFC 9162 shape. Optional client-side checkpoint pinning detects rollback or truncation relative to a pinned checkpoint.

Replay runs over recorded normalized decision facts: matched rule inputs, label summary, matched registered-value IDs, egress extractions, approval and clock facts, digests, and mode. It recomputes the decision and verifies receipt and ledger integrity. Replay proves decision recomputation from recorded facts and receipt and ledger integrity. It does not prove that the extractor classified raw traffic correctly unless the raw transcript is supplied and `--recompute-facts` is used. It does not prove completeness.

An optional separate encrypted raw-transcript store can support re-extraction. It is never part of receipts.

Replay has a narrow purpose. It answers whether the recorded decision follows from the recorded facts under the recorded policy, registry, lock, and manifest digests. It does not recreate the model's context, recover unrecorded facts, or turn a local log into proof of completeness. The first two questions require the optional raw transcript with `--recompute-facts`; the last requires a pinned checkpoint. Even then, the answers hold only within the stated limits.

## Why signed receipts

A plain local log is useful for debugging and weak for accountability. Whoever can write the file can usually rewrite history. Ed25519 receipts with DSSE make each decision attributable to a signing key, and the ledger hash chain fixes order for the entries that remain. Merkle checkpoints in RFC 9162 shape allow a verifier to check consistency of a prefix without replaying the entire ledger.

The signing key proves origin under the key's trust assumptions, not truth. The receipt states what facts were recorded and which policy digests were applied. A verifier who trusts the key and obtains a pinned checkpoint can check the signature, the chain, and the recomputation. A verifier without a pinned checkpoint cannot distinguish a truncated ledger from an originally shorter one.

## Durability and fail-closed behavior

Protected actions are deny, require-approval, approval or declassification, privileged calls, write calls, exec calls, net calls, and egress. They are recorded by write-ahead append and fsync before forwarding or returning. If the ledger write fails on a protected action, the action blocks with `LEDGER_UNAVAILABLE`.

Benign allowlisted traffic is buffered in a bounded queue with backpressure and is never silently dropped. Degraded mode is explicit only, with receipts marked `enforcing:false` and `degraded:true`. Fail-open is allowed only for optional analyzer evidence, recorded as `analyzer_failure`. Oversize messages above the default cap of 4 MiB receive a JSON-RPC error and are never silently passed. Cancellation is forwarded, and the pending decision is resolved deterministically.

## Why local-first

The policy boundary belongs where the MCP transport is. MCPProof runs locally, next to the client and servers it mediates. Policy, registry, lockfile, ledger, and signing material remain under the local operator's control. The evaluator has no network dependency. Decisions remain reproducible and verifiable offline. The target artifact is a single Go binary, so the enforcement point can sit in the MCP path without a hosted control plane.

A remote policy service would add a network dependency, another trust boundary, and availability coupling to every tool call. Local-first keeps failure local and explicit. The local operator owns the policy, the registry, and the approval method. The receipts make that ownership auditable after the fact.

## What would falsify the thesis

The thesis is a security claim, not a statement of intent. It is falsified by a reproducible finding, within the stated scope and assumptions, that one of the following holds:

- I1: a drifted, changed, or new tool call is forwarded without re-approval, or the denial is not recorded.
- I2: a registered value reaches a mediated egress sink through a protocol-visible field without a recorded, scoped, unexpired approval, or a raw registered value appears in the ledger or a receipt.
- I3: protocol-visible `tool_output` or `external_content` feeds a privileged write, shell, network, or other privileged tool without an approval gate.
- I4: a destination parsed from protocol-visible arguments outside the policy allowlist is forwarded.
- Determinism: identical recorded facts and digests produce different decisions, the evaluator depends on wall clock, network, randomness, or environment state, or replay reaches a different result from the original decision.
- Fail-closed behavior: a protected action is forwarded or returned when its ledger write fails, an oversize message is silently passed, allowlisted traffic is silently dropped, or cancellation fails to resolve the pending decision deterministically.
- Evidence integrity: a receipt or ledger entry present on disk is altered or reordered without the signing key and the change goes undetected, or a valid signed receipt records a decision that cannot be recomputed from its recorded facts.

Counterexamples that require a declared out-of-scope capability do not falsify the thesis. Paraphrased or encoded exfiltration of unregistered text, direct host filesystem or network exfiltration by an unsandboxed server, a compromised host holding the signing key or registry, and a malicious OS-level client are limits of the claim, not counterexamples to the four invariants.

## Non-goals

- Preventing prompt injection at the model layer, model alignment, jailbreak prevention, and content policy.
- Semantic data loss prevention, or semantic information-flow control over arbitrary model content.
- Host or container sandboxing. That work is complementary and outside MCPProof.
- Verifying the human identity behind an approval.
- Credential brokering and full package provenance.
- Mediating servers that are not behind MCPProof.
- External checkpoint anchoring, or proving ledger completeness without a pinned checkpoint.
- Proving that a permitted action is safe.

## What we do not claim

MCPProof does not claim that a permitted action is safe. Receipts never say "safe"; they state decision D was produced under policy digest P over recorded facts, and that registered values did not reach an egress sink without recorded approval.

- We do not claim semantic understanding of arbitrary model text, or coverage of paraphrased or encoded exfiltration.
- We do not claim that a server behind MCPProof is sandboxed or unable to exfiltrate outside MCP traffic.
- We do not claim that local approval proves a human identity.
- We do not claim that a signed local ledger is complete or free of rollback without a pinned checkpoint.
- We do not claim that server annotations are trustworthy.
- We do not claim that audit-only or observe modes enforce blocking policy.

## Receipt limitations

Receipts carry machine-readable limits in `limitations[]`. At minimum:

- `registered_values_only`, `protocol_visible_fields_only`: no semantic understanding of arbitrary model text; paraphrased or encoded exfiltration is not covered; no semantic IFC over arbitrary model content.
- `mediation_only_mcp_traffic`: MCPProof mediates MCP traffic only. A server with unrestricted host filesystem or network access can exfiltrate outside MCPProof unless separately sandboxed. Host and container sandboxing are complementary and out of scope.
- `local_approval_not_identity`: local approval records attest to the local approval method, such as TTY confirmation by the local OS user, not a verified human identity.
- `no_anti_truncation_without_pinned_checkpoint`: a locally signed hash chain and Merkle checkpoint prove integrity and order of what is present, not completeness or anti-truncation. Only client-side checkpoint pinning, or an external anchor, detects rollback or truncation, and only relative to the pinned checkpoint. External anchoring is out of scope.

Copyright 2026 AuditScan.sh. Licensed under Apache-2.0.
