# Thesis

MCPProof is a local policy enforcement proxy for the Model Context Protocol. It sits between an MCP client and its servers, pins what those servers expose, checks tool calls and manifest responses against a deterministic policy, and writes signed receipts that can be verified and replayed offline. No model is involved in the decision path.

It can run in three ways: audit-only (`lock`, `verify`, `diff`), observe (`wrap --observe`) and enforce (`wrap`). Enforce mode covers stdio and a local Streamable HTTP proxy (`wrap --http-listen --upstream`). The lock file is always `mcp.lock`.

## The boundary

"Blocks" means a decision enforced at the MCP proxy. MCPProof inspects MCP messages and local policy state, not model weights, hidden reasoning or server internals. It mediates protocol-visible fields, not host filesystem or network activity outside the protocol. Servers reached by another path are outside the guarantee. Only enforce mode blocks; observe and audit modes produce evidence without protection.

## Prompt injection is a capability and flow problem

Prompt injection is often framed as a detection problem: recognize the malicious instruction before the model follows it. That framing has a ceiling. Untrusted text arrives through tool results and resources, the model is stochastic, and paraphrases and encodings are open-ended. A detector asked to recognize every bad instruction competes with the generative capacity of the model it is meant to constrain.

The observable event is smaller: which tool is called, with which arguments, against which server, and where data leaves. When those facts are in protocol-visible fields, they are finite and inspectable at the MCP boundary. A prompt injection only matters if the resulting action is one the policy allows.

That gives four things to constrain:

- the tool surface, so a server cannot silently change what it offers;
- registered values, so they cannot reach egress without a gate or approval;
- untrusted content, so it cannot drive a privileged tool without approval;
- destinations, so egress outside the allowlist is denied.

No step asks a model to judge another model.

## A deterministic boundary around a stochastic model

An MCPProof decision is a pure function of recorded normalized facts. The evaluator reads no wall clock, opens no socket, draws no random value and reads no environment variable. Clock, approval state and digest values arrive as facts. Policy, registry and lock digests are pinned into each decision, and the manifest digest is pinned into the receipt.

Given the same facts, the same decision follows. That does not mean MCPProof knows what the model meant. It means the policy result cannot vary with clock skew, network state, sampling or ambient environment, which is what makes offline replay meaningful.

A model-based judge would add the same stochastic surface as the model it is judging and turn replay into a sampling exercise. A deterministic evaluator over recorded facts can be tested, tied to a policy digest and replayed offline. The cost is expressiveness: policy can only reason about fields the extractor records. That cost is stated below rather than hidden.

## Invariants

### I1: manifest drift is denied

`mcp.lock` hash-pins server identity and, for each tool, its description, input schema, output schema, annotations and full canonical object. A changed tool, a new tool or an identity change requires re-approval. Drift is denied and recorded.

Annotations are advisory inputs. Pinning makes changes visible, not annotations true. Effect classes (`read`, `write`, `exec`, `net`, `delete`) and `privileged` come from policy, not from server hints.

### I2: registered value to egress is denied

A local registry holds secrets, canaries and optional PII categories, each with a value reference. A registered value in tool arguments or the tool name paired with an extracted destination is denied unless a scoped, expiring approval declassifies it, or the policy enables redaction and the call is otherwise allowed.

Sensitivity applies only to registered identifiers in protocol-visible fields. Evidence carries opaque `vref_` ids or keyed HMAC-SHA-256 commitments under a per-install key. Raw registered values never enter facts, receipts or the decision log.

### I3: untrusted output to a privileged tool requires approval

Trust is a lattice: `system < user < tool_output < external_content`, with join equal to the maximum. A session watermark records the most untrusted content seen so far. Once a tool result or other untrusted content has appeared, a call to a privileged or `require_approval_when_untrusted` tool asks the local approver. No approval channel means the call is blocked.

This is a coarse exposure rule over recorded labels and protocol-visible fields, not semantic information-flow control over model text.

### I4: egress outside the allowlist is denied

Destinations extracted from tool arguments must match the policy allowlist. URLs, markdown links and images, email addresses, shell redirections and private-range IP hosts are checked.

## Why the invariants overlap

- Pinning stops silent changes to the tool surface; it does not stop an approved tool from being misused.
- I2 stops registered values leaving through mediated sinks; it cannot classify unregistered text or forbid destinations policy allows.
- I3 gates untrusted content entering privileged effects; it does not judge whether content is malicious.
- I4 denies disallowed destinations; it does not know which value is leaving through an allowed one.
- Receipts bind a decision to the inputs that produced it; they do not make the decision safe.

An allowed destination can still be the wrong place for a secret. A pinned tool can still be dangerous. Policy has to answer all four questions before an action is forwarded.

## Receipts, ledger and replay

Every decision produces a `mcpproof/receipt/v1` receipt signed with Ed25519 using DSSE. It records the receipt id, session, sequence, timestamp, `event_hash`, decision, matched rules, policy/registry/lock/manifest digests, label summary, value refs, egress extractions, approval ref, enforcing flag, previous hash, hash, limitations and signatures.

Receipts are chained in an append-only JSONL ledger, `mcpproof/ledger/v1`. Merkle checkpoints in RFC 9162 shape can be pinned outside the ledger's write scope to detect truncation or a rewritten prefix. Without a pin, the chain proves integrity and order of the entries present, not completeness.

`replay` recomputes each decision from the recorded facts under the pinned policy, registry, lock and manifest digests, and compares the result with the signed receipt. Approval-backed allows are accepted only when an earlier matching `approve` or `declassify` event exists in the verified ledger with a compatible scope, subject, method and clock window.

Replay alone proves the decision step. It does not prove extraction from raw traffic was correct. With the optional encrypted transcript store and `replay --recompute-facts`, facts are re-extracted from the decrypted raw frames with the same code as the gate, using context stored in each transcript record, and the digests are compared before replay.

## Durability and fail-closed behavior

Protected actions are appended with fsync before forwarding or returning. If the ledger write fails in enforce mode, the action blocks with `LEDGER_UNAVAILABLE`. Oversize messages receive a JSON-RPC error and are not forwarded. Observe mode records failures as warnings and never claims enforcing behavior. Analyzer failures are optional evidence only and are recorded as `analyzer_failure`.

## Why local-first

The policy boundary belongs where the MCP transport is. MCPProof runs beside the client and servers; policy, registry, lock file, ledger and signing material stay under the local operator's control. The evaluator has no network dependency and verification works offline. The target artifact is a single Go binary, so the enforcement point needs no hosted control plane or extra availability dependency.

## What would falsify the thesis

Within the stated scope and assumptions, a reproducible finding that any of these holds:

- I1: a changed or new tool call is forwarded without re-approval, or the denial is not recorded.
- I2: a registered value reaches a mediated egress sink through a protocol-visible field without a valid recorded approval, or a raw registered value appears in receipts or the ledger.
- I3: untrusted content feeds a privileged tool without an approval gate.
- I4: a destination outside the policy allowlist is forwarded.
- Determinism: identical recorded facts and digests produce different decisions, the evaluator depends on external state, or replay reaches a different result.
- Fail-closed behavior: a protected action is forwarded after a ledger failure, an oversize message is passed, or cancellation fails to resolve deterministically.
- Evidence integrity: an edited or reordered ledger entry goes undetected without the signing key, or a valid signed receipt records a decision that cannot be recomputed from its recorded facts.

Paraphrased or encoded exfiltration of unregistered text, direct host exfiltration by an unsandboxed server, a compromised host holding the signing key or registry, and a malicious OS-level client are limits of the claim, not counterexamples.

## Non-goals

- Preventing prompt injection at the model layer, alignment or content policy.
- Semantic data loss prevention or semantic information-flow control over arbitrary model text.
- Host or container sandboxing.
- Verifying the human identity behind an approval.
- Credential brokering or full package provenance.
- Mediating servers that are not behind MCPProof.
- External checkpoint anchoring or proving completeness without a pinned checkpoint.
- Proving that a permitted action is safe.

## Limitations carried in receipts

- `registered_values_only`, `protocol_visible_fields_only`: only literal registered values in inspected fields are covered; paraphrased, encoded or unregistered data is not.
- `mediation_only_mcp_traffic`: servers with unrestricted host access can exfiltrate outside MCP traffic unless separately sandboxed.
- `local_approval_not_identity`: approval records the local method, such as TTY confirmation, not a verified person.
- `no_anti_truncation_without_pinned_checkpoint`: a local chain and checkpoint prove integrity and order of what is present; rollback or truncation detection needs a pin held outside the ledger's write scope.
