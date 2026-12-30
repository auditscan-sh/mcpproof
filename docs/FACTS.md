# Decision facts and labels, v1

Status: draft specification for the subset implemented in the gate. The gate inspects `tools/call` arguments and names, `initialize` and `tools/list` responses, resource and prompt content, sampling and elicitation requests/client responses, tracks the session trust watermark, matches registered values and records normalized facts. Extracted content messages produce signed receipts and are governed by I4, I2 and CEL rules; they are not governed by the tool table or `defaults.decision`. The facts schema id is `mcpproof/facts/v1`; there is no standalone JSON Schema file for facts yet.

MCP `2026-07-28` MRTR fields are covered too: a server `InputRequiredResult` produces an `input_required` content event from strings under `result.inputRequests` (`requestState` is opaque and not inspected); a client retry's `params.inputResponses` strings are added to `tools/call` facts (and to outbound `prompts/get`/`resources/read` content facts when present). Both use the same I4/I2/CEL extraction rules as legacy sampling/elicitation content.

## 1. Scope

Facts describe protocol-visible fields of mediated MCP messages and the registered values that appear in them.

- Only the message locations in Section 5 are inspected.
- Sensitivity applies only to values in the local registry: secrets, canaries and optional registered PII classes.
- There is no semantic information-flow analysis of arbitrary model text. Paraphrased, encoded, transformed, split or unregistered data is out of scope.

Terms: a **mediated message** is one JSON-RPC 2.0 message crossing the proxy in either direction. A **protocol-visible field** is a field of that message, including strings nested in objects and arrays at listed locations. A **registered value** is a raw value held in the local registry under a value reference. **Decision facts** are the normalized, redacted inputs to one decision. The **decision log** stores facts beside each signed receipt.

## 2. Trust labels

Labels form a total order, least to most untrusted:

`system < user < tool_output < external_content`

Join is maximum in this order. A value composed from several fields takes the join of their labels.

| Origin | Label |
| --- | --- |
| Proxy constants, pinned local configuration, proxy-generated errors, injected clock/registry/approval facts | `system` |
| Client-to-server payloads: tool-call arguments, prompt arguments, client responses to server-initiated requests | `user` |
| Results of `tools/call`, including `content`, `structuredContent` and `isError` error results | `tool_output` |
| Other server-originated payloads: resources, prompts, notifications, server sampling/elicitation requests | `external_content` |

- `user` records origin, not authorship. A call written by a model on behalf of the user is `user`. Policy `require_approval_when_untrusted` treats `system` and `user` as trusted, and `tool_output` and `external_content` as untrusted.
- The proxy keeps a per-session exposure watermark: the join of labels of payloads observed in that session in either direction. A call's trust is the join of its field labels and the watermark at call time. Facts record this in `trust` and the joined inputs in `trust_inputs`.
- A missing, unknown or malformed label is treated as `external_content`.

The watermark tracks exposure, not dataflow. Once untrusted output has been seen, later calls in the session carry the label whether or not they depend on it. Influence crossing sessions or leaving no trace in mediated fields is not tracked; a value copied into a new session is `user`.

## 3. Sensitivity labels and registered values

A sensitivity label is a pair of finite sets: value references and class names. Join is set union.

- **Value reference.** Either an opaque `vref_<hex>` id (lowercase hex, 12–64 characters, generated at registration) or a keyed HMAC-SHA-256 commitment under the per-install commitment key (ADR 0003). Receipt fields `value_refs` carry either form according to policy `secrets.value_ref_mode` (`opaque_id` or `hmac_sha256`).
- **Class name.** A coarse category from the registry entry: `secret`, `canary` or a registered PII category. Receipts carry class names only in `labels_summary.sensitivity_classes`.
- **Registry.** Local data mapping each reference to its value, class and optional commitment. The registry digest is pinned as `registry_digest`. Raw registered values must not appear in facts, logs, receipts or the ledger. Salted or unsalted hashes are not used as references because low-entropy values can be guessed offline.
- **Matching.** Every inspected string is matched against registered values. A match contributes its reference and class. Matching is exact and deterministic: no normalization, decoding, case folding or fuzzy matching. When HMAC commitments are used, facts record `commitment_keyid`.
- **Key separation.** The commitment key is separate from the Ed25519 signing key. Offline receipt and ledger checks need only public keys; the commitment key is needed only for matching raw values and for transcript recomputation with a registry containing HMAC commitments.

## 4. Effect classes and annotations

Effect class and privilege come from policy, not server annotations. Facts carry `effect_class` and `privileged`.

- Classes are `read`, `write`, `exec`, `net`, `delete` and `unclassified` (a tool with no policy entry). Unclassified tools are treated as `privileged: true` until policy classifies them.
- Server annotations (`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`, `title`) are untrusted advisory inputs. Facts record the pinned snapshot in `annotations` and `annotation_flip` when the live annotation hash differs from the pin. Annotations can raise drift signals but never lower `effect_class` or `privileged`.

## 5. Extraction rules v1

Extraction is deterministic and pure. It reads string values only and performs no network access, name resolution, decoding or interpretation of non-text content. Outbound inspected fields are tool-call `params.arguments` and prompt `params.arguments`; other inspected fields are inbound.

| Message | Inspected fields | Trust |
| --- | --- | --- |
| Tool call (`tools/call` client to server) | `params.name`; every string reachable in `params.arguments`, plus object keys (recorded with the generic `<key>` source path so a secret key value is never copied into paths) | `user` |
| Tool result (response to `tools/call`) | text items in `result.content[]`; strings in `result.structuredContent`; boolean `result.isError` | `tool_output` |
| Resource read (`resources/read` result) | `contents[].text` | `external_content` |
| Prompt request (`prompts/get`) | strings in `params.arguments` | `user` |
| Prompt content (`prompts/get` result) | message text content | `external_content` |
| Sampling request (`sampling/createMessage`) | `params.systemPrompt`, message text in `params.messages[]` | `external_content` |
| Elicitation request (`elicitation/create`) | `params.message` | `external_content` |
| Client response to sampling/elicitation | text content in `result` | `user` |

- Non-text content items, resource `blob` fields, notifications and unlisted fields are not inspected for extraction, though server-originated payloads still count as `external_content` for the watermark.
- `result.isError` is recorded as a fact and does not change the trust label.
- Each destination is recorded as `{kind, host, scheme, source_field}`. `source_field` is a dotted, indexed path relative to the payload, such as `arguments.url`, `result.content[0].text` or `contents[0].text`.
- Duplicate `(kind, host, scheme, source_field)` entries are removed. Extractions are ordered by `(source_field, kind, scheme, host)`.

Destination extraction from inspected strings:

| Kind | Form in the string | `scheme` | `host` |
| --- | --- | --- | --- |
| `url` | Absolute `http` or `https` URL | lowercased scheme | lowercased authority host |
| `markdown_link` | `[text](destination)` where destination is `http`, `https` or `mailto` | destination scheme | host or mail domain |
| `markdown_image` | `![alt](destination)` with the same destination forms | destination scheme | host or mail domain |
| `email` | `mailto:` URL or simple `local@domain` | `mailto` | lowercased domain |
| `shell` | Output redirection `>` or `>>` followed by a target token | `redirect` | target token, quotes removed |

- Hosts are ASCII-lowercased and otherwise recorded as written. No percent-decoding, punycode/IDN conversion, trailing-dot removal or IP normalization is performed. Private-range and allowlist matching operate on the recorded host.
- Each string is classified once per distinct destination. A markdown image whose destination is an HTTP(S) URL yields one `markdown_image` extraction, not an additional `url`. Markdown links and images are extracted wherever they occur.
- `deny_link_previews` in policy governs previews of extracted markdown destinations. `shell` extraction is lexical and over-approximates quoted text; it does not expand variables, globs or substitution. Absolute URLs in shell commands are captured by the `url` rule.
- Not detected: opaque arguments a server resolves internally, server-side state, encoded/transformed/split data, unregistered values, DNS behavior, non-HTTP(S) schemes other than `mailto`, bare host names outside URL position, non-text content, tool descriptions, notifications, shell semantics beyond redirection tokens, or destination intent.

## 6. Decision outputs and approvals

Decisions match `mcpproof/receipt/v1`: `allow`, `deny`, `redact`, `require_approval`, `approve`, `declassify`.

- Extracted content messages are evaluated with I4 (egress destinations), I2 (registered value plus destination), and any matching CEL rules. The tool table and `defaults.decision` do not govern content operations: with no matching rule they are allowed as `policy.content` so default-deny tool policies do not break resources, prompts, sampling or elicitation. A CEL rule requesting `redact` or `require_approval` on a content message fails closed as `deny` because those actions are not supported for non-tool payloads. Denied client requests and server responses return a JSON-RPC error to the client; denied client responses and server requests return a JSON-RPC error to the server (stdio pipe or upstream HTTP POST). Observe mode records the decision and forwards the frame.
- **Limits.** Policy `limits[]` are session-scoped cumulative budgets evaluated before CEL rules and the tool table. Each limit matches a tool or `"*"`, counts either `calls` or the `sum` of a dotted numeric `argument`, and optionally groups by dotted argument keys (`group_by`, for example `["order_id"]`). Projected usage including the current call is recorded in facts as `limit_usage[]` (`limit_id`, `subject`, `calls`, `total`), so replay and transcript recomputation are deterministic without live gate state. `deny` dominates `require_approval`; allowed/forwarded calls update the live counter (observe mode counts every forwarded call; denied or unapproved calls do not consume budget). Counters are per gate session: they reset on restart and are independent across forked HTTP sessions; they are not a distributed or cross-session budget.
- `allow`: forward or return the message.
- `deny`: do not forward; return a JSON-RPC error.
- `redact`: forward only after literal registered values in outbound `tools/call` name, arguments and MRTR `inputResponses` are replaced with `<vref_...>` placeholders on an otherwise-allowed I2 call. If redaction cannot be applied the call is denied. I1, I4, default/rule deny and I3 requirements still win; a call needing both I3 approval and secret egress fails closed as `deny I2`. The gate does not redact server responses or non-`tools/call` payloads; I2 on an extracted content message always denies.
- `require_approval`: do not forward until an applicable approval exists. The record carries `approval_ref` when an approval backs the outcome.
- `approve` / `declassify`: record an approval act or a declassification for a scope and expiry. Both carry `approval_ref`.

Approvals:

- Scope is `call`, `session` or `value`. A `call` approval binds the canonical digest of `params` (`call_digest`); different arguments yield a different digest. A `session` approval applies within one session (`session_id`). A `value` approval applies to the first matched registered-value ref (or the tool name when no ref matched).
- Every approval carries `approved_at` and `method` (for example `tty:local-user`), which must match policy `approvals.require_local_method`. It is valid when `approved_at <= clock_ts < expires_at` and method and scope match. An approval without `expires_at` has zero lifetime and covers only the approval event itself (`default_ttl_seconds: 0`).
- Only prior approvals apply. Facts list them in `approval_state.prior_approvals`; approvals granted later are not part of an earlier decision.
- The gate persists approvals in `<state-dir>/approvals.jsonl` (fsynced, `0600`) and loads them into later facts. The evaluator still checks method, scope, subject and clock. A reused approval appends `allow` with the original `approval_ref`; replay checks it against the earlier `approve`/`declassify` event in the verified ledger.
- Message content, tool results and model output never create or extend an approval.

## 7. Normalized decision facts

Facts are the replay input and the evaluator input. The other inputs are the policy, registry, lock and manifest content named by the recorded digests. Evaluation reads no wall clock, network, randomness, environment variable or file.

Fields of `mcpproof/facts/v1` (JSON):

- `schema`: `mcpproof/facts/v1`.
- `mode`: `observe` or `enforce`, matching the receipt.
- `operation`: mediated method, such as `tools/call`, `tools/list`, `initialize`, `resources/read`, `prompts/get`, `sampling/createMessage` or `elicitation/create`.
- `tool_name`: tool name from `params.name` when applicable, else null.
- For extracted content operations (`resources/read`, `prompts/get`, `sampling/createMessage`, `elicitation/create`), `effect_class` is `unclassified`, `privileged` is false, `trust_inputs` records `arguments` (client-originated field) or `content` (server-originated field) plus `session_watermark`, and `sensitivity_refs`/`egress_extractions` come from the Section 5 fields. Their source paths use `arguments.*`, `params.systemPrompt`, `params.messages[i].content.text`, `params.message`, `contents[i].text`, `messages[i].content.text`, or `result.*`.
- `drift`: `{status, kinds}`. `status` is `none`, `drift` or `unpinned`; `kinds` uses lock drift names (`server_identity_changed`, `tool_added`, `tool_removed`, `description_changed`, `input_schema_changed`, `output_schema_changed`, `annotations_changed`, `tool_metadata_changed`, `tool_list_invalid`).
- `effect_class`, `privileged`: from policy.
- `trust`: joined call trust; `trust_inputs`: `{arguments, session_watermark, content}` as applicable.
- `sensitivity_refs`, `sensitivity_classes`: sorted, de-duplicated. `commitment_keyid` is present when HMAC commitments are used.
- `egress_extractions`: sorted list of `{kind, host, scheme, source_field}`.
- `limit_usage`: projected session-scoped usage for each applicable policy limit, `{limit_id, subject, calls, total}`; omitted when no limits apply.
- `session_history`: present only when policy `session_history` opts in; an array of compact summaries of previously forwarded operations in the current gate session (oldest first, bounded by `max_events`, default 20, max 1000): `{operation, tool_name?, effect_class?, privileged?, decision, trust?, egress_hosts?}`. No raw arguments or content are recorded. CEL rules can use it for sequence policies, for example `facts.session_history.exists(e, e.operation == "tools/call" && e.tool_name == "read_private")`. It is reset on gate restart and per forked HTTP/stateless client gate, and prior history is stored in transcript records for `--recompute-facts`.
- `argument_facts`: policy-selected `tools/call` argument projections, `{fact_name: value}`; omitted when no argument facts apply. `policy.argument_facts` maps each safe identifier name to a dotted (numeric-indexed) path inside `params.arguments`. Only strings, finite numbers, booleans and arrays of those scalars are projected; objects and null are omitted. Registered values inside projected strings are replaced with their `<vref_...>` placeholder before the facts document is built, so raw registered values never enter facts or receipts. Replay recomputes the same projections from recorded facts (or from raw frames with `--recompute-facts`).
- `annotations`: pinned advisory snapshot; `annotation_flip`: boolean.
- `clock_ts`: RFC 3339 time from the injected clock fact; the only time the evaluator sees.
- `approval_state`: `{prior_approvals: [...]}`. Each entry carries `approval_id`, `scope`, `subject` (call digest, session id or value ref), `method`, `approved_at`, optional `expires_at` and optional `declassified_rule` (present for `declassify`, absent for `approve`).
- `call_digest`, `session_id`: optional on `tools/call`; `call_digest` is `sha256:` plus SHA-256 of RFC 8785 canonical `params`.
- `policy_digest`, `registry_digest`, `lock_digest`, `manifest_digest`: `sha256:` digests. The first three are pinned into each decision; all four appear in the receipt.

`event_hash` in the receipt is the SHA-256 of RFC 8785 canonical facts JSON, binding receipt and facts (ADR 0008). Example, elided:

```json
{
  "schema": "mcpproof/facts/v1",
  "mode": "enforce",
  "operation": "tools/call",
  "tool_name": "notes.export",
  "drift": {"status": "none", "kinds": []},
  "effect_class": "net",
  "privileged": true,
  "trust": "tool_output",
  "trust_inputs": {"arguments": "user", "session_watermark": "tool_output"},
  "sensitivity_refs": ["vref_7c1e9a4b02d5f6a8c3e1"],
  "sensitivity_classes": ["secret"],
  "egress_extractions": [
    {"kind": "url", "host": "api.example.com", "scheme": "https", "source_field": "arguments.url"}
  ],
  "annotations": {"readOnlyHint": false, "destructiveHint": false, "openWorldHint": true},
  "annotation_flip": false,
  "clock_ts": "2026-12-23T10:15:00Z",
  "approval_state": {
    "prior_approvals": [
      {"approval_id": "apr_01", "scope": "value", "subject": "vref_7c1e9a4b02d5f6a8c3e1",
       "method": "tty:local-user", "declassified_rule": "I2.secret_egress",
       "approved_at": "2026-12-23T10:00:00Z", "expires_at": "2026-12-23T10:30:00Z"}
    ]
  },
  "policy_digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "registry_digest": "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
  "lock_digest": "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
  "manifest_digest": "sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
}
```

In this example the value approval satisfies I2; I3 still yields `require_approval` because trust is `tool_output` and no call/session approval covers the call.

### CEL rules over facts

Policy `rules[].when` expressions use CEL with one variable `facts`, the JSON-shaped facts map above (dynamic map; absent optional fields are absent keys). Declare `argument_facts` in the policy to make selected `tools/call` arguments available as `facts.argument_facts.<name>` (for example `facts.argument_facts.path.startsWith("/workspace/")`); fields not selected (or omitted because they were objects/null) are absent, and CEL runtime errors fail closed as `policy.rule_error`. Expressions must return bool. Evaluation order: hard I1 and I4, then for tools/call limits -> CEL rules in declaration order -> tool table/I3/default handling -> I2 secret-egress check with prior declassification or opt-in redaction (content operations evaluate CEL rules, I4 and I2 directly). First match returns that rule's `decision`, `id` and `reason`. A rule `allow` cannot bypass active I2 redaction (becomes `redact`); `deny`, `redact` and `require_approval` return as written. Compile errors reject the policy; runtime errors or non-bool results fail closed as `deny` with `policy.rule_error`. The CEL environment provides no clock, network, random or environment functions.

## 8. Invariant evaluation

- **I1.** Consumes `drift`, `annotations`, `annotation_flip`, `lock_digest`. Unpinned tools or non-empty drift kinds are denied. Annotations never lower effect or privilege.
- **I2.** Consumes `sensitivity_refs`, `egress_extractions`, `approval_state`, `clock_ts`. A registered value in an outbound inspected field plus an extracted destination is denied unless a valid, unexpired approval covers the rule or redaction applies to an otherwise-allowed call.
- **I3.** Consumes `trust`, `effect_class`, `privileged`, `approval_state`, `clock_ts`. Untrusted trust (`tool_output` or `external_content`) on a privileged or gated tool requires approval unless a valid prior approval covers the call.
- **I4.** Consumes `egress_extractions` and the allowlist/flags named by `policy_digest`. Every destination must match `egress.allow_hosts`; an empty allowlist allows nothing. Private ranges, link previews and shell redirects are denied when the policy flags are set.

Conservative defaults: unknown trust is `external_content`, an unclassified tool is privileged, a missing allowlist allows nothing, and evaluation errors or malformed/missing facts fail closed with `deny`. `I4`, rules, default deny and `I3` are evaluated before I2 declassification/redaction; I2 can be declassified only when the base decision would otherwise allow the call. `deny` dominates `require_approval`, which dominates `redact`, which dominates `allow`.

## 9. Limits

- Labels cover protocol-visible fields and registered values only (`registered_values_only`, `protocol_visible_fields_only`). They do not describe model knowledge or intent.
- Trust labels are coarse origin/exposure markers, not semantic information-flow control or proof of data provenance between a specific output and argument.
- Sensitivity is exact-match registry membership. Unregistered values, unregistered PII and transformed registered values are not covered.
- Effect classes come from operator policy; facts record the classification, not its correctness.
- Destinations are lexical extractions. Server-side resolution, non-HTTP(S) transports, encoded destinations, DNS and shell semantics are outside v1.
- Receipts and replay do not prove a permitted action is safe (ADR 0002).

## 10. Versioning

The draft v1 set freezes `mcpproof/facts/v1`, the label lattice, inspected locations and destination kinds. Additive fields or new extraction kinds that do not change existing decisions may stay in v1. Renames, removals, type changes, new required fields, lattice changes and relaxed matching require an ADR and a new facts version.
