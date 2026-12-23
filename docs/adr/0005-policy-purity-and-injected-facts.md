# ADR 0005: Policy purity and injected facts

- Status: proposed
- Date: 2026-12-23

## Context

Replay is meaningful only if evaluation is deterministic. If a decision can vary with the wall clock, network state, random values, environment variables, files read during evaluation, or map iteration order, then the same facts can produce different outcomes and a recorded decision cannot be re-derived. A model or classifier in the decision path adds sampling and an unverifiable input. The evaluator must be a pure function whose inputs are explicit and recorded.

## Decision

The policy evaluator is a deterministic pure function of the pinned policy and the recorded decision facts:

`decide(policy, facts) -> (decision, matched_rules)`

Rules:

- No wall clock. Time enters only as the recorded `clock_ts` fact and the timestamp fields inside prior approval facts. Expiry uses these facts, parsed in a fixed RFC 3339 form and compared in UTC.
- No network, randomness, environment variables, filesystem reads, locale, hostname, user identity, or proxy-state inspection inside the evaluator. The runtime loads policy, registry, lock, and manifest content before evaluation and supplies them with the facts.
- No map-order or scheduling nondeterminism. Rules are evaluated in policy order. Set-valued inputs (sensitivity references, egress extractions, drift kinds) are sorted by a defined key, and all iteration over maps is sorted by key. Duplicate members are removed. Output depends on input values, not on arrival order.
- No LLM and no analyzer in the decision path. Analyzer evidence is advisory, is recorded separately, and never changes the decision (ADR 0004).
- Digests are pinned. Every decision pins `policy_digest`, `registry_digest`, and `lock_digest`. The receipt also pins `manifest_digest`. A mismatch between computed content digest and expected digest is an evaluation error, not a warning.
- Mode and approval state are facts. `mode` is recorded in the facts and cannot be read from live proxy state during evaluation. Prior approval records are supplied in `approval_state`; the evaluator never queries an approval store.

Injected facts:

| Input | Fact field |
| --- | --- |
| Recorded time | `clock_ts` |
| Prior approvals and expiry bounds | `approval_state.prior_approvals` |
| Operating mode | `mode` |
| Pinned content identity | `policy_digest`, `registry_digest`, `lock_digest`, `manifest_digest` |
| Lock comparison and annotations | `drift`, `annotations`, `annotation_flip` |
| Labels and extracted destinations | `trust`, `sensitivity_refs`, `egress_extractions` |
| Policy classification of the tool | `effect_class`, `privileged` |

## Policy language

The built-in rule evaluator comes first and covers the invariants and policy structure in `mcpproof/policy/v1`. An optional CEL layer may be added later over the same facts under the same purity constraints. CEL would run with a restricted environment: no `now` or other time source, no network functions, no random functions, no environment or file access, no host callbacks, and fixed cost limits on expression size and comprehension depth. A CEL expression that errors or exceeds a limit follows the failure rules below.

## Failure behavior

- Any evaluation error, malformed or missing fact, digest mismatch, or unsupported policy construct results in `deny` for protected actions.
- Policy `defaults.on_error: allow_degraded` may apply only to actions that are not protected. It never allows a protected action.
- Missing or unknown labels take the conservative defaults in `docs/FACTS.md`: trust defaults to `external_content`, an unclassified tool is privileged, and a missing allowlist allows nothing.
- A decision error is recorded as a deny with the error as its reason where the ledger is available. It is not silently skipped.

## Testing and verification

- Golden cases per invariant and per decision output, with exact expected decisions and matched rules.
- Determinism property tests: the same facts yield the same decision across repeated runs and after serializing and reloading the facts; permuting set-valued inputs yields the same decision.
- Purity checks in the build: the evaluator package must not import `os`, `net`, `crypto/rand`, `math/rand`, or environment access, and may use `time` only for fixed-format parsing. Any import change is reviewed.
- Replay tests: each golden case replayed from its facts and digests yields the recorded decision. A changed fact, digest, or policy yields a mismatch.
- Fuzz tests: malformed facts and policies never produce allow and never panic.
- These are tests and static checks, not a mechanized correctness proof. No formal verification is claimed for v1.0.

## Cost

Expressiveness is limited to recorded facts. Policy cannot reason about facts the extractor does not record, and a fact outside `mcpproof/facts/v1` cannot be added by policy text. When policy needs an unrecorded fact, the choices are to fail closed for the action, add the fact through a versioned change to the facts specification, or handle the case through a documented manual approval. Reading ambient state to fill the gap is not an option; it would break replay.

## Consequences

- The same facts and pinned content produce the same decision wherever replay runs.
- Some policies an operator might want cannot be expressed without new recorded facts. That is the price of replayability.
- The evaluator is small, testable in isolation, and free of I/O. The runtime carries the burden of gathering accurate facts, including an accurate clock fact.
- CEL, if added, inherits the restrictions and cannot use time or network conveniences exposed by the standard library.

## Alternatives rejected

- Reading the live clock for approval expiry: decisions would depend on when they run, and replay would disagree.
- Reading environment variables or local files during evaluation: hidden inputs break reproducibility.
- A model or classifier as policy judge: stochastic, unverifiable, and outside the decision path.
- The full CEL standard library: exposes time and other ambient functions the purity rule excludes.
