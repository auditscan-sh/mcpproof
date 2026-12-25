# ADR 0007: Registry digest auto-binding and rule evaluation

- Status: accepted
- Date: 2026-12-23

## Context

`mcpproof/policy/v1` requires `secrets.registry_digest`, but a policy author cannot easily compute the keyed digest of the local registry. The policy schema also allows `rules[].when` expressions. Ignoring listed rules would silently weaken a policy.

## Decision

- `secrets.registry_digest` accepts a `sha256:` digest or `"auto"`. When loading a policy, `BindRegistry` fills `"auto"` with the loaded registry's keyed digest before the policy is validated and before `policy_digest` is computed. A policy that pins a different digest is refused.
- Built-in invariants I1–I4 and the per-tool table always run.
- `rules[].when` are evaluated with CEL over the normalized `facts` map; see ADR 0009. Policies with invalid expressions are refused at load time. Runtime errors fail closed as `policy.rule_error`.

## Consequences

- Policies work without an offline digest calculator while still committing to the exact registry content loaded.
- Changing a registry value changes the keyed registry digest and invalidates a policy that pinned the old digest.
- Invalid rule expressions fail closed at parse time instead of being skipped.
