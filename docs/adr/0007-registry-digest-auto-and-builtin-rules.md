# ADR 0007: Registry digest auto-binding and built-in rule bounds

- Status: accepted
- Date: 2026-12-23

## Context

`mcpproof/policy/v1` requires `secrets.registry_digest`, but a policy author cannot compute the keyed registry digest without loading the local registry and commitment key. During the enforcement milestone the built-in evaluator also does not execute the optional `rules[].when` CEL expressions.

## Decision

- `secrets.registry_digest` accepts either a `sha256:` digest or the literal `auto`. The proxy computes the keyed registry digest from the loaded registry and fills `"auto"` before validating the policy and computing `policy_digest`. A policy that pins a different digest is refused.
- The built-in evaluator evaluates the four invariants (I1 manifest and identity drift, I2 registered-value egress, I3 untrusted content into privileged or gated tools, I4 egress allowlist) and the per-tool table over recorded facts.
- A policy with any `rules[].when` entries is refused by this build. Ignoring listed rules would silently weaken policy; CEL evaluation remains optional later work over the same facts.

## Consequences

- Policies are usable without an offline digest calculator while still pinning the exact registry content that was loaded into `policy_digest` and decisions.
- Changing a registry value changes the keyed registry digest and invalidates a policy that pinned the previous digest.
- Policy files that rely on CEL rules fail closed with an explicit error instead of being accepted and skipped.
