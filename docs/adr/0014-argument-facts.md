# ADR 0014: Policy-selected argument facts

- Status: accepted
- Date: 2026-12-29

## Context

Tool-level allow/deny and destination-only egress checks cannot express common
MCP policies such as "read files only under `/workspace`", "allow GitHub
changes only in `acme/*` repos", "send mail only to `@company.com`", or
"allow only `SELECT` SQL". CEL rules previously saw only normalized facts,
which do not contain `tools/call` argument values. Expanding all arguments into
facts would copy sensitive payloads into receipts and the decision log.

## Decision

Add an optional additive `argument_facts` map to `mcpproof/policy/v1`. Keys are
safe identifiers; values are dotted (numeric-indexed) paths inside
`tools/call` `params.arguments`. During extraction the gate projects each
selected value into `facts.argument_facts.<name>` under these rules:

- Only strings, finite JSON numbers, booleans and arrays of those scalar values
  are projected. Objects and null are omitted so selecting a container cannot
  copy unselected sensitive fields.
- Strings pass through `registry.RedactString`; literal registered values are
  replaced with `<vref_...>` placeholders before facts are built.
- Missing paths and unsupported values are omitted.
- The facts document records the projected values, so replay and
  `replay --recompute-facts` reproduce the same CEL inputs without live state.
- `argument_facts` is omitted from facts when no values are projected, keeping
  existing receipts and policy digests unchanged when the feature is unused.

The policy digest includes `argument_facts` because it is part of the policy
document.

## Consequences

- Policies can constrain arbitrary scalar tool arguments with deterministic,
  replayable CEL rules.
- Users select which fields enter facts; unregistered secrets are not
  automatically redacted, so policies should not select secret fields unless
  their values are registered in the local registry. Encrypted transcripts
  remain the opt-in store for full raw frames.
- Complex predicates over objects or nested arrays are not supported; tools
  exposing them can still use limits, egress extraction, registered values or
  custom CEL over projected scalar fields.
- `policy validate` and `policy test` provide offline policy checks and
  fixture-based tests without a running MCP server.
