# ADR 0001: Go core, single binary, minimal dependencies

- Status: accepted
- Date: 2026-12-22

## Context

MCPProof sits in the request path between an MCP client and its servers. It must proxy stdio and, later, Streamable HTTP, evaluate policy deterministically, sign receipts, and stay easy to install on developer machines and CI runners. The runtime must not depend on Python packaging in the enforcement path.

## Decision

- Core proxy, policy evaluator, ledger, verifier, and replay are written in Go and ship as a single static binary, `mcpproof`.
- Dependencies stay minimal and deliberate: the standard library first. Expected additions are a CEL evaluator (optional policy path), a pure-Go SQLite driver if an index is needed, and a Merkle tree helper for RFC 9162 checkpoints.
- The first enforcement milestone uses a built-in deterministic rule evaluator over normalized facts. CEL is optional and layered on the same facts; it is not a prerequisite for enforcement.
- Python and Node appear only in fixtures, evaluation tooling, and optional analyzer adapters. They are never required to run `mcpproof`.
- No LLM, network call, wall clock, randomness, or environment read is allowed inside the policy evaluator. Time and approval state enter as recorded facts.

## Consequences

- Distribution is `go install`, a release archive, Homebrew, or a distroless container.
- Crypto uses standard primitives only: Ed25519 signatures, DSSE envelopes, SHA-256, HMAC-SHA-256 commitments. No custom constructions.
- A CEL dependency can be deferred without changing the policy facts or decision lifecycle.
