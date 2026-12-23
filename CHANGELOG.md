# Changelog

## v0.1.0-alpha - 2026-12-23

First public pre-alpha.

- Audit-only CLI: `lock`, `verify`, `diff`, `import`, plus `wrap` pass-through, `version`, and `help`.
- `mcp.lock` v1 with canonical self-integrity checksum, TOFU approval records, and atomic writes.
- Live stdio MCP client: initialize, notifications/initialized, paginated tools/list, timeouts, caps.
- Tool manifest hashing using RFC 8785 canonical JSON and SHA-256, with separate description, input schema, output schema, annotation, and canonical hashes.
- Drift classification with severities: critical, high, medium, low.
- Experimental importer for `yash161004/mcplock` snapshots (MIT format; hashes recomputed).
- Draft schemas for AgentWire events, lockfile, policy, receipts, ledger, and analyzer contract.
- Design docs: thesis, threat model, facts spec, related work, ADRs 0001 to 0006.
- Dockerfile (distroless) and draft composite GitHub Action.
- Fixture servers, mutation corpus, schema validation, and CI (gofmt, vet, race, tests, fuzz smoke).
