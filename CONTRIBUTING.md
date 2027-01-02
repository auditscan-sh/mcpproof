# Contributing

MCPProof is an early Go project. Small, focused changes are much easier to review than large rewrites.

## Before you start

Open an issue for anything that changes a schema, policy semantics, receipt format, analyzer contract or a claim in the threat model. Say what problem you want to solve and roughly how. Typos, broken links and small fixes can go straight to a pull request.

## Pull requests

- Keep one concern per PR and the description under 100 words. Explain what changed, why, and what you ran.
- Update the docs when behavior, commands or file formats change.
- Update [README.md](README.md#security-boundaries) if the claim surface changes.
- Do not commit secrets, keys, generated binaries, coverage files or personal contact details.
- Fixtures must use synthetic values only.

## Checks

> Run these before opening a PR. `validate_schemas.py` needs Python `jsonschema`; `fixture_smoke.py` needs Python 3.10+ and Node 22.

```sh
go test ./...
go test -race ./...
python scripts/validate_schemas.py
python scripts/fixture_smoke.py
python adapters/auditscan/test_adapter.py
(cd integrations/opencode-plugin && npm test)
(cd npm/mcpproof && npm test)
```

- Go changes need tests in the affected package. Parsing code should have a fuzz target; see `internal/wire` (`go test ./internal/wire -run=^$ -fuzz=FuzzReadFrame`).
- Schema changes need a valid and an invalid example under `schemas/examples/`.
- Script changes need a fixture run or a checked example.

## Style

- Go must pass `gofmt`, `go vet ./...` and `go test -race ./...`.
- Match the surrounding style in scripts. Avoid new dependencies without an issue agreeing to them.
- JSON uses 2-space indentation; keep examples in sync with the schema version.
- Markdown has no trailing whitespace. Headings use sentence case.
- Commit subjects are imperative, 6–7 words maximum, with no trailing period. Put the why in the body when it is not obvious.

## Review

Reviews can take a while; a polite ping after a week is fine. Schema and policy changes need agreement on the issue before merge. Maintainers may close stale PRs after a month of no response, but reopening is cheap if you return.

## License and conduct

Contributions are licensed under Apache-2.0; see [LICENSE](LICENSE) and [NOTICE](NOTICE). Only submit work you have the right to contribute. Participation follows [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md). Report security issues through [SECURITY.md](SECURITY.md), never in a public issue or PR.
