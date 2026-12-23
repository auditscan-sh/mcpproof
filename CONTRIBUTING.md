# Contributing

MCPProof is at an early Go foundation stage: a small CLI, a wire layer, draft schemas, and fixtures. Early contributions should be small, argued, and easy to review. Interfaces, schemas, and formats are still moving, so expect churn.

## Proposing changes

- Open an issue before any substantial work: new schemas, policy semantics, receipt format changes, new analyzer integrations, or anything that touches the threat model. Say what problem you are solving and what you propose. A rough sketch is more useful than a finished plan.
- Small fixes such as typos, broken links, and clarified prose can go straight to a pull request.
- Keep pull requests small and single-purpose. One concern per PR. Large refactors need an issue opened before review.
- If a change alters a claim MCPProof makes, update the limitations section in `README.md` in the same PR.

## Pull requests

Keep the description under 100 words. Say what changed, why, and which documents, schemas, or commands it affects. State what you ran and what you could not run. Link the issue it addresses. Do not include generated artifacts, secrets, or personal contact details.

## Tests

- Behavior changes need tests. Run the checks that apply to your change before opening a PR:

  ```sh
  go test ./...
  go test -race ./...
  python scripts/validate_schemas.py
  python scripts/fixture_smoke.py
  ```

- Go changes need tests in the affected package. Code that parses untrusted input should have a fuzz target; targets live under `internal/wire`, for example `go test ./internal/wire -run=^$ -fuzz=FuzzReadFrame`.
- Schema changes need at least one valid and one invalid example under `schemas/examples/`.
- Script changes under `scripts/` need a fixture run or a checked example showing expected output.
- `validate_schemas.py` requires `jsonschema` (`python -m pip install "jsonschema>=4.20,<5"`). `fixture_smoke.py` needs Python 3.10+ and Node 20 to run the fixture servers.
- Fixtures must use synthetic data only. No real credentials, tokens, customer configs, or personal data.
- If the code needed to test a change does not exist yet, say so in the PR and add a fixture or example that pins the expected behavior.

## Formatting

- Go code must be `gofmt` and `goimports` clean and pass `go vet ./...`.
- Scripts today are Python and Node. Match the surrounding style and avoid new dependencies unless an issue has agreed to them.
- JSON and schemas: 2-space indentation, valid JSON, and the draft schema version kept in sync with examples.
- Markdown: no trailing whitespace, one sentence per line is fine, and keep headings in sentence case.

## Commits

- Write commit messages in the imperative mood, 6 to 7 words maximum. For example: `Add receipt schema draft`.
- One logical change per commit.
- Keep the subject line under 72 characters, no trailing period. Put the why in the body when it is not obvious from the diff.
- Do not commit secrets, tokens, private keys, personal data, or generated artifacts. Build output, coverage files, and vendored dependencies stay out unless an issue says otherwise.
- Do not include personal contact details in commits, fixtures, or docs.

## Definition of done

A change is ready to merge when:

- Tests, formatting, and schema checks pass, or the PR explains why none apply.
- Docs are updated if behavior, commands, or schemas changed.
- Examples and fixtures reflect the new behavior.
- No generated artifacts are committed.
- `README.md` limitations are updated if the claim surface changed.
- The PR has addressed review comments or said why it did not.

## Review

- Reviews may take a while. A polite ping after a week is fine.
- Address comments or reply to them. Unresolved disagreement is a reason to keep the PR open, not to merge it.
- Maintainers may close stale PRs that have no response for a month. Reopening is cheap if you come back to it.
- Schema and policy changes need maintainer agreement on the issue before merge, not just approval on the diff.

## Licensing

By contributing you agree your contributions are licensed under Apache-2.0. See `LICENSE` and `NOTICE`. Only submit work you have the right to contribute, including code, fixtures, and text. No separate sign-off or CLA is required at this stage.

## Conduct and security

Participation is covered by `CODE_OF_CONDUCT.md`. Do not report vulnerabilities in public issues, pull requests, or discussions. Follow `SECURITY.md` instead.
