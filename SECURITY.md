# Security Policy

## Reporting a vulnerability

Report vulnerabilities privately through GitHub private vulnerability reporting for `github.com/auditscan-sh/mcpproof`. Do not open a public issue, pull request, or discussion for an undisclosed vulnerability, and do not post details in other public channels.

Include what you can of the following:

- Affected component, commit, or version.
- A summary of the issue and its impact.
- Reproduction steps or a proof of concept, using synthetic or canary data.
- Any suggested fix or mitigation.
- Whether you plan to disclose, and on what timeline.

Reports are handled on a best-effort basis. You will get an acknowledgement when a maintainer has seen the report, updates while it is being investigated, and credit in the advisory unless you ask otherwise.

## Disclosure timeline

Default responsible disclosure is 90 days from the report. If a fix ships sooner, an advisory can go out sooner. If 90 days is not enough, say so early and a new date can be agreed rather than letting the report go stale.

## Supported versions

Security fixes land on the `main` branch and, when applicable, the latest tagged release (`v1.0.x`). The earlier `v0.1.0-alpha` release is not supported.

## Scope

In scope:

- The proxy and its MCP traffic handling.
- The policy engine and decision logic.
- The verifier, receipt format, and signing scheme.
- Schemas under `schemas/` and helper scripts under `scripts/`.

Out of scope:

- Vulnerabilities in third-party MCP servers, clients, or analyzers. Report those to their maintainers.
- Model-level jailbreaks or prompt injection that does not break an MCPProof invariant.
- Compromise of a local machine, signing key, or user account outside the tool.
- Reports that require attacking a live third-party service or using real third-party credentials.

If unsure whether something is in scope, report it privately and let maintainers decide.

## Safe harbor

Good-faith research on this repository is welcome. Use your own canary or synthetic data, do not exploit live third-party systems or access third-party data, and do not degrade services or destroy data. Give maintainers a reasonable chance to fix the issue before public disclosure. Maintainers will not pursue action against researchers who follow this policy.
