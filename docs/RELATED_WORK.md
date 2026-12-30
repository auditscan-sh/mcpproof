# Related work

Prior-art review date: 2026-12-22. This document keeps MCPProof's claims narrow and records what public prior art already covers. It is based only on public repositories, package pages, READMEs and paper abstracts observed on that date. A missing feature in a README is not proof it does not exist in code, and a listed feature is not an audit of behavior. Re-check before any release or public comparison.

## Closest projects

### Lockfiles, pinning and drift

| Project | What it does | Runtime enforcement | License observed |
| --- | --- | --- | --- |
| [ftaakash/MCP-Lock](https://github.com/ftaakash/MCP-Lock) | Python supply-chain gate and lockfile for provenance, publisher, install scripts and tool definitions, plus a measurement study | Exploratory stdio `tools/list` pin proxy (H2), off by default; not an information-flow gate | No `LICENSE` file and no license field in `pyproject.toml`; unlicensed |
| [yash161004/mcplock](https://github.com/yash161004/mcplock) | Snapshots live `tools/list` output and reports drift and lint findings | No inline runtime gate; `check` compares live tools with a baseline | MIT |
| [wenn-id/mcplock](https://github.com/wenn-id/mcplock) | Contract-compatibility lockfile for one stdio server; fails CI on breaking schema changes | No; schema compatibility only | MIT |
| [mcpguards/mcp-lock](https://github.com/mcpguards/mcp-lock) | npm-style lockfile `.mcp.lock` with SRI, attestation presence and SARIF | No; package integrity at init and verify time | MIT |

Also noted as leads: `getvda-ai/mcp-drift-guard`, `PinGuard-MCP` (unverified), `GautamTalksDev/mcp-pin` and `digitalfortressaudit/mcp-tool-pin-check`. SchemaCaps ([arXiv:2611.30750](https://arxiv.org/abs/2611.30750)) defines non-amplification and re-approval rules for schema updates. Registry drift has been measured in public studies ([arXiv:2608.00997](https://arxiv.org/abs/2608.00997)).

Because ftaakash/MCP-Lock has no license, MCPProof must not copy its code, fixtures, schemas or corpus artifacts. An H2-style comparator can only be written independently from its public documentation.

### Runtime proxies, gateways and scanners

| Project | Overlap | Difference from MCPProof |
| --- | --- | --- |
| [pipelab-org/pipelock](https://github.com/pipelab-org/pipelock) | Wraps MCP stdio or HTTP servers, scans messages, tracks tool descriptions and emits signed receipts | Content-scanning policy model rather than deterministic rules over protocol-visible facts; already ships signed receipts and offline verification, so those are not a first for MCPProof |
| [cordum-io/cordum](https://github.com/cordum-io/cordum) | Policy gate, per-tool approval, audit and taint-conditioned denial | Broader control plane with server-side state rather than a local signed receipt over normalized MCP facts |
| [solongate/agent-security](https://github.com/solongate/agent-security) | Local-first agent security gateway with secret and egress checks, protected paths and audit | Hook-based and agent-wide; not focused on MCP tool-call flow |
| [Lunar.dev MCPX](https://docs.lunar.dev/mcpx) | Commercial MCP gateway with access control, tool groups, approvals and audit | Gateway policy and audit, not local signed receipts and offline replay |
| [Invariant mcp-scan / Snyk Agent Scan](https://github.com/invariantlabs-ai/mcp-scan) | Scans MCP configs and servers for injection, tool poisoning and toxic flows; has a proxy mode | Scanner first, hosted analysis path; not a local deterministic policy engine |
| [getagentseal/agentseal](https://github.com/getagentseal/agentseal) | Scans configs, audits tool descriptions and compares tool signatures | Analyzer and monitor, not a deny-by-default inline gate |
| [Agent-Threat-Rule](https://github.com/Agent-Threat-Rule/agent-threat-rules) | Detection-rule standard and engine for prompts and tool calls | Pattern detection, not deterministic flow policy over registered values |

A runtime MCP proxy with some mix of manifest checks, scanning, egress rules, approvals and audit already exists. MCPProof's differentiation must come from its specific policy model, evidence format, replay and evaluation, not from the presence of a proxy.

### Academic and conceptual work

- CaMeL, [arXiv:2503.18813](https://arxiv.org/abs/2503.18813): capability-based defense that derives control and data flow from a trusted query and enforces policy at tool calls.
- Fides, [arXiv:2505.23643](https://arxiv.org/abs/2505.23643): planner-level information-flow labels and deterministic policy enforcement over tool calls.
- Progent, [arXiv:2504.11703](https://arxiv.org/abs/2504.11703): privilege control over tool names and arguments using symbolic rules and an SMT solver.

MCPProof does not claim to invent agent information-flow control. Its narrower locus is the MCP protocol boundary below the client: rules over protocol-visible fields and registered values, without labeling arbitrary model text.

### Same GitHub organization

MCPProof is published under `auditscan-sh`. AuditScan is a separate proprietary static-analysis product and is not a source of MCPProof code. [breakproof](https://github.com/auditscan-sh/breakproof) is an MIT static API break gate in the same organization. Neither is independent validation.

## License notes

Observed on 2026-12-22 from public `LICENSE` files and metadata:

- ftaakash/MCP-Lock: no license file and no license field in `pyproject.toml`; unlicensed. No code, tests, fixtures or schemas may be reused.
- yash161004/mcplock: MIT.
- wenn-id/mcplock: MIT.
- mcpguards/mcp-lock: MIT.
- auditscan-sh/breakproof: MIT.

If code is reused from a permissively licensed project, keep its copyright notice and record it in `THIRD-PARTY-NOTICES.md`.

## The gap

Each component has prior art: lockfiles, drift checks, runtime pinning proxies, security gateways and academic flow control. MCPProof claims only the combination, as a working claim to re-test at release:

1. Deterministic, deny-by-default enforcement of information-flow rules over protocol-visible fields and registered values for MCP tool calls and server-initiated requests.
2. Signed Ed25519/DSSE receipts and a hash-chained, Merkle-checkpointed ledger verifiable offline.
3. Replay of decisions from recorded normalized facts.
4. Optional static analyzers whose evidence is advisory and never auto-allows a call.
5. A public runtime attack corpus with published false-positive and latency numbers.

This claim is weaker than earlier drafts that led with signed receipts; pipelock already ships signed receipts, offline verification and a flight recorder. If an existing open-source proxy covers the same policy scope with equivalent receipts, replay and analyzer composition, this claim needs revision.

## Wording to keep

> We are not aware of an open-source MCP runtime that enforces deterministic, deny-by-default information-flow invariants over protocol-visible fields and registered values across client tool calls and server-initiated requests, recomputes every decision offline from recorded normalized facts, and keeps static-analyzer evidence strictly advisory, evaluated on a public runtime attack corpus with published false-positive and latency numbers.

## Claims to avoid

- "First lockfile for MCP", "first to measure MCP tool drift", or "first/only MCP firewall".
- "First signed MCP receipts". Prior runtime proxies already publish signed action receipts.
- "Safe", "prevents all prompt injection", or "semantic information-flow control". Policy covers literal registered values in protocol-visible fields only.
- "Complete" or "tamper-proof" log. A local chain proves integrity and order of present entries; completeness needs a pinned checkpoint held outside the ledger's write scope.
- "Human-verified approval". Local approvals record the approval method, not a person's identity.
- "Mediates all exfiltration". A server without a sandbox can exfiltrate outside MCP traffic.

## Comparing in benchmarks

- Use a no-gate baseline to establish attack success and pass-through latency.
- For manifest drift, an independent H2-style stdio pin proxy is the comparator. Prior lock and drift tools can be run on static/audit scenarios, reported separately from runtime verdicts.
- Any runtime comparator must state its different policy model (for example content scanning versus deterministic flow rules). Do not imply equivalence.
- Record per comparator: license, version or commit, how it was run, and whether it was upstream code or an independent reimplementation.
- Report corpus version and hash, host configuration, cache state, median and tail latency, the definition of a false positive, and how approval-required outcomes are scored.
- Record license changes and reassess the matrix before each release.

## Refresh triggers

- Re-run the sweep before v1.0 or any release announcement.
- Revisit if a comparable open-source runtime adds deterministic flow enforcement, server-initiated request coverage, signed receipts with replay, or analyzer composition.
- Check feature movement in pipelock and cordum, and license changes in ftaakash/MCP-Lock.
- `mcplock` is already a PyPI package name; re-check package and repository names before publishing. `mcpproof.com` is a third-party parked page and should not be used as a project domain.
- Pin the MCP protocol revision in every benchmark, since tool listing and server-initiated request shapes change.
