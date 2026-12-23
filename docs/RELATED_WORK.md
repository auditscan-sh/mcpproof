# Related work and novelty sweep

Prior-art review date: 2026-12-22. Scope: projects adjacent to MCPProof, the gap MCPProof claims, wording that should not be used, and how to compare against
prior work.

## 1. Purpose and method

This document records what was publicly observable about related work on 2026-12-22. It exists to keep MCPProof's claims narrow, to identify what prior work
already implements, and to set out which comparisons can actually be run.

Sources checked were public repositories and their READMEs and specifications, public package registries (PyPI and npm pages reached through those
repositories), and public web pages such as arXiv abstract pages. No private roadmaps, unpublished code, or vendor briefings were used.

Claims in this document are limited to what could be observed publicly on that date. Absence of a feature in a README is not proof that the feature does not
exist in the code. Likewise, presence of a feature in a README is taken at face value and is not an independent audit of behavior. Repository contents,
licenses, and feature sets change. A fresh sweep is expected before any release and before any claim in this document is repeated in external material.

Some entries below are marked as leads from an earlier sweep dated 2026-12-09. Those are recorded as leads to re-verify, not as independently verified facts.
Entries found or confirmed on 2026-12-22 are marked as checked in this pass.

## 2. Project table and entries

### 2.1 Lockfile, pinning, and drift projects

The four projects below are the closest on the lockfile and manifest-pinning axis. All four use some form of declared tool or package metadata as the unit of
trust. None of them is a runtime information-flow gate.

| Project | Public description, in one line | Runtime enforcement | License status |
| --- | --- | --- | --- |
| [ftaakash/MCP-Lock](https://github.com/ftaakash/MCP-Lock) | Python supply-chain gate and lockfile with provenance, publisher, install-script, and tool-definition checks, plus a large measurement study | Exploratory stdio `tools/list` pin proxy (H2), off by default; not an information-flow gate | No license file and no license field; unlicensed |
| [yash161004/mcplock](https://github.com/yash161004/mcplock) | Snapshots live `tools/list` output and reports drift and lint findings | No inline runtime gate; `check` compares a live listing against a baseline | MIT |
| [wenn-id/mcplock](https://github.com/wenn-id/mcplock) | Contract-compatibility lockfile for one stdio server; fails CI on breaking schema changes | No; contract compatibility only | MIT |
| [mcpguards/mcp-lock](https://github.com/mcpguards/mcp-lock) | Package lockfile `.mcp.lock` for npm-based MCP servers, with SRI, attestation presence, and SARIF | No; package integrity at init and verify time | MIT |

**ftaakash/MCP-Lock.** The repository describes a Python gate (S1 to S5) that combines baseline pre-install checks with provenance continuity (S2), publisher or
maintainer change (S3), new install scripts (S4), and a tool-definition hash (S5). Tool definitions are extracted statically from packages, and the gate runs as
a pre-install hook for Claude Code and on writes to MCP config files. The lockfile is described as pinning name and version, archive integrity, provenance
identity, publisher, install scripts, and a tool-definition hash. The repository also contains a lockfile specification and JSON schema. The README reports a
large registry census and a pre-registered evaluation; this document does not repeat those numbers, which should be read from the source at the time they are
cited.

The runtime `tools/list` pin proxy is described as exploratory hardening (H2), disabled by default, and invoked as
`mcplock proxy --server ID -- <server command>`. It pins the tool listing and blocks or flags changes. It does not decide on secret flow, untrusted-output provenance, or egress allowlists. The
repository has no license file and no license field in `pyproject.toml`. It is therefore all rights reserved, and MCPProof must not copy code, fixtures,
schemas, or test data from it. An H2-style comparator can be written independently from the public documentation and attributed as such.

**yash161004/mcplock.** Published on GitHub and on PyPI as [`mcplock`](https://pypi.org/project/mcplock/), this tool snapshots the live `tools/list` of an MCP
server. Each tool is pinned by four SHA-256 hashes: content (description plus input schema), description, schema, and annotations. Drift is reported in severity
bands (critical, high, medium, informational), and `check` exits non-zero when drift reaches the configured threshold. A separate `lint` path flags ambiguous or
unscoped tool descriptions. A composite GitHub Action runs the check in CI. The README and PyPI page are explicit that the check compares a live listing to a
baseline; there is no inline enforcement of tool calls. The PyPI package name `mcplock` is already in use, which matters for naming.

**wenn-id/mcplock.** This is a contract-compatibility lockfile for one stdio MCP server. Its `update` command writes `mcp.lock.json`; `check` exits non-zero on
removed tools, newly required inputs, removed input properties, narrowed JSON types, removed enum values, and changes that forbid `additionalProperties`. Its
README states that it does not call tools, connect over HTTP, scan for vulnerabilities, or use models. It is a CI gate for breaking contract changes, not a
security tool, and it has no runtime component.

**mcpguards/mcp-lock.** This is a GitHub Marketplace Action and npm CLI that acts as `npm ci` for npm-based MCP servers. `init` discovers MCP configuration
files and writes `.mcp.lock` with the resolved package version, tarball integrity hash (SRI), and attestation presence; `verify` checks the lockfile and can
emit SARIF. The lockfile also carries a checksum over its own content. It does not pin tool definitions and does not sit between a client and a server at
runtime. Its README notes that PyPI servers are not locked.

**Other drift and pinning leads.** The following were surfaced in the 2026-12-09 sweep or observed in passing on 2026-12-22. They show that tool-definition
pinning is crowded.

- `getvda-ai/mcp-drift-guard`: from the 2026-12-09 sweep. Public pages on 2026-12-22 describe a lockfile and CI action for declared tools, a hosted drift
  observatory, and a signed public feed. Treat detailed behavior as a lead to re-verify.
- PinGuard-MCP: listed in the 2026-12-09 sweep as a Zenodo preprint. It was not independently confirmed during this pass and should be treated as unverified
  until located and read.
- SchemaCaps ([arXiv:2611.30750](https://arxiv.org/abs/2611.30750)): checked in this pass. The paper defines a non-amplification rule over input-schema
  coordinates and a re-approval rule for schema updates that widen what a tool accepts. It is relevant to how `mcp.lock` treats schema changes and approvals,
  not to runtime information-flow control.
- Registry description staleness ([arXiv:2608.00997](https://arxiv.org/abs/2608.00997)): checked in this pass. The paper measures drift in official registry
  descriptors over roughly 89 days and argues for content-bound revalidation. It explicitly frames its result as scanner hygiene, not as a runtime trust signal.
  It is useful as measurement context and as a reason not to overclaim drift statistics.
- Smaller public projects were also visible on 2026-12-22 (for example `GautamTalksDev/mcp-pin`, `digitalfortressaudit/mcp-tool-pin-check`, and a Zenodo record
  for `mcp-bastion`). They are noted here only as evidence of a crowded space and were not evaluated in depth.

### 2.2 Runtime gateways, proxies, and content scanners

A second category sits in or near the runtime path. Some entries below combine scanning, filtering, egress control, proxying, approvals, and audit. The
boundaries between "scanner", "proxy", and "gateway" are not settled in the ecosystem, and commercial and open-source gateways both exist in this crowded space.

- [pipelab-org/pipelock](https://github.com/pipelab-org/pipelock): checked in this pass. Described as an open-source agent firewall. It wraps MCP stdio or HTTP
  servers, scans MCP messages bidirectionally for secret leaks, injection, and tool poisoning, tracks tool descriptions for rug-pull drift, proxies HTTP and
  WebSocket egress, and emits mediator-signed action receipts that are described as verifiable offline. It is the closest prior work on the evidence axis:
  signed receipts for runtime MCP mediation are not new, so MCPProof must not claim them as a first. The policy model is layered content scanning and egress
  rules rather than deterministic information-flow rules over protocol-visible fields and registered values.
- [cordum-io/cordum](https://github.com/cordum-io/cordum): checked in this pass. Described as an action firewall for AI agents with policy evaluation, per-tool
  approval, and auditable evidence. Public docs describe an MCP action gate over server, tool, resource, entitlement, and dangerous-parameter rules, a per-tool
  approval flow, outbound request signing, and a session-taint rule that denies a destructive call after a session has been tainted. It overlaps with MCPProof
  on policy gates, approvals, and taint-conditioned denial, but is a broader control plane with server-side state rather than a local-first signed decision
  receipt over normalized MCP facts.
- [solongate/agent-security](https://github.com/solongate/agent-security): checked in this pass. A local-first security gateway for AI coding agents. It checks
  tool calls against policy before execution and adds secret detection, egress checks, rate limits, protected paths, and an audit trail. It is hook-based and
  agent-wide rather than specific to MCP tool-call information flow, but it covers nearby policy and egress ground.
- [lunar.dev](https://www.lunar.dev/) / [Lunar.dev MCPX](https://docs.lunar.dev/mcpx): checked in this pass. A commercial MCP gateway with an open-source core
  and enterprise features. Documented capabilities include access control lists, tool groups, tool hardening, approval flows, audit, and data-loss prevention in
  the enterprise edition. It overlaps with gateway policy and audit, not with local signed receipts or replay.
- [Invariant `mcp-scan`](https://github.com/invariantlabs-ai/mcp-scan): checked in this pass. The repository and PyPI package now redirect to Snyk Agent Scan.
  It scans MCP configurations and live servers for prompt injection, tool poisoning, and toxic flows, and its documentation describes a proxy mode for runtime
  monitoring. It is a scanner first and a proxy second, and the hosted analysis path is not a local deterministic policy engine.
- [getagentseal/agentseal](https://github.com/getagentseal/agentseal): checked in this pass. A security toolkit whose MCP commands scan configs and audit live
  MCP tool descriptions, compare tool signatures against baselines for rug pulls, and report "toxic flows" between servers. It is an analyzer and monitor, not
  an inline deny-by-default gate.
- [Agent-Threat-Rule](https://github.com/Agent-Threat-Rule/agent-threat-rules): checked in this pass. An open detection-rule standard with executable rules, a
  CLI and engine, and an MCP server for scanning content. It detects known patterns in prompts, tool calls, and MCP exchanges; it does not enforce deterministic
  flow policies over registered values.

Category-level overlap is high. A reader should assume that a runtime MCP proxy with some mix of manifest checks, content scanning, egress rules, approvals, and
audit already exists. MCPProof's differentiation has to be argued on the specific policy model, evidence format, replay, and evaluation, not on the mere
presence of a proxy.

### 2.3 Academic and conceptual prior art

The ideas behind capability and information-flow enforcement for LLM agents are not new, and MCPProof does not claim to have invented agent information-flow
control. The following are cited as conceptual prior art only. Links point to arXiv abstract pages checked on 2026-12-22; paper titles, authors, venues, and
final versions should be verified against the publisher record before publication.

- CaMeL, "Defeating Prompt Injections by Design" ([arXiv:2503.18813](https://arxiv.org/abs/2503.18813)): a capability-based defense in which a privileged
  planner derives control and data flow from the trusted query, a quarantined model processes untrusted data, and a custom interpreter tracks provenance and
  enforces security policies at tool calls.
- Fides, "Securing AI Agents with Information-Flow Control" ([arXiv:2505.23643](https://arxiv.org/abs/2505.23643)): tracks confidentiality and integrity labels
  through an agent planner and deterministically enforces security policies over tool calls. It is planner-level IFC with explicit limits on which flows are
  covered.
- Progent, "Programmable Privilege Control for LLM Agents" ([arXiv:2504.11703](https://arxiv.org/abs/2504.11703)): represents privilege as symbolic rules over
  tool names and arguments, checks each tool call deterministically, and uses an SMT solver to distinguish policy narrowing from expansion. It targets the
  tool-call layer and has been discussed publicly as a proxy that can sit in front of MCP servers.

Relative to this work, MCPProof's intended locus is the MCP protocol boundary below the client: a local proxy that sees protocol-visible fields of requests,
responses, and server-initiated requests, and that applies deterministic rules over those fields and registered values. It does not label arbitrary model text
or reason about model internals. That narrower scope is the point of the design, and it should be stated as a scope limit rather than as a stronger form of the
academic systems above.

### 2.4 Adjacent projects in the same GitHub organization

MCPProof is published under the `auditscan-sh` GitHub organization. Two adjacent projects in that organization are disclosed for transparency. Neither is
treated as independent validation.

- AuditScan (`auditscan.sh`): described as a proprietary static analysis product with offline-verifiable attestations. It is not open source and is not a source
  of code for MCPProof.
- [breakproof](https://github.com/auditscan-sh/breakproof): a static API break gate for pull requests under the MIT license. It freezes endpoint contracts and
  fails on removed routes. It shares a general method family (deterministic static gate plus reviewable evidence) but addresses HTTP API contracts, not MCP tool
  calls or runtime policy.

## 3. License verification notes

The following was recorded on 2026-12-22 from public repository file listings and raw files (`LICENSE` and, for ftaakash/MCP-Lock, `pyproject.toml`). No git
clone was run during this writing pass. The same checks should be repeated against a fresh clone before release or before any code or benchmark fixture is taken
from another repository.

| Project and URL | What was observed on 2026-12-22 | Consequence |
| --- | --- | --- |
| [ftaakash/MCP-Lock](https://github.com/ftaakash/MCP-Lock) | Repository file listing at `main` has no `LICENSE` file. Raw `LICENSE`, `LICENSE.md`, and `LICENSE.txt` at `main` all returned 404. [`pyproject.toml`](https://github.com/ftaakash/MCP-Lock/blob/main/pyproject.toml) contains no `license` field and no license classifier. | Unlicensed. No code reuse, no vendoring, no copied tests, fixtures, or schema files. Interoperate at the public spec and concept level only, with an independent implementation. |
| [yash161004/mcplock](https://github.com/yash161004/mcplock) | [`LICENSE`](https://github.com/yash161004/mcplock/blob/master/LICENSE) present on `master` and contains the MIT license text. GitHub and PyPI metadata both list MIT. | MIT. Reuse is permitted with notice. Prefer an independent implementation for comparators; preserve notices if any code is used. |
| [wenn-id/mcplock](https://github.com/wenn-id/mcplock) | [`LICENSE`](https://github.com/wenn-id/mcplock/blob/main/LICENSE) present on `main` and contains the MIT license text. GitHub lists MIT. | MIT. Same policy. |
| [mcpguards/mcp-lock](https://github.com/mcpguards/mcp-lock) | [`LICENSE`](https://github.com/mcpguards/mcp-lock/blob/main/LICENSE) present on `main` and contains the MIT license text. GitHub lists MIT. | MIT. Same policy. |
| [auditscan-sh/breakproof](https://github.com/auditscan-sh/breakproof) | `LICENSE` present on `main`; GitHub lists MIT. | MIT. Adjacent project, not a benchmark comparator. |

**Policy for MCPProof.** Implement from the public specification or protocol behavior unless the license clearly permits code reuse. When code is reused from an
MIT or otherwise permissive project, keep the copyright and permission notice and record the source and license in `THIRD-PARTY-NOTICES`. Do not use code from
repositories without a license. For ftaakash/MCP-Lock that means no code, fixtures, lockfile schema files, or corpus artifacts may be copied; only the publicly
documented idea of a `tools/list` pin proxy can be independently implemented and cited.

## 4. What is already covered and the gap this project addresses

Already covered by prior work, with public implementations:

- Lockfiles that pin MCP server packages, versions, integrity hashes, attestations, or declared tool definitions. Multiple independent projects do this.
- Drift detection that compares a live `tools/list` or a package version against a baseline and fails CI. Multiple projects do this, and published papers
  measure drift rates.
- Runtime pinning proxies that intercept `tools/list` and block or flag a changed tool surface.
- Runtime MCP proxies and gateways with content scanning, egress rules, approvals, audit, and in at least one case signed action receipts.
- Planner-level and tool-call-level information-flow, capability, and privilege policies in the academic literature.

MCPProof does not claim to be the first lockfile for MCP, the first to measure MCP tool drift, or the first MCP firewall. Each component of the intended system
has prior art.

The gap that remains, stated as a scoped working claim rather than an established novelty fact, is the combination of all of the following in one open-source
local-first MCP runtime:

1. Deterministic, deny-by-default enforcement over information-flow rules expressed on protocol-visible fields and registered values, covering client-to-server
   tool calls and server-initiated requests alike.
2. Signed receipts (Ed25519 and DSSE) and a hash-chained, Merkle-checkpointed ledger that can be verified offline.
3. Replay of decisions over recorded normalized decision facts, so a later verifier can re-derive the same allow, deny, or approval-required outcome without
   live servers or network.
4. Composable optional static analyzers whose output is advisory evidence and never auto-allows an action.
5. Evaluation on a public runtime attack corpus with published false-positive and latency numbers.

This claim should be tested again at release. It would be weakened by an existing open-source MCP proxy that covers the same policy scope with equivalent
receipts, replay, and analyzer composition, or by a release of one of the projects above that adds those features.

## 5. Claim wording to defend

The wording below is the working claim at this revision. It is quoted verbatim so that public copy stays close to what the evidence supports. It should not
be strengthened in summaries.

> "We are not aware of an open-source MCP runtime that enforces deterministic, deny-by-default information-flow invariants over protocol-visible fields and
> registered values across client tool calls and server-initiated requests, recomputes every decision offline from recorded normalized facts, and keeps
> static-analyzer evidence strictly advisory - evaluated on a public runtime attack corpus with published false-positive and latency numbers."

This wording is deliberately narrower than the earlier draft, which led with signed offline-verifiable receipts. The 2026-12-22 pass found prior art
(pipelock) that already ships signed action receipts, offline `verify-receipt`, a hash-chained flight recorder, checkpoint anchoring, and a public
benchmark corpus. Signed receipts, a ledger, and a public benchmark are features MCPProof intends to ship well, not firsts. If any element of the
sentence above is not true of the released artifact, the sentence must be revised rather than defended.

## 6. Banned overclaims

The following phrasings are not supported and must not appear in README files, release notes, slides, papers, or issue comments.

- "First lockfile for MCP." Prior work already pins MCP packages and tool definitions.
- "First to measure MCP tool drift." Public measurement studies already exist.
- "First" or "only" MCP firewall. OSS and commercial proxies and gateways are already present.
- "Safe" or "prevents all prompt injection." The policy acts on protocol-visible fields and registered values only; approved-tool misuse and content outside
  those fields remain possible.
- Semantic information-flow control over arbitrary model content. This is out of scope.
- "Complete" or "tamper-proof" audit log. A local signed chain proves integrity and order of the entries that are present. Without a checkpoint pinned outside
  the subject's control, it does not prove completeness or prevent truncation.
- "Human-verified approval." Local approval records attest to the approval method used on that machine, not to the verified identity of a person.
- "Mediates all exfiltration." Mediation covers MCP traffic only. A server running without a sandbox can exfiltrate through channels MCPProof never observes.
- "First signed MCP receipts" or equivalent. Prior runtime proxies already publish signed action receipts.

## 7. How to compare in benchmarks

Comparisons should use runnable, licensed software where possible, and should separate static drift behavior from runtime allow/deny behavior. Static tools do
not make runtime decisions, so absence of a runtime verdict is not a failure of those tools.

- **Baseline "no gate".** All calls are forwarded. This establishes attack success and pass-through latency. The false-positive rate is zero by construction. It
  should be reported for every scenario family.
- **ftaakash H2-style `tools/list` pin proxy.** This is the comparator for manifest drift. Because ftaakash/MCP-Lock is unlicensed, implement an independent
  stdio proxy from the public documentation and cite it as "H2-style, independently implemented". Do not copy its code or fixtures. It pins the declared tool
  listing and flags or blocks changes. It is expected to match MCPProof on pure manifest-drift scenarios, and it is not a comparator for information-flow rules.
- **Prior lock and drift tools for static and drift scenarios.** yash161004/mcplock (MIT, on PyPI), wenn-id/mcplock (MIT, runnable from the repository), and
  mcpguards/mcp-lock (MIT, npm package lock) can be run on the same manifests and configuration files for audit-only scenarios. Report their results as static
  or CI findings, separate from runtime verdicts. yash161004/mcplock is the closest match for live `tools/list` drift; mcpguards/mcp-lock tests package-level
  pinning only.
- **Optional runtime baselines.** A runnable open-source MCP runtime such as pipelock or the Snyk Agent Scan proxy may be added when its license and setup allow
  it and when it can be driven over the same traffic. Any such comparison must state the different policy model (content scanning versus deterministic flow
  rules) and must not be implied by the primary claim. It is useful mainly for false-positive and latency context.
- **Licensing and runnability matrix.** Every benchmark table should record, per comparator: license, version or commit, how it was run, and whether it is
  upstream code or an independent reimplementation. ftaakash/MCP-Lock is not runnable as upstream code under its current license. Unverified leads such as
  PinGuard-MCP are not included until read and licensed.
- **Reporting hygiene.** Record the corpus version and hash, server and host configuration, warm and cold cache conditions, median and tail latency, the
  definition of a false positive, and how approval-required outcomes are scored. When upstream licenses change, revisit the matrix and add newly runnable
  comparators rather than keeping a stale baseline.

## 8. Open questions and refresh triggers

- **Re-sweep before v1.0 and before any release announcement or paper submission.** Repeat the search across GitHub, PyPI, npm, arXiv, and Zenodo. Update this
  document or remove the affected claim.
- **New MCP information-flow or taint runtimes.** Watch for projects that add deterministic flow enforcement, including server-initiated requests, with signed
  offline-verifiable receipts and replay. If one appears, the claim in section 5 needs revision and the project should be added as a comparator.
- **Feature movement in pipelock and cordum.** Both already sit in the runtime path and are closer to MCPProof's evidence and policy scope than the lockfile
  tools. Changes to their receipt format, policy language, or replay support could narrow the gap quickly.
- **License changes.** A license added to ftaakash/MCP-Lock would make its H2 proxy runnable as upstream code and would change the benchmark plan. License
  changes in any comparator should be picked up in the next sweep.
- **Name collisions.** `mcplock` is already a PyPI package from yash161004/mcplock, and at least one other GitHub project uses the same name. A preliminary
  check on 2026-12-22 found no `mcpproof` package on PyPI, npm, crates.io, the Go module proxy, or Homebrew formulae, and no public `auditscan-sh/mcpproof`
  repository. Re-check at release. `mcpproof.com` resolves to a third-party parked page and should not be used as a project domain.
- **Protocol revisions.** Changes to MCP tool listings, annotations, or server-initiated request types may change what counts as a protocol-visible field.
  Comparators may also behave differently across revisions, so pin the protocol revision in every benchmark.
- **Independence of evidence.** AuditScan and breakproof share a GitHub organization with MCPProof. They are disclosure items, not independent confirmation of
  the gap or of the benchmark results.
