# OpenCode V2 runtime guard (`opencode-mcpproof-guard`)

An optional, defense-in-depth OpenCode V2 server plugin that keeps secrets
discovered from the plugin options, the process environment, and `.env` /
`.env.local` out of tool input, shell environments, and tool results. It can
also enforce a conservative `mcpproof/skill-policy/v1` by capability (deny or
require local approval). It is a practical guard for common leak paths, not a
sandbox or a substitute for MCPProof policy checks. For OS-level isolation see
[`internal/sandbox`](../../internal/sandbox/README.md).

The package is plain ESM JavaScript with no build step. All policy logic lives
in `lib.js` and has no dependency on OpenCode; `index.js` is a thin adapter
that imports `@opencode/plugin` and registers three V2 hooks.

## OpenCode V2 API assumptions

Verified against the OpenCode V2 server plugin documentation
(<https://opencode.ai/docs/build/plugins/server/>) and the published
`@opencode/plugin` 2.6.7 type declarations:

- The default export is created with `Plugin.define({ id, setup(ctx) })`.
- `setup(ctx)` is async (or sync) and may return a cleanup function.
- `ctx.options` holds the plugin entry's `options` object; `ctx.location.directory`
  is the project directory used to look for `.env` files.
- `ctx.tool.hook("execute.before", cb)` and `ctx.tool.hook("execute.after", cb)`
  and `ctx.shell.hook("create.before", cb)` each resolve to a registration with
  an async `dispose()`.
- A hook callback receives one owned, mutable event object. Callbacks may be
  sync or async; this package uses sync callbacks. Throwing an `Error` blocks
  the operation (fail-closed).
- `execute.before` event: `{ tool, input, ... }`. `event.input` is mutable and
  is usually a plain object, but can be any value.
- `execute.after` event: `{ tool, input, status, ... }` where `status` is
  `"completed"` with `event.result` (`{ content?, output?, metadata? }`) or
  `"error"` with `event.error` (an Error-like object with `message`). The
  result/error fields are mutable.
- `create.before` event: `{ command, cwd, timeout, shell, env }`. `event.env` is
  a mutable `Record<string, string | undefined>`.

If a future OpenCode release changes these hook names or event shapes, only
`index.js` should need updating. The adapter was loaded against
`@opencode/plugin@2.6.7` during development with a stub plugin context; the
offline tests exercise `lib.js` rather than a live OpenCode server.

## Install and configure

For a repository checkout, point OpenCode at the directory (a local plugin
entry must be a directory, not a single file). The package declares
`@opencode/plugin: latest` in `dependencies`; if your loader does not provide
the host module automatically, run `npm install` in this directory first.

```jsonc
// opencode.jsonc
{
  "$schema": "https://opencode.ai/config.json",
  "plugins": [
    {
      "package": "./integrations/opencode-plugin",
      "options": {
        "mode": "block",
        "allowEnv": ["SSH_AUTH_SOCK"],
        "readDotEnv": true,
        "logFile": ".mcpproof/opencode-guard.jsonl"
      }
    }
  ]
}
```

A published package would use `"package": "opencode-mcpproof-guard"`.
Explicit secrets can be configured with strings or labeled objects; prefer
environment variables or `.env` files so raw values do not sit in
`opencode.jsonc`:

```jsonc
{
  "plugins": [
    {
      "package": "./integrations/opencode-plugin",
      "options": {
        "mode": "redact",
        "secrets": [
          { "value": "value-from-a-secret-manager", "label": "billing-api" }
        ]
      }
    }
  ]
}
```

The log file's parent directory must already exist. Secret discovery runs once
during `setup`; restart or reload OpenCode after changing secrets or env.

### Options

| Option | Default | Meaning |
| --- | --- | --- |
| `mode` | `"block"` | `"block"`, `"redact"`, or `"observe"`. Anything invalid falls back to `"block"`. |
| `secrets` | `[]` | Extra known secrets: strings (`explicit:<index>`) or `{ value, label }`. Explicit values are honored at any non-blank length. |
| `allowEnv` | `[]` | Environment variable names (case-insensitive) that are not stripped from shell environments and whose `$VAR` references are permitted. |
| `safeTools` | `["read", "list", "grep", "glob"]` | Exact tool names treated as local read-only tools. Providing a list replaces the default. |
| `readDotEnv` | `true` | Read `.env` and `.env.local` from `ctx.location.directory` for secret-like keys. Set `false` to disable. |
| `minSecretLength` | `8` | Minimum length for values discovered from environment variables and dotenv files. |
| `maxLogEntries` | `200` | Capacity of the in-memory recent-event ring. `0` disables the in-memory ring. |
| `logFile` | `null` | Optional path for sanitized JSON Lines audit records, appended with mode `0600` (best effort; Windows ignores POSIX modes). |
| `skillPolicy` | `null` | Inline conservative `mcpproof/skill-policy/v1` object (production `default_decision` or legacy `defaults.decision`). Validated strictly at setup; invalid policies fail closed. |
| `skillPolicyFile` | `null` | Path to a JSON `mcpproof/skill-policy/v1` policy file, relative to the OpenCode project directory. Extract one from a verified pack with `mcpproof policy pack policy --pack pack.json --public-key auditscan.pub --out skill-policy.json`. |
| `approvedCapabilities` | `[]` | Explicit local approvals for `require_approval` rules only (for example `["shell_exec", "network_egress"]`). Never overrides a `deny`. |

## Behavior

### 1. Secret discovery

Known secrets are collected in this order, deduplicated by value (first label
wins), and matched longest-first:

1. `options.secrets`: strings get `explicit:<index>`, objects use their
   `label` (sanitized for placeholders) or `explicit:<index>`.
2. Environment values whose names match `API_KEY`, `TOKEN`, `SECRET`,
   `PASSWORD`, `PASSWD`, `PRIVATE_KEY`, `ACCESS_KEY`, `CREDENTIAL`, or `AUTH`
   (case-insensitive) and whose value length is at least `minSecretLength`.
3. Keys with secret-like names in `<project>/.env` and `<project>/.env.local`,
   also subject to `minSecretLength`. Comments, blank lines, an optional
   `export ` prefix, and matching single/double quotes are handled; inline
   `#` characters stay part of the value. Unreadable files are ignored.

Labels look like `env:OPENAI_API_KEY`, `dotenv:.env:STRIPE_SECRET_KEY`,
`explicit:0`, or a configured label. Raw values are never logged and never
included in thrown errors.

Note: `AUTH` is broad by design. It matches names such as `SSH_AUTH_SOCK`;
list benign variables in `allowEnv` to keep them.

### 2. Shell environment stripping (`shell.create.before`)

Every shell event has secret-like variables deleted from `event.env` unless
their names are in `allowEnv`. A variable is also deleted when its name looks
harmless but its value is a known secret (for example a non-secret name that
duplicates an `.env` value). Stripped names are logged; values are not.

After stripping, the command is checked for references to stripped or
secret-like variables, excluding `allowEnv`: POSIX `$NAME`, `${NAME...}`,
PowerShell `$env:NAME` / `${env:NAME}`, and cmd `%NAME%`.

- `block`: throw an error naming the variables and suggesting `allowEnv`.
- `redact`: replace each reference with `[REDACTED:env-ref:NAME]`. This
  changes command semantics; it exists to keep execution going without the
  value.
- `observe`: only record the event in the log.

The shell tool's `execute.before` hook applies the same variable-reference
policy to shell-like tools, even if a user adds one to `safeTools`.

### 3. Tool input inspection (`tool.execute.before`)

All string values in `event.input` are scanned recursively (objects, arrays,
root strings). Only known literal secrets are considered here; token regexes
are reserved for results.

Tools in `safeTools` (default exact names `read`, `list`, `grep`, `glob`) are
local read-only tools: a secret literal in their input is allowed and logged as
`allow` so `execute.after` can redact the result. Reads of `.env*`,
credential files, and private keys are therefore not blocked; the log entry
marks `sensitiveFile: true` when such a path is present.

Every other tool is risky by default, including shell tools, network/web
tools, write/edit tools, MCP tools, and unknown or custom tools. When a known
secret literal is found in risky input:

- `block`: throw `Error("mcpproof guard blocked <tool>: input contains secret <labels> (destination: <urls>)")`.
  The message names labels, never values. URLs extracted from input are
  sanitized (any secret inside the URL is replaced) and truncated before being
  included or logged.
- `redact`: replace literals in the input with `[REDACTED:LABEL]` (and
  rewrite sensitive shell variable references as above). The tree is cloned
  rather than mutated in place, preserving cycles and shared references.
- `observe`: record the finding and leave input untouched.

Fail-closed note: a thrown error is the blocking mechanism. Do not wrap these
handlers in code that swallows exceptions from `execute.before`.

### 4. Tool result redaction (`tool.execute.after`)

In `block` and `redact` modes, completed results (`content`, `output`,
`metadata`, and any nested arrays/plain objects) have every string passed
through redaction: known literals become `[REDACTED:LABEL]`, then common token
patterns become `[REDACTED:pattern:name]`:

| Label | Pattern family |
| --- | --- |
| `pattern:openai-sk` | `sk-...` keys with at least 16 characters after `sk-` |
| `pattern:github-token` | `ghp_`/`gho_`/`ghu_`/`ghs_`/`ghr_` and `github_pat_` tokens |
| `pattern:slack-token` | `xoxb-`, `xoxa-`, `xoxp-`, `xoxr-`, `xoxs-` tokens |
| `pattern:aws-access-key` | `AKIA...` / `ASIA...` 20-character access key IDs |
| `pattern:bearer-token` | `Bearer <token>` values (8+ token characters); scheme is kept |
| `pattern:pem-private-key` | PEM private key blocks and lone BEGIN/END headers |

Error events (`status: "error"`) have `error.message` redacted the same way.
If a frozen error object rejects assignment, the hook tries to replace
`event.error` with a plain `Error`; failure to redact never creates a new tool
error. `observe` mode records detections without modifying results or errors.

Non-plain objects (class instances, `Date`, etc.) inside input or results are
left untouched. `__proto__` keys from parsed JSON are handled with
`Object.defineProperty` so cloning cannot pollute prototypes.

### 5. Skill policy enforcement

Optional and independent of the secret-guard `mode`. `skillPolicy` or
`skillPolicyFile` loads a conservative `mcpproof/skill-policy/v1` document at
setup. The plugin never verifies pack signatures itself: verify and extract a
policy with `mcpproof policy pack verify` / `policy pack policy` or generate a
local one with `mcpproof inspect --policy-out`.

- Accepted shapes: production AuditScan (`default_decision`, `approvals`,
  `egress`, `name`, `policy_version`, rule `observed`/`requires_approval`/
  `severity`) and legacy (`defaults.decision`). Only `deny` and
  `require_approval` are accepted at any level; `allow`, non-empty egress
  allowlists, forbidden deny flags, unknown capabilities, unknown fields and
  verdict-style fields are rejected.
- Tool capabilities are mapped heuristically at `tool.execute.before` and
  `shell.create.before`: shell tools trigger `shell_exec` plus
  `package_install`, `process_spawn`, `network_egress`, `filesystem_write` and
  `env_read` when the command matches those patterns; network tools trigger
  `network_egress`; write tools trigger `filesystem_write`; sensitive paths
  (`.env*`, `.ssh`, credential files, keys) trigger
  `credential_file_access`; non-safe unknown tools trigger `other`. Safe
  read-only tools without sensitive paths trigger no capability and are not
  blocked by the policy.
- `deny` always throws and blocks. `require_approval` throws unless the
  capability is listed in `approvedCapabilities`; approval only satisfies
  require_approval, never a deny. Rules requesting `redact` or
  `require_approval` on content, and I2 secret-egress findings, fail closed in
  the Go engine; the plugin applies the same conservative deny/approval rules
  to tool actions before secret scanning.
- If a configured policy file is missing, unreadable, malformed or
  non-conservative, the guard fails closed and blocks capability-bearing tool
  and shell calls with `skill policy unavailable` (no file contents are
  logged or included). Policy decisions are recorded in the sanitized event
  log with `policyReason`, `capabilities`, and `approved`/`denied`/
  `needsApproval` labels only; raw commands and secrets are not logged.

### 6. Event log

The guard keeps the most recent `maxLogEntries` sanitized records in memory
(`guard.getLog()` returns defensive copies) and optionally appends each record
as one JSON line to `logFile`. Entries contain hook name, action, tool or
category, labels, counts, sanitized destinations, or removed env variable
names. Raw secret values and token matches are never included. Log file write
failures do not throw or block tool calls; the last coarse error code is
available as `guard.logFileError`.

## Programmatic use

```js
import { createGuard } from "opencode-mcpproof-guard/lib"

const guard = createGuard(
  { mode: "block", allowEnv: ["SSH_AUTH_SOCK"] },
  { directory: process.cwd(), env: process.env },
)
// guard.toolExecuteBefore(event) / guard.toolExecuteAfter(event)
// guard.shellCreateBefore(event) / guard.getLog() / guard.redactText(text)
```

## Tests

```sh
npm test
```

`node --test` runs `test/*.test.mjs` offline with no install: it covers
secret discovery (explicit, env, dotenv), env stripping and allowlists, shell
variable references in all three modes, block/redact/observe input handling,
recursive/cyclic result and error redaction, token patterns, log ring capping,
log-file permissions and sanitization, sanitized error messages, skill-policy
parsing (production/legacy), capability mapping, deny/approval enforcement,
file loading and fail-closed behavior.

## Limitations

- Not a sandbox. It cannot stop a process that already has a secret from
  encoding, splitting, or transforming it, and it does not restrict network,
  filesystem, or process access. Pair it with container/sandbox isolation and
  server-side policy enforcement.
- Detection is literal plus a small regex set. Obfuscated, truncated, hashed,
  or re-encoded secrets are not recognized.
- Env discovery reads `process.env` at plugin setup; later changes require a
  reload. Only `.env` and `.env.local` in the project directory are read, not
  other dotenv variants or parent directories.
- Variable-reference detection is lexical, not a shell parser. It can block
  references inside single quotes or comments, and it does not understand
  every expansion form (for example indirect `${!NAME}` or command
  substitution). The shell environment is still scrubbed, so bypasses lose the
  value.
- Redact mode rewrites input/commands, which can change behavior or break a
  path when a literal secret was part of it. Block mode is the default for
  this reason.
- `execute.after` error redaction is best effort for frozen or exotic error
  objects. Only `error.message` is redacted, not arbitrary properties.
- Audit logging is best effort; on Windows, `0600` file modes are not
  meaningful and rely on directory ACLs. No tamper-evident ledger is provided.
- Skill-policy capability mapping is heuristic and can over-report (for
  example a URL inside a shell command counts as network_egress) or miss
  indirect effects such as a shell script that performs network access without
  naming a network tool. It does not verify Ed25519 pack signatures; verify
  packs with `mcpproof` before extracting a policy. Only tool and shell hooks
  are mediated; reads and other non-hooked behavior are outside it.
- Tests target the pure policy module; no live OpenCode server is used. The
  thin adapter registers the same three hooks for policy and secret checks.
