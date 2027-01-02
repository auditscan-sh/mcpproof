# MCPProof OpenCode guard

This optional OpenCode V2 plugin applies the MCPProof runtime guard to tool and
shell hooks. It discovers configured and environment secrets, strips
secret-like environment variables from shell commands, and blocks or redacts
secret literals in tool input and results. It is defense in depth, not a
sandbox or a semantic data-loss-prevention system.

## Setup

The plugin requires Node.js 22 or newer and OpenCode V2. Install the package
from this directory or from the published package, then add it to the OpenCode
plugin configuration using the package name `opencode-mcpproof-guard`.

The plugin is enabled with its default `block` mode. A project can pass options
through the OpenCode plugin options object.

```json
{
  "plugins": ["opencode-mcpproof-guard"],
  "pluginOptions": {
    "opencode-mcpproof-guard": {
      "mode": "block",
      "secrets": ["a-local-secret"],
      "allowEnv": ["SSH_AUTH_SOCK"]
    }
  }
}
```

## Options

- `mode` is `block` by default. `redact` replaces detected values and `observe`
  records detections without blocking or changing the input.
- `secrets` adds literal values. Each entry can be a string or `{ value, label }`.
- `allowEnv` exempts named environment variables from shell filtering.
- `safeTools` replaces the default read-only tool list of `read`, `list`,
  `grep`, and `glob`.
- `readDotEnv` controls discovery from `.env` and `.env.local` and defaults to
  `true`.
- `minSecretLength`, `maxLogEntries`, and `logFile` control discovery and local
  sanitized logging. The log file is created with restrictive permissions.
- `skillPolicy`, `skillPolicyFile`, and `approvedCapabilities` enable the
  optional conservative skill-policy checks.

Malformed options fall back to safe defaults. Raw secret values are never
written to logs or error messages.

## Tests

Install the plugin dependencies and run the Node test suite from this folder.

```bash
npm ci
npm test
```

The tests exercise secret discovery, shell environment filtering, tool input
blocking/redaction, result sanitization, policy checks, and log safety.
