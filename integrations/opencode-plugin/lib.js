/**
 * Pure runtime-guard logic for the optional MCPProof OpenCode V2 plugin.
 *
 * This module deliberately has no dependency on `@opencode/plugin` so the
 * guard can be tested with `node --test` offline. `index.js` is the thin
 * adapter that registers these handlers on the OpenCode plugin context.
 *
 * Security invariants:
 *   - Raw secret values are never written to the in-memory or file log and
 *     never embedded in thrown error messages.
 *   - Failures to discover secrets (for example an unreadable .env file) do
 *     not crash plugin setup; the remaining sources still apply.
 *
 * @module opencode-mcpproof-guard/lib
 */

import fs from "node:fs"
import path from "node:path"

import {
  CAPABILITY_IDS,
  evaluateSkillPolicy,
  normalizeApprovedCapabilities,
  validateSkillPolicy,
} from "./policy.js"

/** Default tools whose input is treated as local read-only work. */
export const DEFAULT_SAFE_TOOLS = Object.freeze(["read", "list", "grep", "glob"])

/**
 * Variable-name fragments that mark an environment variable as secret-like.
 * Matching is case-insensitive and intentionally broad; use `allowEnv` to
 * exempt a false positive such as `SSH_AUTH_SOCK`.
 */
export const SECRET_NAME_PATTERN =
  /(?:API_KEY|TOKEN|SECRET|PASSWORD|PASSWD|PRIVATE_KEY|ACCESS_KEY|CREDENTIAL|AUTH)/i

const MODES = new Set(["block", "redact", "observe"])
const DOT_ENV_FILES = Object.freeze([".env", ".env.local"])
const ENV_NAME_RE = /^[A-Za-z_][A-Za-z0-9_]*$/
const URL_RE = /\b(?:https?|wss?|ftp):\/\/[^\s"'`<>)\]}]+/gi
const IDENT_RE = /^[A-Za-z_][A-Za-z0-9_]*/

/** Safe defaults applied when `ctx.options` is missing or partial. */
export const DEFAULT_OPTIONS = Object.freeze({
  mode: "block",
  secrets: Object.freeze([]),
  allowEnv: Object.freeze([]),
  safeTools: DEFAULT_SAFE_TOOLS,
  readDotEnv: true,
  minSecretLength: 8,
  maxLogEntries: 200,
  logFile: null,
  skillPolicy: null,
  skillPolicyFile: null,
  approvedCapabilities: Object.freeze([]),
})

const SHELL_TOKENS = new Set([
  "bash",
  "shell",
  "sh",
  "zsh",
  "fish",
  "powershell",
  "pwsh",
  "cmd",
  "terminal",
  "exec",
  "execute",
  "run",
  "command",
  "process",
  "pty",
  "console",
])
const NETWORK_TOKENS = new Set([
  "webfetch",
  "web",
  "websearch",
  "fetch",
  "http",
  "https",
  "network",
  "curl",
  "wget",
  "browser",
  "browse",
  "url",
  "request",
])
const WRITE_TOKENS = new Set([
  "write",
  "edit",
  "patch",
  "create",
  "delete",
  "remove",
  "move",
  "rename",
  "multiedit",
  "notebook",
  "save",
  "upload",
])

/**
 * Token patterns redacted from every inspected result as extra defense when
 * the literal value was never discovered from the environment or options.
 * Lookbehinds prevent matching inside longer identifiers.
 */
const TOKEN_RULES = Object.freeze([
  {
    label: "pattern:pem-private-key",
    regex:
      /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
  },
  {
    label: "pattern:pem-private-key",
    regex: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/g,
  },
  {
    label: "pattern:pem-private-key",
    regex: /-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
  },
  {
    label: "pattern:bearer-token",
    regex: /\bBearer[ \t]+[A-Za-z0-9._~+/=-]{8,}/gi,
    // Keep the scheme word so nearby prose still reads naturally.
    replace: (match) =>
      `${match.split(/[ \t]+/)[0]} [REDACTED:pattern:bearer-token]`,
  },
  {
    label: "pattern:openai-sk",
    regex: /(?<![A-Za-z0-9_-])sk-[A-Za-z0-9_-]{16,}/g,
  },
  {
    label: "pattern:github-token",
    regex:
      /(?<![A-Za-z0-9_])(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})/g,
  },
  {
    label: "pattern:slack-token",
    regex: /(?<![A-Za-z0-9_-])xox[baprs]-[A-Za-z0-9-]{10,}/g,
  },
  {
    label: "pattern:aws-access-key",
    regex: /(?<![A-Z0-9])(?:AKIA|ASIA)[0-9A-Z]{16}(?![A-Z0-9])/g,
  },
])

/**
 * @typedef {object} SecretEntry
 * @property {string} value Raw secret value. Keep in memory only; never log.
 * @property {string} label Human-readable source label, for example `env:OPENAI_API_KEY`.
 */

/**
 * @typedef {object} NormalizedOptions
 * @property {"block"|"redact"|"observe"} mode
 * @property {Array<string | {value: string, label?: string}>} secrets
 * @property {string[]} allowEnv
 * @property {string[]} safeTools
 * @property {boolean} readDotEnv
 * @property {number} minSecretLength
 * @property {number} maxLogEntries
 * @property {string | null} logFile
 */

function stringList(value) {
  if (!Array.isArray(value)) return []
  return value.filter((item) => typeof item === "string" && item.length > 0)
}

function intOr(value, fallback, min) {
  return Number.isInteger(value) && value >= min ? value : fallback
}

/**
 * Coerce untrusted `ctx.options` into a complete option object. Unknown or
 * malformed values fall back to the safe default (`mode` falls back to
 * `"block"`, never to `"observe"`).
 *
 * @param {unknown} raw
 * @returns {NormalizedOptions}
 */
export function normalizeOptions(raw) {
  const src = raw && typeof raw === "object" && !Array.isArray(raw) ? raw : {}
  const requestedMode =
    typeof src.mode === "string" ? src.mode.trim().toLowerCase() : ""
  const mode = MODES.has(requestedMode) ? requestedMode : DEFAULT_OPTIONS.mode
  const rawSecrets = Array.isArray(src.secrets) ? src.secrets : []
  const secrets = rawSecrets.filter(
    (item) =>
      typeof item === "string" ||
      (item && typeof item === "object" && typeof item.value === "string"),
  )
  const safeTools =
    src.safeTools === undefined
      ? [...DEFAULT_SAFE_TOOLS]
      : stringList(src.safeTools).map((name) => name.toLowerCase())
  const logFile =
    typeof src.logFile === "string" && src.logFile.trim().length > 0
      ? src.logFile
      : null
  const skillPolicy = src.skillPolicy === undefined ? null : src.skillPolicy
  const skillPolicyFile =
    typeof src.skillPolicyFile === "string" && src.skillPolicyFile.trim().length > 0
      ? src.skillPolicyFile
      : null
  return {
    mode,
    secrets: [...secrets],
    allowEnv: stringList(src.allowEnv),
    safeTools,
    readDotEnv: src.readDotEnv !== false,
    minSecretLength: intOr(src.minSecretLength, 8, 1),
    maxLogEntries: intOr(src.maxLogEntries, 200, 0),
    logFile,
    skillPolicy,
    skillPolicyFile,
    approvedCapabilities: stringList(src.approvedCapabilities),
  }
}

/**
 * @param {unknown} name
 * @returns {boolean} true when the name looks like it holds a credential.
 */
export function isSecretLikeName(name) {
  return typeof name === "string" && SECRET_NAME_PATTERN.test(name)
}

function sanitizeLabel(label, fallback) {
  const source = typeof label === "string" ? label.trim() : ""
  const cleaned = (source || fallback)
    .replace(/[\[\]\r\n\t]/g, "_")
    .slice(0, 80)
  return cleaned || fallback
}

function escapeRegExp(value) {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")
}

function placeholder(label) {
  return `[REDACTED:${sanitizeLabel(label, "secret")}]`
}

/**
 * Parse dotenv text into key/value pairs. Comments, blank lines, an optional
 * `export ` prefix, and matching single or double quotes are handled. Values
 * are kept verbatim otherwise (an inline `#` stays part of the value).
 *
 * @param {unknown} text
 * @returns {Array<{key: string, value: string}>}
 */
export function parseDotEnv(text) {
  const out = []
  if (typeof text !== "string") return out
  for (const rawLine of text.replace(/^\uFEFF/, "").split(/\r?\n/)) {
    const line = rawLine.trim()
    if (!line || line.startsWith("#")) continue
    const body = line.startsWith("export ") ? line.slice(7).trim() : line
    const eq = body.indexOf("=")
    if (eq <= 0) continue
    const key = body.slice(0, eq).trim()
    if (!ENV_NAME_RE.test(key)) continue
    let value = body.slice(eq + 1).trim()
    const quoted =
      value.length >= 2 &&
      ((value.startsWith('"') && value.endsWith('"')) ||
        (value.startsWith("'") && value.endsWith("'")))
    if (quoted) value = value.slice(1, -1)
    if (value.length === 0) continue
    out.push({ key, value })
  }
  return out
}

function readOptionalFile(readFile, filePath) {
  try {
    const text = readFile(filePath)
    return typeof text === "string" ? text : null
  } catch {
    // Missing or unreadable env files are non-fatal; discovery continues.
    return null
  }
}

/**
 * Discover known secret values from explicit options, process environment
 * variable names, and (optionally) `.env` / `.env.local` in `runtime.directory`.
 * Explicit values are honored at any non-blank length; discovered env/file
 * values must reach `options.minSecretLength`. Duplicate values keep the
 * first (highest precedence) label.
 *
 * @param {unknown} rawOptions
 * @param {{env?: Record<string, string | undefined>, directory?: string, readFile?: (filePath: string) => string}} [runtime]
 * @returns {SecretEntry[]} Entries sorted longest value first.
 */
export function collectSecrets(rawOptions, runtime = {}) {
  const options = normalizeOptions(rawOptions)
  const env = runtime.env ?? process.env
  const readFile =
    typeof runtime.readFile === "function"
      ? runtime.readFile
      : (filePath) => fs.readFileSync(filePath, "utf8")
  /** @type {SecretEntry[]} */
  const entries = []
  const seen = new Set()
  const add = (value, label, enforceMin) => {
    if (typeof value !== "string" || value.trim().length === 0) return
    if (enforceMin && value.length < options.minSecretLength) return
    if (seen.has(value)) return
    seen.add(value)
    entries.push(Object.freeze({ value, label }))
  }

  options.secrets.forEach((item, index) => {
    if (typeof item === "string") {
      add(item, `explicit:${index}`, false)
    } else if (item && typeof item === "object" && typeof item.value === "string") {
      add(item.value, sanitizeLabel(item.label, `explicit:${index}`), false)
    }
  })

  for (const [name, value] of Object.entries(env ?? {})) {
    if (!isSecretLikeName(name)) continue
    add(value, `env:${name}`, true)
  }

  if (options.readDotEnv && typeof runtime.directory === "string" && runtime.directory) {
    for (const fileName of DOT_ENV_FILES) {
      const text = readOptionalFile(readFile, path.join(runtime.directory, fileName))
      if (text === null) continue
      for (const { key, value } of parseDotEnv(text)) {
        if (!isSecretLikeName(key)) continue
        add(value, `dotenv:${fileName}:${key}`, true)
      }
    }
  }

  // Longest first so the combined alternation prefers the longest match.
  entries.sort((a, b) => b.value.length - a.value.length)
  return entries
}

function buildLiteralMatcher(entries) {
  const valid = Array.isArray(entries)
    ? entries.filter(
        (entry) =>
          entry && typeof entry.value === "string" && entry.value.trim().length > 0,
      )
    : []
  if (valid.length === 0) {
    return { regex: null, labels: new Map(), replace: (text) => ({ text, count: 0, labels: new Set() }) }
  }
  const labels = new Map()
  for (const entry of valid) labels.set(entry.value, entry.label)
  const sorted = [...valid].sort((a, b) => b.value.length - a.value.length)
  const regex = new RegExp(
    sorted.map((entry) => escapeRegExp(entry.value)).join("|"),
    "g",
  )
  const replace = (text) => {
    let count = 0
    const seenLabels = new Set()
    regex.lastIndex = 0
    const out = text.replace(regex, (match) => {
      const label = labels.get(match) ?? "secret"
      count++
      seenLabels.add(label)
      return placeholder(label)
    })
    return { text: out, count, labels: seenLabels }
  }
  return { regex, labels, replace }
}

function findLiteralMatches(text, matcher) {
  const labels = new Set()
  let count = 0
  if (!matcher.regex) return { count, labels }
  matcher.regex.lastIndex = 0
  let match
  while ((match = matcher.regex.exec(text)) !== null) {
    count++
    labels.add(matcher.labels.get(match[0]) ?? "secret")
  }
  matcher.regex.lastIndex = 0
  return { count, labels }
}

function applyTextRules(text, matcher) {
  const labels = new Set()
  let count = 0
  let out = text

  // Stash every replacement behind a sentinel that does not occur in the
  // input, so later rules never rescan placeholder text (a caller-supplied
  // label could otherwise look like a token pattern).
  let sentinel = "\u0000"
  while (out.includes(sentinel)) sentinel += "\u0000"
  const stashed = []
  const stash = (value) => {
    stashed.push(value)
    return `${sentinel}${stashed.length - 1}${sentinel}`
  }

  if (matcher.regex) {
    matcher.regex.lastIndex = 0
    out = out.replace(matcher.regex, (match) => {
      const label = matcher.labels.get(match) ?? "secret"
      count++
      labels.add(label)
      return stash(placeholder(label))
    })
  }
  for (const rule of TOKEN_RULES) {
    rule.regex.lastIndex = 0
    out = out.replace(rule.regex, (match) => {
      count++
      labels.add(rule.label)
      const replacement =
        typeof rule.replace === "function" ? rule.replace(match) : placeholder(rule.label)
      return stash(replacement)
    })
  }
  if (stashed.length > 0) {
    const restore = new RegExp(`${escapeRegExp(sentinel)}(\\d+)${escapeRegExp(sentinel)}`, "g")
    out = out.replace(restore, (_, index) => stashed[Number(index)])
  }
  return { text: out, count, labels }
}

/**
 * Redact one string: first known literal secrets, then common token patterns.
 * Pure helper exported for tests and callers that need the same policy.
 *
 * @param {unknown} text
 * @param {SecretEntry[]} [secretEntries]
 * @returns {{text: string, changed: boolean, count: number, labels: string[]}}
 */
export function redactText(text, secretEntries = []) {
  const source = typeof text === "string" ? text : String(text ?? "")
  const result = applyTextRules(source, buildLiteralMatcher(secretEntries))
  return {
    text: result.text,
    changed: result.count > 0,
    count: result.count,
    labels: [...result.labels],
  }
}

function isPlainObject(value) {
  if (value === null || typeof value !== "object") return false
  const proto = Object.getPrototypeOf(value)
  return proto === Object.prototype || proto === null
}

/**
 * Map every string in a JSON-like tree through `fn`, preserving arrays, plain
 * objects, shared references, and cycles. Non-plain objects (for example
 * class instances or Errors) are left untouched. Always returns a new tree for
 * arrays/plain objects; callers assign it only when `changed` is true.
 */
function mapTree(root, fn) {
  const labels = new Set()
  let count = 0
  let changed = false
  const seen = new WeakMap()
  const walk = (value) => {
    if (typeof value === "string") {
      const result = fn(value)
      if (result.count > 0) {
        changed = true
        count += result.count
        for (const label of result.labels) labels.add(label)
        return result.text
      }
      return value
    }
    if (Array.isArray(value)) {
      if (seen.has(value)) return seen.get(value)
      const out = new Array(value.length)
      seen.set(value, out)
      for (let i = 0; i < value.length; i++) out[i] = walk(value[i])
      return out
    }
    if (isPlainObject(value)) {
      if (seen.has(value)) return seen.get(value)
      const nullProto = Object.getPrototypeOf(value) === null
      const out = nullProto ? Object.create(null) : {}
      seen.set(value, out)
      for (const key of Object.keys(value)) {
        const mapped = walk(value[key])
        if (nullProto) {
          out[key] = mapped
        } else {
          // defineProperty avoids invoking the `__proto__` setter on JSON input.
          Object.defineProperty(out, key, {
            value: mapped,
            enumerable: true,
            writable: true,
            configurable: true,
          })
        }
      }
      return out
    }
    return value
  }
  const value = walk(root)
  return { value, changed, count, labels }
}

function collectStrings(root) {
  const out = []
  const seen = new WeakSet()
  const visit = (value) => {
    if (typeof value === "string") {
      out.push(value)
      return
    }
    if (Array.isArray(value)) {
      if (seen.has(value)) return
      seen.add(value)
      for (const item of value) visit(item)
      return
    }
    if (isPlainObject(value)) {
      if (seen.has(value)) return
      seen.add(value)
      for (const key of Object.keys(value)) visit(value[key])
    }
  }
  visit(root)
  return out
}

/**
 * Extract unique URLs from arbitrary text (http, https, ws, wss, ftp).
 *
 * @param {string} text
 * @returns {string[]}
 */
export function extractDestinations(text) {
  if (typeof text !== "string") return []
  const found = []
  URL_RE.lastIndex = 0
  let match
  while ((match = URL_RE.exec(text)) !== null) {
    const url = trimTrailingUrlPunctuation(match[0])
    if (url && !found.includes(url)) found.push(url)
  }
  URL_RE.lastIndex = 0
  return found
}

// trimTrailingUrlPunctuation removes sentence punctuation from the end of a
// matched URL without a backtracking regular expression.
function trimTrailingUrlPunctuation(url) {
  let end = url.length
  while (end > 0) {
    const ch = url.charCodeAt(end - 1)
    if (ch === 46 || ch === 44 || ch === 59 || ch === 58 || ch === 33 || ch === 63) {
      end--
    } else {
      break
    }
  }
  return url.slice(0, end)
}

function tokenizeToolName(name) {
  return name
    .toLowerCase()
    .split(/[._:/\-\s]+/)
    .filter(Boolean)
}

/**
 * Classify a tool name. Only names listed in `options.safeTools` (default
 * read/list/grep/glob) are safe; every other tool, including unknown and MCP
 * tools, is risky. Categories are used for messaging and for shell-specific
 * environment-reference checks.
 *
 * @param {unknown} tool
 * @param {unknown} [rawOptions]
 * @returns {{name: string, safe: boolean, risky: boolean, category: "local-read"|"shell"|"network"|"mcp"|"write"|"other"}}
 */
export function classifyTool(tool, rawOptions = {}) {
  const options = normalizeOptions(rawOptions)
  const name = typeof tool === "string" ? tool : ""
  const key = name.toLowerCase()
  const tokens = tokenizeToolName(name)
  const safeSet = new Set(options.safeTools)
  const safe = safeSet.has(key)
  let category = "other"
  if (tokens.some((token) => SHELL_TOKENS.has(token))) {
    category = "shell"
  } else if (key.includes("mcp") || key.includes("__")) {
    category = "mcp"
  } else if (tokens.some((token) => NETWORK_TOKENS.has(token))) {
    category = "network"
  } else if (tokens.some((token) => WRITE_TOKENS.has(token))) {
    category = "write"
  }
  // A safe-listed tool keeps a meaningful underlying category (for example a
  // user listing "bash" as safe still gets shell variable-reference checks).
  if (safe && category === "other") category = "local-read"
  return { name, safe, risky: !safe, category }
}

/**
 * True when a path names a typical credential file (`.env*`, private keys,
 * credential stores). Used only to annotate logs; reads stay allowed.
 *
 * @param {unknown} filePath
 * @returns {boolean}
 */
export function isSensitiveFilePath(filePath) {
  if (typeof filePath !== "string" || filePath.length === 0) return false
  const base = filePath.replace(/\\/g, "/").split("/").pop().toLowerCase()
  if (!base) return false
  if (
    base === ".env" ||
    base.startsWith(".env.") ||
    base === ".npmrc" ||
    base === ".pypirc" ||
    base === ".netrc" ||
    base === ".git-credentials" ||
    base === "id_rsa" ||
    base === "id_ed25519" ||
    base === "id_dsa" ||
    base === "id_ecdsa" ||
    base === "credentials" ||
    base === "credentials.json"
  ) {
    return true
  }
  return (
    /\.(pem|key|p12|pfx|keystore|jks)$/.test(base) ||
    base.includes("credential") ||
    base.includes("secret")
  )
}

const PACKAGE_INSTALL_RE =
  /\b(?:npx|pnpm\s+dlx|yarn\s+dlx|pipx|uvx|bunx)\b|\b(?:npm|pnpm|yarn|bun|pip|pip3|uv|gem|cargo|go|apt|apt-get|apk|brew|pacman|dnf|yum|composer|nuget|choco|winget)\s+(?:install|add|i|ci|get)\b/i
const PROCESS_SPAWN_RE =
  /\b(?:nohup|setsid|daemonize|tmux|screen|start\s+\/b|child_process)\b|(?:^|[^&])&(?:\s|$|[;\n])/i
const NETWORK_COMMAND_RE =
  /\b(?:curl|wget|nc|netcat|ncat|ssh|scp|sftp|ftp|telnet|rsync|aria2c)\b|(?:https?|wss?|ftp):\/\//i
const FILESYSTEM_WRITE_RE =
  /(?:^|[^>])>{1,2}(?!&)|\b(?:tee|touch|mkdir|rmdir|rm|mv|cp|chmod|chown|ln|dd|truncate|unlink|shred|install)\b|\bsed\s+-i\b|\bgit\s+(?:clone|checkout|reset|clean|rm)\b/i
const ENV_READ_RE =
  /\$(?:\{?(?:env:)?[A-Za-z_][A-Za-z0-9_]*)|%[A-Za-z_][A-Za-z0-9_]*%|\b(?:printenv|env|set)\b|\b(?:process\.env|os\.environ)\b/i

function referencesCredentialPath(value) {
  if (typeof value !== "string" || value.length === 0) return false
  if (
    /(?:\/etc\/(?:shadow|passwd)|(?:^|[\s/\\])\.ssh[\/\\]|\.aws[\/\\]credentials|\.kube[\/\\]config)/i.test(
      value,
    )
  ) {
    return true
  }
  for (const token of value.split(/[\s"'`=,;:()[\]{}|&<>]+/)) {
    let start = 0
    let end = token.length
    const trimChar = (ch) =>
      ch === '"' || ch === "'" || ch === "`" || /\s/.test(ch)
    while (start < end && trimChar(token[start])) start++
    while (end > start && trimChar(token[end - 1])) end--
    const cleaned = token.slice(start, end)
    if (cleaned && isSensitiveFilePath(cleaned)) return true
  }
  return false
}

/**
 * Map a tool call to the static capability ids it appears to exercise. It is
 * intentionally heuristic and can over-report (for example a URL inside a
 * shell command counts as network_egress), because skill policies are
 * conservative deny/require_approval rules.
 *
 * @param {unknown} tool
 * @param {unknown} input
 * @param {Record<string, any>} [rawOptions]
 * @returns {string[]}
 */
export function capabilitiesForTool(tool, input, rawOptions = {}) {
  const options = normalizeOptions(rawOptions)
  const cls = classifyTool(tool, options)
  const name = typeof tool === "string" ? tool : ""
  const tokens = tokenizeToolName(name)
  const strings = collectStrings(input)
  const text = strings.join("\n")
  const caps = new Set()

  if (cls.category === "shell") {
    caps.add("shell_exec")
    if (PACKAGE_INSTALL_RE.test(text)) caps.add("package_install")
    if (PROCESS_SPAWN_RE.test(text)) caps.add("process_spawn")
    if (NETWORK_COMMAND_RE.test(text)) caps.add("network_egress")
    if (FILESYSTEM_WRITE_RE.test(text)) caps.add("filesystem_write")
    if (ENV_READ_RE.test(text)) caps.add("env_read")
  }
  if (cls.category === "network" || tokens.some((token) => NETWORK_TOKENS.has(token))) {
    caps.add("network_egress")
  }
  if (cls.category === "write" || tokens.some((token) => WRITE_TOKENS.has(token))) {
    caps.add("filesystem_write")
  }
  if (strings.some((value) => referencesCredentialPath(value))) {
    caps.add("credential_file_access")
  }
  // Non-safe tools that do not fit a known category are treated as "other"
  // so a conservative policy can deny or require approval for them.
  if (!cls.safe && cls.category === "other") {
    caps.add("other")
  }
  return CAPABILITY_IDS.filter((id) => caps.has(id))
}

function upperSet(values) {
  return new Set(values.map((value) => value.toUpperCase()))
}

function sensitiveEnvNamesFor(env, options, secretValues) {
  const allowed = upperSet(options.allowEnv)
  const names = new Set()
  for (const [name, value] of Object.entries(env ?? {})) {
    const upper = name.toUpperCase()
    if (allowed.has(upper)) continue
    if (
      isSecretLikeName(name) ||
      (typeof value === "string" && value.length > 0 && secretValues.has(value))
    ) {
      names.add(upper)
    }
  }
  return names
}

// shellRefs scans a command for shell variable references. It is written as
// a linear hand-written scanner rather than one large regular expression so
// hostile input cannot trigger polynomial backtracking.
function shellRefs(command, isSensitive) {
  if (typeof command !== "string" || command.length === 0) return []
  const refs = []
  const add = (rawName, start, end) => {
    if (!rawName || !isSensitive(rawName)) return
    refs.push({ name: rawName, start, end })
  }
  let i = 0
  while (i < command.length) {
    const ch = command[i]
    if (ch === "%") {
      const close = command.indexOf("%", i + 1)
      if (close > i + 1) {
        const inner = command.slice(i + 1, close)
        if (IDENT_RE.test(inner) && IDENT_RE.exec(inner)[0] === inner) {
          add(inner, i, close + 1)
          i = close + 1
          continue
        }
      }
      i++
      continue
    }
    if (ch !== "$") {
      i++
      continue
    }
    if (command[i + 1] === "{") {
      const close = command.indexOf("}", i + 2)
      if (close === -1) {
        i++
        continue
      }
      let inner = command.slice(i + 2, close)
      if (inner.startsWith("env:")) inner = inner.slice(4)
      const m = IDENT_RE.exec(inner)
      if (m) add(m[0], i, close + 1)
      i = close + 1
      continue
    }
    if (command.startsWith("env:", i + 1)) {
      const m = IDENT_RE.exec(command.slice(i + 5))
      if (m) {
        add(m[0], i, i + 5 + m[0].length)
        i += 5 + m[0].length
        continue
      }
      i++
      continue
    }
    const m = IDENT_RE.exec(command.slice(i + 1))
    if (m) {
      add(m[0], i, i + 1 + m[0].length)
      i += 1 + m[0].length
      continue
    }
    i++
  }
  return refs
}

function uniqueNames(refs) {
  const out = []
  for (const ref of refs) if (!out.includes(ref.name)) out.push(ref.name)
  return out
}

function replaceShellRefs(command, refs, placeholderFor) {
  let out = command
  // Replace right-to-left so earlier offsets stay valid.
  for (let i = refs.length - 1; i >= 0; i--) {
    const ref = refs[i]
    out = out.slice(0, ref.start) + placeholderFor(ref.name) + out.slice(ref.end)
  }
  return out
}

/**
 * Create a stateful guard bound to one plugin instance. The returned handlers
 * are synchronous and mutate the hook event object in place, matching the
 * OpenCode V2 hook contract; a thrown Error in `toolExecuteBefore` or
 * `shellCreateBefore` blocks the operation.
 *
 * @param {unknown} [rawOptions]
 * @param {{
 *   env?: Record<string, string | undefined>,
 *   directory?: string,
 *   readFile?: (filePath: string) => string,
 *   appendLog?: (filePath: string, line: string) => void,
 *   now?: () => number,
 * }} [runtime]
 */
export function createGuard(rawOptions = {}, runtime = {}) {
  const options = normalizeOptions(rawOptions)
  const env = runtime.env ?? process.env
  const now = typeof runtime.now === "function" ? runtime.now : () => Date.now()
  const appendLog =
    typeof runtime.appendLog === "function"
      ? runtime.appendLog
      : (filePath, line) => {
          fs.appendFileSync(filePath, line, { encoding: "utf8", mode: 0o600 })
          // Best effort: tighten permissions even if the file already existed.
          try {
            fs.chmodSync(filePath, 0o600)
          } catch {
            // chmod is not meaningful on every platform (notably Windows).
          }
        }

  const secretEntries = collectSecrets(options, {
    env,
    directory: runtime.directory,
    readFile: runtime.readFile,
  })
  const secretValues = new Set(secretEntries.map((entry) => entry.value))
  const literalMatcher = buildLiteralMatcher(secretEntries)
  const allowedEnv = upperSet(options.allowEnv)
  const sensitiveEnvNames = sensitiveEnvNamesFor(env, options, secretValues)
  const readFileForPolicy =
    typeof runtime.readFile === "function"
      ? runtime.readFile
      : (filePath) => fs.readFileSync(filePath, "utf8")
  const policyConfigured =
    options.skillPolicy !== null || options.skillPolicyFile !== null
  let skillPolicy = null
  let skillPolicyUnavailable = false
  if (policyConfigured) {
    try {
      let rawPolicy = options.skillPolicy
      if (rawPolicy === null) {
        const configuredPath = options.skillPolicyFile
        const filePath =
          path.isAbsolute(configuredPath) || !runtime.directory
            ? configuredPath
            : path.join(runtime.directory, configuredPath)
        const fileData = readFileForPolicy(filePath)
        const text =
          typeof fileData === "string"
            ? fileData
            : Buffer.isBuffer(fileData)
              ? fileData.toString("utf8")
              : ""
        if (text.length === 0 || text.length > 1 << 20) {
          throw new Error("skill policy file is empty or too large")
        }
        rawPolicy = JSON.parse(text)
      }
      skillPolicy = validateSkillPolicy(rawPolicy)
    } catch {
      // Fail closed with a generic error; never include policy file contents.
      skillPolicyUnavailable = true
    }
  }
  const approvedCapabilities = normalizeApprovedCapabilities(
    options.approvedCapabilities,
  )

  /** @type {Array<Record<string, unknown>>} */
  const logEntries = []
  const state = { logFileError: null }

  const record = (fields) => {
    const entry = { time: new Date(now()).toISOString(), ...fields }
    if (options.maxLogEntries > 0) {
      logEntries.push(entry)
      if (logEntries.length > options.maxLogEntries) {
        logEntries.splice(0, logEntries.length - options.maxLogEntries)
      }
    }
    if (options.logFile) {
      try {
        appendLog(options.logFile, `${JSON.stringify(entry)}\n`)
      } catch (err) {
        // Never include raw values; keep only a coarse error code.
        state.logFileError =
          err && typeof err === "object" && "code" in err
            ? String(err.code)
            : "write-failed"
      }
    }
    return entry
  }

  const getLog = () => logEntries.map((entry) => JSON.parse(JSON.stringify(entry)))

  const redact = (text) => applyTextRules(text, literalMatcher)

  const sanitizeDestination = (url) => {
    const cleaned = redact(url).text.replace(/\s+/g, " ")
    return cleaned.length > 200 ? `${cleaned.slice(0, 197)}...` : cleaned
  }

  const checkSkillPolicy = (hook, tool, capabilities) => {
    if (!policyConfigured) return
    if (skillPolicyUnavailable) {
      record({
        hook,
        action: "block",
        tool,
        capabilities,
        policyReason: "skill-policy-unavailable",
      })
      throw new Error(`mcpproof guard blocked ${tool}: skill policy unavailable`)
    }
    const result = evaluateSkillPolicy(
      skillPolicy,
      capabilities,
      approvedCapabilities,
    )
    if (!result || !result.blocked) {
      if (result && result.approved.length > 0) {
        record({
          hook,
          action: "allow",
          tool,
          capabilities: result.triggered,
          policyReason: "skill-policy-approved",
          approved: result.approved,
        })
      }
      return
    }
    const parts = []
    if (result.denied.length > 0) {
      parts.push(`skill policy denies capability ${result.denied.join(", ")}`)
    }
    if (result.needsApproval.length > 0) {
      parts.push(
        `skill policy requires approval for capability ${result.needsApproval.join(", ")} (approve locally with options.approvedCapabilities)`,
      )
    }
    record({
      hook,
      action: "block",
      tool,
      capabilities: result.triggered,
      policyReason:
        result.denied.length > 0
          ? "skill-policy-deny"
          : "skill-policy-require-approval",
      denied: result.denied,
      needsApproval: result.needsApproval,
    })
    throw new Error(`mcpproof guard blocked ${tool}: ${parts.join("; ")}`)
  }

  const blockMessage = (tool, parts, destinations) => {
    let message = `mcpproof guard blocked ${tool}: ${parts.join("; ")}`
    if (destinations.length > 0) {
      message += ` (destination: ${destinations.join(", ")})`
    }
    return message
  }

  /**
   * OpenCode V2 `tool.hook("execute.before")` handler.
   * @param {any} event
   */
  const toolExecuteBefore = (event) => {
    if (!event || typeof event !== "object") return
    const tool = typeof event.tool === "string" && event.tool ? event.tool : "unknown"
    const cls = classifyTool(tool, options)
    const strings = collectStrings(event.input)
    const isShell = cls.category === "shell"

    checkSkillPolicy(
      "tool.execute.before",
      tool,
      capabilitiesForTool(tool, event.input, options),
    )

    const literalLabels = new Set()
    let literalCount = 0
    for (const value of strings) {
      const found = findLiteralMatches(value, literalMatcher)
      literalCount += found.count
      for (const label of found.labels) literalLabels.add(label)
    }

    let refs = []
    if (isShell) {
      for (const value of strings) {
        refs.push(
          ...shellRefs(value, (name) => {
            const upper = name.toUpperCase()
            if (allowedEnv.has(upper)) return false
            return isSecretLikeName(name) || sensitiveEnvNames.has(upper)
          }),
        )
      }
    }
    const refNames = uniqueNames(refs)
    const refLabels = refNames.map((name) => `env-ref:${name}`)

    const destinations = []
    for (const value of strings) {
      for (const url of extractDestinations(value)) {
        const safe = sanitizeDestination(url)
        if (!destinations.includes(safe)) destinations.push(safe)
      }
    }
    const reportDestinations = destinations.slice(0, 3)

    const allLabels = [...literalLabels, ...refLabels]
    if (allLabels.length === 0) return

    if (options.mode === "observe") {
      record({
        hook: "tool.execute.before",
        action: "observe",
        tool,
        category: cls.category,
        safeTool: cls.safe,
        labels: allLabels,
        redactions: literalCount + refs.length,
        destinations: reportDestinations,
      })
      return
    }

    if (options.mode === "redact") {
      const mapped = mapTree(event.input, (value) => {
        let text = value
        const labels = new Set()
        let count = 0
        if (literalCount > 0) {
          const replaced = literalMatcher.replace(text)
          text = replaced.text
          count += replaced.count
          for (const label of replaced.labels) labels.add(label)
        }
        if (isShell) {
          const localRefs = shellRefs(text, (name) => {
            const upper = name.toUpperCase()
            if (allowedEnv.has(upper)) return false
            return isSecretLikeName(name) || sensitiveEnvNames.has(upper)
          })
          if (localRefs.length > 0) {
            text = replaceShellRefs(
              text,
              localRefs,
              (name) => `[REDACTED:env-ref:${sanitizeLabel(name, "variable")}]`,
            )
            count += localRefs.length
            for (const name of uniqueNames(localRefs)) labels.add(`env-ref:${name}`)
          }
        }
        return { text, count, labels }
      })
      if (mapped.changed) event.input = mapped.value
      record({
        hook: "tool.execute.before",
        action: "redact",
        tool,
        category: cls.category,
        safeTool: cls.safe,
        labels: [...mapped.labels],
        redactions: mapped.count,
        destinations: reportDestinations,
      })
      return
    }

    // mode === "block"
    const envRefBlocks = refNames.length > 0
    const literalBlocks = literalLabels.size > 0 && !cls.safe
    if (!envRefBlocks && !literalBlocks) {
      // Safe local tools may carry a secret literal in their input (for example
      // an unusual path); the result is redacted by execute.after.
      record({
        hook: "tool.execute.before",
        action: "allow",
        reason: "safe-tool",
        tool,
        category: cls.category,
        labels: allLabels,
        sensitiveFile: strings.some((value) => isSensitiveFilePath(value)),
        destinations: reportDestinations,
      })
      return
    }
    const parts = []
    if (literalBlocks) {
      parts.push(`input contains secret ${[...literalLabels].join(", ")}`)
    }
    if (envRefBlocks) {
      parts.push(
        `command references stripped secret variable(s) ${refNames.join(", ")} (permit with options.allowEnv)`,
      )
    }
    record({
      hook: "tool.execute.before",
      action: "block",
      tool,
      category: cls.category,
      labels: allLabels,
      destinations: reportDestinations,
    })
    throw new Error(blockMessage(tool, parts, reportDestinations))
  }

  /**
   * OpenCode V2 `tool.hook("execute.after")` handler. Redacts both completed
   * results and error messages in block/redact modes; observe only logs.
   * @param {any} event
   */
  const toolExecuteAfter = (event) => {
    if (!event || typeof event !== "object") return
    const tool = typeof event.tool === "string" && event.tool ? event.tool : "unknown"

    if (event.status === "error") {
      const error = event.error
      if (!error || typeof error !== "object" || typeof error.message !== "string") {
        return
      }
      const result = redact(error.message)
      if (result.count === 0) return
      const labels = [...result.labels]
      if (options.mode === "observe") {
        record({
          hook: "tool.execute.after",
          action: "observe",
          tool,
          status: "error",
          labels,
          redactions: result.count,
        })
        return
      }
      try {
        error.message = result.text
      } catch {
        // Some error objects may be frozen; try replacing the event field.
      }
      if (error.message !== result.text) {
        try {
          const replacement = new Error(result.text)
          replacement.name = error.name || "Error"
          event.error = replacement
        } catch {
          // Best effort: never turn a redaction failure into a new tool error.
        }
      }
      record({
        hook: "tool.execute.after",
        action: "redact",
        tool,
        status: "error",
        labels,
        redactions: result.count,
      })
      return
    }

    const mapped = mapTree(event.result, (value) => applyTextRules(value, literalMatcher))
    if (mapped.count === 0) return
    const labels = [...mapped.labels]
    if (options.mode === "observe") {
      record({
        hook: "tool.execute.after",
        action: "observe",
        tool,
        status: "completed",
        labels,
        redactions: mapped.count,
      })
      return
    }
    event.result = mapped.value
    record({
      hook: "tool.execute.after",
      action: "redact",
      tool,
      status: "completed",
      labels,
      redactions: mapped.count,
    })
  }

  /**
   * OpenCode V2 `shell.hook("create.before")` handler. Removes secret-like
   * variables from `event.env` in every mode, then blocks, rewrites, or logs
   * commands that reference the stripped variables.
   * @param {any} event
   */
  const shellCreateBefore = (event) => {
    if (!event || typeof event !== "object") return
    const command = typeof event.command === "string" ? event.command : ""
    checkSkillPolicy(
      "shell.create.before",
      "shell",
      capabilitiesForTool("shell", { command }, options),
    )
    const envObject =
      event.env && typeof event.env === "object" && !Array.isArray(event.env)
        ? event.env
        : null
    const removed = []
    if (envObject) {
      for (const key of Object.keys(envObject)) {
        if (allowedEnv.has(key.toUpperCase())) continue
        const value = envObject[key]
        const carriesSecret =
          typeof value === "string" && value.length > 0 && secretValues.has(value)
        if (isSecretLikeName(key) || carriesSecret) {
          delete envObject[key]
          removed.push(key)
        }
      }
    }
    if (removed.length > 0) {
      record({
        hook: "shell.create.before",
        action: "strip-env",
        removed: [...removed],
      })
    }

    const refs = shellRefs(command, (name) => {
      const upper = name.toUpperCase()
      if (allowedEnv.has(upper)) return false
      return (
        isSecretLikeName(name) ||
        sensitiveEnvNames.has(upper) ||
        removed.some((removedName) => removedName.toUpperCase() === upper)
      )
    })
    if (refs.length === 0) return
    const names = uniqueNames(refs)
    const labels = names.map((name) => `env-ref:${name}`)

    if (options.mode === "observe") {
      record({
        hook: "shell.create.before",
        action: "observe",
        tool: "shell",
        labels,
        redactions: refs.length,
      })
      return
    }
    if (options.mode === "redact") {
      event.command = replaceShellRefs(
        command,
        refs,
        (name) => `[REDACTED:env-ref:${sanitizeLabel(name, "variable")}]`,
      )
      record({
        hook: "shell.create.before",
        action: "redact",
        tool: "shell",
        labels,
        redactions: refs.length,
      })
      return
    }
    record({
      hook: "shell.create.before",
      action: "block",
      tool: "shell",
      labels,
    })
    throw new Error(
      `mcpproof guard blocked shell command: references stripped secret variable(s) ${names.join(", ")} (permit with options.allowEnv)`,
    )
  }

  return {
    options,
    /**
     * Internal secret entries (labels and raw values) for callers that need
     * to reuse the discovered set. Never serialize or log this array.
     */
    secretEntries,
    getLog,
    get logFileError() {
      return state.logFileError
    },
    redactText: (text) => {
      const source = typeof text === "string" ? text : String(text ?? "")
      const result = redact(source)
      return {
        text: result.text,
        changed: result.count > 0,
        count: result.count,
        labels: [...result.labels],
      }
    },
    toolExecuteBefore,
    toolExecuteAfter,
    shellCreateBefore,
  }
}
