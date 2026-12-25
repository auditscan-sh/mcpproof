/**
 * Pure skill-policy parsing and evaluation for the optional MCPProof OpenCode
 * guard plugin. No OpenCode import and no file I/O so it can be tested
 * offline.
 *
 * Only conservative policies are accepted: decisions are `deny` or
 * `require_approval`, never `allow`, and no binary malicious/safe verdict is
 * permitted. Local explicit `approvedCapabilities` can satisfy
 * require_approval for an operator who has reviewed the capability.
 *
 * @module opencode-mcpproof-guard/policy
 */

export const SKILL_POLICY_SCHEMA = "mcpproof/skill-policy/v1"

export const CAPABILITY_IDS = Object.freeze([
  "env_read",
  "credential_file_access",
  "shell_exec",
  "network_egress",
  "filesystem_write",
  "package_install",
  "process_spawn",
  "hidden_instructions",
  "obfuscated_content",
  "other",
])

const CAPABILITY_SET = new Set(CAPABILITY_IDS)
const DECISIONS = new Set(["deny", "require_approval"])
const SEVERITIES = new Set(["low", "medium", "high"])
const TOP_KEYS = new Set([
  "schema",
  "defaults",
  "default_decision",
  "approvals",
  "egress",
  "name",
  "policy_version",
  "capabilities",
])
const RULE_KEYS = new Set([
  "decision",
  "reason",
  "observed",
  "requires_approval",
  "severity",
])
const APPROVAL_KEYS = new Set([
  "scope",
  "default_ttl_seconds",
  "require_local_method",
])
const EGRESS_KEYS = new Set([
  "allowed_hosts",
  "deny_link_previews",
  "deny_private_ranges",
  "deny_shell_redirects",
])

function isRecord(value) {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false
  const proto = Object.getPrototypeOf(value)
  return proto === Object.prototype || proto === null
}

function own(obj, key) {
  return Object.prototype.hasOwnProperty.call(obj, key)
}

function rejectUnknown(obj, allowed, where) {
  for (const key of Object.keys(obj)) {
    if (!allowed.has(key)) {
      throw new Error(`skill policy ${where} has unsupported field`)
    }
  }
}

/**
 * Validate a `mcpproof/skill-policy/v1` object in either the production
 * AuditScan shape (`default_decision`, live rule metadata) or the legacy
 * shape (`defaults.decision`). Throws an Error with no policy contents on
 * failure; returns a frozen policy decision map.
 *
 * @param {unknown} raw
 */
export function validateSkillPolicy(raw) {
  if (!isRecord(raw)) throw new Error("skill policy must be a JSON object")
  rejectUnknown(raw, TOP_KEYS, "root")
  if (raw.schema !== SKILL_POLICY_SCHEMA) {
    throw new Error(`skill policy schema must be ${SKILL_POLICY_SCHEMA}`)
  }

  let defaultDecision = ""
  if (own(raw, "defaults")) {
    if (!isRecord(raw.defaults)) throw new Error("skill policy defaults must be an object")
    rejectUnknown(raw.defaults, new Set(["decision"]), "defaults")
    if (!DECISIONS.has(raw.defaults.decision)) {
      throw new Error("skill policy defaults.decision must be deny or require_approval")
    }
    defaultDecision = raw.defaults.decision
  }
  if (own(raw, "default_decision")) {
    if (!DECISIONS.has(raw.default_decision)) {
      throw new Error("skill policy default_decision must be deny or require_approval")
    }
    if (defaultDecision && defaultDecision !== raw.default_decision) {
      throw new Error("skill policy defaults.decision disagrees with default_decision")
    }
    defaultDecision = raw.default_decision
  }
  if (!defaultDecision) {
    throw new Error("skill policy requires defaults.decision or default_decision")
  }

  if (own(raw, "approvals")) {
    if (!isRecord(raw.approvals)) throw new Error("skill policy approvals must be an object")
    rejectUnknown(raw.approvals, APPROVAL_KEYS, "approvals")
    if (own(raw.approvals, "scope") && typeof raw.approvals.scope !== "string") {
      throw new Error("skill policy approvals.scope must be a string")
    }
    if (
      own(raw.approvals, "default_ttl_seconds") &&
      (!Number.isInteger(raw.approvals.default_ttl_seconds) ||
        raw.approvals.default_ttl_seconds < 0)
    ) {
      throw new Error("skill policy approvals.default_ttl_seconds must be a non-negative integer")
    }
    if (
      own(raw.approvals, "require_local_method") &&
      typeof raw.approvals.require_local_method !== "string"
    ) {
      throw new Error("skill policy approvals.require_local_method must be a string")
    }
  }

  if (own(raw, "egress")) {
    if (!isRecord(raw.egress)) throw new Error("skill policy egress must be an object")
    rejectUnknown(raw.egress, EGRESS_KEYS, "egress")
    if (!Array.isArray(raw.egress.allowed_hosts) || raw.egress.allowed_hosts.length !== 0) {
      throw new Error("skill policy egress.allowed_hosts must be empty")
    }
    for (const key of ["deny_link_previews", "deny_private_ranges", "deny_shell_redirects"]) {
      if (raw.egress[key] !== true) {
        throw new Error(`skill policy egress.${key} must be true`)
      }
    }
  }

  if (own(raw, "name") && (typeof raw.name !== "string" || raw.name.trim().length === 0)) {
    throw new Error("skill policy name must not be empty")
  }
  if (
    own(raw, "policy_version") &&
    (!Number.isInteger(raw.policy_version) || raw.policy_version < 1)
  ) {
    throw new Error("skill policy policy_version must be a positive integer")
  }

  if (!isRecord(raw.capabilities)) {
    throw new Error("skill policy capabilities must be an object")
  }
  const capabilities = {}
  for (const [id, rule] of Object.entries(raw.capabilities)) {
    if (!CAPABILITY_SET.has(id)) {
      throw new Error(`skill policy capability ${id} is not a known capability`)
    }
    if (!isRecord(rule)) throw new Error(`skill policy capability ${id} must be an object`)
    rejectUnknown(rule, RULE_KEYS, `capability ${id}`)
    if (!DECISIONS.has(rule.decision)) {
      throw new Error(`skill policy capability ${id} decision must be deny or require_approval`)
    }
    if (own(rule, "reason") && typeof rule.reason !== "string") {
      throw new Error(`skill policy capability ${id} reason must be a string`)
    }
    if (own(rule, "observed") && typeof rule.observed !== "boolean") {
      throw new Error(`skill policy capability ${id} observed must be a boolean`)
    }
    if (own(rule, "requires_approval") && typeof rule.requires_approval !== "boolean") {
      throw new Error(`skill policy capability ${id} requires_approval must be a boolean`)
    }
    if (own(rule, "severity") && !SEVERITIES.has(rule.severity)) {
      throw new Error(`skill policy capability ${id} severity is invalid`)
    }
    capabilities[id] = rule.decision
  }

  return Object.freeze({
    schema: SKILL_POLICY_SCHEMA,
    defaultDecision,
    capabilities: Object.freeze(capabilities),
  })
}

/**
 * Evaluate a list of triggered capability ids under a validated policy.
 * Returns null when there is no policy; otherwise an object with `blocked`
 * and structured reasons. `approved` is a Set of lowercase capability ids
 * explicitly approved by the local operator. Deny always dominates.
 *
 * @param {ReturnType<typeof validateSkillPolicy> | null} policy
 * @param {string[]} capabilities
 * @param {Set<string>} [approved]
 */
export function evaluateSkillPolicy(policy, capabilities, approved = new Set()) {
  if (!policy) return null
  const triggered = [...new Set(capabilities)].filter((id) => CAPABILITY_SET.has(id))
  if (triggered.length === 0) return null
  const denied = []
  const needsApproval = []
  const approvedCaps = []
  for (const id of triggered) {
    const decision = policy.capabilities[id] ?? policy.defaultDecision
    if (decision === "deny") {
      denied.push(id)
    } else if (approved.has(id)) {
      approvedCaps.push(id)
    } else {
      needsApproval.push(id)
    }
  }
  return {
    blocked: denied.length > 0 || needsApproval.length > 0,
    denied,
    needsApproval,
    approved: approvedCaps,
    triggered,
  }
}

/**
 * Normalize the local `approvedCapabilities` option into a Set. Unknown names
 * are ignored. This is an explicit local operator override for
 * require_approval rules only; it can never override a deny.
 *
 * @param {unknown} value
 */
export function normalizeApprovedCapabilities(value) {
  const out = new Set()
  if (!Array.isArray(value)) return out
  for (const item of value) {
    if (typeof item !== "string") continue
    const id = item.trim().toLowerCase()
    if (CAPABILITY_SET.has(id)) out.add(id)
  }
  return out
}
