// Package policygen generates conservative starter policies: an
// mcpproof/policy/v1 YAML policy from locked MCP server tools, and a
// mcpproof/skill-policy/v1 capability policy from a static skill report.
package policygen

import (
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"gopkg.in/yaml.v3"

	"github.com/auditscan-sh/mcpproof/internal/lockfile"
	"github.com/auditscan-sh/mcpproof/internal/policy"
)

// Tool classes used by the conservative heuristic.
const (
	ClassRead    = "read"
	ClassWrite   = "write"
	ClassDelete  = "delete"
	ClassExec    = "exec"
	ClassNet     = "net"
	ClassUnknown = "unknown"
)

var (
	execWords  = wordSet("exec", "execute", "execution", "shell", "bash", "zsh", "sh", "powershell", "pwsh", "cmd", "command", "terminal", "run", "spawn", "eval", "subprocess", "script")
	delWords   = wordSet("delete", "remove", "rm", "drop", "destroy", "erase", "purge", "unlink", "truncate", "wipe", "clear")
	netWords   = wordSet("network", "fetch", "http", "https", "request", "browse", "curl", "web", "webhook", "url", "download", "scrape", "socket", "websocket", "connect")
	writeWords = wordSet("write", "edit", "move", "create", "update", "put", "post", "upload", "save", "set", "patch", "modify", "insert", "append", "rename", "replace", "add", "mkdir", "rmdir", "touch", "chmod", "chown", "copy", "publish", "push", "commit", "send", "store", "apply")
	readWords  = wordSet("read", "list", "ls", "get", "search", "find", "show", "stat", "info", "describe", "query", "view", "inspect", "peek", "count", "head", "tail", "lookup", "status", "health", "check", "exists", "diff")
)

func wordSet(words ...string) map[string]bool {
	m := make(map[string]bool, len(words))
	for _, w := range words {
		m[w] = true
	}
	return m
}

// SplitToolWords splits a tool name into lowercase words on separators
// (non-alphanumeric), camelCase boundaries, and acronym boundaries:
// "readFile" -> [read file], "HTTPGet" -> [http get], "delete_note" -> [delete note].
func SplitToolWords(name string) []string {
	var words []string
	for _, seg := range strings.FieldsFunc(name, func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) }) {
		runes := []rune(seg)
		start := 0
		for i := 1; i < len(runes); i++ {
			prev, cur := runes[i-1], runes[i]
			var next rune
			if i+1 < len(runes) {
				next = runes[i+1]
			}
			boundary := false
			if unicode.IsUpper(cur) && (unicode.IsLower(prev) || unicode.IsDigit(prev)) {
				boundary = true
			} else if unicode.IsUpper(cur) && unicode.IsUpper(prev) && unicode.IsLower(next) {
				boundary = true
			}
			if boundary {
				words = append(words, strings.ToLower(string(runes[start:i])))
				start = i
			}
		}
		if start < len(runes) {
			words = append(words, strings.ToLower(string(runes[start:])))
		}
	}
	return words
}

// ClassifyTool applies conservative name heuristics. Precedence is exec,
// delete, net, write, then read; a name with no recognised word is unknown
// and is omitted from generated policies (so the deny default applies).
func ClassifyTool(name string) string {
	words := SplitToolWords(name)
	if len(words) == 0 {
		return ClassUnknown
	}
	has := func(set map[string]bool) bool {
		for _, w := range words {
			if set[w] {
				return true
			}
		}
		return false
	}
	switch {
	case has(execWords):
		return ClassExec
	case has(delWords):
		return ClassDelete
	case has(netWords):
		return ClassNet
	case has(writeWords):
		return ClassWrite
	case has(readWords):
		return ClassRead
	}
	return ClassUnknown
}

func sanitizeIdent(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '_', r == '-', r == '.':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	out := strings.Trim(b.String(), "._-")
	if out == "" {
		return "server"
	}
	return out
}

func sanitizeRuleSegment(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '_':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	out := b.String()
	if out == "" {
		return "tool"
	}
	return out
}

func singleLine(s string) string {
	s = strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' || r == '\t' {
			return ' '
		}
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, s)
	if r := []rune(s); len(r) > 80 {
		s = string(r[:80]) + "..."
	}
	return strings.TrimSpace(s)
}

// Generate builds a conservative mcpproof/policy/v1 YAML starter policy for
// an MCP server and its tool names. registryID defaults to "local" when
// blank.
//
// Read-like tools are allowed (privileged false). Write, delete, exec, and
// net tools get privileged true, require_approval_when_untrusted true, and a
// CEL rule that requires approval for every call regardless of trust.
// Unclassified tool names are omitted entirely; the deny default rejects
// them and any tool added later. The generated document is validated with
// policy.Parse and Registry binding before it is returned.
func Generate(serverName, registryID string, toolNames []string) (string, error) {
	if strings.TrimSpace(serverName) == "" {
		return "", errors.New("policygen: server name must not be empty")
	}
	if strings.TrimSpace(registryID) == "" {
		registryID = "local"
	}
	registryID = strings.TrimSpace(registryID)

	seen := map[string]bool{}
	names := make([]string, 0, len(toolNames))
	for _, n := range toolNames {
		if strings.TrimSpace(n) == "" {
			return "", errors.New("policygen: tool name must not be empty")
		}
		if seen[n] {
			continue
		}
		seen[n] = true
		names = append(names, n)
	}
	sort.Strings(names)

	tools := make(map[string]policy.ToolPolicy, len(names))
	var rules []policy.Rule
	usedRuleIDs := map[string]int{}
	var omitted []string
	for _, name := range names {
		class := ClassifyTool(name)
		if class == ClassUnknown {
			omitted = append(omitted, name)
			continue
		}
		if class == ClassRead {
			tools[name] = policy.ToolPolicy{
				Effect:                       "read",
				Privileged:                   false,
				RequireApprovalWhenUntrusted: false,
			}
			continue
		}
		tools[name] = policy.ToolPolicy{
			Effect:                       class,
			Privileged:                   true,
			RequireApprovalWhenUntrusted: true,
		}
		baseID := "generated.require_approval." + sanitizeRuleSegment(name)
		usedRuleIDs[baseID]++
		id := baseID
		if usedRuleIDs[baseID] > 1 {
			id = fmt.Sprintf("%s_%d", baseID, usedRuleIDs[baseID])
		}
		rules = append(rules, policy.Rule{
			ID:       id,
			When:     fmt.Sprintf("facts.tool_name == %s", strconv.Quote(name)),
			Decision: "require_approval",
			Reason:   fmt.Sprintf("generated policy: %s tool %q always requires approval", class, name),
		})
	}

	p := &policy.Policy{
		Schema:        policy.SchemaV1,
		PolicyVersion: 1,
		Name:          "mcpproof-generated-" + sanitizeIdent(serverName),
		Defaults: policy.Defaults{
			Decision:        "deny",
			OnError:         "deny",
			OnLedgerFailure: "deny",
		},
		Egress: policy.Egress{
			AllowHosts:         []string{},
			DenyPrivateRanges:  true,
			DenyLinkPreviews:   true,
			DenyShellRedirects: true,
		},
		Secrets: policy.Secrets{
			RegistryID:     registryID,
			RegistryDigest: "auto",
			ValueRefMode:   "opaque_id",
		},
		Tools: tools,
		Approvals: policy.Approvals{
			Scope:              "call",
			DefaultTTLSeconds:  300,
			RequireLocalMethod: "tty:local-user",
		},
		Rules: rules,
	}

	raw, err := yaml.Marshal(p)
	if err != nil {
		return "", fmt.Errorf("policygen: marshal policy: %w", err)
	}

	var header strings.Builder
	header.WriteString("# Generated by mcpproof policy init. Review before enforcing.\n")
	fmt.Fprintf(&header, "# Server: %s\n", singleLine(serverName))
	header.WriteString("# Read-like tools are allowed; write/delete/exec/net tools are privileged and\n")
	header.WriteString("# require approval through generated CEL rules. Unclassified tools are omitted\n")
	header.WriteString("# and fall through to defaults.decision: deny.\n")
	if len(omitted) > 0 {
		fmt.Fprintf(&header, "# Omitted (unclassified, denied by default): %s\n", singleLine(strings.Join(omitted, ", ")))
	}
	out := header.String() + string(raw)

	// Self-check: the generated YAML must parse, compile its rules, and bind
	// to the registry id it names.
	parsed, err := policy.Parse([]byte(out))
	if err != nil {
		return "", fmt.Errorf("policygen: generated policy failed validation: %w", err)
	}
	if err := parsed.BindRegistry(registryID, "sha256:"+strings.Repeat("a", 64)); err != nil {
		return "", fmt.Errorf("policygen: generated policy failed registry binding: %w", err)
	}
	return out, nil
}

// Suggest builds a conservative policy from observe-mode observations: only
// observed tools that were actually allowed are included (read-like tools stay
// allowed; write/delete/exec/net tools require approval; unknown tools are
// omitted and denied by default), and observed egress hosts are added to the
// egress allowlist. Unobserved lock tools are intentionally omitted so default
// deny applies. Review before enforcing.
func Suggest(serverName, registryID string, toolNames, allowHosts []string) (string, error) {
	base, err := Generate(serverName, registryID, toolNames)
	if err != nil {
		return "", err
	}
	p, err := policy.Parse([]byte(base))
	if err != nil {
		return "", fmt.Errorf("policygen: parse generated policy: %w", err)
	}
	seen := map[string]struct{}{}
	hosts := make([]string, 0, len(allowHosts))
	for _, h := range allowHosts {
		h = strings.ToLower(strings.TrimSpace(h))
		if h == "" {
			continue
		}
		if _, dup := seen[h]; dup {
			continue
		}
		seen[h] = struct{}{}
		hosts = append(hosts, h)
	}
	sort.Strings(hosts)
	p.Egress.AllowHosts = hosts
	raw, err := yaml.Marshal(p)
	if err != nil {
		return "", fmt.Errorf("policygen: marshal suggested policy: %w", err)
	}
	var header strings.Builder
	header.WriteString("# Generated by mcpproof policy suggest from observed allowed calls.\n")
	fmt.Fprintf(&header, "# Server: %s\n", singleLine(serverName))
	header.WriteString("# Review before enforcing. Unobserved tools are omitted and denied by default.\n")
	if len(hosts) > 0 {
		fmt.Fprintf(&header, "# Observed allowed egress hosts: %s\n", singleLine(strings.Join(hosts, ", ")))
	}
	out := header.String() + string(raw)
	parsed, err := policy.Parse([]byte(out))
	if err != nil {
		return "", fmt.Errorf("policygen: suggested policy failed validation: %w", err)
	}
	if err := parsed.BindRegistry(parsed.Secrets.RegistryID, "sha256:"+strings.Repeat("a", 64)); err != nil {
		return "", fmt.Errorf("policygen: suggested policy failed registry binding: %w", err)
	}
	return out, nil
}

// FromLock generates a starter policy for serverID from a loaded lock file.
// The lock must contain serverID and at least be structurally valid.
func FromLock(l *lockfile.Lock, serverID, registryID string) (string, error) {
	if l == nil {
		return "", errors.New("policygen: nil lock")
	}
	if strings.TrimSpace(serverID) == "" {
		return "", errors.New("policygen: server id must not be empty")
	}
	server, ok := l.Servers[serverID]
	if !ok {
		return "", fmt.Errorf("policygen: server %q not found in lock", serverID)
	}
	names := make([]string, 0, len(server.Tools))
	for _, t := range server.Tools {
		names = append(names, t.Name)
	}
	return Generate(serverID, registryID, names)
}
