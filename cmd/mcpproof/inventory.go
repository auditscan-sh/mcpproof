package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
)

const maxClientConfigBytes = 16 << 20

// inventoryClients is the discovery order. When claude-code and copilot share
// a project .mcp.json, claude-code claims the path first.
var inventoryClients = []string{
	"claude-desktop", "claude-code", "cursor", "vscode", "copilot", "opencode", "gemini", "codex",
}

const (
	issueUnwrapped             = "unwrapped"
	issueUnpinnedPackage       = "unpinned_package"
	issuePlaintextSecretEnv    = "plaintext_secret_env"
	issuePlaintextSecretHeader = "plaintext_secret_header"
	issuePlaintextSecretURL    = "plaintext_secret_url"
	issuePlaintextSecretArg    = "plaintext_secret_arg"
)

type inventoryServer struct {
	Client      string   `json:"client"`
	Name        string   `json:"name"`
	Source      string   `json:"source"`
	Transport   string   `json:"transport"`
	Command     string   `json:"command,omitempty"`
	Args        []string `json:"args,omitempty"`
	URL         string   `json:"url,omitempty"`
	EnvKeys     []string `json:"env_keys,omitempty"`
	HeaderNames []string `json:"header_names,omitempty"`
	Wrapped     bool     `json:"wrapped"`
	Issues      []string `json:"issues"`
}

type inventorySkipped struct {
	Client string `json:"client"`
	Path   string `json:"path"`
	Name   string `json:"name,omitempty"`
	Reason string `json:"reason"`
}

type inventoryConfig struct {
	Client  string `json:"client"`
	Path    string `json:"path"`
	Servers int    `json:"servers"`
}

type inventoryTotals struct {
	TotalServers     int `json:"total_servers"`
	StdioServers     int `json:"stdio_servers"`
	RemoteServers    int `json:"remote_servers"`
	WrappedServers   int `json:"wrapped_servers"`
	UnwrappedServers int `json:"unwrapped_servers"`
}

type inventoryReport struct {
	OK      bool               `json:"ok"`
	Home    string             `json:"home,omitempty"`
	Project string             `json:"project,omitempty"`
	Client  string             `json:"client,omitempty"`
	Configs []inventoryConfig  `json:"configs"`
	Servers []inventoryServer  `json:"servers"`
	Skipped []inventorySkipped `json:"skipped"`
	Totals  inventoryTotals    `json:"totals"`
	Error   string             `json:"error,omitempty"`
}

func isKnownClient(name string) bool {
	for _, c := range inventoryClients {
		if c == name {
			return true
		}
	}
	return false
}

func supportedClients() string {
	return strings.Join(inventoryClients, ", ")
}

// claudeDesktopConfigPath resolves the Claude Desktop config location for goos.
// On Windows an explicit --home always maps to <home>/AppData/Roaming; without
// --home, APPDATA is preferred when it is set.
func claudeDesktopConfigPath(goos, home string, homeExplicit bool, appData string) string {
	switch goos {
	case "windows":
		if !homeExplicit && strings.TrimSpace(appData) != "" {
			return filepath.Join(appData, "Claude", "claude_desktop_config.json")
		}
		return filepath.Join(home, "AppData", "Roaming", "Claude", "claude_desktop_config.json")
	case "darwin":
		return filepath.Join(home, "Library", "Application Support", "Claude", "claude_desktop_config.json")
	default:
		return filepath.Join(home, ".config", "Claude", "claude_desktop_config.json")
	}
}

// clientConfigPaths returns the candidate config files for one client in
// discovery order. User-level paths come first, then project-level paths.
func clientConfigPaths(client, home, project string, homeExplicit bool) []string {
	switch client {
	case "claude-desktop":
		return []string{claudeDesktopConfigPath(runtime.GOOS, home, homeExplicit, os.Getenv("APPDATA"))}
	case "claude-code":
		return []string{filepath.Join(home, ".claude.json"), filepath.Join(project, ".mcp.json")}
	case "cursor":
		return []string{filepath.Join(home, ".cursor", "mcp.json"), filepath.Join(project, ".cursor", "mcp.json")}
	case "vscode":
		return []string{filepath.Join(project, ".vscode", "mcp.json")}
	case "copilot":
		return []string{filepath.Join(home, ".copilot", "mcp-config.json"), filepath.Join(project, ".mcp.json")}
	case "opencode":
		return []string{filepath.Join(home, ".config", "opencode", "opencode.json"), filepath.Join(project, "opencode.json")}
	case "gemini":
		return []string{filepath.Join(home, ".gemini", "settings.json")}
	case "codex":
		return []string{filepath.Join(home, ".codex", "config.toml")}
	}
	return nil
}

func resolveClientDirs(homeFlag, projectFlag string) (home, project string, homeExplicit bool, err error) {
	if strings.TrimSpace(homeFlag) != "" {
		home, err = filepath.Abs(homeFlag)
		if err != nil {
			return "", "", false, fmt.Errorf("resolve --home %q: %w", homeFlag, err)
		}
		homeExplicit = true
	} else {
		home, err = os.UserHomeDir()
		if err != nil {
			return "", "", false, fmt.Errorf("resolve home directory: %w", err)
		}
		if home, err = filepath.Abs(home); err != nil {
			return "", "", false, fmt.Errorf("resolve home directory: %w", err)
		}
	}
	if strings.TrimSpace(projectFlag) != "" {
		project, err = filepath.Abs(projectFlag)
		if err != nil {
			return "", "", false, fmt.Errorf("resolve --project %q: %w", projectFlag, err)
		}
	} else {
		project, err = os.Getwd()
		if err != nil {
			return "", "", false, fmt.Errorf("resolve project directory: %w", err)
		}
		if project, err = filepath.Abs(project); err != nil {
			return "", "", false, fmt.Errorf("resolve project directory: %w", err)
		}
	}
	return home, project, homeExplicit, nil
}

// configPathKey normalizes a path for cross-client de-duplication.
func configPathKey(p string) string {
	if abs, err := filepath.Abs(p); err == nil {
		p = abs
	}
	p = filepath.Clean(p)
	if runtime.GOOS == "windows" {
		p = strings.ToLower(p)
	}
	return p
}

func readConfigFile(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxClientConfigBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxClientConfigBytes {
		return nil, fmt.Errorf("file exceeds %d bytes", maxClientConfigBytes)
	}
	return data, nil
}

// decodeJSONObject decodes exactly one JSON object, keeping numbers as
// json.Number so rewriting a config does not lose numeric precision.
func decodeConfigJSONObject(data []byte) (map[string]any, error) {
	data = bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var top any
	if err := dec.Decode(&top); err != nil {
		return nil, fmt.Errorf("invalid JSON: %w", err)
	}
	root, ok := top.(map[string]any)
	if !ok || root == nil {
		return nil, errors.New("invalid JSON: top-level value must be an object")
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		if err == nil {
			return nil, errors.New("invalid JSON: unexpected data after top-level object")
		}
		return nil, fmt.Errorf("invalid JSON: %w", err)
	}
	return root, nil
}

func objectMember(root map[string]any, key string) (map[string]any, bool, error) {
	raw, exists := root[key]
	if !exists || raw == nil {
		return nil, false, nil
	}
	obj, ok := raw.(map[string]any)
	if !ok {
		return nil, false, fmt.Errorf("%q must be an object", key)
	}
	return obj, true, nil
}

// findJSONServerMap locates the server map in a decoded JSON client config.
// vscode prefers a non-empty "servers" map and falls back to "mcpServers";
// opencode uses "mcp"."servers"; all other JSON clients use "mcpServers".
func findJSONServerMap(client string, root map[string]any) (map[string]any, bool, error) {
	switch client {
	case "opencode":
		mcp, ok, err := objectMember(root, "mcp")
		if err != nil {
			return nil, false, err
		}
		if !ok {
			return nil, false, nil
		}
		servers, ok, err := objectMember(mcp, "servers")
		if err != nil {
			return nil, false, errors.New("mcp.servers must be an object")
		}
		return servers, ok, nil
	case "vscode":
		servers, serversOK, serversErr := objectMember(root, "servers")
		if serversErr != nil {
			return nil, false, serversErr
		}
		legacy, legacyOK, legacyErr := objectMember(root, "mcpServers")
		if legacyErr != nil {
			if serversOK {
				return servers, true, nil
			}
			return nil, false, legacyErr
		}
		if serversOK && (len(servers) > 0 || !legacyOK) {
			return servers, true, nil
		}
		if legacyOK {
			return legacy, true, nil
		}
		return nil, false, nil
	default:
		servers, ok, err := objectMember(root, "mcpServers")
		if err != nil {
			return nil, false, err
		}
		return servers, ok, nil
	}
}

// parsedConfigServer is the normalized view of one configured MCP server.
type parsedConfigServer struct {
	name      string
	transport string // "stdio" or "http"
	command   string
	args      []string
	url       string
	env       map[string]string
	headers   map[string]string
}

type parsedClientConfig struct {
	servers []parsedConfigServer
	skips   []inventorySkipped
}

func stringField(v any) string {
	s, _ := v.(string)
	return s
}

func firstNonEmptyString(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func toStringMap(raw any) (map[string]string, error) {
	if raw == nil {
		return nil, nil
	}
	obj, ok := raw.(map[string]any)
	if !ok {
		return nil, errors.New("must be an object")
	}
	out := make(map[string]string, len(obj))
	for k, v := range obj {
		switch t := v.(type) {
		case nil:
			out[k] = ""
		case string:
			out[k] = t
		case json.Number:
			out[k] = t.String()
		case bool:
			out[k] = strconv.FormatBool(t)
		default:
			b, err := json.Marshal(t)
			if err != nil {
				return nil, fmt.Errorf("key %q: %w", k, err)
			}
			out[k] = string(b)
		}
	}
	return out, nil
}

func toStringSlice(raw any) ([]string, error) {
	if raw == nil {
		return nil, nil
	}
	arr, ok := raw.([]any)
	if !ok {
		return nil, errors.New("must be an array of strings")
	}
	out := make([]string, 0, len(arr))
	for i, item := range arr {
		s, ok := item.(string)
		if !ok {
			return nil, fmt.Errorf("element %d must be a string", i)
		}
		out = append(out, s)
	}
	return out, nil
}

func isRemoteType(typ string) bool {
	switch strings.ToLower(strings.TrimSpace(typ)) {
	case "http", "https", "remote", "sse", "streamable-http", "streamable_http", "http_streamable":
		return true
	}
	return false
}

// opencodeCommand accepts the documented []string command and, defensively, a
// plain string command (treated as a single-element array).
func opencodeCommand(raw any) (string, []string, error) {
	if raw == nil {
		return "", nil, errors.New("local entry has no command")
	}
	if s, ok := raw.(string); ok {
		if strings.TrimSpace(s) == "" {
			return "", nil, errors.New("local entry has an empty command")
		}
		return s, nil, nil
	}
	arr, err := toStringSlice(raw)
	if err != nil {
		return "", nil, fmt.Errorf("command %w", err)
	}
	if len(arr) == 0 || strings.TrimSpace(arr[0]) == "" {
		return "", nil, errors.New("local entry has an empty command")
	}
	return arr[0], arr[1:], nil
}

func mergeStringMaps(base, over map[string]string) map[string]string {
	if len(base) == 0 && len(over) == 0 {
		return nil
	}
	out := make(map[string]string, max(len(base), len(over)))
	for k, v := range base {
		out[k] = v
	}
	for k, v := range over {
		out[k] = v
	}
	return out
}

func parseOpenCodeEntry(name string, raw any) (parsedConfigServer, error) {
	obj, ok := raw.(map[string]any)
	if !ok {
		return parsedConfigServer{}, errors.New("entry is not an object")
	}
	typ := strings.ToLower(strings.TrimSpace(stringField(obj["type"])))
	url := firstNonEmptyString(stringField(obj["url"]), stringField(obj["httpUrl"]))
	headers, err := toStringMap(obj["headers"])
	if err != nil {
		return parsedConfigServer{}, fmt.Errorf("headers %w", err)
	}
	switch typ {
	case "remote":
		if strings.TrimSpace(url) == "" {
			return parsedConfigServer{}, errors.New("remote entry has no url")
		}
		return parsedConfigServer{name: name, transport: "http", url: url, headers: headers}, nil
	case "local", "":
		if _, hasCommand := obj["command"]; !hasCommand && typ == "" && strings.TrimSpace(url) != "" {
			return parsedConfigServer{name: name, transport: "http", url: url, headers: headers}, nil
		}
		command, args, err := opencodeCommand(obj["command"])
		if err != nil {
			return parsedConfigServer{}, err
		}
		env, err := toStringMap(obj["environment"])
		if err != nil {
			return parsedConfigServer{}, fmt.Errorf("environment %w", err)
		}
		legacyEnv, err := toStringMap(obj["env"])
		if err != nil {
			return parsedConfigServer{}, fmt.Errorf("env %w", err)
		}
		return parsedConfigServer{
			name: name, transport: "stdio", command: command, args: args,
			env: mergeStringMaps(legacyEnv, env), headers: headers,
		}, nil
	default:
		if strings.TrimSpace(url) != "" {
			return parsedConfigServer{name: name, transport: "http", url: url, headers: headers}, nil
		}
		return parsedConfigServer{}, fmt.Errorf("unsupported type %q", typ)
	}
}

func parseJSONClientEntry(client, name string, raw any) (parsedConfigServer, error) {
	if client == "opencode" {
		return parseOpenCodeEntry(name, raw)
	}
	obj, ok := raw.(map[string]any)
	if !ok {
		return parsedConfigServer{}, errors.New("entry is not an object")
	}
	typ := strings.ToLower(strings.TrimSpace(stringField(obj["type"])))
	command := stringField(obj["command"])
	url := firstNonEmptyString(stringField(obj["url"]), stringField(obj["httpUrl"]))
	remote := isRemoteType(typ) || (strings.TrimSpace(command) == "" && strings.TrimSpace(url) != "")
	headers, err := toStringMap(obj["headers"])
	if err != nil {
		return parsedConfigServer{}, fmt.Errorf("headers %w", err)
	}
	if remote {
		if strings.TrimSpace(url) == "" {
			return parsedConfigServer{}, errors.New("remote entry has no url")
		}
		return parsedConfigServer{name: name, transport: "http", url: url, headers: headers}, nil
	}
	if strings.TrimSpace(command) == "" {
		return parsedConfigServer{}, errors.New("entry has neither command nor url")
	}
	args, err := toStringSlice(obj["args"])
	if err != nil {
		return parsedConfigServer{}, fmt.Errorf("args %w", err)
	}
	env, err := toStringMap(obj["env"])
	if err != nil {
		return parsedConfigServer{}, fmt.Errorf("env %w", err)
	}
	return parsedConfigServer{
		name: name, transport: "stdio", command: command, args: args,
		env: env, headers: headers,
	}, nil
}

func parseClientConfig(client, sourcePath string, data []byte) (parsedClientConfig, error) {
	if client == "codex" {
		codexServers, err := parseCodexConfig(data)
		if err != nil {
			return parsedClientConfig{}, fmt.Errorf("invalid TOML: %w", err)
		}
		out := parsedClientConfig{}
		names := make([]string, 0, len(codexServers))
		for name := range codexServers {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			s := codexServers[name]
			p := parsedConfigServer{name: name, env: s.Env, headers: s.Headers}
			switch {
			case strings.TrimSpace(s.Command) != "":
				p.transport = "stdio"
				p.command = s.Command
				p.args = s.Args
			case strings.TrimSpace(s.URL) != "":
				p.transport = "http"
				p.url = s.URL
			default:
				out.skips = append(out.skips, inventorySkipped{
					Client: client, Path: sourcePath, Name: name,
					Reason: "entry has neither command nor url",
				})
				continue
			}
			out.servers = append(out.servers, p)
		}
		return out, nil
	}

	root, err := decodeConfigJSONObject(data)
	if err != nil {
		return parsedClientConfig{}, err
	}
	serversMap, found, err := findJSONServerMap(client, root)
	if err != nil {
		return parsedClientConfig{}, err
	}
	out := parsedClientConfig{}
	if !found {
		return out, nil
	}
	names := make([]string, 0, len(serversMap))
	for name := range serversMap {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		s, err := parseJSONClientEntry(client, name, serversMap[name])
		if err != nil {
			out.skips = append(out.skips, inventorySkipped{
				Client: client, Path: sourcePath, Name: name, Reason: err.Error(),
			})
			continue
		}
		out.servers = append(out.servers, s)
	}
	return out, nil
}

func sortedKeys(m map[string]string) []string {
	if len(m) == 0 {
		return nil
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// commandBase returns the lower-case executable name without a common script
// or Windows executable suffix.
func commandBase(command string) string {
	c := strings.TrimSpace(strings.ReplaceAll(command, `\`, "/"))
	base := strings.ToLower(path.Base(c))
	for _, ext := range []string{".exe", ".cmd", ".bat", ".ps1"} {
		if strings.HasSuffix(base, ext) {
			return strings.TrimSuffix(base, ext)
		}
	}
	return base
}

// isWrappedCommand reports whether a configured stdio command already runs
// through "mcpproof wrap".
func isWrappedCommand(command string, args []string) bool {
	c := strings.TrimSpace(strings.ReplaceAll(command, `\`, "/"))
	base := strings.ToLower(path.Base(c))
	if base != "mcpproof" && base != "mcpproof.exe" {
		return false
	}
	for _, arg := range args {
		if arg == "wrap" {
			return true
		}
	}
	return false
}

// parseNPXArgs returns the package spec and whether -y/--yes was passed as an
// npx flag. Flags after the package belong to the launched command.
func parseNPXArgs(args []string) (pkg string, yes bool) {
	valueFlags := map[string]bool{
		"-c": true, "--call": true, "--node-options": true, "--registry": true,
		"--cache": true, "--userconfig": true, "--prefix": true, "-w": true, "--workspace": true,
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			if pkg == "" && i+1 < len(args) {
				pkg = args[i+1]
			}
			break
		}
		if a == "-y" || a == "--yes" {
			yes = true
			continue
		}
		if strings.HasPrefix(a, "-") && a != "-" {
			name, val, hasVal := strings.Cut(a, "=")
			switch {
			case name == "-p" || name == "--package":
				if !hasVal && i+1 < len(args) {
					i++
					val = args[i]
				}
				if pkg == "" {
					pkg = val
				}
			case valueFlags[name]:
				if !hasVal && i+1 < len(args) {
					i++
				}
			}
			continue
		}
		if pkg == "" {
			pkg = a
		}
		break
	}
	return pkg, yes
}

// parseUVXArgs returns the package or tool spec passed to uvx. --from selects
// the package explicitly; otherwise the first positional argument is used.
func parseUVXArgs(args []string) (pkg string) {
	valueFlags := map[string]bool{
		"-p": true, "--python": true, "--index-url": true, "--extra-index-url": true,
		"--find-links": true, "-f": true, "--cache-dir": true, "--directory": true,
		"--project": true, "--config-file": true, "--constraint": true, "-c": true,
		"--overrides": true, "--refresh-package": true, "--index": true, "--default-index": true,
		"--torch-backend": true, "--resolution": true, "--prerelease": true,
		"--exclude-newer": true, "--python-platform": true, "--env-file": true,
		"--keyring-provider": true,
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			if pkg == "" && i+1 < len(args) {
				pkg = args[i+1]
			}
			break
		}
		if strings.HasPrefix(a, "-") && a != "-" {
			name, val, hasVal := strings.Cut(a, "=")
			switch {
			case name == "--from":
				if !hasVal && i+1 < len(args) {
					i++
					val = args[i]
				}
				if pkg == "" {
					pkg = val
				}
			case name == "--with":
				if !hasVal && i+1 < len(args) {
					i++
				}
			case valueFlags[name]:
				if !hasVal && i+1 < len(args) {
					i++
				}
			}
			continue
		}
		if pkg == "" {
			pkg = a
		}
		break
	}
	return pkg
}

func isVersionSpec(version string) bool {
	v := strings.TrimSpace(version)
	if v == "" {
		return false
	}
	v = strings.TrimPrefix(v, "v")
	return v != "" && v[0] >= '0' && v[0] <= '9'
}

// packagePinned reports whether a package spec names an explicit version.
// Scoped npm packages start with '@' and may carry a second '@version';
// "latest" and other dist-tags are not pinned, and pip-style "==" pins count.
func packagePinned(spec string) bool {
	s := strings.TrimSpace(spec)
	if s == "" {
		return true
	}
	if i := strings.IndexByte(s, '['); i >= 0 {
		if j := strings.IndexByte(s[i:], ']'); j >= 0 {
			s = s[:i] + s[i+j+1:]
		}
	}
	if i := strings.Index(s, "=="); i >= 0 {
		return isVersionSpec(s[i+2:])
	}
	version := ""
	if strings.HasPrefix(s, "@") {
		if i := strings.IndexByte(s[1:], '@'); i >= 0 {
			version = s[i+2:]
		}
	} else if i := strings.IndexByte(s, '@'); i >= 0 {
		version = s[i+1:]
	}
	if version == "" {
		return false
	}
	return isVersionSpec(version)
}

// detectServerIssues returns the focused, de-duplicated issue codes for one
// server entry. Secret values are only inspected, never returned.
func detectServerIssues(transport, command string, args []string, env, headers map[string]string) []string {
	issues := []string{}
	wrapped := transport == "stdio" && isWrappedCommand(command, args)
	if !wrapped {
		issues = append(issues, issueUnwrapped)
		if transport == "stdio" {
			switch commandBase(command) {
			case "npx":
				if pkg, yes := parseNPXArgs(args); yes && pkg != "" && !packagePinned(pkg) {
					issues = append(issues, issueUnpinnedPackage)
				}
			case "uvx":
				if pkg := parseUVXArgs(args); pkg != "" && !packagePinned(pkg) {
					issues = append(issues, issueUnpinnedPackage)
				}
			}
		}
	}
	for key, value := range env {
		if strings.TrimSpace(value) != "" && sensitiveKeyName(key) {
			issues = append(issues, issuePlaintextSecretEnv)
			break
		}
	}
	for key, value := range headers {
		if strings.TrimSpace(value) != "" && sensitiveKeyName(key) {
			issues = append(issues, issuePlaintextSecretHeader)
			break
		}
	}
	return issues
}

func inventoryEntry(client, source string, s parsedConfigServer) inventoryServer {
	entry := inventoryServer{
		Client:      client,
		Name:        s.name,
		Source:      source,
		Transport:   s.transport,
		EnvKeys:     sortedKeys(s.env),
		HeaderNames: sortedKeys(s.headers),
		Wrapped:     s.transport == "stdio" && isWrappedCommand(s.command, s.args),
		Issues:      detectServerIssues(s.transport, s.command, s.args, s.env, s.headers),
	}
	if s.transport == "http" {
		entry.URL = redactInventoryURL(s.url)
		if urlSecretFlag(s.url) {
			entry.Issues = append(entry.Issues, issuePlaintextSecretURL)
		}
	} else {
		entry.Command = s.command
		entry.Args = redactInventoryArgs(s.args)
		if argsSecretFlag(s.args) {
			entry.Issues = append(entry.Issues, issuePlaintextSecretArg)
		}
	}
	return entry
}

func sensitiveKeyName(key string) bool {
	k := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(key), "_", "-"))
	switch k {
	case "token", "secret", "password", "passwd", "api-key", "access-key", "private-key", "key", "auth", "authorization", "credential", "cookie":
		return true
	}
	if strings.HasSuffix(k, "-token") || strings.HasSuffix(k, "-secret") || strings.HasSuffix(k, "-password") ||
		strings.HasSuffix(k, "-api-key") || strings.HasSuffix(k, "-access-key") || strings.HasSuffix(k, "-private-key") {
		return true
	}
	return false
}

var (
	fallbackUserinfoRe = regexp.MustCompile(`^([A-Za-z][A-Za-z0-9+.-]*://)([^/?#@]+)@`)
	fallbackParamRe    = regexp.MustCompile(`(?i)([?&#](?:[^=&#]*(?:token|secret|password|key|auth)[^=&#]*)=)[^&#]*`)
)

func urlSecretFlag(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return fallbackUserinfoRe.MatchString(raw) || fallbackParamRe.MatchString(raw)
	}
	if u.User != nil {
		if _, hasPass := u.User.Password(); hasPass || u.User.Username() != "" {
			return true
		}
	}
	for key, vals := range u.Query() {
		if sensitiveKeyName(key) {
			for _, v := range vals {
				if strings.TrimSpace(v) != "" {
					return true
				}
			}
		}
	}
	if u.Fragment != "" && fallbackParamRe.MatchString("#"+u.Fragment) {
		return true
	}
	return false
}

func redactInventoryURL(raw string) string {
	trimmed := strings.TrimSpace(raw)
	u, err := url.Parse(trimmed)
	if err != nil || u.Scheme == "" || u.Host == "" {
		out := fallbackUserinfoRe.ReplaceAllString(trimmed, "${1}REDACTED@")
		return fallbackParamRe.ReplaceAllString(out, "${1}REDACTED")
	}
	if u.User != nil {
		u.User = url.User("REDACTED")
	}
	q := u.Query()
	changed := false
	for key, vals := range q {
		if !sensitiveKeyName(key) {
			continue
		}
		for i, v := range vals {
			if strings.TrimSpace(v) != "" {
				vals[i] = "REDACTED"
				changed = true
			}
		}
		q[key] = vals
	}
	if changed {
		u.RawQuery = q.Encode()
	}
	if u.Fragment != "" && fallbackParamRe.MatchString("#"+u.Fragment) {
		u.Fragment = fallbackParamRe.ReplaceAllString("#"+u.Fragment, "${1}REDACTED")
		u.Fragment = strings.TrimPrefix(u.Fragment, "#")
	}
	return u.String()
}

func flagName(arg string) string {
	s := strings.TrimSpace(arg)
	if !strings.HasPrefix(s, "-") {
		return ""
	}
	name, _, _ := strings.Cut(s, "=")
	return strings.TrimLeft(name, "-")
}

func secretFlagArg(arg string) bool {
	return sensitiveKeyName(flagName(arg))
}

func isHeaderFlag(arg string) bool {
	s := strings.TrimSpace(arg)
	return s == "-H" || s == "--header"
}

func isEnvFlag(arg string) bool {
	s := strings.TrimSpace(arg)
	return s == "-e" || s == "--env"
}

func argsSecretFlag(args []string) bool {
	for i := 0; i < len(args); i++ {
		s := strings.TrimSpace(args[i])
		next := ""
		if i+1 < len(args) {
			next = strings.TrimSpace(args[i+1])
		}
		if isHeaderFlag(s) {
			if name, _, ok := strings.Cut(next, ":"); ok && sensitiveKeyName(name) && strings.TrimSpace(strings.TrimPrefix(next, name+":")) != "" {
				return true
			}
			continue
		}
		if isEnvFlag(s) {
			if key, val, ok := strings.Cut(next, "="); ok && sensitiveKeyName(key) && strings.TrimSpace(val) != "" {
				return true
			}
			continue
		}
		if secretFlagArg(s) {
			if _, val, hasEq := strings.Cut(s, "="); hasEq {
				if strings.TrimSpace(val) != "" {
					return true
				}
			} else if next != "" {
				return true
			}
		}
	}
	return false
}

func redactInventoryArgs(args []string) []string {
	if len(args) == 0 {
		return nil
	}
	out := append([]string(nil), args...)
	for i := 0; i < len(out); i++ {
		s := strings.TrimSpace(out[i])
		if isHeaderFlag(s) && i+1 < len(out) {
			if name, _, ok := strings.Cut(out[i+1], ":"); ok && sensitiveKeyName(name) {
				out[i+1] = name + ": REDACTED"
				i++
			}
			continue
		}
		if isEnvFlag(s) && i+1 < len(out) {
			if key, _, ok := strings.Cut(out[i+1], "="); ok && sensitiveKeyName(key) {
				out[i+1] = key + "=REDACTED"
				i++
			}
			continue
		}
		if !secretFlagArg(s) {
			continue
		}
		if name, _, hasEq := strings.Cut(s, "="); hasEq {
			out[i] = name + "=REDACTED"
			continue
		}
		if i+1 < len(out) {
			out[i+1] = "REDACTED"
			i++
		}
	}
	return out
}

func runInventory(args []string, stdout, stderr io.Writer) int {
	var client, homeFlag, projectFlag string
	var asJSON bool
	defs := map[string]flagDef{
		"--client":  stringFlagTo(&client, nil),
		"--home":    stringFlagTo(&homeFlag, checkNonEmpty("--home")),
		"--project": stringFlagTo(&projectFlag, checkNonEmpty("--project")),
		"--json":    boolFlagTo(&asJSON),
	}
	parsed, err := parseFlags(args, defs, false)
	if err != nil {
		return usageError(stderr, "inventory", err, writeInventoryUsage)
	}
	if parsed.help {
		writeInventoryUsage(stdout)
		return exitSuccess
	}
	client = strings.ToLower(strings.TrimSpace(client))
	if client != "" && !isKnownClient(client) {
		return usageError(stderr, "inventory", fmt.Errorf("unknown client %q (supported: %s)", client, supportedClients()), writeInventoryUsage)
	}

	report := inventoryReport{
		OK:      true,
		Client:  client,
		Configs: []inventoryConfig{},
		Servers: []inventoryServer{},
		Skipped: []inventorySkipped{},
	}
	fail := func(err error) int {
		report.OK = false
		report.Error = err.Error()
		fmt.Fprintf(stderr, "mcpproof: inventory: %v\n", err)
		if asJSON {
			if encErr := writeJSON(stdout, report); encErr != nil {
				fmt.Fprintf(stderr, "mcpproof: %v\n", encErr)
			}
		}
		return exitFailure
	}

	home, project, homeExplicit, err := resolveClientDirs(homeFlag, projectFlag)
	if err != nil {
		return fail(err)
	}
	report.Home, report.Project = home, project

	clients := inventoryClients
	if client != "" {
		clients = []string{client}
	}
	seenFiles := map[string]bool{}
	readable := 0
	for _, c := range clients {
		for _, p := range clientConfigPaths(c, home, project, homeExplicit) {
			key := configPathKey(p)
			if client == "" {
				if seenFiles[key] {
					continue
				}
				seenFiles[key] = true
			}
			data, readErr := readConfigFile(p)
			if readErr != nil {
				reason := readErr.Error()
				if errors.Is(readErr, fs.ErrNotExist) {
					reason = "not found"
				}
				report.Skipped = append(report.Skipped, inventorySkipped{Client: c, Path: p, Reason: reason})
				if client != "" {
					fmt.Fprintf(stderr, "mcpproof: inventory: skipped %s: %s: %s\n", c, p, reason)
				}
				continue
			}
			parsedCfg, parseErr := parseClientConfig(c, p, data)
			if parseErr != nil {
				report.Skipped = append(report.Skipped, inventorySkipped{Client: c, Path: p, Reason: parseErr.Error()})
				fmt.Fprintf(stderr, "mcpproof: inventory: warning: %s: %s: skipped: %v\n", c, p, parseErr)
				continue
			}
			readable++
			for _, skip := range parsedCfg.skips {
				report.Skipped = append(report.Skipped, skip)
				fmt.Fprintf(stderr, "mcpproof: inventory: warning: %s: %s: server %q skipped: %s\n", c, p, skip.Name, skip.Reason)
			}
			before := len(report.Servers)
			for _, s := range parsedCfg.servers {
				report.Servers = append(report.Servers, inventoryEntry(c, p, s))
			}
			report.Configs = append(report.Configs, inventoryConfig{Client: c, Path: p, Servers: len(report.Servers) - before})
		}
	}

	for _, s := range report.Servers {
		report.Totals.TotalServers++
		if s.Transport == "http" {
			report.Totals.RemoteServers++
		} else {
			report.Totals.StdioServers++
		}
		if s.Wrapped {
			report.Totals.WrappedServers++
		} else {
			report.Totals.UnwrappedServers++
		}
	}

	if client != "" && readable == 0 {
		if asJSON {
			return fail(fmt.Errorf("no config found for client %q", client))
		}
		errMsg := fmt.Sprintf("no config found for client %q", client)
		report.OK = false
		report.Error = errMsg
		fmt.Fprintf(stderr, "mcpproof: inventory: %s\n", errMsg)
		fmt.Fprintln(stderr, "checked:")
		for _, s := range report.Skipped {
			if s.Client == client {
				fmt.Fprintf(stderr, "  %s (%s)\n", s.Path, s.Reason)
			}
		}
		fmt.Fprintln(stderr, "next steps:")
		fmt.Fprintf(stderr, "  - Open or install the client once so it creates its config, then rerun this command.\n")
		fmt.Fprintf(stderr, "  - Use a config at another path with: mcpproof adopt --client %s --config PATH\n", client)
		fmt.Fprintln(stderr, "  - No client config? Gate a server directly with \"mcpproof lock\" and \"mcpproof wrap\".")
		return exitFailure
	}

	if asJSON {
		if err := writeJSON(stdout, report); err != nil {
			fmt.Fprintf(stderr, "mcpproof: inventory: %v\n", err)
			return exitFailure
		}
		return exitSuccess
	}
	writeInventoryHuman(stdout, report)
	return exitSuccess
}

func writeInventoryHuman(w io.Writer, report inventoryReport) {
	fmt.Fprintf(w, "home: %s\n", report.Home)
	fmt.Fprintf(w, "project: %s\n", report.Project)
	if len(report.Servers) == 0 {
		fmt.Fprintln(w, "no MCP servers found")
		if len(report.Configs) > 0 {
			fmt.Fprintf(w, "configs found: %d\n", len(report.Configs))
			for _, c := range report.Configs {
				fmt.Fprintf(w, "  %s  %s  (%d server(s))\n", c.Client, c.Path, c.Servers)
			}
		}
		if len(report.Skipped) > 0 {
			fmt.Fprintf(w, "checked %d config path(s) or entry(s):\n", len(report.Skipped))
			for _, s := range report.Skipped {
				if s.Name != "" {
					fmt.Fprintf(w, "  %s  %s  server %q: %s\n", s.Client, s.Path, s.Name, s.Reason)
				} else {
					fmt.Fprintf(w, "  %s  %s  (%s)\n", s.Client, s.Path, s.Reason)
				}
			}
		}
		fmt.Fprintln(w, "next steps:")
		fmt.Fprintln(w, "  - Open or install a supported MCP client so it creates a config, then run this command again.")
		fmt.Fprintln(w, "  - Working in a project? Run from that directory or add --project DIR.")
		fmt.Fprintln(w, "  - Already have a config? Preview adoption with: mcpproof adopt --client NAME --config PATH")
		fmt.Fprintln(w, "  - No client config? Gate a stdio server directly with mcpproof lock and mcpproof wrap.")
	}
	for _, s := range report.Servers {
		state := "unwrapped"
		if s.Wrapped {
			state = "wrapped"
		}
		fmt.Fprintf(w, "%s/%s  %s  %s\n", s.Client, s.Name, s.Transport, state)
		fmt.Fprintf(w, "  source: %s\n", s.Source)
		if s.Transport == "http" {
			fmt.Fprintf(w, "  url: %s\n", s.URL)
		} else {
			fmt.Fprintf(w, "  command: %s\n", displayCommand(s.Command, s.Args))
		}
		if len(s.EnvKeys) > 0 {
			fmt.Fprintf(w, "  env keys (values redacted): %s\n", strings.Join(s.EnvKeys, ", "))
		}
		if len(s.HeaderNames) > 0 {
			fmt.Fprintf(w, "  header names (values redacted): %s\n", strings.Join(s.HeaderNames, ", "))
		}
		if len(s.Issues) > 0 {
			fmt.Fprintf(w, "  issues: %s\n", strings.Join(s.Issues, ", "))
		} else {
			fmt.Fprintln(w, "  issues: none")
		}
	}
	if n := len(report.Skipped); n > 0 && len(report.Servers) > 0 {
		fmt.Fprintf(w, "skipped: %d candidate config path(s) or entries (use --json for details)\n", n)
	}
	t := report.Totals
	fmt.Fprintf(w, "totals: %d servers (%d stdio, %d http), %d wrapped, %d unwrapped\n",
		t.TotalServers, t.StdioServers, t.RemoteServers, t.WrappedServers, t.UnwrappedServers)
}

// displayCommand joins a command and its arguments for human-readable output,
// quoting arguments that contain whitespace or quotes.
func displayCommand(command string, args []string) string {
	parts := make([]string, 0, len(args)+1)
	parts = append(parts, displayArg(command))
	for _, a := range args {
		parts = append(parts, displayArg(a))
	}
	return strings.Join(parts, " ")
}

func displayArg(s string) string {
	if s == "" || strings.ContainsAny(s, " \t\n\r\"'") {
		return strconv.Quote(s)
	}
	return s
}

func writeInventoryUsage(w io.Writer) {
	fmt.Fprint(w, `usage: mcpproof inventory [--client NAME] [--home DIR] [--project DIR] [--json]

Read-only discovery of local MCP client configuration files. Nothing is
executed, downloaded, or written. Missing paths are listed as skipped;
unreadable or malformed files are skipped with a warning on stderr. Environment
and header values are never printed.

Clients: claude-desktop, claude-code, cursor, vscode, copilot, opencode,
gemini, codex

Flags:
  --client NAME   Restrict discovery to one client
  --home DIR      Override the user home directory
  --project DIR   Override the project directory (default: current directory)
  --json          Print one JSON object to stdout
  -h, --help      Show this help

Issues:
  unwrapped              Command is not "mcpproof wrap"
  unpinned_package       npx -y/--yes or uvx package without an explicit version
  plaintext_secret_env   Secret-like env var name has a non-empty value
  plaintext_secret_header  Secret-like HTTP header has a non-empty value

Examples:
  mcpproof inventory
  mcpproof inventory --client claude-desktop
  mcpproof inventory --project C:\work\app --json

When no servers are found, human output lists the paths that were checked and
suggested next steps. With --client, exit status is 1 when no readable config
is found for that client. Discovery across all clients exits 0 even when no
configs exist.
`)
	writeHelpFooter(w)
}
