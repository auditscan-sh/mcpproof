package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/auditscan-sh/mcpproof/internal/lock"
	"github.com/auditscan-sh/mcpproof/internal/lockfile"
	"github.com/auditscan-sh/mcpproof/internal/mcpclient"
	"github.com/auditscan-sh/mcpproof/internal/policygen"
)

const (
	adoptApprovedBy     = "mcpproof adopt"
	adoptApprovedMethod = "flag:--yes"
	adoptStderrLimit    = 8 << 10
)

type adoptEntryResult struct {
	Name        string   `json:"name"`
	ServerID    string   `json:"server_id,omitempty"`
	Action      string   `json:"action"`
	Reason      string   `json:"reason,omitempty"`
	Error       string   `json:"error,omitempty"`
	StateDir    string   `json:"state_dir,omitempty"`
	LockPath    string   `json:"lock_path,omitempty"`
	PolicyPath  string   `json:"policy_path,omitempty"`
	Command     string   `json:"command,omitempty"`
	Args        []string `json:"args,omitempty"`
	Tools       int      `json:"tools,omitempty"`
	ReusedState bool     `json:"reused_state,omitempty"`
}

type adoptResult struct {
	OK      bool               `json:"ok"`
	Client  string             `json:"client"`
	Config  string             `json:"config,omitempty"`
	Mode    string             `json:"mode"`
	DryRun  bool               `json:"dry_run"`
	Apply   bool               `json:"apply"`
	Backup  string             `json:"backup,omitempty"`
	Entries []adoptEntryResult `json:"entries"`
	Adopted int                `json:"adopted"`
	Skipped int                `json:"skipped"`
	Failed  int                `json:"failed"`
	Error   string             `json:"error,omitempty"`
}

func runAdopt(args []string, stdout, stderr io.Writer) int {
	var client, configFlag, homeFlag, projectFlag, stateRootFlag, mcpproofPath string
	var apply, observe, enforce, asJSON bool
	timeout := mcpclient.DefaultTimeout
	defs := map[string]flagDef{
		"--client":     stringFlagTo(&client, nil),
		"--config":     stringFlagTo(&configFlag, checkNonEmpty("--config")),
		"--home":       stringFlagTo(&homeFlag, checkNonEmpty("--home")),
		"--project":    stringFlagTo(&projectFlag, checkNonEmpty("--project")),
		"--state-root": stringFlagTo(&stateRootFlag, checkNonEmpty("--state-root")),
		"--mcpproof":   stringFlagTo(&mcpproofPath, checkNonEmpty("--mcpproof")),
		"--timeout":    durationFlagTo(&timeout),
		"--apply":      boolFlagTo(&apply),
		"--observe":    boolFlagTo(&observe),
		"--enforce":    boolFlagTo(&enforce),
		"--json":       boolFlagTo(&asJSON),
	}
	parsed, err := parseFlags(args, defs, false)
	if err != nil {
		return usageError(stderr, "adopt", err, writeAdoptUsage)
	}
	if parsed.help {
		writeAdoptUsage(stdout)
		return exitSuccess
	}
	client = strings.ToLower(strings.TrimSpace(client))
	mode := "observe"
	if enforce {
		mode = "enforce"
	}
	result := adoptResult{
		Client:  client,
		Mode:    mode,
		DryRun:  !apply,
		Apply:   apply,
		Entries: []adoptEntryResult{},
	}
	fail := func(err error) int {
		result.OK = false
		result.Error = err.Error()
		fmt.Fprintf(stderr, "mcpproof: adopt: %v\n", err)
		if asJSON {
			if encErr := writeJSON(stdout, result); encErr != nil {
				fmt.Fprintf(stderr, "mcpproof: %v\n", encErr)
			}
		}
		return exitFailure
	}
	switch {
	case client == "":
		return usageError(stderr, "adopt", errors.New("--client is required"), writeAdoptUsage)
	case !isKnownClient(client):
		return usageError(stderr, "adopt", fmt.Errorf("unknown client %q (supported: %s)", client, supportedClients()), writeAdoptUsage)
	case observe && enforce:
		return usageError(stderr, "adopt", errors.New("use either --observe or --enforce, not both"), writeAdoptUsage)
	}
	if client == "codex" {
		return fail(errors.New(`client "codex" uses a TOML config; adopt rewrites JSON client configs only and never modifies TOML, so no changes were made`))
	}
	if strings.TrimSpace(mcpproofPath) == "" {
		mcpproofPath = "mcpproof"
	}

	home, project, homeExplicit, err := resolveClientDirs(homeFlag, projectFlag)
	if err != nil {
		return fail(err)
	}
	configPath := strings.TrimSpace(configFlag)
	if configPath == "" {
		for _, p := range clientConfigPaths(client, home, project, homeExplicit) {
			if info, statErr := os.Stat(p); statErr == nil && !info.IsDir() {
				configPath = p
				break
			}
		}
		if configPath == "" {
			paths := clientConfigPaths(client, home, project, homeExplicit)
			errMsg := fmt.Sprintf("no config found for client %q", client)
			result.OK = false
			result.Error = errMsg
			if asJSON {
				return fail(fmt.Errorf("no config found for client %q; checked: %s", client, strings.Join(paths, ", ")))
			}
			fmt.Fprintf(stderr, "mcpproof: adopt: %s\nchecked:\n", errMsg)
			for _, p := range paths {
				fmt.Fprintf(stderr, "  %s (not found)\n", p)
			}
			fmt.Fprintln(stderr, "next steps:")
			fmt.Fprintln(stderr, "  - Open or install the client once so it creates its config, then rerun this command.")
			fmt.Fprintf(stderr, "  - Point at an existing JSON config with: mcpproof adopt --client %s --config PATH\n", client)
			fmt.Fprintln(stderr, "  - No client config? Gate a stdio server directly with mcpproof lock and mcpproof wrap.")
			return exitFailure
		}
	} else {
		configPath, err = filepath.Abs(configPath)
		if err != nil {
			return fail(fmt.Errorf("resolve --config %q: %w", configFlag, err))
		}
	}
	result.Config = configPath

	original, err := readConfigFile(configPath)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return fail(fmt.Errorf("read config: file not found: %s (check the --config path)", configPath))
		}
		return fail(fmt.Errorf("read config: %w", err))
	}
	root, err := decodeConfigJSONObject(original)
	if err != nil {
		return fail(fmt.Errorf("%s: %w", configPath, err))
	}
	servers, found, err := findJSONServerMap(client, root)
	if err != nil {
		return fail(fmt.Errorf("%s: %w", configPath, err))
	}
	if !found {
		switch client {
		case "opencode":
			return fail(fmt.Errorf("%s: no mcp.servers object found", configPath))
		case "vscode":
			return fail(fmt.Errorf("%s: no servers or mcpServers object found", configPath))
		default:
			return fail(fmt.Errorf("%s: no mcpServers object found", configPath))
		}
	}

	stateRoot := filepath.Join(home, ".mcpproof", "servers")
	if strings.TrimSpace(stateRootFlag) != "" {
		stateRoot, err = filepath.Abs(stateRootFlag)
		if err != nil {
			return fail(fmt.Errorf("resolve --state-root %q: %w", stateRootFlag, err))
		}
	}

	names := make([]string, 0, len(servers))
	for name := range servers {
		names = append(names, name)
	}
	sort.Strings(names)

	usedIDs := map[string]bool{}
	plannedCount, adoptedCount, skippedCount, failedCount := 0, 0, 0, 0
	for _, name := range names {
		res := adoptEntryResult{Name: name}
		command, cmdArgs, env, skipReason, inspectErr := inspectAdoptEntry(client, servers[name])
		if inspectErr != nil {
			failedCount++
			res.Action = "failed"
			res.Error = inspectErr.Error()
			result.Entries = append(result.Entries, res)
			fmt.Fprintf(stderr, "mcpproof: adopt: warning: server %q: %v (left unchanged)\n", name, inspectErr)
			continue
		}
		if skipReason != "" {
			skippedCount++
			res.Action = "skip"
			res.Reason = skipReason
			result.Entries = append(result.Entries, res)
			continue
		}
		if isWrappedCommand(command, cmdArgs) {
			skippedCount++
			res.Action = "skip"
			res.Reason = "already wrapped"
			result.Entries = append(result.Entries, res)
			continue
		}

		serverID := uniqueServerID(name, usedIDs)
		stateDir := filepath.Join(stateRoot, client+"-"+serverID)
		if abs, absErr := filepath.Abs(stateDir); absErr == nil {
			stateDir = abs
		}
		lockPath := filepath.Join(stateDir, "mcp.lock")
		policyPath := filepath.Join(stateDir, "policy.yaml")
		wrapArgs := buildAdoptWrapArgs(mode, lockPath, serverID, stateDir, policyPath, command, cmdArgs)
		res.ServerID = serverID
		res.StateDir = stateDir
		res.LockPath = lockPath
		res.PolicyPath = policyPath
		res.Command = mcpproofPath
		res.Args = append([]string(nil), wrapArgs...)

		if !apply {
			plannedCount++
			res.Action = "adopt"
			result.Entries = append(result.Entries, res)
			continue
		}

		tools, reused, prepErr := prepareAdoptState(serverID, stateDir, lockPath, policyPath, command, cmdArgs, env, timeout)
		if prepErr != nil {
			failedCount++
			res.Action = "failed"
			res.Error = prepErr.Error()
			result.Entries = append(result.Entries, res)
			fmt.Fprintf(stderr, "mcpproof: adopt: warning: server %q: %v (left unchanged)\n", name, prepErr)
			continue
		}
		entryObj, ok := servers[name].(map[string]any)
		if !ok {
			// inspectAdoptEntry already required an object; this is defensive.
			failedCount++
			res.Action = "failed"
			res.Error = "entry is not an object"
			result.Entries = append(result.Entries, res)
			continue
		}
		if client == "opencode" {
			combined := make([]string, 0, 1+len(wrapArgs))
			combined = append(combined, mcpproofPath)
			combined = append(combined, wrapArgs...)
			entryObj["command"] = combined
		} else {
			entryObj["command"] = mcpproofPath
			entryObj["args"] = append([]string(nil), wrapArgs...)
		}
		res.Action = "adopted"
		res.Tools = tools
		res.ReusedState = reused
		adoptedCount++
		result.Entries = append(result.Entries, res)
	}

	result.Adopted = adoptedCount
	result.Skipped = skippedCount
	result.Failed = failedCount

	if !apply {
		result.Adopted = plannedCount
		if plannedCount == 0 {
			if failedCount > 0 {
				return fail(fmt.Errorf("%d invalid server %s; config left unchanged", failedCount, pluralWord(failedCount, "entry", "entries")))
			}
			return fail(fmt.Errorf("no stdio server entries to adopt in %s", configPath))
		}
		if failedCount > 0 {
			if !asJSON {
				writeAdoptHuman(stdout, result, true)
			}
			return fail(fmt.Errorf("%d invalid server %s left unchanged; nothing was written", failedCount, pluralWord(failedCount, "entry", "entries")))
		}
		result.OK = true
		if asJSON {
			if err := writeJSON(stdout, result); err != nil {
				fmt.Fprintf(stderr, "mcpproof: adopt: %v\n", err)
				return exitFailure
			}
			return exitSuccess
		}
		writeAdoptHuman(stdout, result, true)
		return exitSuccess
	}

	if adoptedCount == 0 {
		if failedCount > 0 {
			return fail(fmt.Errorf("no server entries adopted (%d failed); config left unchanged", failedCount))
		}
		return fail(fmt.Errorf("no stdio server entries to adopt in %s; config left unchanged", configPath))
	}

	newData, err := marshalJSONConfig(root)
	if err != nil {
		return fail(fmt.Errorf("encode config: %w", err))
	}
	backupPath, err := writeAdoptBackup(configPath, original, now())
	if err != nil {
		return fail(fmt.Errorf("backup config: %w", err))
	}
	result.Backup = backupPath
	if err := writeConfigAtomic(configPath, newData); err != nil {
		return fail(fmt.Errorf("write config %s (backup at %s): %w", configPath, backupPath, err))
	}
	if failedCount > 0 {
		if !asJSON {
			writeAdoptHuman(stdout, result, false)
		}
		return fail(fmt.Errorf("adopted %d server(s), %d failed; config updated (backup %s)", adoptedCount, failedCount, backupPath))
	}
	result.OK = true
	if asJSON {
		if err := writeJSON(stdout, result); err != nil {
			fmt.Fprintf(stderr, "mcpproof: adopt: %v\n", err)
			return exitFailure
		}
		return exitSuccess
	}
	writeAdoptHuman(stdout, result, false)
	return exitSuccess
}

func pluralWord(n int, singular, plural string) string {
	if n == 1 {
		return singular
	}
	return plural
}

// inspectAdoptEntry classifies one config entry for adopt. It returns the
// original stdio command/args/env, a skip reason for remote or non-rewritable
// entries, or an error for malformed target entries.
func inspectAdoptEntry(client string, raw any) (command string, args []string, env map[string]string, skipReason string, err error) {
	obj, ok := raw.(map[string]any)
	if !ok {
		return "", nil, nil, "", errors.New("entry is not an object")
	}
	typ := strings.ToLower(strings.TrimSpace(stringField(obj["type"])))
	url := firstNonEmptyString(stringField(obj["url"]), stringField(obj["httpUrl"]))
	if client == "opencode" {
		switch typ {
		case "remote":
			return "", nil, nil, "remote/HTTP entry left unchanged", nil
		case "local", "":
			if _, has := obj["command"]; !has && typ == "" && strings.TrimSpace(url) != "" {
				return "", nil, nil, "remote/HTTP entry left unchanged", nil
			}
			cmd, a, cmdErr := opencodeCommand(obj["command"])
			if cmdErr != nil {
				return "", nil, nil, "", cmdErr
			}
			envMap, envErr := toStringMap(obj["environment"])
			if envErr != nil {
				return "", nil, nil, "", fmt.Errorf("environment %w", envErr)
			}
			legacy, legacyErr := toStringMap(obj["env"])
			if legacyErr != nil {
				return "", nil, nil, "", fmt.Errorf("env %w", legacyErr)
			}
			return cmd, a, mergeStringMaps(legacy, envMap), "", nil
		default:
			if strings.TrimSpace(url) != "" {
				return "", nil, nil, "remote/HTTP entry left unchanged", nil
			}
			return "", nil, nil, "", fmt.Errorf("unsupported type %q", typ)
		}
	}
	if isRemoteType(typ) {
		return "", nil, nil, "remote/HTTP entry left unchanged", nil
	}
	command = stringField(obj["command"])
	if strings.TrimSpace(command) == "" {
		if strings.TrimSpace(url) != "" {
			return "", nil, nil, "remote/HTTP entry left unchanged", nil
		}
		return "", nil, nil, "", errors.New("entry has neither command nor url")
	}
	a, argsErr := toStringSlice(obj["args"])
	if argsErr != nil {
		return "", nil, nil, "", fmt.Errorf("args %w", argsErr)
	}
	envMap, envErr := toStringMap(obj["env"])
	if envErr != nil {
		return "", nil, nil, "", fmt.Errorf("env %w", envErr)
	}
	return command, a, envMap, "", nil
}

func buildAdoptWrapArgs(mode, lockPath, serverID, stateDir, policyPath, originalCommand string, originalArgs []string) []string {
	args := []string{"wrap"}
	if mode != "enforce" {
		args = append(args, "--observe")
	}
	args = append(args, "--lock", lockPath, "--server", serverID, "--state-dir", stateDir, "--policy", policyPath, "--", originalCommand)
	args = append(args, originalArgs...)
	return args
}

func sanitizeServerID(name string) string {
	var b strings.Builder
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_':
			b.WriteRune(r)
		default:
			b.WriteByte('-')
		}
	}
	out := strings.Trim(b.String(), "-_")
	if out == "" {
		return "server"
	}
	return out
}

// uniqueServerID returns a sanitized server id that is unique within one
// config, comparing case-insensitively so state directories never collide on
// case-insensitive filesystems.
func uniqueServerID(name string, used map[string]bool) string {
	base := sanitizeServerID(name)
	id := base
	for i := 2; ; i++ {
		key := strings.ToLower(id)
		if !used[key] {
			used[key] = true
			return id
		}
		id = fmt.Sprintf("%s-%d", base, i)
	}
}

func envPairs(env map[string]string) []string {
	if len(env) == 0 {
		return nil
	}
	keys := sortedKeys(env)
	out := make([]string, 0, len(keys))
	for _, k := range keys {
		out = append(out, k+"="+env[k])
	}
	return out
}

type cappedBuffer struct {
	buf   bytes.Buffer
	limit int
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	if c.limit <= 0 {
		c.limit = adoptStderrLimit
	}
	if room := c.limit - c.buf.Len(); room > 0 {
		if len(p) > room {
			c.buf.Write(p[:room])
		} else {
			c.buf.Write(p)
		}
	}
	return len(p), nil
}

func (c *cappedBuffer) String() string {
	return c.buf.String()
}

func shortStderr(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > 400 {
		s = s[:400] + "..."
	}
	return s
}

func fileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}

// prepareAdoptState ensures <state>/mcp.lock and <state>/policy.yaml exist for
// one adopted stdio server. Existing, integrity-valid state is reused without
// starting the server. Otherwise the original command is fetched with a
// short timeout (config env merged over the process environment), locked,
// and given a conservative starter policy.
func prepareAdoptState(serverID, stateDir, lockPath, policyPath, command string, args []string, env map[string]string, timeout time.Duration) (tools int, reused bool, err error) {
	lockExists := fileExists(lockPath)
	policyExists := fileExists(policyPath)
	if lockExists != policyExists {
		// Never silently replace a user-edited policy or a stale pinned lock.
		return 0, false, fmt.Errorf("partial adopt state in %s: mcp.lock exists=%t policy.yaml exists=%t; fix or remove both before adopting", stateDir, lockExists, policyExists)
	}
	if lockExists && policyExists {
		l, loadErr := lockfile.Load(lockPath)
		if loadErr != nil {
			return 0, true, fmt.Errorf("existing lock is unusable: %w", loadErr)
		}
		if verr := l.VerifyIntegrity(); verr != nil {
			return 0, true, fmt.Errorf("existing lock failed integrity check: %w", verr)
		}
		srv, ok := l.Servers[serverID]
		if !ok {
			return 0, true, fmt.Errorf("existing lock %s has no server %q", lockPath, serverID)
		}
		if srv.Transport != "stdio" {
			return 0, true, fmt.Errorf("existing lock %s server %q is not stdio", lockPath, serverID)
		}
		if _, statErr := os.Stat(policyPath); statErr != nil {
			return 0, true, fmt.Errorf("existing policy %s is unreadable: %w", policyPath, statErr)
		}
		return len(srv.Tools), true, nil
	}

	var captured cappedBuffer
	fetchCommand := make([]string, 0, 1+len(args))
	fetchCommand = append(fetchCommand, command)
	fetchCommand = append(fetchCommand, args...)
	manifest, fetchErr := mcpclient.Fetch(context.Background(), mcpclient.Options{
		Command: fetchCommand,
		Env:     envPairs(env),
		Timeout: timeout,
		Stderr:  &captured,
	})
	if fetchErr != nil {
		if detail := shortStderr(captured.String()); detail != "" {
			return 0, false, fmt.Errorf("fetch manifest: %w (server stderr: %s)", fetchErr, detail)
		}
		return 0, false, fmt.Errorf("fetch manifest: %w", fetchErr)
	}
	if len(manifest.Tools) == 0 {
		return 0, false, errors.New("fetch manifest: server reported no tools")
	}
	hashes, hashErr := lock.HashTools(manifest.Tools)
	if hashErr != nil {
		return 0, false, fmt.Errorf("hash tools: %w", hashErr)
	}
	toolNames := make([]string, 0, len(hashes))
	for _, h := range hashes {
		toolNames = append(toolNames, h.Name)
	}
	policyYAML, policyErr := policygen.Generate(manifest.ServerName, "local", toolNames)
	if policyErr != nil {
		return 0, false, fmt.Errorf("generate policy: %w", policyErr)
	}

	at := now()
	l := lockfile.New(generatedBy(), at)
	l.Servers[serverID] = lockfile.Server{
		Transport: "stdio",
		Command:   command,
		Args:      append([]string(nil), args...),
		Identity: lock.Identity{
			ServerName:       manifest.ServerName,
			ServerVersion:    manifest.ServerVersion,
			ProtocolVersions: manifestVersions(manifest),
		},
		Approved: lockfile.Approved{By: adoptApprovedBy, At: formatTime(at), Method: adoptApprovedMethod},
		Tools:    hashes,
	}
	if mkErr := os.MkdirAll(stateDir, 0o755); mkErr != nil {
		return 0, false, fmt.Errorf("create state dir %s: %w", stateDir, mkErr)
	}
	if saveErr := l.Save(lockPath); saveErr != nil {
		return 0, false, saveErr
	}
	if writeErr := os.WriteFile(policyPath, []byte(policyYAML), 0o644); writeErr != nil {
		return 0, false, fmt.Errorf("write policy %s: %w", policyPath, writeErr)
	}
	if chmodErr := os.Chmod(policyPath, 0o644); chmodErr != nil {
		return 0, false, fmt.Errorf("chmod policy %s: %w", policyPath, chmodErr)
	}
	return len(hashes), false, nil
}

func marshalJSONConfig(root map[string]any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(root); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// writeAdoptBackup writes the pre-adopt config bytes to
// <path>.mcpproof.<UTC timestamp>.bak with owner-only permissions. It never
// overwrites an existing backup; a numeric suffix is added on collision.
func writeAdoptBackup(path string, data []byte, at time.Time) (string, error) {
	base := path + ".mcpproof." + at.UTC().Format("20060102T150405Z") + ".bak"
	backup := base
	for i := 2; ; i++ {
		f, err := os.OpenFile(backup, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			if !errors.Is(err, fs.ErrExist) {
				return "", err
			}
			backup = fmt.Sprintf("%s.%d", base, i)
			continue
		}
		if _, err := f.Write(data); err != nil {
			f.Close()
			os.Remove(backup)
			return "", err
		}
		if err := f.Sync(); err != nil {
			f.Close()
			os.Remove(backup)
			return "", err
		}
		if err := f.Close(); err != nil {
			os.Remove(backup)
			return "", err
		}
		return backup, nil
	}
}

func writeConfigAtomic(path string, data []byte) error {
	perm := os.FileMode(0o644)
	if info, err := os.Stat(path); err == nil {
		if p := info.Mode().Perm(); p != 0 {
			perm = p
		}
	}
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".mcpproof-adopt-*")
	if err != nil {
		return fmt.Errorf("create temp file: %w", err)
	}
	tmpName := tmp.Name()
	discard := func() {
		tmp.Close()
		os.Remove(tmpName)
	}
	if _, err := tmp.Write(data); err != nil {
		discard()
		return fmt.Errorf("write temp file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		discard()
		return fmt.Errorf("sync temp file: %w", err)
	}
	if err := tmp.Chmod(perm); err != nil {
		discard()
		return fmt.Errorf("chmod temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpName)
		return fmt.Errorf("close temp file: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		os.Remove(tmpName)
		return fmt.Errorf("replace config: %w", err)
	}
	return nil
}

func writeAdoptHuman(w io.Writer, result adoptResult, dryRun bool) {
	if dryRun {
		fmt.Fprintf(w, "dry-run: client %s, config %s (mode %s; no changes; pass --apply to write)\n", result.Client, result.Config, result.Mode)
	} else {
		fmt.Fprintf(w, "adopt: client %s, config %s (mode %s)\n", result.Client, result.Config, result.Mode)
	}
	for _, e := range result.Entries {
		switch e.Action {
		case "adopt", "adopted":
			label := "adopt"
			detail := ""
			if e.Action == "adopted" {
				label = "adopted"
				detail = fmt.Sprintf(" (%s)", pluralTools(e.Tools))
				if e.ReusedState {
					detail = fmt.Sprintf(" (%s; reused existing state)", pluralTools(e.Tools))
				}
			}
			fmt.Fprintf(w, "  %s %s -> server id %s%s\n", label, e.Name, e.ServerID, detail)
			fmt.Fprintf(w, "    state-dir: %s\n", e.StateDir)
			fmt.Fprintf(w, "    lock: %s\n", e.LockPath)
			fmt.Fprintf(w, "    policy: %s\n", e.PolicyPath)
			fmt.Fprintf(w, "    command: %s\n", displayCommand(e.Command, e.Args))
		case "skip":
			fmt.Fprintf(w, "  skip %s: %s\n", e.Name, e.Reason)
		case "failed":
			fmt.Fprintf(w, "  failed %s: %s\n", e.Name, e.Error)
		}
	}
	if result.Backup != "" {
		fmt.Fprintf(w, "backup: %s\n", result.Backup)
	}
	if dryRun {
		fmt.Fprintf(w, "dry-run: %d to adopt, %d skipped, %d failed; nothing written\n", result.Adopted, result.Skipped, result.Failed)
		if result.Adopted > 0 {
			fmt.Fprintln(w, "next: rerun with --apply to write the config (observe mode by default; add --enforce to block).")
		}
	} else {
		fmt.Fprintf(w, "adopted %d, skipped %d, failed %d; updated %s\n", result.Adopted, result.Skipped, result.Failed, result.Config)
		stateDir := ""
		for _, e := range result.Entries {
			if e.StateDir != "" {
				stateDir = e.StateDir
				break
			}
		}
		if stateDir != "" {
			fmt.Fprintf(w, "next: restart %s to load the wrapped config, then run: mcpproof report --state-dir %s\n", result.Client, stateDir)
		} else {
			fmt.Fprintf(w, "next: restart %s to load the wrapped config, then inspect receipts with mcpproof report.\n", result.Client)
		}
	}
}

func writeAdoptUsage(w io.Writer) {
	fmt.Fprintf(w, `usage: mcpproof adopt --client NAME [flags] [--apply]

Safely rewrite stdio server entries in one MCP client config so they run
through "mcpproof wrap" with a pinned lock and a generated starter policy.
Without --apply this is a dry-run: it prints the planned changes and neither
runs servers nor writes files. Everything is local; no AuditScan account is
required.

Supported clients (JSON configs): claude-desktop, claude-code, cursor,
vscode, copilot, opencode, gemini. codex uses TOML and is reported as
unsupported for apply; the file is never modified.

Flags:
  --client NAME       Client config to adopt (required)
  --config FILE       Explicit config file (default: first existing path for client)
  --home DIR          Override the user home directory
  --project DIR       Override the project directory (default: current directory)
  --state-root DIR    Parent directory for per-server state (see below)
  --apply             Write the backup, lock/policy files, and rewritten config
  --observe           Wrap entries with "--observe" (default)
  --enforce           Wrap entries in enforce mode (without "--observe")
  --mcpproof PATH     Command written into wrapped entries (default "mcpproof")
  --timeout DURATION  Live fetch deadline per server (default %s)
  --json              Print one JSON result object to stdout
  -h, --help          Show this help

Behavior:
  - Remote/HTTP entries and entries already wrapped with mcpproof wrap are
    skipped and left unchanged.
  - Each stdio entry uses state directory
    <state-root>/<client>-<serverid>, defaulting to
    <home>/.mcpproof/servers/<client>-<serverid>. If mcp.lock or policy.yaml
    is missing there, the original command is fetched once (config env is
    passed), its manifest is locked (approved by "mcpproof adopt"), and a
    conservative starter policy is generated. Review the generated policy
    before using --enforce; GUI clients need MCPPROOF_APPROVER_CMD for
    approvals.
  - On --apply the original config is backed up to
    <config>.mcpproof.<UTC timestamp>.bak before the rewritten JSON is
    written. Only target entries change; other JSON fields are preserved.
  - Entries that fail (fetch, lock, or policy error) stay unchanged. If at
    least one entry succeeds, the config is written and the command exits 1 to
    report the partial failure. If none succeed, nothing is written and the
    command exits 1.

Examples:
  mcpproof adopt --client claude-desktop
  mcpproof adopt --client claude-desktop --apply
  mcpproof adopt --client cursor --config C:\Users\me\.cursor\mcp.json --apply --enforce
  mcpproof adopt --client claude-desktop --apply --observe --json
`, mcpclient.DefaultTimeout)
	writeHelpFooter(w)
}
