package main

import (
	"errors"
	"fmt"
	"strings"

	"github.com/auditscan-sh/mcpproof/internal/sandbox"
)

// parseSandboxMount parses SRC=DST[:ro].
func parseSandboxMount(spec string) (sandbox.Mount, error) {
	src, rest, ok := strings.Cut(spec, "=")
	if !ok || strings.TrimSpace(src) == "" || strings.TrimSpace(rest) == "" || strings.Contains(rest, "=") {
		return sandbox.Mount{}, fmt.Errorf("invalid --sandbox-mount %q: want SRC=DST[:ro]", spec)
	}
	m := sandbox.Mount{Source: strings.TrimSpace(src), Target: strings.TrimSpace(rest)}
	if strings.HasSuffix(m.Target, ":ro") {
		m.ReadOnly = true
		m.Target = strings.TrimSuffix(m.Target, ":ro")
	}
	if m.Target == "" {
		return sandbox.Mount{}, errors.New("invalid --sandbox-mount: empty container target")
	}
	return m, nil
}

// buildSandboxedCommand turns a stdio server command into a container argv
// when sandbox flags are set. It returns the original command when no sandbox
// backend was requested.
func buildSandboxedCommand(opts wrapOptions, command []string) ([]string, error) {
	backend := strings.TrimSpace(opts.sandboxBackend)
	if backend == "" {
		return command, nil
	}
	mounts := make([]sandbox.Mount, 0, len(opts.sandboxMounts))
	for _, spec := range opts.sandboxMounts {
		m, err := parseSandboxMount(spec)
		if err != nil {
			return nil, err
		}
		mounts = append(mounts, m)
	}
	cfg := sandbox.Config{
		Backend:      backend,
		Image:        strings.TrimSpace(opts.sandboxImage),
		Network:      strings.TrimSpace(opts.sandboxNetwork),
		ReadOnly:     true,
		Mounts:       mounts,
		EnvAllowlist: append([]string(nil), opts.sandboxEnv...),
		Memory:       strings.TrimSpace(opts.sandboxMemory),
		CPUs:         strings.TrimSpace(opts.sandboxCPUs),
		PidsLimit:    opts.sandboxPids,
		Command:      append([]string(nil), command...),
	}
	return sandbox.BuildCommand(cfg)
}
