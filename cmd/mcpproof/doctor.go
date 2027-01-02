package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"github.com/auditscan-sh/mcpproof/internal/version"
)

type doctorConfig struct {
	Client  string `json:"client"`
	Path    string `json:"path"`
	Found   bool   `json:"found"`
	Servers int    `json:"servers"`
}

type doctorProjectState struct {
	Lock     bool `json:"lock"`
	Policy   bool `json:"policy"`
	StateDir bool `json:"state_dir"`
}

type doctorReport struct {
	OK             bool               `json:"ok"`
	Version        string             `json:"version"`
	Platform       string             `json:"platform"`
	Home           string             `json:"home"`
	Project        string             `json:"project"`
	ConfigsChecked int                `json:"configs_checked"`
	ConfigsFound   int                `json:"configs_found"`
	Configs        []doctorConfig     `json:"configs"`
	Servers        int                `json:"servers"`
	Totals         inventoryTotals    `json:"totals"`
	IssueCounts    map[string]int     `json:"issue_counts,omitempty"`
	ProjectState   doctorProjectState `json:"project_state"`
	Result         string             `json:"result"`
	NextSteps      []string           `json:"next_steps"`
	Error          string             `json:"error,omitempty"`
}

func runDoctor(args []string, stdout, stderr io.Writer) int {
	var homeFlag, projectFlag string
	var asJSON bool
	defs := map[string]flagDef{
		"--home":    stringFlagTo(&homeFlag, checkNonEmpty("--home")),
		"--project": stringFlagTo(&projectFlag, checkNonEmpty("--project")),
		"--json":    boolFlagTo(&asJSON),
	}
	parsed, err := parseFlags(args, defs, false)
	if err != nil {
		return usageError(stderr, "doctor", err, writeDoctorUsage)
	}
	if parsed.help {
		writeDoctorUsage(stdout)
		return exitSuccess
	}
	home, project, homeExplicit, err := resolveClientDirs(homeFlag, projectFlag)
	if err != nil {
		fmt.Fprintf(stderr, "mcpproof: doctor: %v\n", err)
		return exitFailure
	}

	invArgs := []string{"--json"}
	if strings.TrimSpace(homeFlag) != "" {
		invArgs = append(invArgs, "--home", homeFlag)
	}
	if strings.TrimSpace(projectFlag) != "" {
		invArgs = append(invArgs, "--project", projectFlag)
	}
	var invOut, invErr bytes.Buffer
	invCode := runInventory(invArgs, &invOut, &invErr)
	var inv inventoryReport
	if err := json.Unmarshal(invOut.Bytes(), &inv); err != nil {
		if invCode != 0 {
			msg := strings.TrimSpace(invErr.String())
			if msg == "" {
				msg = "inventory failed"
			}
			fmt.Fprintf(stderr, "mcpproof: doctor: %s\n", msg)
		} else {
			fmt.Fprintf(stderr, "mcpproof: doctor: decode inventory: %v\n", err)
		}
		return exitFailure
	}
	if !inv.OK && inv.Error != "" {
		fmt.Fprintf(stderr, "mcpproof: doctor: %s\n", inv.Error)
		if asJSON {
			_ = writeJSON(stdout, doctorReport{OK: false, Error: inv.Error, NextSteps: []string{}})
		}
		return exitFailure
	}

	report := doctorReport{
		OK:          true,
		Version:     version.Version,
		Platform:    runtime.GOOS + "/" + runtime.GOARCH,
		Home:        home,
		Project:     project,
		Totals:      inv.Totals,
		Servers:     len(inv.Servers),
		IssueCounts: map[string]int{},
		Configs:     []doctorConfig{},
		NextSteps:   []string{},
	}
	seen := map[string]bool{}
	for _, c := range inventoryClients {
		for _, p := range clientConfigPaths(c, home, project, homeExplicit) {
			key := configPathKey(p)
			if seen[key] {
				continue
			}
			seen[key] = true
			cfg := doctorConfig{Client: c, Path: p}
			if info, statErr := os.Stat(p); statErr == nil && !info.IsDir() {
				cfg.Found = true
				report.ConfigsFound++
			}
			for _, s := range inv.Servers {
				if configPathKey(s.Source) == key {
					cfg.Servers++
				}
			}
			report.Configs = append(report.Configs, cfg)
		}
	}
	report.ConfigsChecked = len(report.Configs)
	report.ProjectState = doctorProjectState{
		Lock:     fileExists(filepath.Join(project, defaultLockPath)),
		Policy:   fileExists(filepath.Join(project, "policy.yaml")),
		StateDir: dirExists(filepath.Join(project, ".mcpproof")),
	}
	for _, s := range inv.Servers {
		for _, issue := range s.Issues {
			report.IssueCounts[issue]++
		}
	}
	report.Result, report.NextSteps = doctorSummary(report, inv)
	if asJSON {
		if err := writeJSON(stdout, report); err != nil {
			fmt.Fprintf(stderr, "mcpproof: doctor: %v\n", err)
			return exitFailure
		}
		return exitSuccess
	}
	writeDoctorHuman(stdout, report)
	return exitSuccess
}

func dirExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.IsDir()
}

func doctorSummary(report doctorReport, inv inventoryReport) (string, []string) {
	steps := []string{}
	var result string
	switch {
	case report.ConfigsFound == 0:
		result = "no local MCP client configs found yet"
		steps = append(steps,
			"Open or install a supported MCP client once so it creates a config, then run mcpproof doctor again.",
			"Already have a config? Preview adoption with: mcpproof adopt --client NAME --config PATH",
			"No client config? Gate a stdio server directly: mcpproof lock --id my-server --yes -- <server command>",
		)
	case report.Servers == 0:
		result = "client configs exist, but no MCP servers are configured"
		steps = append(steps,
			"Add a server entry in your client, or point at another project with: mcpproof doctor --project DIR",
			"Run mcpproof inventory --json to inspect config paths and skipped entries.",
		)
	case report.Totals.UnwrappedServers > 0:
		result = fmt.Sprintf("%d MCP server(s) found, %d not wrapped yet", report.Servers, report.Totals.UnwrappedServers)
		clients := map[string]bool{}
		for _, s := range inv.Servers {
			if !s.Wrapped && s.Transport != "http" {
				clients[s.Client] = true
			}
		}
		names := make([]string, 0, len(clients))
		for c := range clients {
			names = append(names, c)
		}
		sort.Strings(names)
		if len(names) > 0 {
			client := names[0]
			steps = append(steps,
				fmt.Sprintf("Preview adopting stdio entries: mcpproof adopt --client %s", client),
				fmt.Sprintf("Apply in observe mode: mcpproof adopt --client %s --apply (add --enforce to block)", client),
			)
		} else {
			steps = append(steps, "Remote/HTTP entries are not rewritten by adopt; gate them with mcpproof wrap in HTTP mode.")
		}
	default:
		result = fmt.Sprintf("%d MCP server(s) found, all wrapped", report.Servers)
	}
	if report.ProjectState.StateDir || report.Totals.WrappedServers > 0 {
		steps = append(steps,
			"Inspect traffic and evidence: mcpproof report --state-dir .mcpproof",
			"Verify the ledger offline: mcpproof verify-ledger --state-dir .mcpproof",
		)
	}
	if !report.ProjectState.Lock || !report.ProjectState.Policy {
		steps = append(steps, "No mcp.lock/policy.yaml here? Gate a server directly with mcpproof lock, mcpproof policy init and mcpproof wrap (see mcpproof --help).")
	}
	return result, steps
}

func writeDoctorHuman(w io.Writer, report doctorReport) {
	fmt.Fprintln(w, "mcpproof doctor")
	fmt.Fprintf(w, "version: %s (%s)\n", report.Version, report.Platform)
	fmt.Fprintf(w, "home: %s\n", report.Home)
	fmt.Fprintf(w, "project: %s\n", report.Project)
	fmt.Fprintf(w, "client configs: %d found / %d checked\n", report.ConfigsFound, report.ConfigsChecked)
	for _, c := range report.Configs {
		if c.Found {
			fmt.Fprintf(w, "  %-16s %s  (%d server(s))\n", c.Client, c.Path, c.Servers)
		} else if report.ConfigsFound == 0 {
			fmt.Fprintf(w, "  %-16s %s  (not found)\n", c.Client, c.Path)
		}
	}
	fmt.Fprintf(w, "servers: %d (%d stdio, %d http; %d wrapped, %d unwrapped)\n",
		report.Servers, report.Totals.StdioServers, report.Totals.RemoteServers,
		report.Totals.WrappedServers, report.Totals.UnwrappedServers)
	if len(report.IssueCounts) == 0 {
		fmt.Fprintln(w, "issues: none")
	} else {
		keys := make([]string, 0, len(report.IssueCounts))
		for k := range report.IssueCounts {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		parts := make([]string, 0, len(keys))
		for _, k := range keys {
			parts = append(parts, fmt.Sprintf("%s=%d", k, report.IssueCounts[k]))
		}
		fmt.Fprintf(w, "issues: %s\n", strings.Join(parts, ", "))
	}
	state := func(ok bool) string {
		if ok {
			return "present"
		}
		return "missing"
	}
	fmt.Fprintf(w, "project state: mcp.lock=%s policy.yaml=%s .mcpproof=%s\n",
		state(report.ProjectState.Lock), state(report.ProjectState.Policy), state(report.ProjectState.StateDir))
	fmt.Fprintf(w, "result: %s\n", report.Result)
	if len(report.NextSteps) > 0 {
		fmt.Fprintln(w, "next steps:")
		for i, step := range report.NextSteps {
			fmt.Fprintf(w, "  %d. %s\n", i+1, step)
		}
	}
}

func writeDoctorUsage(w io.Writer) {
	fmt.Fprint(w, `usage: mcpproof doctor [--home DIR] [--project DIR] [--json]

Read-only check of this machine's MCP client configs, configured servers and
project state, with concrete next steps. Nothing is executed or written.

Flags:
  --home DIR      Override the user home directory
  --project DIR   Override the project directory (default: current directory)
  --json          Print one JSON object to stdout
  -h, --help      Show this help

Examples:
  mcpproof doctor
  mcpproof doctor --project C:\work\app
  mcpproof doctor --json
`)
	writeHelpFooter(w)
}
