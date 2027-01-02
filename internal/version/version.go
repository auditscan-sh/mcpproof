// Package version holds the program identity shared by the CLI and any
// diagnostics that report it.
package version

const (
	// Name is the binary and product command name used in usage text and JSON output.
	Name = "mcpproof"
	// Product is the display name of the project.
	Product = "MCPProof"
	// Description is the short project description shown by about and version.
	Description = "Local policy gateway for MCP clients with offline-verifiable receipts."
	// Author is the project maintainer shown by about and version.
	Author = "AuditScan.sh"
	// URL is the project website.
	URL = "https://auditscan.sh"
	// SourceURL is the public source repository.
	SourceURL = "https://github.com/auditscan-sh/mcpproof"
	// License is the SPDX license identifier for the project.
	License = "Apache-2.0"
	// LicenseURL is the public license file location.
	LicenseURL = "https://github.com/auditscan-sh/mcpproof/blob/main/LICENSE"
	// Copyright is the project copyright line.
	Copyright = "Copyright 2026 AuditScan.sh"
)

// Version is overridden at release time with -ldflags "-X .../internal/version.Version=...".
var Version = "dev"
