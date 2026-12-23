// Package version holds the program identity shared by the CLI and any
// diagnostics that report it.
package version

// Name is the binary and product name used in usage text and JSON output.
const Name = "mcpproof"

// Version is overridden at release time with -ldflags "-X .../internal/version.Version=...".
var Version = "dev"

// String returns the human-readable "name version" form.
func String() string {
	return Name + " " + Version
}
