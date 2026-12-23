// Package protocol describes the MCP wire protocol surface that MCPProof
// understands: revision negotiation, the known method registry, and the
// conformance transcripts used to exercise relays.
package protocol

// MCP protocol revisions, oldest to newest.
const (
	Version2024_11_05 = "2024-11-05"
	Version2025_03_26 = "2025-03-26"
	Version2025_06_18 = "2025-06-18"
	Version2025_11_25 = "2025-11-25"

	// DefaultVersion is returned when a peer asks for a revision this build
	// does not know.
	DefaultVersion = Version2025_06_18
)

var supportedVersions = [...]string{
	Version2024_11_05,
	Version2025_03_26,
	Version2025_06_18,
	Version2025_11_25,
}

var primaryVersions = [...]string{
	Version2025_06_18,
	Version2025_11_25,
}

// SupportedVersions returns every known revision, oldest first. The result is
// a fresh slice so callers cannot alter the package's view.
func SupportedVersions() []string {
	return append([]string(nil), supportedVersions[:]...)
}

// PrimaryVersions returns the revisions the transcripts cover directly. The
// others remain negotiable for older peers.
func PrimaryVersions() []string {
	return append([]string(nil), primaryVersions[:]...)
}

// IsSupported reports whether revision is a known MCP revision.
func IsSupported(revision string) bool {
	for _, v := range supportedVersions {
		if v == revision {
			return true
		}
	}
	return false
}

// Negotiate echoes a requested revision the server supports and otherwise
// offers DefaultVersion, matching the initialize handshake rule.
func Negotiate(requested string) string {
	if IsSupported(requested) {
		return requested
	}
	return DefaultVersion
}
