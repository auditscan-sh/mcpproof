// Package lockfile reads, writes, and validates mcp.lock approval locks.
//
// A lock pins each approved MCP server's identity and tool hashes. Save seals
// the document with a checksum over its canonical JSON so accidental edits and
// casual text changes are caught. The checksum is not a signature: anyone who
// can write the file can recompute it, which is why the stored note says so.
package lockfile
