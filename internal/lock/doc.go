// Package lock hashes MCP tool definitions for lock files and classifies drift
// between two hashed snapshots.
//
// Two views of a tool are recorded. The per-field hashes (description, input
// schema, output schema, annotations) each digest the RFC 8785 canonical JSON
// of one named field, so a drift report can say what changed. The canonical
// hash digests the RFC 8785 canonical form of the complete tool object,
// including fields this package does not understand, so nothing in the
// definition can change without moving that digest.
//
// Normalization is deliberately narrow:
//
//   - A missing annotations member normalizes to {} for annotations_hash, and
//     a missing inputSchema normalizes to null for input_schema_hash. A missing
//     outputSchema is optional and hashes to "" instead.
//   - description is hashed as an exact JSON string, and title enters the
//     canonical hash the same way. Only JSON escaping is canonicalized;
//     whitespace, Unicode normalization and invisible characters are
//     preserved. A trailing space, a zero-width space or a bidi control
//     character in the description changes its hash, which is what a reviewer
//     needs: the approved text is the hashed text.
//   - Object key order and insignificant JSON whitespace never affect a hash,
//     because inputs are canonicalized before hashing.
//
// All hashes are "sha256:" followed by 64 lowercase hex digits.
package lock
