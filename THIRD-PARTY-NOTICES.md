# Third-party notices

MCPProof is licensed under Apache-2.0. No third-party source code, fixtures,
schemas, or data are vendored in this repository at this revision.

## Go module dependencies

MCPProof binaries link the following modules (versions as pinned in `go.mod`);
none are vendored. Each project retains its own copyright and license.

| Module | Version | License |
| --- | --- | --- |
| github.com/google/cel-go | v0.29.0 | Apache-2.0 |
| cel.dev/expr | v0.25.1 | Apache-2.0 |
| github.com/antlr4-go/antlr/v4 | v4.13.1 | BSD-3-Clause |
| google.golang.org/protobuf | v1.36.10 | BSD-3-Clause |
| google.golang.org/genproto/googleapis/api | v0.0.0-20240826202546-f6391c0de4c7 | Apache-2.0 |
| google.golang.org/genproto/googleapis/rpc | v0.0.0-20240826202546-f6391c0de4c7 | Apache-2.0 |
| golang.org/x/exp | v0.0.0-20240823005443-9b4947da3948 | BSD-3-Clause |
| gopkg.in/yaml.v3 | v3.0.1 | Apache-2.0 / MIT (dual) |
| go.yaml.in/yaml/v3 | v3.0.4 | Apache-2.0 / MIT (dual) |

The optional `integrations/opencode-plugin` package declares `@opencode/plugin`
as its host runtime; it is not bundled into the MCPProof binary. See the
package's own license and repository for its notice requirements.

## Formats read

- `internal/lockfile/importer_yash.go` reads the JSON snapshot format of
  `yash161004/mcplock` (https://github.com/yash161004/mcplock, MIT). The reader
  is an independent implementation; no code from that project is copied. See
  `docs/RELATED_WORK.md` for the license verification note.

If code is later taken from a permissively licensed project, add the source,
license, and required copyright notice here. Do not copy code or artifacts from
repositories without a clear license.

Projects discussed in `docs/RELATED_WORK.md` are cited for comparison only.
