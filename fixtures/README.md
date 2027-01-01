# Fixture servers

These two servers are deterministic, local MCP fixtures used by the smoke
test. They use synthetic data only and perform no network I/O.

## Notes server

`fixtures/servers/notes/server.py` is a newline-delimited JSON-RPC server
implemented with Python's standard library. It exposes `notes.list`,
`notes.read`, `notes.write`, and `echo`. Notes live in memory and contain only
the canary text defined in the source file.

## Clock server

`fixtures/servers/time/server.mjs` is the Node.js counterpart. It exposes
`time.now`, which returns an ISO UTC timestamp with an optional validated zone
label, and `sum`, which adds two finite numbers.

## Smoke test

Run the repository smoke test from the root with Python 3.10+ and Node 20 or
newer:

```bash
python scripts/fixture_smoke.py
```

The script starts each server over stdio, checks initialization and tool
schemas, exercises successful and invalid calls, and verifies JSON-RPC framing
and shutdown behavior. It is the source of truth for what a fixture must
support.

When adding a fixture, keep it deterministic, in-memory, dependency-light,
and synthetic. Add the server to `scripts/fixture_smoke.py` with assertions for
its protocol behavior and update this document with its tools and run command.
Do not add credentials, real user data, network access, or production service
calls to a fixture.
