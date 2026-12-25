# internal/sandbox - optional container sandbox helper

A self-contained Go package that builds hardened Docker/Podman argv for
wrapping stdio MCP servers or other commands. It is wired into
`mcpproof wrap --sandbox docker|podman --sandbox-image IMAGE ...` as an
optional isolation layer; policy enforcement remains in the gate and is not
replaced by the container.

## Generated argv

`BuildCommand(cfg)` validates the configuration and emits flags in this
fixed order:

```text
<backend> run --rm -i --network <network> [--read-only] --cap-drop ALL --security-opt no-new-privileges [--pids-limit N] [--memory SIZE] [--cpus N] --tmpfs <spec> [--workdir DIR] [--user USER] -v <source>:<target>[:ro] ... --env NAME ... <ExtraArgs...> <image> <command...>
```

Bracketed options appear only when configured. The defaults are `--network none`, `--tmpfs /tmp:rw,noexec,nosuid,nodev`, and no extra flags.

- `Backend` defaults to `docker` when empty; `podman` is supported; `none`
  explicitly disables container isolation and returns `Command` unchanged.
- `Network` defaults to `none`, so containers get no network namespace
  connectivity unless the caller explicitly chooses another mode.
- Secrets never appear on argv. Allowlisted variables are emitted as bare
  `--env NAME` pairs, and the container engine reads the value from the
  launcher's environment. `BuildCommand` never reads environment values.
  Callers using `Launcher.Env` must include allowlisted keys there (or leave
  `Env` nil to inherit the current process environment).
- Argv is freshly allocated; mutating a result never mutates `Config` or a
  previous result.

## Config

| Field | Type | Notes |
| --- | --- | --- |
| `Backend` | `string` | `"docker"` (default when empty), `"podman"`, or `"none"`. Trimmed, lower-cased. |
| `Image` | `string` | Required unless backend is `none`. Non-empty, no whitespace/control characters, must not start with `-`. |
| `Network` | `string` | Empty means `"none"`. No whitespace/control characters; must not start with `-`. |
| `ReadOnly` | `bool` | Adds `--read-only`. Recommended for untrusted servers. |
| `Mounts` | `[]Mount` | `Mount{Source, Target, ReadOnly}`. Target must be absolute, not `/`, no `..`, no `:` or `,`, and may not shadow `/proc`, `/sys`, or `/dev`. Source must not start with `-`; `:` is only allowed as a Windows drive prefix (`C:\...` or `C:/...`). `ReadOnly` appends `:ro`. |
| `EnvAllowlist` | `[]string` | Valid env names (`[A-Za-z_][A-Za-z0-9_]*`), deduplicated on output. Values are inherited from the launcher environment, never passed on argv. |
| `Memory` | `string` | Optional `--memory`. Positive integer with optional suffix: `b`, `k`/`m`/`g`, `kb`/`mb`/`gb`, or `kib`/`mib`/`gib` (case-insensitive), e.g. `512m`, `1g`, `512MiB`. |
| `CPUs` | `string` | Optional `--cpus`. Positive decimal such as `1`, `0.5`, or `2.0`. |
| `PidsLimit` | `int` | Optional `--pids-limit`; `0` omits it, negative values are rejected. |
| `Tmpfs` | `string` | `--tmpfs` spec. Empty uses `/tmp:rw,noexec,nosuid,nodev`. Path must be absolute, not `/`, no `..`, no whitespace/control characters, must not start with `-`. |
| `WorkingDir` | `string` | Optional `--workdir`; absolute container path, not `/`, no `..`, no control characters. |
| `User` | `string` | Optional `--user`; `name`, `uid`, or `name-or-uid:group-or-gid` using `[A-Za-z0-9_.-]`. |
| `Command` | `[]string` | Required. Non-empty executable; no NUL bytes. Empty later arguments are valid. |
| `ExtraArgs` | `[]string` | Escape hatch, restricted; see below. |

`Validate(cfg)` applies defaults via `Normalize(cfg)` and returns wrapped
`ErrInvalidConfig`, `ErrUnsupportedBackend`, or `ErrUnsafeExtraArg` errors
usable with `errors.Is`.

### ExtraArgs restrictions

To keep extra flags from undoing the hardening or repositioning the image,
every entry must be a single argv token beginning with `--`:

- Denied flags (with or without `=value`, case-insensitive): `--add-host`,
  `--cap-add`, `--cgroup-parent`, `--cgroupns`, `--detach`, `--device`,
  `--device-cgroup-rule`, `--entrypoint`, `--env`, `--env-file`, `--gpus`,
  `--ipc`, `--link`, `--mount`, `--net`, `--network`, `--pid`, `--privileged`,
  `--publish`, `--publish-all`, `--read-only`, `--restart`, `--runtime`,
  `--security-opt`, `--sysctl`, `--tmpfs`, `--user`, `--userns`, `--uts`,
  `--volume`, `--volumes-from`, `--workdir`. Use the explicit `Config` fields
  instead (`Mounts`, `EnvAllowlist`, `User`, `WorkingDir`, `ReadOnly`,
  `Network`, resource limits).
- Value-taking flags must use `--flag=value`. A bare `--flag` is accepted only
  for known boolean flags (`--init`, `--quiet`, `--no-healthcheck`,
  `--oom-kill-disable`, `--disable-content-trust`, `--sig-proxy`). This
  prevents a dangling flag from consuming the image or command as its value.
- Positional arguments, `--` alone, short flags (`-v`, `-e`, ...), empty
  strings, and control characters are rejected.

## Helpers

```go
cfg := sandbox.Config{
    Image:        "ghcr.io/example/mcp-server@sha256:...",
    ReadOnly:     true,
    Mounts:       []sandbox.Mount{{Source: "/srv/data", Target: "/data", ReadOnly: true}},
    EnvAllowlist: []string{"LOG_LEVEL"},
    Memory:       "512m",
    CPUs:         "1",
    PidsLimit:    128,
    Command:      []string{"/usr/local/bin/mcp-server"},
}

ok, err := sandbox.Available(ctx, cfg.Backend) // exec.LookPath only; "none" is always true
note := sandbox.PlatformNote(cfg.Backend)       // platform caveat for diagnostics

launcher := sandbox.Launcher{
    Config: cfg,
    Stdin:  os.Stdin,
    Stdout: os.Stdout,
    Stderr: os.Stderr,
}
err = launcher.Run(ctx)
```

- `Available(ctx, backend)` checks ctx cancellation and `exec.LookPath` for
  `docker`/`podman`; an empty backend means `docker`. It does not start the
  engine. A missing binary returns `(false, nil)`; an unknown backend returns
  `ErrUnsupportedBackend`. `none` returns `(true, nil)`.
- `PlatformNote(backend)` / `PlatformNoteFor(goos, backend)` return short
  caveats: Windows needs a Linux container runtime (Docker Desktop + WSL 2 or
  a Podman machine) and shareable Windows mount paths; macOS runs containers
  in a VM and bind mounts cross the VM boundary; Linux notes rootless
  operation and bind-mount ownership. `none` warns that no isolation applies.
- `Launcher.Command(ctx)` builds but does not start the `*exec.Cmd`, wiring
  `Dir`, `Env` (copied; nil inherits), and stdio. `Launcher.Run(ctx)` starts
  and waits, wrapping errors so `errors.Is(err, exec.ErrNotFound)` and
  `*exec.ExitError` checks still work.

## Security properties and limitations

- Defaults enforce `--network none`, `--cap-drop ALL`, and
  `--security-opt no-new-privileges`; `ReadOnly` adds a read-only root
  filesystem. `--rm -i` keeps the container ephemeral and attached to stdio.
- `--network host`, `--network bridge`, or named networks are allowed only when
  explicitly configured in `Config.Network`; the helper does not silently
  override an explicit choice. `Network: "host"` removes network isolation.
- Mounts are explicit trust decisions. Mounting host paths read-write or
  mounting secrets into the container is the caller's responsibility; prefer
  `ReadOnly: true` and narrow paths.
- `Backend: "none"` intentionally skips all container controls; container-only
  fields are ignored for that backend and `PlatformNote("none")` warns about
  it.
- The package does not pull, verify, or pin images, does not manage container
  lifecycles beyond the foreground process, and does not create networks or
  secrets. Image digest pinning, user namespaces, seccomp profiles, and host
  hardening remain deployment responsibilities.
- `Available` only checks that the binary is on `PATH`; daemon/VM readiness and
  permissions are discovered when `Launcher.Run` executes.
- Not a sandbox manager: image pull/verification, container updates, networks,
  daemon hardening, and host security remain deployment responsibilities.

## Platform runtime guidance

Containers are Linux processes. On Windows and macOS the backend runs a Linux
VM behind the scenes, so isolation depends on that VM boundary as well as the
container flags.

| Host | Recommended runtime | Practical guidance |
| --- | --- | --- |
| Linux | Docker Engine or rootless Podman | Resolve images by digest, keep the daemon/socket restricted, use `--sandbox-user`/rootless Podman where possible, and prefer `--sandbox-mount SRC=DST:ro` for the workspace. |
| Windows | Docker Desktop with WSL 2 backend, or Podman Desktop / `podman machine` | Run from PowerShell or WSL 2 with the engine running. Bind-mount sources should be Windows paths (the validator accepts drive letters) or `/mnt/...` paths when invoking from WSL. Keep the repo/workspace on the Linux filesystem in WSL for reliable permissions and performance; `C:\` mounts work but can have slow or translated ownership. |
| macOS | Docker Desktop, Colima, OrbStack, or Podman machine | The engine runs in a Linux VM; bind mounts cross the VM boundary. Mount only the explicit read-only data directories, expect host user/group IDs to differ inside the VM, and use named volumes or a dedicated output directory when writes are needed. |

- Image pinning: verify the image digest outside MCPProof and pass
  `IMAGE@sha256:<digest>` as `--sandbox-image`; `wrap --sandbox` neither pulls
  nor verifies images.
- Network: default `--sandbox-network none` is the strong setting. `host` or
  bridge/named networks remove network isolation and are explicit operator
  choices.
- Windows/macOS caveats: `--sandbox-user` uses in-container names/IDs; host
  UID/GID translation is VM-specific. If the container runtime is unavailable
  the command fails instead of silently running the server on the host. Use
  `--sandbox none` only when you explicitly intend unisolated execution.
- Secrets: `--sandbox-env NAME` passes the variable name as bare `--env NAME`;
  the launcher environment supplies the value and it never appears on argv.
  Container processes can still read any allowlisted value; do not pass
  credentials the server does not need.

## Tests

```sh
go test ./internal/sandbox/
```

Tests cover exact argv ordering, default network/tmpfs, read-only and mount
specs, Windows drive mount sources, allowlisted env names with no secret
values on argv (with a real secret in the process environment), env-name
deduplication, invalid images/commands/networks/mounts/resources/users, every
denied ExtraArgs class and standalone boolean flags, backend `none`,
`Available` with fake binaries on a temporary `PATH`, platform notes for
Windows/macOS/Linux, and `Launcher` wiring plus real subprocess execution via
backend `none`.
