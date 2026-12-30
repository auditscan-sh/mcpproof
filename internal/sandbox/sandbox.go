// Package sandbox builds hardened container invocations for optional use by
// MCPProof host-side wrappers. It is intentionally self-contained and does not
// change the existing CLI or wire behaviour; callers opt in by constructing a
// Config and using BuildCommand or Launcher.
//
// The generated argv pins the isolation-relevant defaults:
//
//	<backend> run --rm -i --network none [--read-only]
//	  --cap-drop ALL --security-opt no-new-privileges
//	  [--pids-limit N] [--memory SIZE] [--cpus N] --tmpfs SPEC
//	  [--workdir DIR] [--user USER] [-v SRC:DST[:ro] ...]
//	  [--env NAME ...] [extra args...] IMAGE [command...]
//
// Secret environment values are never placed on argv: allowlisted variables
// are passed as bare `--env NAME`, so the container engine reads the value
// from the process environment of the launcher.
package sandbox

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os/exec"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"unicode"
)

// Supported sandbox backends.
const (
	BackendDocker = "docker"
	BackendPodman = "podman"
	// BackendNone explicitly disables container isolation and runs the command
	// directly on the host. It exists for environments without a runtime.
	BackendNone = "none"
)

// Defaults applied by Normalize and BuildCommand.
const (
	DefaultBackend = BackendDocker
	DefaultNetwork = "none"
	DefaultTmpfs   = "/tmp:rw,noexec,nosuid,nodev"
)

// Sentinel errors for callers that want to distinguish failure classes.
var (
	ErrUnsupportedBackend = errors.New("sandbox: unsupported backend")
	ErrUnsafeExtraArg     = errors.New("sandbox: unsafe extra argument")
	ErrInvalidConfig      = errors.New("sandbox: invalid config")
)

// Mount describes a bind mount into the container. Target must be an absolute
// container path. ReadOnly appends ":ro" to the volume specification.
type Mount struct {
	Source   string
	Target   string
	ReadOnly bool
}

// Config describes a container invocation. The zero value is not runnable
// because Image and Command are required for container backends. Backend
// defaults to "docker" and Network defaults to "none" (no container network).
type Config struct {
	Backend      string   // "docker" (default when empty), "podman", or "none"
	Image        string   // container image reference; required unless Backend is "none"
	Network      string   // container network mode; empty means DefaultNetwork ("none")
	ReadOnly     bool     // add --read-only (root filesystem read-only)
	Mounts       []Mount  // bind mounts in order
	EnvAllowlist []string // variable names passed via bare --env NAME; never values
	Memory       string   // optional --memory value, e.g. "512m"
	CPUs         string   // optional --cpus value, e.g. "1.5"
	PidsLimit    int      // optional --pids-limit value; <= 0 omits the flag (negative is invalid)
	Tmpfs        string   // --tmpfs specification; empty means DefaultTmpfs
	WorkingDir   string   // optional container working directory (absolute)
	User         string   // optional container user/uid[:group/gid]
	Command      []string // command to run inside the container; required
	ExtraArgs    []string // self-contained "--flag" or "--flag=value" container options
}

var (
	envNameRE  = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	userRE     = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]*(?::[A-Za-z0-9_][A-Za-z0-9_.-]*)?$`)
	memoryRE   = regexp.MustCompile(`^[0-9]+(?:[bB]|[kKmMgG](?:[bB]|[iI][bB])?)?$`)
	cpusRE     = regexp.MustCompile(`^[0-9]+(?:\.[0-9]+)?$`)
	digitsOnly = func(r rune) bool { return r >= '0' && r <= '9' }
)

// ExtraArgs may not undo the hardening flags or smuggle volume/env/user
// configuration that belongs in the explicit Config fields. Each ExtraArgs
// entry must be a single "--flag=value" token, or one of the boolean flags in
// standaloneExtraFlags. Requiring "=" for value-taking flags prevents a
// dangling flag from consuming the image or command as its value.
var standaloneExtraFlags = map[string]struct{}{
	"--init":                  {},
	"--quiet":                 {},
	"--no-healthcheck":        {},
	"--oom-kill-disable":      {},
	"--disable-content-trust": {},
	"--sig-proxy":             {},
}

var deniedExtraFlags = map[string]struct{}{
	"--add-host":           {},
	"--cap-add":            {},
	"--cgroup-parent":      {},
	"--cgroupns":           {},
	"--detach":             {},
	"--device":             {},
	"--device-cgroup-rule": {},
	"--entrypoint":         {},
	"--env":                {},
	"--env-file":           {},
	"--gpus":               {},
	"--ipc":                {},
	"--link":               {},
	"--mount":              {},
	"--net":                {},
	"--network":            {},
	"--pid":                {},
	"--privileged":         {},
	"--publish":            {},
	"--publish-all":        {},
	"--read-only":          {},
	"--restart":            {},
	"--runtime":            {},
	"--security-opt":       {},
	"--sysctl":             {},
	"--tmpfs":              {},
	"--user":               {},
	"--userns":             {},
	"--uts":                {},
	"--volume":             {},
	"--volumes-from":       {},
	"--workdir":            {},
}

func normalizeBackend(backend string) string {
	return strings.ToLower(strings.Trim(backend, " "))
}

// Normalize returns a deep copy of cfg with defaults applied: Backend
// defaults to "docker", Network to "none", and Tmpfs to DefaultTmpfs. Backend
// and Network are trimmed; Backend is lower-cased. Image and other fields keep
// their exact values so validation can reject stray whitespace.
func Normalize(cfg Config) Config {
	out := cfg
	out.Backend = normalizeBackend(out.Backend)
	if out.Backend == "" {
		out.Backend = DefaultBackend
	}
	// Trim only ASCII spaces so embedded newlines or tabs reach validation
	// instead of being silently normalized away.
	out.Network = strings.Trim(out.Network, " ")
	if out.Network == "" {
		out.Network = DefaultNetwork
	}
	if out.Tmpfs == "" {
		out.Tmpfs = DefaultTmpfs
	}
	out.Mounts = append([]Mount(nil), cfg.Mounts...)
	out.EnvAllowlist = append([]string(nil), cfg.EnvAllowlist...)
	out.Command = append([]string(nil), cfg.Command...)
	out.ExtraArgs = append([]string(nil), cfg.ExtraArgs...)
	return out
}

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalidConfig, fmt.Sprintf(format, args...))
}

func hasControl(value string) bool {
	return strings.ContainsFunc(value, unicode.IsControl)
}

func hasSpaceOrControl(value string) bool {
	return strings.ContainsFunc(value, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r)
	})
}

func validateNoControl(value, field string) error {
	if hasControl(value) {
		return invalid("%s must not contain control characters", field)
	}
	return nil
}

func validateImage(image string) error {
	if image == "" {
		return invalid("image is required")
	}
	if image != strings.TrimSpace(image) {
		return invalid("image must not have leading or trailing whitespace")
	}
	if strings.HasPrefix(image, "-") {
		return invalid("image must not start with '-'")
	}
	if hasSpaceOrControl(image) {
		return invalid("image must not contain whitespace or control characters")
	}
	return nil
}

func validateNetwork(network string) error {
	if network == "" {
		return invalid("network must not be empty")
	}
	if strings.HasPrefix(network, "-") {
		return invalid("network must not start with '-'")
	}
	if hasSpaceOrControl(network) {
		return invalid("network must not contain whitespace or control characters")
	}
	return nil
}

func isWindowsDrivePath(value string) bool {
	if len(value) < 3 || value[1] != ':' {
		return false
	}
	c := value[0]
	if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) {
		return false
	}
	return value[2] == '\\' || value[2] == '/'
}

func validateTargetPath(value, field string) error {
	if value == "" {
		return invalid("%s is required", field)
	}
	if !strings.HasPrefix(value, "/") {
		return invalid("%s must be an absolute container path", field)
	}
	if value == "/" {
		return invalid("%s must not be the container root", field)
	}
	if err := validateNoControl(value, field); err != nil {
		return err
	}
	for _, segment := range strings.Split(value, "/") {
		if segment == ".." {
			return invalid("%s must not contain '..'", field)
		}
	}
	return nil
}

func validateMount(source, target string) error {
	if source == "" {
		return invalid("mount source is required")
	}
	if target == "" {
		return invalid("mount target is required")
	}
	if strings.HasPrefix(source, "-") {
		return invalid("mount source %q must not start with '-'", source)
	}
	if err := validateNoControl(source, "mount source"); err != nil {
		return err
	}
	if strings.Contains(source, ":") && !isWindowsDrivePath(source) {
		return invalid("mount source %q must not contain ':' (except a Windows drive prefix)", source)
	}
	if strings.ContainsAny(target, ":,") {
		return invalid("mount target %q must not contain ':' or ','", target)
	}
	if err := validateTargetPath(target, "mount target"); err != nil {
		return err
	}
	first := strings.SplitN(strings.TrimPrefix(target, "/"), "/", 2)[0]
	switch first {
	case "proc", "sys", "dev":
		return invalid("mount target %q may not shadow /%s", target, first)
	}
	return nil
}

func validateTmpfs(spec string) error {
	if spec == "" {
		return invalid("tmpfs specification must not be empty")
	}
	if strings.HasPrefix(spec, "-") {
		return invalid("tmpfs specification must not start with '-'")
	}
	if hasSpaceOrControl(spec) {
		return invalid("tmpfs specification must not contain whitespace or control characters")
	}
	pathPart := spec
	if idx := strings.IndexByte(spec, ':'); idx >= 0 {
		pathPart = spec[:idx]
		if pathPart == "" {
			return invalid("tmpfs specification %q has no mount path", spec)
		}
	}
	if err := validateTargetPath(pathPart, "tmpfs path"); err != nil {
		return err
	}
	return nil
}

func validateWorkingDir(dir string) error {
	if dir == "" {
		return nil
	}
	return validateTargetPath(dir, "working directory")
}

func validateUser(user string) error {
	if user == "" {
		return nil
	}
	if !userRE.MatchString(user) {
		return invalid("user %q must be name or uid, optionally followed by :group or :gid", user)
	}
	return nil
}

func validateMemory(memory string) error {
	if memory == "" {
		return nil
	}
	if !memoryRE.MatchString(memory) {
		return invalid("memory %q must be a positive size like 512m, 512mb, or 1g", memory)
	}
	digits := memory
	if idx := strings.IndexFunc(memory, func(r rune) bool { return !digitsOnly(r) }); idx >= 0 {
		digits = memory[:idx]
	}
	if strings.Trim(digits, "0") == "" {
		return invalid("memory %q must be greater than zero", memory)
	}
	return nil
}

func validateCPUs(cpus string) error {
	if cpus == "" {
		return nil
	}
	if !cpusRE.MatchString(cpus) {
		return invalid("cpus %q must be a positive number like 1, 0.5, or 2.0", cpus)
	}
	value, err := strconv.ParseFloat(cpus, 64)
	if err != nil || value <= 0 {
		return invalid("cpus %q must be greater than zero", cpus)
	}
	return nil
}

func validateEnvAllowlist(names []string) error {
	for _, name := range names {
		if !envNameRE.MatchString(name) {
			return invalid("env allowlist entry %q must be a valid environment variable name", name)
		}
	}
	return nil
}

func validateMounts(mounts []Mount) error {
	for i, mount := range mounts {
		if err := validateMount(mount.Source, mount.Target); err != nil {
			return invalid("mount %d: %s", i, strings.TrimPrefix(err.Error(), ErrInvalidConfig.Error()+": "))
		}
	}
	return nil
}

func validateExtraArgs(args []string) error {
	for _, arg := range args {
		if arg == "" || arg == "--" || !strings.HasPrefix(arg, "--") {
			return fmt.Errorf("%w: %q must be a self-contained --flag or --flag=value token", ErrUnsafeExtraArg, arg)
		}
		if hasControl(arg) {
			return fmt.Errorf("%w: %q contains control characters", ErrUnsafeExtraArg, arg)
		}
		name := arg
		if idx := strings.IndexByte(arg, '='); idx >= 0 {
			name = arg[:idx]
		}
		if strings.ContainsFunc(name, unicode.IsSpace) {
			return fmt.Errorf("%w: %q must use --flag=value instead of a space-separated value", ErrUnsafeExtraArg, arg)
		}
		lower := strings.ToLower(name)
		if _, denied := deniedExtraFlags[lower]; denied {
			return fmt.Errorf("%w: %q would weaken sandbox isolation or must be set through Config", ErrUnsafeExtraArg, name)
		}
		if !strings.Contains(arg, "=") {
			if _, ok := standaloneExtraFlags[lower]; !ok {
				return fmt.Errorf("%w: %q has no value; use --flag=value or a known boolean flag", ErrUnsafeExtraArg, name)
			}
		}
	}
	return nil
}

func validateCommand(command []string) error {
	if len(command) == 0 {
		return invalid("command is required")
	}
	if command[0] == "" {
		return invalid("command executable must not be empty")
	}
	for i, arg := range command {
		if strings.IndexByte(arg, 0) >= 0 {
			return invalid("command argument %d must not contain NUL", i)
		}
	}
	return nil
}

func validateNormalized(cfg Config) error {
	switch cfg.Backend {
	case BackendDocker, BackendPodman:
		// Continue with full container validation.
	case BackendNone:
		// Container-only fields are ignored when the caller explicitly opted
		// out of container isolation.
		return validateCommand(cfg.Command)
	default:
		return fmt.Errorf("%w: %q (use %q, %q, or %q)", ErrUnsupportedBackend, cfg.Backend, BackendDocker, BackendPodman, BackendNone)
	}

	if err := validateImage(cfg.Image); err != nil {
		return err
	}
	if err := validateNetwork(cfg.Network); err != nil {
		return err
	}
	if err := validateMounts(cfg.Mounts); err != nil {
		return err
	}
	if err := validateEnvAllowlist(cfg.EnvAllowlist); err != nil {
		return err
	}
	if cfg.PidsLimit < 0 {
		return invalid("pids limit must not be negative")
	}
	if err := validateMemory(cfg.Memory); err != nil {
		return err
	}
	if err := validateCPUs(cfg.CPUs); err != nil {
		return err
	}
	if err := validateTmpfs(cfg.Tmpfs); err != nil {
		return err
	}
	if err := validateWorkingDir(cfg.WorkingDir); err != nil {
		return err
	}
	if err := validateUser(cfg.User); err != nil {
		return err
	}
	if err := validateExtraArgs(cfg.ExtraArgs); err != nil {
		return err
	}
	return validateCommand(cfg.Command)
}

// Validate applies defaults (see Normalize) and checks cfg for unsafe or
// malformed values. For the "none" backend only Command is validated.
func Validate(cfg Config) error {
	return validateNormalized(Normalize(cfg))
}

// BuildCommand validates cfg and returns the container argv. It never reads
// or embeds environment values: allowlisted names are emitted as bare
// `--env NAME` pairs so the engine inherits them from the launcher's process
// environment. The returned slice is freshly allocated.
//
// For Backend "none", BuildCommand returns a copy of cfg.Command unchanged.
func BuildCommand(cfg Config) ([]string, error) {
	norm := Normalize(cfg)
	if err := validateNormalized(norm); err != nil {
		return nil, err
	}
	if norm.Backend == BackendNone {
		return append([]string(nil), norm.Command...), nil
	}

	args := make([]string, 0, 24+2*len(norm.Mounts)+2*len(norm.EnvAllowlist)+len(norm.ExtraArgs)+len(norm.Command))
	args = append(args, norm.Backend, "run", "--rm", "-i")
	args = append(args, "--network", norm.Network)
	if norm.ReadOnly {
		args = append(args, "--read-only")
	}
	args = append(args, "--cap-drop", "ALL", "--security-opt", "no-new-privileges")
	if norm.PidsLimit > 0 {
		args = append(args, "--pids-limit", strconv.Itoa(norm.PidsLimit))
	}
	if norm.Memory != "" {
		args = append(args, "--memory", norm.Memory)
	}
	if norm.CPUs != "" {
		args = append(args, "--cpus", norm.CPUs)
	}
	args = append(args, "--tmpfs", norm.Tmpfs)
	if norm.WorkingDir != "" {
		args = append(args, "--workdir", norm.WorkingDir)
	}
	if norm.User != "" {
		args = append(args, "--user", norm.User)
	}
	for _, mount := range norm.Mounts {
		spec := mount.Source + ":" + mount.Target
		if mount.ReadOnly {
			spec += ":ro"
		}
		args = append(args, "-v", spec)
	}
	seenEnv := make(map[string]struct{}, len(norm.EnvAllowlist))
	for _, name := range norm.EnvAllowlist {
		if _, dup := seenEnv[name]; dup {
			continue
		}
		seenEnv[name] = struct{}{}
		args = append(args, "--env", name)
	}
	args = append(args, norm.ExtraArgs...)
	args = append(args, norm.Image)
	args = append(args, norm.Command...)
	return args, nil
}

// Available reports whether backend can be launched on this host. It checks
// only for the backend binary with exec.LookPath (or ctx cancellation); it
// does not start the container engine. Backend "none" is always available;
// an empty backend means "docker".
func Available(ctx context.Context, backend string) (bool, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	name := normalizeBackend(backend)
	if name == "" {
		name = DefaultBackend
	}
	switch name {
	case BackendNone:
		return true, nil
	case BackendDocker, BackendPodman:
		if _, err := exec.LookPath(name); err != nil {
			if errors.Is(err, exec.ErrNotFound) {
				return false, nil
			}
			return false, fmt.Errorf("sandbox: locate %s: %w", name, err)
		}
		return true, nil
	default:
		return false, fmt.Errorf("%w: %q", ErrUnsupportedBackend, backend)
	}
}

// PlatformNote returns a short platform-specific caveat for running backend
// on the current operating system.
func PlatformNote(backend string) string {
	return PlatformNoteFor(runtime.GOOS, backend)
}

// PlatformNoteFor is PlatformNote with an explicit GOOS value, for callers
// that present diagnostics for another platform and for tests.
func PlatformNoteFor(goos, backend string) string {
	name := normalizeBackend(backend)
	if name == "" {
		name = DefaultBackend
	}
	switch name {
	case BackendNone:
		return `backend "none" runs the command directly on the host with no container isolation: no network, filesystem, capability, user, or resource restrictions apply.`
	case BackendDocker, BackendPodman:
		// Continue below.
	default:
		return fmt.Sprintf("unknown sandbox backend %q: no platform note available", backend)
	}

	label := "Docker"
	if name == BackendPodman {
		label = "Podman"
	}
	switch goos {
	case "windows":
		return fmt.Sprintf("%s on Windows requires a Linux container runtime such as Docker Desktop with WSL 2 or a Podman machine; bind-mount sources use Windows paths (for example C:\\work:/work:ro) that the runtime must share, and --network none applies inside the Linux VM.", label)
	case "darwin":
		return fmt.Sprintf("%s on macOS runs Linux containers inside a VM (Docker Desktop, Colima, or a Podman machine); bind mounts cross the VM filesystem boundary and may be slower, and --network none applies inside the VM.", label)
	case "linux":
		if name == BackendPodman {
			return "Podman on Linux is typically rootless with user namespaces; bind-mount ownership maps to the invoking host user, and --network none applies to the container network namespace."
		}
		return "Docker on Linux shares the host kernel through namespaces and cgroups; prefer rootless Docker or a dedicated user because bind-mount ownership is not remapped by default, and --network none applies to the container network namespace."
	default:
		return fmt.Sprintf("%s on %s requires a working container runtime; --network none, capability drop, and no-new-privileges are enforced by the container engine.", label, goos)
	}
}

// Launcher runs a Config with stdio wiring. Env is passed to the launcher
// process; leave it nil to inherit the current process environment so that
// bare `--env NAME` entries can resolve allowlisted values without placing
// them on argv.
type Launcher struct {
	Config Config
	Dir    string
	Env    []string
	Stdin  io.Reader
	Stdout io.Writer
	Stderr io.Writer
}

// Command validates the config and constructs (but does not start) the
// exec.Cmd for it. A missing backend binary is not reported here; it surfaces
// from Run.
func (l Launcher) Command(ctx context.Context) (*exec.Cmd, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	argv, err := BuildCommand(l.Config)
	if err != nil {
		return nil, err
	}
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Dir = l.Dir
	if l.Env != nil {
		cmd.Env = append([]string(nil), l.Env...)
	}
	cmd.Stdin = l.Stdin
	cmd.Stdout = l.Stdout
	cmd.Stderr = l.Stderr
	return cmd, nil
}

// Run starts the command and waits for it to finish. The returned error wraps
// the underlying exec error, so errors.Is(err, exec.ErrNotFound) and
// *exec.ExitError checks continue to work. A missing executable matches both
// exec.ErrNotFound and fs.ErrNotExist on every platform.
func (l Launcher) Run(ctx context.Context) error {
	cmd, err := l.Command(ctx)
	if err != nil {
		return err
	}
	if err := cmd.Run(); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("sandbox: run %q: %w: %w", cmd.Args[0], exec.ErrNotFound, err)
		}
		return fmt.Errorf("sandbox: run %q: %w", cmd.Args[0], err)
	}
	return nil
}
