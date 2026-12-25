package sandbox

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

func TestBuildCommandFullDockerArgv(t *testing.T) {
	cfg := Config{
		Backend: "docker",
		Image:   "alpine:3.20",
		// Network intentionally empty to exercise the "none" default.
		ReadOnly: true,
		Mounts: []Mount{
			{Source: "/host/src", Target: "/work", ReadOnly: true},
			{Source: `C:\host\data`, Target: "/data"},
		},
		EnvAllowlist: []string{"OPENAI_API_KEY", "LOG_LEVEL", "OPENAI_API_KEY"},
		Memory:       "256m",
		CPUs:         "1.5",
		PidsLimit:    128,
		Tmpfs:        "/tmp:rw,noexec,nosuid,size=64m",
		WorkingDir:   "/work",
		User:         "1000:1000",
		Command:      []string{"sh", "-c", "echo hi"},
		ExtraArgs:    []string{"--label=mcpproof", "--init"},
	}
	want := []string{
		"docker", "run", "--rm", "-i",
		"--network", "none",
		"--read-only",
		"--cap-drop", "ALL",
		"--security-opt", "no-new-privileges",
		"--pids-limit", "128",
		"--memory", "256m",
		"--cpus", "1.5",
		"--tmpfs", "/tmp:rw,noexec,nosuid,size=64m",
		"--workdir", "/work",
		"--user", "1000:1000",
		"-v", "/host/src:/work:ro",
		"-v", `C:\host\data:/data`,
		"--env", "OPENAI_API_KEY",
		"--env", "LOG_LEVEL",
		"--label=mcpproof",
		"--init",
		"alpine:3.20", "sh", "-c", "echo hi",
	}
	got, err := BuildCommand(cfg)
	if err != nil {
		t.Fatalf("BuildCommand: %v", err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("argv mismatch\n got: %#v\nwant: %#v", got, want)
	}
}

func TestBuildCommandDefaults(t *testing.T) {
	argv, err := BuildCommand(Config{
		Image:   "busybox:1.36",
		Command: []string{"echo", "ok"},
	})
	if err != nil {
		t.Fatalf("BuildCommand: %v", err)
	}
	want := []string{
		"docker", "run", "--rm", "-i",
		"--network", "none",
		"--cap-drop", "ALL",
		"--security-opt", "no-new-privileges",
		"--tmpfs", DefaultTmpfs,
		"busybox:1.36", "echo", "ok",
	}
	if !reflect.DeepEqual(argv, want) {
		t.Fatalf("default argv mismatch\n got: %#v\nwant: %#v", argv, want)
	}
	for _, arg := range argv {
		if arg == "--read-only" || arg == "--memory" || arg == "--cpus" || arg == "--pids-limit" {
			t.Fatalf("unexpected optional flag %q in default argv %#v", arg, argv)
		}
	}

	podman, err := BuildCommand(Config{
		Backend: " Podman ",
		Image:   "docker.io/library/alpine:3.20",
		Mounts:  []Mount{{Source: "/host", Target: "/data"}},
		Command: []string{"true"},
	})
	if err != nil {
		t.Fatalf("podman BuildCommand: %v", err)
	}
	if podman[0] != "podman" || podman[1] != "run" {
		t.Fatalf("podman argv prefix = %#v", podman[:2])
	}
	if !contains(podman, "-v") || !contains(podman, "/host:/data") {
		t.Fatalf("rw mount missing from podman argv: %#v", podman)
	}
	if contains(podman, "/host:/data:ro") || contains(podman, "--read-only") {
		t.Fatalf("unexpected read-only setting in podman argv: %#v", podman)
	}
}

func TestBuildCommandDoesNotAliasConfig(t *testing.T) {
	cfg := Config{
		Image:        "alpine:3.20",
		ReadOnly:     true,
		Mounts:       []Mount{{Source: "/host", Target: "/data", ReadOnly: true}},
		EnvAllowlist: []string{"LOG_LEVEL"},
		Command:      []string{"sh", "-c", "echo hi"},
		ExtraArgs:    []string{"--init"},
	}
	first, err := BuildCommand(cfg)
	if err != nil {
		t.Fatalf("BuildCommand: %v", err)
	}
	snapshot := append([]string(nil), first...)
	first[0] = "mutated"
	first[len(first)-1] = "mutated"
	first = append(first, "extra")

	second, err := BuildCommand(cfg)
	if err != nil {
		t.Fatalf("second BuildCommand: %v", err)
	}
	if !reflect.DeepEqual(second, snapshot) {
		t.Fatalf("BuildCommand aliased previous result\n got: %#v\nwant: %#v", second, snapshot)
	}
	if !reflect.DeepEqual(cfg.Command, []string{"sh", "-c", "echo hi"}) {
		t.Fatalf("cfg.Command mutated: %#v", cfg.Command)
	}

	norm := Normalize(cfg)
	norm.Mounts[0].Source = "/changed"
	norm.EnvAllowlist[0] = "CHANGED"
	norm.Command[0] = "changed"
	norm.ExtraArgs[0] = "--changed"
	if cfg.Mounts[0].Source != "/host" || cfg.EnvAllowlist[0] != "LOG_LEVEL" || cfg.Command[0] != "sh" || cfg.ExtraArgs[0] != "--init" {
		t.Fatalf("Normalize aliased cfg slices: %#v", cfg)
	}
}

func TestBuildCommandNeverPutsEnvValuesOnArgv(t *testing.T) {
	const secret = "sk-test-env-value-should-never-appear-0001"
	t.Setenv("OPENAI_API_KEY", secret)
	t.Setenv("CUSTOM_PASSWORD", "another-secret-value-0002")
	argv, err := BuildCommand(Config{
		Image:        "alpine:3.20",
		EnvAllowlist: []string{"OPENAI_API_KEY", "CUSTOM_PASSWORD", "HOME"},
		Command:      []string{"env"},
	})
	if err != nil {
		t.Fatalf("BuildCommand: %v", err)
	}
	for i := 0; i < len(argv); i++ {
		if argv[i] == "--env" {
			if i+1 >= len(argv) {
				t.Fatalf("--env without a name at %d", i)
			}
			name := argv[i+1]
			if !envNameRE.MatchString(name) {
				t.Fatalf("--env value %q is not a bare variable name", name)
			}
			if strings.Contains(argv[i+1], "=") {
				t.Fatalf("--env carries an inline value: %q", argv[i+1])
			}
		}
	}
	joined := strings.Join(argv, "\x00")
	for _, value := range []string{secret, "another-secret-value-0002", os.Getenv("HOME")} {
		if value != "" && strings.Contains(joined, value) {
			t.Fatalf("argv leaked environment value %q: %#v", value, argv)
		}
	}
	for _, want := range []string{"--env", "OPENAI_API_KEY", "--env", "CUSTOM_PASSWORD", "--env", "HOME"} {
		if !contains(argv, want) {
			t.Fatalf("argv missing %q: %#v", want, argv)
		}
	}
}

func TestValidateBackends(t *testing.T) {
	valid := Config{Image: "alpine:3.20", Command: []string{"true"}}
	if err := Validate(valid); err != nil {
		t.Fatalf("Validate valid: %v", err)
	}
	upper := Config{Backend: "DOCKER", Image: "alpine:3.20", Command: []string{"true"}}
	if err := Validate(upper); err != nil {
		t.Fatalf("Validate case-insensitive backend: %v", err)
	}

	for _, backend := range []string{"docker", "podman", ""} {
		_, err := BuildCommand(Config{Backend: backend, Command: []string{"true"}})
		if err == nil {
			t.Fatalf("backend %q without image should fail", backend)
		}
		if !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("backend %q error = %v, want ErrInvalidConfig", backend, err)
		}
	}

	_, err := BuildCommand(Config{Backend: "runc", Image: "alpine:3.20", Command: []string{"true"}})
	if !errors.Is(err, ErrUnsupportedBackend) {
		t.Fatalf("unsupported backend error = %v, want ErrUnsupportedBackend", err)
	}
	_, err = BuildCommand(Config{Backend: "docker", Image: "alpine:3.20"})
	if !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("missing command error = %v, want ErrInvalidConfig", err)
	}
	for _, backend := range []string{"docker\n", "docker\t", "docker --privileged"} {
		_, err := BuildCommand(Config{Backend: backend, Image: "alpine:3.20", Command: []string{"true"}})
		if !errors.Is(err, ErrUnsupportedBackend) {
			t.Errorf("backend %q error = %v, want ErrUnsupportedBackend", backend, err)
		}
	}
}

func TestBuildCommandBackendNone(t *testing.T) {
	cfg := Config{
		Backend: "none",
		Command: []string{"/usr/bin/env", "sh", "-c", "echo ok"},
	}
	argv, err := BuildCommand(cfg)
	if err != nil {
		t.Fatalf("BuildCommand none: %v", err)
	}
	if !reflect.DeepEqual(argv, cfg.Command) {
		t.Fatalf("none argv = %#v, want %#v", argv, cfg.Command)
	}
	argv[0] = "mutated"
	if cfg.Command[0] != "/usr/bin/env" {
		t.Fatalf("none argv aliases cfg.Command: %#v", cfg.Command)
	}

	// Container-only fields are ignored for backend none.
	ignored, err := BuildCommand(Config{
		Backend:      "none",
		Image:        "ignored",
		Network:      "not a valid network",
		EnvAllowlist: []string{"BAD NAME"},
		ExtraArgs:    []string{"--privileged"},
		Command:      []string{"echo", "hi"},
	})
	if err != nil {
		t.Fatalf("backend none ignored container fields: %v", err)
	}
	if !reflect.DeepEqual(ignored, []string{"echo", "hi"}) {
		t.Fatalf("backend none argv = %#v", ignored)
	}

	if _, err := BuildCommand(Config{Backend: "none"}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("backend none without command error = %v, want ErrInvalidConfig", err)
	}
	if _, err := BuildCommand(Config{Backend: "none", Command: []string{""}}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("backend none empty executable error = %v, want ErrInvalidConfig", err)
	}
}

func TestImageValidation(t *testing.T) {
	valid := []string{
		"alpine",
		"alpine:3.20",
		"ghcr.io/org/image@sha256:" + strings.Repeat("a", 64),
		"localhost:5000/repo/image:tag",
		`registry.example.com/team/image:v1.2.3`,
	}
	for _, image := range valid {
		if _, err := BuildCommand(Config{Image: image, Command: []string{"true"}}); err != nil {
			t.Errorf("image %q rejected: %v", image, err)
		}
	}
	invalid := []string{
		"",
		" alpine",
		"alpine ",
		"-alpine",
		"--privileged",
		"alpine 3.20",
		"alpine\n:latest",
		"alpine\t:latest",
		"alpine\x00",
	}
	for _, image := range invalid {
		_, err := BuildCommand(Config{Image: image, Command: []string{"true"}})
		if err == nil {
			t.Errorf("image %q accepted, want error", image)
			continue
		}
		if !errors.Is(err, ErrInvalidConfig) {
			t.Errorf("image %q error = %v, want ErrInvalidConfig", image, err)
		}
	}
}

func TestNetworkValidation(t *testing.T) {
	valid := map[string]string{
		"":            "none",
		"   ":         "none",
		"none":        "none",
		"bridge":      "bridge",
		"proof-net":   "proof-net",
		"my_net.1234": "my_net.1234",
	}
	for network, want := range valid {
		argv, err := BuildCommand(Config{Image: "alpine:3.20", Network: network, Command: []string{"true"}})
		if err != nil {
			t.Errorf("network %q rejected: %v", network, err)
			continue
		}
		idx := indexOf(argv, "--network")
		if idx < 0 || idx+1 >= len(argv) || argv[idx+1] != want {
			t.Errorf("network %q argv = %#v, want --network %q", network, argv, want)
		}
	}
	for _, network := range []string{"-none", "no ne", "none\n", "bridge\x00", "--network=host"} {
		_, err := BuildCommand(Config{Image: "alpine:3.20", Network: network, Command: []string{"true"}})
		if err == nil {
			t.Errorf("network %q accepted, want error", network)
			continue
		}
		if !errors.Is(err, ErrInvalidConfig) {
			t.Errorf("network %q error = %v, want ErrInvalidConfig", network, err)
		}
	}
}

func TestMountValidation(t *testing.T) {
	valid := []Mount{
		{Source: "/host/src", Target: "/work", ReadOnly: true},
		{Source: "/host/data", Target: "/data"},
		{Source: `C:\Users\me\project`, Target: "/project", ReadOnly: true},
		{Source: `D:/work/data`, Target: "/data/read only"},
		{Source: `\\server\share\dir`, Target: "/mnt/share"},
		{Source: "/host/a", Target: "/var/lib/data"},
	}
	for _, mount := range valid {
		argv, err := BuildCommand(Config{Image: "alpine:3.20", Mounts: []Mount{mount}, Command: []string{"true"}})
		if err != nil {
			t.Errorf("mount %+v rejected: %v", mount, err)
			continue
		}
		spec := mount.Source + ":" + mount.Target
		if mount.ReadOnly {
			spec += ":ro"
		}
		if !contains(argv, "-v") || !contains(argv, spec) {
			t.Errorf("mount %+v argv missing -v %q: %#v", mount, spec, argv)
		}
	}

	invalid := []Mount{
		{Source: "", Target: "/data"},
		{Source: "/host", Target: ""},
		{Source: "-host", Target: "/data"},
		{Source: "/host:/other", Target: "/data"},
		{Source: "host:ro", Target: "/data"},
		{Source: "/host\n", Target: "/data"},
		{Source: "/host", Target: "data"},
		{Source: "/host", Target: "/"},
		{Source: "/host", Target: "/data:ro"},
		{Source: "/host", Target: "/data,rw"},
		{Source: "/host", Target: "/work/../etc"},
		{Source: "/host", Target: "/proc"},
		{Source: "/host", Target: "/proc/self"},
		{Source: "/host", Target: "/sys/fs"},
		{Source: "/host", Target: "/dev/shm"},
		{Source: "/host", Target: "/data\n"},
	}
	for _, mount := range invalid {
		_, err := BuildCommand(Config{Image: "alpine:3.20", Mounts: []Mount{mount}, Command: []string{"true"}})
		if err == nil {
			t.Errorf("mount %+v accepted, want error", mount)
			continue
		}
		if !errors.Is(err, ErrInvalidConfig) {
			t.Errorf("mount %+v error = %v, want ErrInvalidConfig", mount, err)
		}
	}
}

func TestEnvAllowlistValidation(t *testing.T) {
	argv, err := BuildCommand(Config{
		Image:        "alpine:3.20",
		EnvAllowlist: []string{"PATH", "OPENAI_API_KEY", "PATH", "_PRIVATE", "lower_case_1"},
		Command:      []string{"true"},
	})
	if err != nil {
		t.Fatalf("BuildCommand: %v", err)
	}
	envIdx := []int{}
	for i, arg := range argv {
		if arg == "--env" {
			envIdx = append(envIdx, i)
		}
	}
	if len(envIdx) != 4 {
		t.Fatalf("expected four --env pairs (deduplicated), got %d in %#v", len(envIdx), argv)
	}
	wantNames := []string{"PATH", "OPENAI_API_KEY", "_PRIVATE", "lower_case_1"}
	for i, idx := range envIdx {
		if argv[idx+1] != wantNames[i] {
			t.Errorf("env pair %d = %q, want %q", i, argv[idx+1], wantNames[i])
		}
	}
	for _, name := range []string{"", "1FOO", "FOO=BAR", "FOO BAR", "FOO-BAR", "FOO\n", "A;rm", "FOO\x00"} {
		_, err := BuildCommand(Config{Image: "alpine:3.20", EnvAllowlist: []string{name}, Command: []string{"true"}})
		if err == nil {
			t.Errorf("env allowlist %q accepted, want error", name)
			continue
		}
		if !errors.Is(err, ErrInvalidConfig) {
			t.Errorf("env allowlist %q error = %v, want ErrInvalidConfig", name, err)
		}
	}
}

func TestExtraArgsValidation(t *testing.T) {
	allowed := []string{
		"--label=mcpproof",
		"--label=has space in value",
		"--init",
		"--pull=never",
		"--hostname=sandbox",
		"--name=proof-run",
		"--memory-swap=512m",
		"--no-healthcheck",
	}
	argv, err := BuildCommand(Config{
		Image:     "alpine:3.20",
		ExtraArgs: allowed,
		Command:   []string{"true"},
	})
	if err != nil {
		t.Fatalf("allowed ExtraArgs rejected: %v", err)
	}
	imageIdx := indexOf(argv, "alpine:3.20")
	for i, arg := range allowed {
		idx := indexOf(argv, arg)
		if idx < 0 || idx >= imageIdx {
			t.Fatalf("ExtraArg %q missing or after image in %#v", arg, argv)
		}
		if i > 0 && idx <= indexOf(argv, allowed[i-1]) {
			t.Fatalf("ExtraArgs out of order in %#v", argv)
		}
	}
	if imageIdx < 0 || imageIdx != len(argv)-2 || argv[len(argv)-1] != "true" {
		t.Fatalf("image/command not at end of argv: %#v", argv)
	}
	// The hardened flags must retain their relative order and precede image.
	order := []string{"--network", "none", "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--tmpfs", DefaultTmpfs}
	last := -1
	for _, token := range order {
		idx := indexOf(argv, token)
		if idx <= last || idx >= imageIdx {
			t.Fatalf("token %q out of expected order/front in %#v", token, argv)
		}
		last = idx
	}

	denied := []string{
		"--privileged",
		"--privileged=true",
		"--PRIVILEGED",
		"--cap-add=NET_ADMIN",
		"--cap-add",
		"--security-opt=seccomp=unconfined",
		"--security-opt=no-new-privileges",
		"--security-opt",
		"--network=host",
		"--net=host",
		"--pid=host",
		"--ipc=host",
		"--uts=host",
		"--userns=host",
		"--cgroupns=host",
		"--cgroup-parent=foo",
		"--device=/dev/sda",
		"--device-cgroup-rule=c 1:3 rwm",
		"--gpus=all",
		"--runtime=evil",
		"--sysctl=net.ipv4.ip_forward=1",
		"--add-host=evil.example:1.2.3.4",
		"--link=other",
		"--volume=/:/host",
		"--mount=type=bind,source=/,target=/host",
		"--volumes-from=other",
		"--tmpfs=/x",
		"--env=FOO",
		"--env-file=.env",
		"--publish=8080:80",
		"--publish-all",
		"--user=root",
		"--workdir=/",
		"--entrypoint=sh",
		"--read-only=false",
		"--read-only",
		"--restart=always",
		"--detach",
		"--detach=true",
		// Not self-contained --flag / --flag=value tokens.
		"-v",
		"-v/:/host",
		"-e",
		"-u",
		"-d",
		"-it",
		"-p8080:80",
		"--",
		"--label",
		"--label foo",
		"positional",
		"",
		"--privileged\nx",
		"--label=x\ty",
		"-- init",
	}
	for _, arg := range denied {
		_, err := BuildCommand(Config{Image: "alpine:3.20", ExtraArgs: []string{arg}, Command: []string{"true"}})
		if err == nil {
			t.Errorf("ExtraArg %q accepted, want error", arg)
			continue
		}
		if !errors.Is(err, ErrUnsafeExtraArg) {
			t.Errorf("ExtraArg %q error = %v, want ErrUnsafeExtraArg", arg, err)
		}
	}
	if !errors.Is(ErrUnsafeExtraArg, ErrUnsafeExtraArg) {
		t.Fatal("sentinel error broken")
	}
}

func TestResourceAndPathValidation(t *testing.T) {
	// PidsLimit
	argv, err := BuildCommand(Config{Image: "alpine:3.20", PidsLimit: 64, Command: []string{"true"}})
	if err != nil {
		t.Fatalf("PidsLimit 64: %v", err)
	}
	if idx := indexOf(argv, "--pids-limit"); idx < 0 || argv[idx+1] != "64" {
		t.Fatalf("--pids-limit missing in %#v", argv)
	}
	argv, err = BuildCommand(Config{Image: "alpine:3.20", PidsLimit: 0, Command: []string{"true"}})
	if err != nil {
		t.Fatalf("PidsLimit 0: %v", err)
	}
	if contains(argv, "--pids-limit") {
		t.Fatalf("PidsLimit 0 should omit --pids-limit: %#v", argv)
	}
	if _, err := BuildCommand(Config{Image: "alpine:3.20", PidsLimit: -1, Command: []string{"true"}}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("negative PidsLimit error = %v, want ErrInvalidConfig", err)
	}

	// Memory
	for _, memory := range []string{"512m", "512M", "1g", "1024", "512mb", "512MiB", "64k", "1gb", "512b", "2G"} {
		argv, err := BuildCommand(Config{Image: "alpine:3.20", Memory: memory, Command: []string{"true"}})
		if err != nil {
			t.Errorf("memory %q rejected: %v", memory, err)
			continue
		}
		if idx := indexOf(argv, "--memory"); idx < 0 || argv[idx+1] != memory {
			t.Errorf("memory %q not reflected in argv %#v", memory, argv)
		}
	}
	for _, memory := range []string{"0", "0m", "000", "-1g", "abc", "512 m", "1.5g", "512t", "512m\n", "m512"} {
		if _, err := BuildCommand(Config{Image: "alpine:3.20", Memory: memory, Command: []string{"true"}}); !errors.Is(err, ErrInvalidConfig) {
			t.Errorf("memory %q error = %v, want ErrInvalidConfig", memory, err)
		}
	}

	// CPUs
	for _, cpus := range []string{"1", "0.5", "2.0", "0.25", "16"} {
		argv, err := BuildCommand(Config{Image: "alpine:3.20", CPUs: cpus, Command: []string{"true"}})
		if err != nil {
			t.Errorf("cpus %q rejected: %v", cpus, err)
			continue
		}
		if idx := indexOf(argv, "--cpus"); idx < 0 || argv[idx+1] != cpus {
			t.Errorf("cpus %q not reflected in argv %#v", cpus, argv)
		}
	}
	for _, cpus := range []string{"0", "0.0", "-1", "abc", "1,5", ".5", "1.", "1e3", " 1", "1 ", "1.2.3"} {
		if _, err := BuildCommand(Config{Image: "alpine:3.20", CPUs: cpus, Command: []string{"true"}}); !errors.Is(err, ErrInvalidConfig) {
			t.Errorf("cpus %q error = %v, want ErrInvalidConfig", cpus, err)
		}
	}

	// Tmpfs
	for _, tmpfs := range []string{"/tmp", "/tmp:rw,noexec,nosuid,size=64m", "/run/work:rw,mode=1777"} {
		argv, err := BuildCommand(Config{Image: "alpine:3.20", Tmpfs: tmpfs, Command: []string{"true"}})
		if err != nil {
			t.Errorf("tmpfs %q rejected: %v", tmpfs, err)
			continue
		}
		if idx := indexOf(argv, "--tmpfs"); idx < 0 || argv[idx+1] != tmpfs {
			t.Errorf("tmpfs %q not reflected in argv %#v", tmpfs, argv)
		}
	}
	for _, tmpfs := range []string{"-/tmp", "/", "tmp", "/tmp/../etc", "/tmp space", "/tmp\n", "/tmp:rw\n", ":rw"} {
		if _, err := BuildCommand(Config{Image: "alpine:3.20", Tmpfs: tmpfs, Command: []string{"true"}}); !errors.Is(err, ErrInvalidConfig) {
			t.Errorf("tmpfs %q error = %v, want ErrInvalidConfig", tmpfs, err)
		}
	}

	// WorkingDir
	for _, dir := range []string{"/work", "/work dir", "/a/b-c_d"} {
		argv, err := BuildCommand(Config{Image: "alpine:3.20", WorkingDir: dir, Command: []string{"true"}})
		if err != nil {
			t.Errorf("workdir %q rejected: %v", dir, err)
			continue
		}
		if idx := indexOf(argv, "--workdir"); idx < 0 || argv[idx+1] != dir {
			t.Errorf("workdir %q not reflected in argv %#v", dir, argv)
		}
	}
	for _, dir := range []string{"work", "/", "/work/../etc", "/work\n", "-work"} {
		if _, err := BuildCommand(Config{Image: "alpine:3.20", WorkingDir: dir, Command: []string{"true"}}); !errors.Is(err, ErrInvalidConfig) {
			t.Errorf("workdir %q error = %v, want ErrInvalidConfig", dir, err)
		}
	}

	// User
	for _, user := range []string{"1000", "1000:1000", "app", "app:app", "1000:app", "svc_user-1.2:grp.1"} {
		argv, err := BuildCommand(Config{Image: "alpine:3.20", User: user, Command: []string{"true"}})
		if err != nil {
			t.Errorf("user %q rejected: %v", user, err)
			continue
		}
		if idx := indexOf(argv, "--user"); idx < 0 || argv[idx+1] != user {
			t.Errorf("user %q not reflected in argv %#v", user, argv)
		}
	}
	for _, user := range []string{"-1", "root:root:extra", "1000:", ":1000", "a b", "a;b", "root\n", "root:grp:extra"} {
		if _, err := BuildCommand(Config{Image: "alpine:3.20", User: user, Command: []string{"true"}}); !errors.Is(err, ErrInvalidConfig) {
			t.Errorf("user %q error = %v, want ErrInvalidConfig", user, err)
		}
	}
}

func TestCommandValidation(t *testing.T) {
	valid := [][]string{
		{"true"},
		{"sh", "-c", "echo hi"},
		{"echo", ""},
		{"python", "-c", "print('a b')"},
	}
	for _, command := range valid {
		argv, err := BuildCommand(Config{Image: "alpine:3.20", Command: command})
		if err != nil {
			t.Errorf("command %#v rejected: %v", command, err)
			continue
		}
		tail := argv[len(argv)-len(command):]
		if !reflect.DeepEqual(tail, command) {
			t.Errorf("command %#v tail = %#v", command, tail)
		}
	}
	invalid := [][]string{
		nil,
		{},
		{""},
		{"echo", "a\x00b"},
		{"\x00"},
	}
	for _, command := range invalid {
		_, err := BuildCommand(Config{Image: "alpine:3.20", Command: command})
		if err == nil {
			t.Errorf("command %#v accepted, want error", command)
			continue
		}
		if !errors.Is(err, ErrInvalidConfig) {
			t.Errorf("command %#v error = %v, want ErrInvalidConfig", command, err)
		}
	}
}

func TestAvailable(t *testing.T) {
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if ok, err := Available(canceled, "none"); ok || !errors.Is(err, context.Canceled) {
		t.Fatalf("Available(canceled, none) = %v, %v; want false, context.Canceled", ok, err)
	}
	if ok, err := Available(canceled, "docker"); ok || !errors.Is(err, context.Canceled) {
		t.Fatalf("Available(canceled, docker) = %v, %v; want false, context.Canceled", ok, err)
	}

	if ok, err := Available(context.Background(), "none"); !ok || err != nil {
		t.Fatalf("Available(none) = %v, %v; want true, nil", ok, err)
	}
	if ok, err := Available(context.Background(), "runc"); ok || !errors.Is(err, ErrUnsupportedBackend) {
		t.Fatalf("Available(runc) = %v, %v; want false, ErrUnsupportedBackend", ok, err)
	}

	emptyDir := t.TempDir()
	t.Setenv("PATH", emptyDir)
	for _, backend := range []string{"docker", "podman", ""} {
		ok, err := Available(context.Background(), backend)
		if err != nil {
			t.Fatalf("Available(empty PATH, %q) error: %v", backend, err)
		}
		if ok {
			t.Fatalf("Available(empty PATH, %q) = true, want false", backend)
		}
	}

	binDir := t.TempDir()
	writeFakeBinary(t, binDir, "docker")
	writeFakeBinary(t, binDir, "podman")
	t.Setenv("PATH", binDir)
	for _, backend := range []string{"docker", "podman", "DOCKER", ""} {
		ok, err := Available(context.Background(), backend)
		if err != nil || !ok {
			t.Fatalf("Available(fake PATH, %q) = %v, %v; want true, nil", backend, ok, err)
		}
	}
}

func writeFakeBinary(t *testing.T, dir, name string) {
	t.Helper()
	path := filepath.Join(dir, name)
	content := "#!/bin/sh\nexit 0\n"
	if runtime.GOOS == "windows" {
		path += ".exe"
		content = "fake"
	}
	if err := os.WriteFile(path, []byte(content), 0o755); err != nil {
		t.Fatalf("write fake binary %s: %v", path, err)
	}
}

func TestPlatformNotes(t *testing.T) {
	cases := []struct {
		goos    string
		backend string
		wants   []string
	}{
		{"windows", "docker", []string{"Docker", "Windows", "Linux", "WSL 2", "--network none"}},
		{"windows", "podman", []string{"Podman", "Windows", "Linux", "Podman machine"}},
		{"darwin", "docker", []string{"Docker", "macOS", "VM", "--network none"}},
		{"darwin", "podman", []string{"Podman", "VM"}},
		{"linux", "docker", []string{"Docker", "Linux", "rootless", "bind-mount", "--network none"}},
		{"linux", "podman", []string{"Podman", "Linux", "rootless", "--network none"}},
		{"plan9", "docker", []string{"Docker", "plan9", "container runtime"}},
		{"linux", "", []string{"Docker", "Linux"}},
		{"windows", "none", []string{"no container isolation", "host"}},
	}
	for _, tc := range cases {
		note := PlatformNoteFor(tc.goos, tc.backend)
		for _, want := range tc.wants {
			if !strings.Contains(note, want) {
				t.Errorf("PlatformNoteFor(%q, %q) = %q; missing %q", tc.goos, tc.backend, note, want)
			}
		}
	}
	if note := PlatformNoteFor("linux", "bogus"); !strings.Contains(note, "unknown sandbox backend") || !strings.Contains(note, "bogus") {
		t.Errorf("unknown backend note = %q", note)
	}
	if note := PlatformNote("docker"); note == "" || !strings.Contains(note, "Docker") {
		t.Errorf("PlatformNote(docker) = %q", note)
	}
	if note := PlatformNote("none"); !strings.Contains(note, "no container isolation") {
		t.Errorf("PlatformNote(none) = %q", note)
	}
}

func TestLauncherCommandWiresFields(t *testing.T) {
	cfg := Config{
		Image:        "alpine:3.20",
		ReadOnly:     true,
		EnvAllowlist: []string{"LOG_LEVEL"},
		Command:      []string{"sh", "-c", "echo hi"},
	}
	argv, err := BuildCommand(cfg)
	if err != nil {
		t.Fatalf("BuildCommand: %v", err)
	}
	dir := t.TempDir()
	stdin := strings.NewReader("input")
	stdout := &bytes.Buffer{}
	stderr := &bytes.Buffer{}
	env := []string{"LOG_LEVEL=debug", "PATH=/usr/bin"}
	l := Launcher{Config: cfg, Dir: dir, Env: env, Stdin: stdin, Stdout: stdout, Stderr: stderr}
	cmd, err := l.Command(context.Background())
	if err != nil {
		t.Fatalf("Launcher.Command: %v", err)
	}
	if !reflect.DeepEqual(cmd.Args, argv) {
		t.Fatalf("cmd.Args = %#v, want %#v", cmd.Args, argv)
	}
	if cmd.Dir != dir {
		t.Errorf("cmd.Dir = %q, want %q", cmd.Dir, dir)
	}
	if !reflect.DeepEqual(cmd.Env, env) {
		t.Errorf("cmd.Env = %#v, want %#v", cmd.Env, env)
	}
	if cmd.Stdin != stdin || cmd.Stdout != stdout || cmd.Stderr != stderr {
		t.Errorf("stdio wiring mismatch")
	}
	env[0] = "MUTATED=1"
	if cmd.Env[0] != "LOG_LEVEL=debug" {
		t.Errorf("cmd.Env aliases caller slice: %#v", cmd.Env)
	}

	inherit := Launcher{Config: cfg}
	cmd, err = inherit.Command(nil)
	if err != nil {
		t.Fatalf("Launcher.Command(nil ctx): %v", err)
	}
	if cmd.Env != nil {
		t.Errorf("nil Env should inherit process environment, got %#v", cmd.Env)
	}
	if !reflect.DeepEqual(cmd.Args, argv) {
		t.Errorf("nil-ctx cmd.Args = %#v, want %#v", cmd.Args, argv)
	}

	if _, err := (Launcher{Config: Config{}}).Command(context.Background()); !errors.Is(err, ErrInvalidConfig) {
		t.Errorf("invalid Launcher.Command error = %v, want ErrInvalidConfig", err)
	}
}

func TestLauncherRunReportsMissingBackend(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	l := Launcher{Config: Config{Image: "alpine:3.20", Command: []string{"true"}}}
	err := l.Run(context.Background())
	if err == nil {
		t.Fatal("Run with missing docker should fail")
	}
	if !errors.Is(err, exec.ErrNotFound) {
		t.Fatalf("Run error = %v, want exec.ErrNotFound", err)
	}
	if err := (Launcher{Config: Config{Backend: "runc", Image: "alpine:3.20", Command: []string{"true"}}}).Run(context.Background()); !errors.Is(err, ErrUnsupportedBackend) {
		t.Fatalf("Run invalid backend error = %v, want ErrUnsupportedBackend", err)
	}
}

// TestSandboxHelperProcess is re-executed as a subprocess by
// TestLauncherRunNoneBackend, so it must exit without running other tests.
func TestSandboxHelperProcess(t *testing.T) {
	if os.Getenv("MCPPROOF_SANDBOX_HELPER") != "1" {
		return
	}
	fmt.Fprintln(os.Stdout, "helper:"+os.Getenv("MCPPROOF_SANDBOX_MESSAGE"))
	fmt.Fprintln(os.Stderr, "helper-stderr")
	os.Exit(0)
}

func TestLauncherRunNoneBackend(t *testing.T) {
	var stdout, stderr bytes.Buffer
	env := append(os.Environ(), "MCPPROOF_SANDBOX_HELPER=1", "MCPPROOF_SANDBOX_MESSAGE=ok")
	l := Launcher{
		Config: Config{
			Backend: "none",
			Command: []string{os.Args[0], "-test.run=^TestSandboxHelperProcess$", "--"},
		},
		Env:    env,
		Stdout: &stdout,
		Stderr: &stderr,
	}
	if err := l.Run(context.Background()); err != nil {
		t.Fatalf("Launcher.Run: %v (stderr: %s)", err, stderr.String())
	}
	if !strings.Contains(stdout.String(), "helper:ok") {
		t.Fatalf("stdout = %q, want helper:ok", stdout.String())
	}
	if !strings.Contains(stderr.String(), "helper-stderr") {
		t.Fatalf("stderr = %q, want helper-stderr", stderr.String())
	}

	// A missing executable is wrapped but still inspectable with errors.Is.
	missing := Launcher{Config: Config{Backend: "none", Command: []string{filepath.Join(t.TempDir(), "does-not-exist")}}}
	if err := missing.Run(context.Background()); !errors.Is(err, exec.ErrNotFound) {
		t.Fatalf("missing executable error = %v, want exec.ErrNotFound", err)
	}
}

func contains(list []string, want string) bool {
	return indexOf(list, want) >= 0
}

func indexOf(list []string, want string) int {
	for i, item := range list {
		if item == want {
			return i
		}
	}
	return -1
}
