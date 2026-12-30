package main

import (
	"strings"
	"testing"
)

func TestParseSandboxMount(t *testing.T) {
	m, err := parseSandboxMount(`C:\work=/data`)
	if err != nil || m.Source != `C:\work` || m.Target != "/data" || m.ReadOnly {
		t.Fatalf("windows source mount: %+v %v", m, err)
	}
	m, err = parseSandboxMount("/srv/data=/data:ro")
	if err != nil || !m.ReadOnly || m.Target != "/data" {
		t.Fatalf("read-only mount: %+v %v", m, err)
	}
	for _, bad := range []string{"", "noequals", "=/data", "src=", "src=/data:ro=", "src=:ro"} {
		if _, err := parseSandboxMount(bad); err == nil {
			t.Errorf("bad mount %q accepted", bad)
		}
	}
}

func TestBuildSandboxedCommandFlags(t *testing.T) {
	cmd := []string{"npx", "-y", "server-filesystem", "/data"}
	got, err := buildSandboxedCommand(wrapOptions{}, cmd)
	if err != nil || strings.Join(got, " ") != strings.Join(cmd, " ") {
		t.Fatalf("no sandbox should return command: %v %v", got, err)
	}
	opts := wrapOptions{
		sandboxBackend: "docker", sandboxImage: "node:20-alpine",
		sandboxMounts: []string{"/host/work=/data:ro"}, sandboxEnv: []string{"LOG_LEVEL"},
		sandboxMemory: "512m", sandboxCPUs: "1", sandboxPids: 128,
	}
	got, err = buildSandboxedCommand(opts, cmd)
	if err != nil {
		t.Fatalf("buildSandboxedCommand: %v", err)
	}
	joined := strings.Join(got, " ")
	for _, want := range []string{"docker run --rm -i --network none --read-only --cap-drop ALL --security-opt no-new-privileges", "--pids-limit 128", "--memory 512m", "--cpus 1", "-v /host/work:/data:ro", "--env LOG_LEVEL", "node:20-alpine npx -y server-filesystem /data"} {
		if !strings.Contains(joined, want) {
			t.Errorf("argv missing %q:\n%s", want, joined)
		}
	}
	if _, err := buildSandboxedCommand(wrapOptions{sandboxBackend: "docker"}, cmd); err == nil {
		t.Fatal("docker without image accepted")
	}
	if _, err := buildSandboxedCommand(wrapOptions{sandboxBackend: "docker", sandboxImage: "img", sandboxNetwork: "host"}, cmd); err != nil {
		t.Fatalf("explicit network host should be allowed: %v", err)
	}
	if _, err := buildSandboxedCommand(wrapOptions{sandboxBackend: "docker", sandboxImage: "img", sandboxMounts: []string{"bad"}}, cmd); err == nil {
		t.Fatal("bad mount accepted")
	}
}

func TestWrapSandboxFlagValidation(t *testing.T) {
	var out, errb strings.Builder
	if code := run([]string{"wrap", "--policy", "p.yaml", "--http-listen", "127.0.0.1:0", "--upstream", "http://127.0.0.1:1/mcp", "--sandbox", "none", "--", "true"}, strings.NewReader(""), &out, &errb); code != exitUsage {
		t.Fatalf("http+sandbox exit=%d", code)
	}
	out.Reset()
	errb.Reset()
	if code := run([]string{"wrap", "--policy", "p.yaml", "--sandbox-pids", "abc", "--", "true"}, strings.NewReader(""), &out, &errb); code != exitUsage {
		t.Fatalf("bad pids exit=%d", code)
	}
}
