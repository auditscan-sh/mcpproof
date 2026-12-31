package mcpclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/auditscan-sh/mcpproof/internal/protocol"
)

func helperOptions(t *testing.T, mode string) Options {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	t.Setenv("MCPPROOF_MCPCLIENT_HELPER", "1")
	t.Setenv("MCPPROOF_MCPCLIENT_MODE", mode)
	return Options{
		Command: []string{exe, "-test.run=^TestHelperProcess$"},
		Timeout: 15 * time.Second,
	}
}

func fetchHelperCtx(ctx context.Context, t *testing.T, mode string, mutate func(*Options)) (*Manifest, string, error) {
	t.Helper()
	opts := helperOptions(t, mode)
	var stderr bytes.Buffer
	opts.Stderr = &stderr
	if mutate != nil {
		mutate(&opts)
	}
	m, err := Fetch(ctx, opts)
	return m, stderr.String(), err
}

func fetchHelper(t *testing.T, mode string, mutate func(*Options)) (*Manifest, string, error) {
	t.Helper()
	return fetchHelperCtx(context.Background(), t, mode, mutate)
}

func TestFetchSuccess(t *testing.T) {
	m, stderr, err := fetchHelper(t, "", func(o *Options) {
		o.ProtocolVersion = protocol.Version2025_11_25
	})
	if err != nil {
		t.Fatalf("Fetch: %v (helper stderr: %s)", err, stderr)
	}
	if stderr != "" {
		t.Errorf("helper stderr = %q, want empty", stderr)
	}
	if m.ServerName != "helper" || m.ServerVersion != "1.2.3" {
		t.Errorf("server identity = %q %q, want helper 1.2.3", m.ServerName, m.ServerVersion)
	}
	if m.ProtocolVersion != protocol.Version2025_11_25 {
		t.Errorf("protocolVersion = %q, want %q", m.ProtocolVersion, protocol.Version2025_11_25)
	}
	if m.Pages != 2 {
		t.Errorf("Pages = %d, want 2", m.Pages)
	}
	if len(m.Tools) != 2 {
		t.Fatalf("len(Tools) = %d, want 2", len(m.Tools))
	}
	if string(m.Tools[0]) != helperAlphaTool {
		t.Errorf("Tools[0] = %s, want %s", m.Tools[0], helperAlphaTool)
	}
	if string(m.Tools[1]) != helperBetaTool {
		t.Errorf("Tools[1] = %s, want %s", m.Tools[1], helperBetaTool)
	}
	for i, raw := range m.Tools {
		if !json.Valid(raw) {
			t.Errorf("Tools[%d] is not valid JSON: %s", i, raw)
		}
	}
}

func TestFetchDefaultOfferedVersion(t *testing.T) {
	m, stderr, err := fetchHelper(t, "", nil)
	if err != nil {
		t.Fatalf("Fetch: %v (helper stderr: %s)", err, stderr)
	}
	if m.ProtocolVersion != protocol.DefaultVersion {
		t.Errorf("protocolVersion = %q, want default %q", m.ProtocolVersion, protocol.DefaultVersion)
	}
}

func TestFetchModernStdioFallback(t *testing.T) {
	m, stderr, err := fetchHelper(t, "modern", nil)
	if err != nil {
		t.Fatalf("Fetch: %v (helper stderr: %s)", err, stderr)
	}
	if m.ServerName != "helper-modern" || m.ServerVersion != "1.2.3" {
		t.Errorf("identity = %q %q", m.ServerName, m.ServerVersion)
	}
	if m.ProtocolVersion != protocol.Version2026_07_28 {
		t.Errorf("protocolVersion = %q, want %q", m.ProtocolVersion, protocol.Version2026_07_28)
	}
	if !slices.Equal(m.ProtocolVersions, []string{protocol.Version2026_07_28}) {
		t.Errorf("protocolVersions = %v", m.ProtocolVersions)
	}
	if got := toolNames(t, m); !slices.Equal(got, []string{"alpha", "beta"}) {
		t.Errorf("tools = %v, want [alpha beta]", got)
	}
	if m.Pages != 2 {
		t.Errorf("pages = %d, want 2", m.Pages)
	}
}

func TestFetchRecordsUnknownProtocolVersion(t *testing.T) {
	const offered = "2099-01-01"
	m, stderr, err := fetchHelper(t, "", func(o *Options) {
		o.ProtocolVersion = offered
	})
	if err != nil {
		t.Fatalf("Fetch: %v (helper stderr: %s)", err, stderr)
	}
	if m.ProtocolVersion != offered {
		t.Errorf("protocolVersion = %q, want %q", m.ProtocolVersion, offered)
	}
}

func TestFetchEmptyTools(t *testing.T) {
	m, stderr, err := fetchHelper(t, "emptytools", nil)
	if err != nil {
		t.Fatalf("Fetch: %v (helper stderr: %s)", err, stderr)
	}
	if m == nil || len(m.Tools) != 0 {
		t.Fatalf("manifest = %+v, want empty Tools", m)
	}
	if m.Pages != 1 {
		t.Errorf("Pages = %d, want 1", m.Pages)
	}
	if m.ServerName != "helper" || m.ServerVersion != "1.2.3" {
		t.Errorf("server identity = %q %q, want helper 1.2.3", m.ServerName, m.ServerVersion)
	}
}

func findProgram(t *testing.T, names ...string) string {
	t.Helper()
	for _, name := range names {
		if path, err := exec.LookPath(name); err == nil {
			return path
		}
	}
	t.Skipf("none of %s found in PATH", strings.Join(names, ", "))
	return ""
}

func fixturePath(t *testing.T, kind, name string) string {
	t.Helper()
	path, err := filepath.Abs(filepath.Join("..", "..", "fixtures", "servers", kind, name))
	if err != nil {
		t.Fatalf("fixture path: %v", err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("fixture %s: %v", path, err)
	}
	return path
}

// fixtureTimeout bounds each fixture-server handshake. Fixture tests launch a
// real interpreter (Node or Python); on a cold Windows CI runner the first
// launch of the interpreter can stall well past the 15s product default while
// the image warms up, so the fixture tests get a more generous deadline.
const fixtureTimeout = 60 * time.Second

func fetchFixture(t *testing.T, command []string, offered string) *Manifest {
	t.Helper()
	m, err := Fetch(context.Background(), Options{
		Command:         command,
		ProtocolVersion: offered,
		Timeout:         fixtureTimeout,
	})
	if err != nil {
		t.Fatalf("Fetch(%v, offered=%q): %v", command, offered, err)
	}
	return m
}

func toolNames(t *testing.T, m *Manifest) []string {
	t.Helper()
	names := make([]string, 0, len(m.Tools))
	for i, raw := range m.Tools {
		var tool struct {
			Name        string          `json:"name"`
			InputSchema json.RawMessage `json:"inputSchema"`
		}
		if err := json.Unmarshal(raw, &tool); err != nil {
			t.Fatalf("Tools[%d] is not a JSON object: %v", i, err)
		}
		if tool.Name == "" || len(tool.InputSchema) == 0 {
			t.Errorf("Tools[%d] lacks name or inputSchema: %s", i, raw)
		}
		names = append(names, tool.Name)
	}
	return names
}

func TestFetchFixtureNotes(t *testing.T) {
	python := findProgram(t, "python3", "python")
	command := []string{python, fixturePath(t, "notes", "server.py")}
	wantTools := []string{"notes.list", "notes.read", "notes.write", "echo"}

	t.Run("default offered version", func(t *testing.T) {
		m := fetchFixture(t, command, "")
		if m.ServerName != "fixture-notes" || m.ServerVersion != "0.1.0" {
			t.Errorf("server identity = %q %q, want fixture-notes 0.1.0", m.ServerName, m.ServerVersion)
		}
		if m.ProtocolVersion != protocol.DefaultVersion {
			t.Errorf("protocolVersion = %q, want default %q", m.ProtocolVersion, protocol.DefaultVersion)
		}
		if m.Pages != 1 {
			t.Errorf("Pages = %d, want 1", m.Pages)
		}
		if got := toolNames(t, m); !slices.Equal(got, wantTools) {
			t.Errorf("tools = %v, want %v", got, wantTools)
		}
	})

	t.Run("offered version echoed", func(t *testing.T) {
		m := fetchFixture(t, command, protocol.Version2025_11_25)
		if m.ServerName != "fixture-notes" || m.ServerVersion != "0.1.0" {
			t.Errorf("server identity = %q %q, want fixture-notes 0.1.0", m.ServerName, m.ServerVersion)
		}
		if m.ProtocolVersion != protocol.Version2025_11_25 {
			t.Errorf("protocolVersion = %q, want %q", m.ProtocolVersion, protocol.Version2025_11_25)
		}
		if len(m.Tools) != 4 {
			t.Errorf("len(Tools) = %d, want 4", len(m.Tools))
		}
	})
}

func TestFetchFixtureTime(t *testing.T) {
	node := findProgram(t, "node")
	command := []string{node, fixturePath(t, "time", "server.mjs")}
	wantTools := []string{"time.now", "sum"}

	t.Run("default offered version", func(t *testing.T) {
		m := fetchFixture(t, command, "")
		if m.ServerName != "fixture-clock" || m.ServerVersion != "0.1.0" {
			t.Errorf("server identity = %q %q, want fixture-clock 0.1.0", m.ServerName, m.ServerVersion)
		}
		if m.ProtocolVersion != protocol.DefaultVersion {
			t.Errorf("protocolVersion = %q, want default %q", m.ProtocolVersion, protocol.DefaultVersion)
		}
		if m.Pages != 1 {
			t.Errorf("Pages = %d, want 1", m.Pages)
		}
		if got := toolNames(t, m); !slices.Equal(got, wantTools) {
			t.Errorf("tools = %v, want %v", got, wantTools)
		}
	})

	t.Run("offered version echoed", func(t *testing.T) {
		m := fetchFixture(t, command, protocol.Version2025_11_25)
		if m.ProtocolVersion != protocol.Version2025_11_25 {
			t.Errorf("protocolVersion = %q, want %q", m.ProtocolVersion, protocol.Version2025_11_25)
		}
		if got := toolNames(t, m); !slices.Equal(got, wantTools) {
			t.Errorf("tools = %v, want %v", got, wantTools)
		}
	})
}

func TestFetchRPCError(t *testing.T) {
	m, stderr, err := fetchHelper(t, "error", nil)
	if err == nil {
		t.Fatalf("Fetch succeeded against error helper (stderr: %s)", stderr)
	}
	if m != nil {
		t.Errorf("manifest = %+v, want nil on error", m)
	}
	var rpcErr *RPCError
	if !errors.As(err, &rpcErr) {
		t.Fatalf("error %v is not *RPCError", err)
	}
	if rpcErr.Code != -32601 || rpcErr.Message != "nope" {
		t.Errorf("RPCError = %+v, want code -32601 message %q", rpcErr, "nope")
	}
	if !strings.Contains(err.Error(), "nope") {
		t.Errorf("error text %q does not mention the server message", err)
	}
}

func TestFetchCursorLoop(t *testing.T) {
	m, stderr, err := fetchHelper(t, "loop", nil)
	if err == nil || m != nil {
		t.Fatalf("Fetch = (%+v, %v), want error (helper stderr: %s)", m, err, stderr)
	}
	if !strings.Contains(err.Error(), "cursor") {
		t.Errorf("error = %v, want cursor loop error", err)
	}
}

func TestFetchMaxPages(t *testing.T) {
	m, stderr, err := fetchHelper(t, "manypages", func(o *Options) {
		o.MaxPages = 2
	})
	if err == nil || m != nil {
		t.Fatalf("Fetch = (%+v, %v), want page limit error (helper stderr: %s)", m, err, stderr)
	}
	if !strings.Contains(err.Error(), "2 pages") {
		t.Errorf("error = %v, want mention of the 2 page limit", err)
	}
}

func TestFetchMaxTools(t *testing.T) {
	m, stderr, err := fetchHelper(t, "manytools", func(o *Options) {
		o.MaxTools = 2
	})
	if err == nil || m != nil {
		t.Fatalf("Fetch = (%+v, %v), want tool limit error (helper stderr: %s)", m, err, stderr)
	}
	if !strings.Contains(err.Error(), "2 tools") {
		t.Errorf("error = %v, want mention of the 2 tool limit", err)
	}

	m, stderr, err = fetchHelper(t, "manytools", func(o *Options) {
		o.MaxTools = 3
	})
	if err != nil {
		t.Fatalf("Fetch at exact tool limit: %v (helper stderr: %s)", err, stderr)
	}
	if len(m.Tools) != 3 || m.Pages != 1 {
		t.Errorf("len(Tools) = %d, Pages = %d, want 3 and 1", len(m.Tools), m.Pages)
	}
}

func TestFetchMissingToolsField(t *testing.T) {
	m, stderr, err := fetchHelper(t, "missingtools", nil)
	if err == nil || m != nil {
		t.Fatalf("Fetch = (%+v, %v), want missing tools error (helper stderr: %s)", m, err, stderr)
	}
	if !strings.Contains(err.Error(), "tools") {
		t.Errorf("error = %v, want mention of the tools field", err)
	}
}

func TestFetchBadInitialize(t *testing.T) {
	m, stderr, err := fetchHelper(t, "badinit", nil)
	if err == nil || m != nil {
		t.Fatalf("Fetch = (%+v, %v), want initialize validation error (helper stderr: %s)", m, err, stderr)
	}
	if !strings.Contains(err.Error(), "serverInfo.name") {
		t.Errorf("error = %v, want mention of serverInfo.name", err)
	}
}

func TestFetchExitEarly(t *testing.T) {
	m, stderr, err := fetchHelper(t, "exitearly", nil)
	if err == nil || m != nil {
		t.Fatalf("Fetch = (%+v, %v), want error when helper exits without responding (helper stderr: %s)", m, err, stderr)
	}
}

func TestFetchOversizedMessage(t *testing.T) {
	m, stderr, err := fetchHelper(t, "huge", func(o *Options) {
		o.MaxMessageBytes = 256
	})
	if err == nil || m != nil {
		t.Fatalf("Fetch = (%+v, %v), want oversize error (helper stderr: %s)", m, err, stderr)
	}
	if !strings.Contains(err.Error(), "exceeds") || !strings.Contains(err.Error(), "256") {
		t.Errorf("error = %v, want mention of the 256 byte limit", err)
	}
}

func TestFetchTimeout(t *testing.T) {
	start := time.Now()
	m, stderr, err := fetchHelper(t, "hang", func(o *Options) {
		o.Timeout = 200 * time.Millisecond
	})
	elapsed := time.Since(start)
	if err == nil || m != nil {
		t.Fatalf("Fetch = (%+v, %v), want timeout error (helper stderr: %s)", m, err, stderr)
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("error = %v, want context.DeadlineExceeded", err)
	}
	if elapsed > 3*time.Second {
		t.Errorf("Fetch took %s to honor a 200ms timeout (helper stderr: %s)", elapsed, stderr)
	}
}

func TestFetchContextCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	timer := time.AfterFunc(150*time.Millisecond, cancel)
	defer timer.Stop()

	start := time.Now()
	m, stderr, err := fetchHelperCtx(ctx, t, "hang", func(o *Options) {
		o.Timeout = 10 * time.Second
	})
	elapsed := time.Since(start)
	if err == nil || m != nil {
		t.Fatalf("Fetch = (%+v, %v), want cancellation error (helper stderr: %s)", m, err, stderr)
	}
	if !errors.Is(err, context.Canceled) {
		t.Errorf("error = %v, want context.Canceled", err)
	}
	if elapsed > 3*time.Second {
		t.Errorf("Fetch took %s to honor parent cancellation (helper stderr: %s)", elapsed, stderr)
	}
}

func TestFetchPreCancelledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	start := time.Now()
	m, stderr, err := fetchHelperCtx(ctx, t, "", nil)
	if err == nil || m != nil {
		t.Fatalf("Fetch = (%+v, %v), want cancellation error (helper stderr: %s)", m, err, stderr)
	}
	if !errors.Is(err, context.Canceled) {
		t.Errorf("error = %v, want context.Canceled", err)
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Errorf("Fetch took %s with an already cancelled context", elapsed)
	}
}

func TestFetchCommandValidation(t *testing.T) {
	cases := []struct {
		name    string
		command []string
	}{
		{name: "nil", command: nil},
		{name: "empty slice", command: []string{}},
		{name: "empty program", command: []string{"", "arg"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m, err := Fetch(context.Background(), Options{Command: tc.command})
			if err == nil || m != nil {
				t.Fatalf("Fetch = (%+v, %v), want command validation error", m, err)
			}
			if !strings.Contains(err.Error(), "command") {
				t.Errorf("error = %v, want mention of the missing command", err)
			}
		})
	}
}

func TestFetchStartFailure(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "definitely-not-an-mcp-server")
	m, err := Fetch(context.Background(), Options{Command: []string{missing}})
	if err == nil || m != nil {
		t.Fatalf("Fetch = (%+v, %v), want start failure", m, err)
	}
	if !strings.Contains(err.Error(), "start") {
		t.Errorf("error = %v, want start failure context", err)
	}
}
