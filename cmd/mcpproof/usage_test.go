package main

import (
	"strings"
	"testing"
)

func TestNewCommandHelp(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want []string
	}{
		{"root", []string{"help"}, []string{"usage: mcpproof <command>", "lock", "verify", "diff", "import", "inventory", "adopt", "wrap", "version", "help"}},
		{"--help", []string{"--help"}, []string{"usage: mcpproof <command>", "lock", "verify", "diff", "import"}},
		{"-h", []string{"-h"}, []string{"usage: mcpproof <command>", "lock", "verify", "diff", "import"}},
		{"help lock", []string{"help", "lock"}, []string{"usage: mcpproof lock", "--lock", "--id", "--yes", "--update", "--timeout", "15s", "--protocol-version", "--json"}},
		{"help verify", []string{"help", "verify"}, []string{"usage: mcpproof verify", "--lock", "--server", "--no-live", "--timeout", "--protocol-version", "--json", "integrity"}},
		{"help diff", []string{"help", "diff"}, []string{"usage: mcpproof diff", "--lock", "--server", "--timeout", "--protocol-version", "--json"}},
		{"help import", []string{"help", "import"}, []string{"usage: mcpproof import", "--format", "yash-snapshot", "--input", "--lock", "--id", "--yes", "--json"}},
		{"lock --help", []string{"lock", "--help"}, []string{"usage: mcpproof lock", "--update", "--yes"}},
		{"lock -h", []string{"lock", "-h"}, []string{"usage: mcpproof lock"}},
		{"verify --help", []string{"verify", "--help"}, []string{"usage: mcpproof verify", "--no-live"}},
		{"verify -h", []string{"verify", "-h"}, []string{"usage: mcpproof verify"}},
		{"diff --help", []string{"diff", "--help"}, []string{"usage: mcpproof diff", "--server"}},
		{"diff -h", []string{"diff", "-h"}, []string{"usage: mcpproof diff"}},
		{"import --help", []string{"import", "--help"}, []string{"usage: mcpproof import", "yash-snapshot"}},
		{"import -h", []string{"import", "-h"}, []string{"usage: mcpproof import"}},
		{"help inventory", []string{"help", "inventory"}, []string{"usage: mcpproof inventory", "--client", "--home", "--project", "--json", "claude-desktop", "codex", "unwrapped", "unpinned_package", "plaintext_secret_env", "plaintext_secret_header"}},
		{"inventory --help", []string{"inventory", "--help"}, []string{"usage: mcpproof inventory", "no readable config"}},
		{"inventory -h", []string{"inventory", "-h"}, []string{"usage: mcpproof inventory"}},
		{"help adopt", []string{"help", "adopt"}, []string{"usage: mcpproof adopt", "--client", "--config", "--home", "--project", "--state-root", "--apply", "--observe", "--enforce", "--mcpproof", "--timeout", "--json", "dry-run", "codex", "TOML", "AuditScan"}},
		{"adopt --help", []string{"adopt", "--help"}, []string{"usage: mcpproof adopt", "backup", "MCPPROOF_APPROVER_CMD"}},
		{"adopt -h", []string{"adopt", "-h"}, []string{"usage: mcpproof adopt"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			code, stdout, stderr := runCLI(tc.args, "")
			if code != 0 {
				t.Fatalf("exit code = %d, want 0 (stderr=%q)", code, stderr)
			}
			if stderr != "" {
				t.Errorf("stderr = %q, want empty for help", stderr)
			}
			for _, want := range tc.want {
				if !strings.Contains(stdout, want) {
					t.Errorf("stdout = %q, want it to contain %q", stdout, want)
				}
			}
		})
	}
}

func TestNewCommandUsageErrors(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want string
	}{
		{"lock missing command", []string{"lock"}, "missing server command"},
		{"lock flags only", []string{"lock", "--yes", "--json"}, "missing server command"},
		{"lock separator only", []string{"lock", "--yes", "--"}, "missing server command"},
		{"lock empty command", []string{"lock", "--yes", "--", ""}, "missing server command"},
		{"lock unknown flag", []string{"lock", "--bogus", "--", "echo"}, `unknown flag "--bogus"`},
		{"lock short flag", []string{"lock", "-x"}, `unknown flag "-x"`},
		{"lock zero timeout", []string{"lock", "--timeout", "0s", "--", "echo"}, "invalid --timeout"},
		{"lock negative timeout", []string{"lock", "--timeout=-1s", "--", "echo"}, "invalid --timeout"},
		{"lock bad timeout", []string{"lock", "--timeout=soon", "--", "echo"}, "invalid --timeout"},
		{"lock missing timeout value", []string{"lock", "--timeout"}, "requires a value"},
		{"lock timeout eats separator", []string{"lock", "--timeout", "--", "echo"}, "invalid --timeout"},
		{"lock empty lock path", []string{"lock", "--lock", "", "--", "echo"}, "invalid --lock"},
		{"lock empty protocol version", []string{"lock", "--protocol-version=", "--", "echo"}, "invalid --protocol-version"},
		{"lock json value", []string{"lock", "--json=1", "--", "echo"}, "does not take a value"},
		{"verify no-live with command", []string{"verify", "--no-live", "--", "python", "x.py"}, "--no-live cannot be combined"},
		{"verify empty command after separator", []string{"verify", "--"}, "missing server command"},
		{"verify empty command token", []string{"verify", "--", ""}, "missing server command"},
		{"verify missing server value", []string{"verify", "--server"}, "requires a value"},
		{"verify unknown flag", []string{"verify", "--bogus"}, `unknown flag "--bogus"`},
		{"verify bad timeout", []string{"verify", "--timeout", "nope"}, "invalid --timeout"},
		{"diff missing server value", []string{"diff", "--lock"}, "requires a value"},
		{"diff empty command after separator", []string{"diff", "--"}, "missing server command"},
		{"diff unknown flag", []string{"diff", "--bogus"}, `unknown flag "--bogus"`},
		{"diff bad timeout", []string{"diff", "--timeout=0s"}, "invalid --timeout"},
		{"import missing format", []string{"import", "--input", "x"}, "--format is required"},
		{"import empty format", []string{"import", "--format=", "--input", "x"}, "--format is required"},
		{"import unsupported format", []string{"import", "--format", "other", "--input", "x"}, "unsupported format"},
		{"import missing input", []string{"import", "--format", "yash-snapshot"}, "--input is required"},
		{"import empty input", []string{"import", "--format", "yash-snapshot", "--input="}, "--input is required"},
		{"import missing format value", []string{"import", "--format"}, "requires a value"},
		{"import unexpected argument", []string{"import", "extra"}, `unexpected argument "extra"`},
		{"import separator", []string{"import", "--"}, `unexpected argument "--"`},
		{"import unknown flag", []string{"import", "--bogus"}, `unknown flag "--bogus"`},
		{"import empty lock path", []string{"import", "--format", "yash-snapshot", "--input", "x", "--lock="}, "invalid --lock"},
		{"inventory unknown client", []string{"inventory", "--client", "bogus"}, `unknown client "bogus"`},
		{"inventory unexpected argument", []string{"inventory", "extra"}, `unexpected argument "extra"`},
		{"inventory unknown flag", []string{"inventory", "--bogus"}, `unknown flag "--bogus"`},
		{"inventory empty home", []string{"inventory", "--home="}, "invalid --home"},
		{"adopt missing client", []string{"adopt"}, "--client is required"},
		{"adopt unknown client", []string{"adopt", "--client", "bogus"}, `unknown client "bogus"`},
		{"adopt observe and enforce", []string{"adopt", "--client", "cursor", "--observe", "--enforce"}, "use either --observe or --enforce"},
		{"adopt unexpected argument", []string{"adopt", "--client", "cursor", "extra"}, `unexpected argument "extra"`},
		{"adopt unknown flag", []string{"adopt", "--client", "cursor", "--bogus"}, `unknown flag "--bogus"`},
		{"adopt empty config", []string{"adopt", "--client", "cursor", "--config="}, "invalid --config"},
		{"adopt empty state root", []string{"adopt", "--client", "cursor", "--state-root="}, "invalid --state-root"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			code, stdout, stderr := runCLI(tc.args, "")
			if code != 2 {
				t.Fatalf("exit code = %d, want 2 (stdout=%q stderr=%q)", code, stdout, stderr)
			}
			if stdout != "" {
				t.Errorf("stdout = %q, want empty on usage error", stdout)
			}
			if !strings.Contains(stderr, tc.want) {
				t.Errorf("stderr = %q, want it to contain %q", stderr, tc.want)
			}
			if !strings.Contains(stderr, "usage: mcpproof "+tc.args[0]) {
				t.Errorf("stderr = %q, want the %s usage text", stderr, tc.args[0])
			}
		})
	}
}
