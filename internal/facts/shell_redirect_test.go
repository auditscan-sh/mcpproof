package facts

import "testing"

func TestExtractEgressShellRedirectForms(t *testing.T) {
	cases := []string{
		"echo hi>/tmp/out",
		"cat /etc/passwd>/tmp/out",
		"echo hi 2>/tmp/out",
		"echo hi &>/tmp/out",
		"echo hi >> /tmp/out",
	}
	for _, cmd := range cases {
		got := EgressFromString("arguments.cmd", cmd)
		found := false
		for _, e := range got {
			if e.Kind == "shell" && e.Host != "" {
				found = true
			}
		}
		if !found {
			t.Errorf("EgressFromString(%q) = %+v, want shell redirect extraction", cmd, got)
		}
	}
	// Heredoc/input redirect must not be reported as shell output redirection.
	if got := EgressFromString("arguments.cmd", "cat <<EOF"); len(got) != 0 {
		t.Errorf("heredoc produced %+v", got)
	}
}
