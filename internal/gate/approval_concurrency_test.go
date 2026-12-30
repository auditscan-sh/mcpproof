package gate

import (
	"testing"
	"time"
)

func TestApprovalPromptDoesNotBlockOtherCalls(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	approver := func(req ApprovalRequest) (ApprovalResponse, error) {
		if req.Rule == "approval-test" {
			close(entered)
			<-release
			return ApprovalResponse{Approved: true, Method: "tty:local-user"}, nil
		}
		return ApprovalResponse{Approved: false}, nil
	}
	f := newFixtureWithPolicy(t, ModeEnforce, approver, testPolicyYAML+approvalUXPolicy)
	done := make(chan Action, 1)
	go func() {
		done <- f.doClient(t, callFrame(1, "write_note", map[string]any{"key": "k", "body": "v"}))
	}()
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("approver was not invoked")
	}
	// While the first call waits for human approval, an unrelated call must
	// still be processed instead of blocking on the gate lock.
	start := time.Now()
	act := f.doClient(t, callFrame(2, "read_note", map[string]any{"key": "k"}))
	if act.Forward == nil {
		t.Fatalf("concurrent read_note should forward: %+v", act)
	}
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("concurrent call blocked for %s behind approval", elapsed)
	}
	close(release)
	select {
	case res := <-done:
		if res.Forward == nil {
			t.Fatalf("approved write_note should forward: %+v", res)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("approved call did not finish")
	}
}
