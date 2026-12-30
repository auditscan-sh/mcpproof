package approvals

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func record(id, decision, rule, scope, subject, method, approvedAt, expiresAt string) Record {
	r := Record{
		ApprovalID: id, Decision: decision, Rule: rule, Scope: scope, Subject: subject,
		Method: method, ApprovedAt: approvedAt, ExpiresAt: expiresAt,
	}
	if decision == "declassify" {
		r.DeclassifiedRule = rule
	}
	return r
}

func TestStoreAppendOpenAndFacts(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nested", "approvals.jsonl")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	if _, ok := s.Find("I3.untrusted_privileged", "sha256:call", "sess", nil, "write_note", "tty:local-user", now); ok {
		t.Fatal("empty store matched")
	}
	rec := record("apr_1", "approve", "I3.untrusted_privileged", "call", "sha256:call", "tty:local-user", "2026-12-23T10:00:00Z", "2026-12-23T10:01:00Z")
	if err := s.Append(rec); err != nil {
		t.Fatal(err)
	}
	dec := record("apr_2", "declassify", "I2.secret_egress", "value", "vref_abc", "tty:local-user", "2026-12-23T10:00:00Z", "2026-12-23T10:01:00Z")
	if err := s.Append(dec); err != nil {
		t.Fatal(err)
	}
	// Reopen from disk.
	s2, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := s2.Facts(); len(got) != 2 {
		t.Fatalf("facts len=%d: %+v", len(got), got)
	}
	facts := s2.Facts()
	if facts[0].DeclassifiedRule != "" || facts[0].ApprovalID != "apr_1" {
		t.Fatalf("approve event should not be a declassification: %+v", facts[0])
	}
	if facts[1].DeclassifiedRule != "I2.secret_egress" || facts[1].Subject != "vref_abc" {
		t.Fatalf("declassify facts wrong: %+v", facts[1])
	}
	if got, ok := s2.Find("I3.untrusted_privileged", "sha256:call", "sess", nil, "write_note", "tty:local-user", now); !ok || got.ApprovalID != "apr_1" {
		t.Fatalf("call-scope find failed: %+v %v", got, ok)
	}
	if got, ok := s2.Find("I2.secret_egress", "", "sess", []string{"vref_abc"}, "echo", "tty:local-user", now); !ok || got.ApprovalID != "apr_2" {
		t.Fatalf("value-scope find failed: %+v %v", got, ok)
	}
	if _, ok := s2.Find("I2.secret_egress", "", "sess", []string{"vref_other"}, "echo", "tty:local-user", now); ok {
		t.Fatal("value scope matched unrelated ref")
	}
	if _, ok := s2.Find("I3.untrusted_privileged", "sha256:call", "sess", nil, "write_note", "tty:local-user", now.Add(2*time.Minute)); ok {
		t.Fatal("expired approval matched")
	}
	if _, ok := s2.Find("I3.untrusted_privileged", "sha256:call", "sess", nil, "write_note", "tty:other", now); ok {
		t.Fatal("wrong method matched")
	}
	if _, ok := s2.Find("I3.untrusted_privileged", "sha256:other", "sess", nil, "write_note", "tty:local-user", now); ok {
		t.Fatal("wrong call subject matched")
	}
}

func TestStoreSessionAndValueScopes(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "approvals.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	if err := s.Append(record("apr_s", "approve", "I3.untrusted_privileged", "session", "sess_1", "tty:local-user", "2026-12-23T09:59:00Z", "2026-12-23T10:05:00Z")); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.Find("I3.untrusted_privileged", "sha256:any", "sess_1", nil, "write_note", "tty:local-user", now); !ok {
		t.Fatal("session approval not found")
	}
	if _, ok := s.Find("I3.untrusted_privileged", "sha256:any", "sess_2", nil, "write_note", "tty:local-user", now); ok {
		t.Fatal("session approval crossed sessions")
	}
	// Future approvals are invalid.
	if _, ok := s.Find("I3.untrusted_privileged", "sha256:any", "sess_1", nil, "write_note", "tty:local-user", now.Add(-2*time.Minute)); ok {
		t.Fatal("future approval matched")
	}
	// Value scope falls back to tool name when no sensitivity ref is present.
	if err := s.Append(record("apr_v", "declassify", "I2.secret_egress", "value", "echo", "tty:local-user", "2026-12-23T09:00:00Z", "2026-12-23T11:00:00Z")); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.Find("I2.secret_egress", "", "sess_1", nil, "echo", "tty:local-user", now); !ok {
		t.Fatal("value scope tool fallback not found")
	}
}

func TestStoreRejectsBadRecordsAndCorruption(t *testing.T) {
	path := filepath.Join(t.TempDir(), "approvals.jsonl")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	bad := []Record{
		{},
		{ApprovalID: "a", Decision: "allow", Rule: "r", Scope: "call", Subject: "s", Method: "m", ApprovedAt: "2026-12-23T10:00:00Z", ExpiresAt: "2026-12-23T10:01:00Z"},
		record("a", "approve", "r", "call", "s", "m", "not-time", "2026-12-23T10:01:00Z"),
		{ApprovalID: "a", Decision: "approve", Rule: "r", Scope: "call", Subject: "s", Method: "m", ApprovedAt: "2026-12-23T10:00:00Z", ExpiresAt: "bad"},
	}
	for i, r := range bad {
		if err := s.Append(r); err == nil {
			t.Fatalf("bad record %d accepted", i)
		}
	}
	// A corrupt line makes Open fail rather than silently dropping approvals.
	if err := os.WriteFile(path, []byte("{not json}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(path); err == nil || !strings.Contains(err.Error(), "line 1") {
		t.Fatalf("corrupt store error: %v", err)
	}
	// Nil store is a no-op.
	var nilStore *Store
	if err := nilStore.Append(record("a", "approve", "r", "call", "s", "m", "2026-12-23T10:00:00Z", "2026-12-23T10:01:00Z")); err != nil {
		t.Fatal(err)
	}
	if len(nilStore.Facts()) != 0 {
		t.Fatal("nil store facts not empty")
	}
	if _, ok := nilStore.Find("r", "", "", nil, "", "m", time.Now()); ok {
		t.Fatal("nil store matched")
	}
}

func TestStoreScopeAndSubjectValidation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "approvals.jsonl")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	// Unknown scopes are rejected on append and on open.
	bad := record("apr_bad", "approve", "I3.untrusted_privileged", "forever", "s", "tty:local-user", "2026-12-23T09:59:00Z", "2026-12-23T10:05:00Z")
	if err := s.Append(bad); err == nil {
		t.Fatal("unknown scope accepted")
	}
	// Write a corrupt-scope line directly to exercise Open validation.
	line := `{"approval_id":"apr_bad","decision":"approve","rule":"r","scope":"forever","subject":"s","method":"m","approved_at":"2026-12-23T09:59:00Z","expires_at":"2026-12-23T10:05:00Z"}` + "\n"
	badPath := filepath.Join(t.TempDir(), "bad-scope.jsonl")
	if err := os.WriteFile(badPath, []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(badPath); err == nil {
		t.Fatal("store with unknown scope opened")
	}
	// Call scope requires a non-empty call digest that equals the subject.
	if err := s.Append(record("apr_call", "approve", "I3.untrusted_privileged", "call", "sha256:call", "tty:local-user", "2026-12-23T09:59:00Z", "2026-12-23T10:05:00Z")); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.Find("I3.untrusted_privileged", "", "sess", nil, "write_note", "tty:local-user", now); ok {
		t.Fatal("call approval matched with empty call digest")
	}
	if _, ok := s.Find("I3.untrusted_privileged", "sha256:other", "sess", nil, "write_note", "tty:local-user", now); ok {
		t.Fatal("call approval matched wrong digest")
	}
	// Session scope requires a non-empty session id that equals the subject.
	if err := s.Append(record("apr_sess", "approve", "I3.untrusted_privileged", "session", "sess_1", "tty:local-user", "2026-12-23T09:59:00Z", "2026-12-23T10:05:00Z")); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.Find("I3.untrusted_privileged", "sha256:other", "", nil, "write_note", "tty:local-user", now); ok {
		t.Fatal("session approval matched with empty session id")
	}
	if _, ok := s.Find("I3.untrusted_privileged", "sha256:other", "sess_2", nil, "write_note", "tty:local-user", now); ok {
		t.Fatal("session approval matched wrong session")
	}
	// Value scope matches only the first sensitivity ref.
	if err := s.Append(record("apr_val", "declassify", "I2.secret_egress", "value", "vref_second", "tty:local-user", "2026-12-23T09:59:00Z", "2026-12-23T10:05:00Z")); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.Find("I2.secret_egress", "", "sess", []string{"vref_first", "vref_second"}, "echo", "tty:local-user", now); ok {
		t.Fatal("value approval matched a later sensitivity ref")
	}
	if _, ok := s.Find("I2.secret_egress", "", "sess", []string{"vref_second"}, "echo", "tty:local-user", now); !ok {
		t.Fatal("value approval did not match first ref")
	}
	// With no refs, value scope falls back to the tool name only when non-empty.
	if _, ok := s.Find("I2.secret_egress", "", "sess", nil, "", "tty:local-user", now); ok {
		t.Fatal("value approval matched empty tool name")
	}
	// An empty-subject record is rejected by validation.
	if err := s.Append(record("apr_empty", "approve", "r", "call", "", "tty:local-user", "2026-12-23T09:59:00Z", "2026-12-23T10:05:00Z")); err == nil {
		t.Fatal("empty subject accepted")
	}
}
