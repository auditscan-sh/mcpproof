package statelock

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAcquireBlocksSecondAndReleaseAllowsReacquire(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	l1, err := Acquire(dir)
	if err != nil {
		t.Fatalf("first acquire: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, LockFileName)); err != nil {
		t.Fatalf("lock file missing: %v", err)
	}
	raw, _ := os.ReadFile(l1.Path())
	var info lockInfo
	if err := json.Unmarshal(raw, &info); err != nil || info.PID != os.Getpid() || info.Token == "" || info.AcquiredAt == "" {
		t.Fatalf("lock file content: %q (%v)", raw, err)
	}

	if _, err := Acquire(dir); err == nil {
		t.Fatal("second acquire succeeded while lock held")
	} else if !strings.Contains(err.Error(), "locked") || !strings.Contains(err.Error(), "pid") {
		t.Fatalf("second acquire error not clear: %v", err)
	}

	if err := l1.Release(); err != nil {
		t.Fatalf("release: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, LockFileName)); !os.IsNotExist(err) {
		t.Fatalf("lock file still exists after release: %v", err)
	}
	// Double release is a no-op.
	if err := l1.Release(); err != nil {
		t.Fatalf("second release: %v", err)
	}

	l2, err := Acquire(dir)
	if err != nil {
		t.Fatalf("reacquire after release: %v", err)
	}
	if l2.Path() != l1.Path() {
		t.Fatalf("lock path changed: %q vs %q", l2.Path(), l1.Path())
	}
	if err := l2.Release(); err != nil {
		t.Fatalf("release l2: %v", err)
	}
}

func TestStaleLockNotStolen(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, LockFileName)
	stale := []byte(`{"pid":999999,"acquired_at":"2020-01-01T00:00:00Z","token":"deadbeef"}` + "\n")
	if err := os.WriteFile(path, stale, 0o600); err != nil {
		t.Fatal(err)
	}
	if l, err := Acquire(dir); err == nil {
		l.Release()
		t.Fatal("stale lock was stolen")
	} else if !strings.Contains(err.Error(), "999999") || !strings.Contains(err.Error(), "remove the lock file") {
		t.Fatalf("stale lock error should explain manual recovery: %v", err)
	}
	after, err := os.ReadFile(path)
	if err != nil || string(after) != string(stale) {
		t.Fatalf("stale lock file was modified: %q %v", after, err)
	}
}

func TestReleaseRefusesForeignLock(t *testing.T) {
	dir := t.TempDir()
	l, err := Acquire(dir)
	if err != nil {
		t.Fatal(err)
	}
	// Simulate an operator replacing the lock file with a new holder's lock.
	foreign := []byte(`{"pid":123,"acquired_at":"2026-01-01T00:00:00Z","token":"other"}` + "\n")
	if err := os.WriteFile(l.Path(), foreign, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := l.Release(); err == nil {
		t.Fatal("release removed a lock it does not own")
	}
	if _, err := os.Stat(l.Path()); err != nil {
		t.Fatalf("foreign lock removed: %v", err)
	}
}

func TestNilAndEmptyInputs(t *testing.T) {
	if _, err := Acquire("  "); err == nil {
		t.Fatal("empty dir accepted")
	}
	var l *Lock
	if l.Path() != "" || l.Release() != nil {
		t.Fatal("nil lock operations should be safe no-ops")
	}
}
