// Package statelock provides an exclusive, cross-process lock for a mcpproof
// state directory.
//
// The lock is a file created with O_CREATE|O_EXCL inside the state directory.
// It records the holder's PID, acquire time, and a random token so operators
// can diagnose contention. Release removes the file only if its token still
// matches the lock acquired by this process.
//
// A lock left behind by a crashed process is intentionally NOT stolen
// automatically: this package cannot reliably tell a dead PID from a live one
// on every platform (PIDs are reused and may belong to another user). Acquire
// fails closed and reports the lock path, PID, and timestamp; an operator must
// confirm the recorded process is gone and remove the file manually.
package statelock

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// LockFileName is the lock file created inside a state directory.
const LockFileName = "state.lock"

// Lock is a held exclusive state-directory lock.
type Lock struct {
	mu       sync.Mutex
	path     string
	token    string
	released bool
}

type lockInfo struct {
	PID        int    `json:"pid"`
	AcquiredAt string `json:"acquired_at"`
	Token      string `json:"token"`
}

// Acquire creates dir if needed and takes an exclusive lock on it. It fails
// closed if any lock file already exists, including a stale one.
func Acquire(dir string) (*Lock, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, errors.New("statelock: empty state directory")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("statelock: create state dir: %w", err)
	}
	path := filepath.Join(dir, LockFileName)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return nil, lockHeldError(path)
		}
		return nil, fmt.Errorf("statelock: create lock file %s: %w", path, err)
	}
	info := lockInfo{PID: os.Getpid(), AcquiredAt: time.Now().UTC().Format(time.RFC3339)}
	tokenBytes := make([]byte, 16)
	if _, err := rand.Read(tokenBytes); err != nil {
		f.Close()
		os.Remove(path)
		return nil, fmt.Errorf("statelock: generate token: %w", err)
	}
	info.Token = hex.EncodeToString(tokenBytes)
	data, err := json.Marshal(info)
	if err != nil {
		f.Close()
		os.Remove(path)
		return nil, err
	}
	data = append(data, '\n')
	if _, err := f.Write(data); err != nil {
		f.Close()
		os.Remove(path)
		return nil, fmt.Errorf("statelock: write lock file: %w", err)
	}
	if err := f.Sync(); err != nil {
		f.Close()
		os.Remove(path)
		return nil, fmt.Errorf("statelock: sync lock file: %w", err)
	}
	if err := f.Close(); err != nil {
		os.Remove(path)
		return nil, fmt.Errorf("statelock: close lock file: %w", err)
	}
	return &Lock{path: path, token: info.Token}, nil
}

func lockHeldError(path string) error {
	data, err := os.ReadFile(path)
	if err == nil {
		var info lockInfo
		if json.Unmarshal(data, &info) == nil && info.PID != 0 {
			return fmt.Errorf("statelock: state directory is locked by another process (lock file %s, pid %d, acquired_at %s); if that process crashed, verify it is not running and remove the lock file manually", path, info.PID, info.AcquiredAt)
		}
	}
	return fmt.Errorf("statelock: state directory is locked (lock file %s already exists); if no process is using it, remove the lock file manually", path)
}

// Path returns the lock file path.
func (l *Lock) Path() string {
	if l == nil {
		return ""
	}
	return l.path
}

// Release removes the lock file if this lock still owns it. It is safe to call
// more than once; subsequent calls are no-ops.
func (l *Lock) Release() error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.released {
		return nil
	}
	data, err := os.ReadFile(l.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			l.released = true
			return nil
		}
		return fmt.Errorf("statelock: read lock file before release: %w", err)
	}
	var info lockInfo
	if err := json.Unmarshal(data, &info); err != nil || info.Token != l.token {
		return fmt.Errorf("statelock: lock file %s is no longer owned by this process; refusing to remove it", l.path)
	}
	if err := os.Remove(l.path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("statelock: remove lock file: %w", err)
	}
	l.released = true
	return nil
}
