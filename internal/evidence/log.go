package evidence

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// DecisionLogFile is the default append-only decision log name in a state dir.
const DecisionLogFile = "decisions.jsonl"

// DecisionEntry is one durable decision record: a signed receipt plus the
// normalized facts used to produce it.
type DecisionEntry struct {
	Receipt Receipt         `json:"receipt"`
	Facts   json.RawMessage `json:"facts"`
}

// DecisionLog is an append-only, fsynced JSONL log of decision entries.
type DecisionLog struct {
	mu       sync.Mutex
	path     string
	lastHash *string
	lastSeq  int64
}

// OpenDecisionLog opens or creates a decision log and scans the existing file
// to recover the last receipt hash and sequence number.
func OpenDecisionLog(path string) (*DecisionLog, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("evidence: create log dir: %w", err)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|os.O_APPEND, 0o600)
	if err != nil {
		return nil, fmt.Errorf("evidence: open decision log: %w", err)
	}
	defer f.Close()

	log := &DecisionLog{path: path}
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64<<10), 8<<20)
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var entry DecisionEntry
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			return nil, fmt.Errorf("evidence: decision log line %d: %w", lineNo, err)
		}
		if entry.Receipt.Hash == "" || entry.Receipt.Schema != ReceiptSchema {
			return nil, fmt.Errorf("evidence: decision log line %d is not a receipt entry", lineNo)
		}
		h := entry.Receipt.Hash
		log.lastHash = &h
		log.lastSeq = entry.Receipt.Seq
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("evidence: scan decision log: %w", err)
	}
	return log, nil
}

// NextState returns the next receipt sequence number and the previous hash
// (nil when the log is empty).
func (l *DecisionLog) NextState() (seq int64, prevHash *string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.lastHash != nil {
		h := *l.lastHash
		prevHash = &h
	}
	return l.lastSeq + 1, prevHash
}

// LastHash returns the current chain head, or nil for an empty log.
func (l *DecisionLog) LastHash() *string {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.lastHash == nil {
		return nil
	}
	h := *l.lastHash
	return &h
}

// Append writes one decision entry and fsyncs before returning. On any write,
// flush, or sync error the log state is left unchanged and an error is returned.
func (l *DecisionLog) Append(entry DecisionEntry) error {
	if entry.Receipt.Schema != ReceiptSchema {
		return errors.New("evidence: append: invalid receipt schema")
	}
	if len(entry.Facts) == 0 {
		entry.Facts = json.RawMessage(`{}`)
	}
	line, err := json.Marshal(entry)
	if err != nil {
		return fmt.Errorf("evidence: marshal decision: %w", err)
	}
	line = append(line, '\n')

	l.mu.Lock()
	defer l.mu.Unlock()
	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return fmt.Errorf("evidence: open decision log for append: %w", err)
	}
	if _, err := f.Write(line); err != nil {
		f.Close()
		return fmt.Errorf("evidence: append decision: %w", err)
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return fmt.Errorf("evidence: sync decision log: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("evidence: close decision log: %w", err)
	}
	h := entry.Receipt.Hash
	l.lastHash = &h
	l.lastSeq = entry.Receipt.Seq
	return nil
}

// Path returns the decision log file path.
func (l *DecisionLog) Path() string {
	if l == nil {
		return ""
	}
	return l.path
}

// ReadDecisionLog returns every readable entry from r. Used by tests and replay
// tooling; callers must not rely on it for durability.
func ReadDecisionLog(r io.Reader) ([]DecisionEntry, error) {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64<<10), 8<<20)
	var out []DecisionEntry
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var e DecisionEntry
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, scanner.Err()
}
