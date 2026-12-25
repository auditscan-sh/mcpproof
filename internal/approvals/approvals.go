// Package approvals persists local approval records issued by the policy gate
// so approved call/session/value actions can be recognized by later decisions.
package approvals

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/auditscan-sh/mcpproof/internal/facts"
)

// Record is one persisted approval or declassification event.
type Record struct {
	ApprovalID       string `json:"approval_id"`
	Decision         string `json:"decision"`
	Rule             string `json:"rule"`
	Scope            string `json:"scope"`
	Subject          string `json:"subject"`
	Method           string `json:"method"`
	ApprovedAt       string `json:"approved_at"`
	ExpiresAt        string `json:"expires_at"`
	DeclassifiedRule string `json:"declassified_rule,omitempty"`
	ReceiptID        string `json:"receipt_id,omitempty"`
}

// Store is an append-only JSONL approval file bound to one state directory.
type Store struct {
	mu      sync.Mutex
	path    string
	records []Record
}

// Open opens or creates the approval store.
func Open(path string) (*Store, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	s := &Store{path: path}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	line := 0
	for sc.Scan() {
		line++
		text := strings.TrimSpace(sc.Text())
		if text == "" {
			continue
		}
		var r Record
		if err := json.Unmarshal([]byte(text), &r); err != nil {
			return nil, fmt.Errorf("approvals: line %d: %w", line, err)
		}
		if err := validate(r); err != nil {
			return nil, fmt.Errorf("approvals: line %d: %w", line, err)
		}
		s.records = append(s.records, r)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return s, nil
}

func validate(r Record) error {
	if r.ApprovalID == "" || r.ApprovedAt == "" || r.ExpiresAt == "" || r.Method == "" || r.Scope == "" || r.Rule == "" || r.Subject == "" {
		return errors.New("incomplete approval record")
	}
	if r.Decision != "approve" && r.Decision != "declassify" {
		return errors.New("invalid approval decision")
	}
	switch r.Scope {
	case "call", "session", "value":
	default:
		return fmt.Errorf("invalid approval scope %q", r.Scope)
	}
	if _, err := time.Parse(time.RFC3339, r.ApprovedAt); err != nil {
		return errors.New("invalid approved_at")
	}
	if _, err := time.Parse(time.RFC3339, r.ExpiresAt); err != nil {
		return errors.New("invalid expires_at")
	}
	return nil
}

// Append persists one record with fsync.
func (s *Store) Append(r Record) error {
	if s == nil {
		return nil
	}
	if err := validate(r); err != nil {
		return err
	}
	line, err := json.Marshal(r)
	if err != nil {
		return err
	}
	line = append(line, '\n')
	s.mu.Lock()
	defer s.mu.Unlock()
	f, err := os.OpenFile(s.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(line); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	s.records = append(s.records, r)
	return nil
}

// Facts converts persisted approvals into prior_approvals facts. The evaluator
// still checks method, scope, subject, and clock validity.
func (s *Store) Facts() []facts.Approval {
	if s == nil {
		return []facts.Approval{}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]facts.Approval, 0, len(s.records))
	for _, r := range s.records {
		rule := ""
		if r.Decision == "declassify" {
			rule = r.Rule
			if rule == "" {
				rule = r.DeclassifiedRule
			}
		}
		out = append(out, facts.Approval{
			ApprovalID: r.ApprovalID, Scope: r.Scope, Subject: r.Subject, Method: r.Method,
			ApprovedAt: r.ApprovedAt, ExpiresAt: r.ExpiresAt, DeclassifiedRule: rule,
		})
	}
	return out
}

// Find returns the first valid stored record for rule and the decision facts
// (call digest, session id, sensitivity refs, tool name) at time now.
func (s *Store) Find(rule, callDigest, sessionID string, refs []string, toolName, requiredMethod string, now time.Time) (Record, bool) {
	if s == nil {
		return Record{}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range s.records {
		if r.Method != requiredMethod {
			continue
		}
		if r.Rule != rule && r.DeclassifiedRule != rule {
			continue
		}
		appr, err1 := time.Parse(time.RFC3339, r.ApprovedAt)
		exp, err2 := time.Parse(time.RFC3339, r.ExpiresAt)
		if err1 != nil || err2 != nil || now.Before(appr) || !now.Before(exp) {
			continue
		}
		switch r.Scope {
		case "call":
			if callDigest == "" || r.Subject == "" || r.Subject != callDigest {
				continue
			}
		case "session":
			if sessionID == "" || r.Subject == "" || r.Subject != sessionID {
				continue
			}
		case "value":
			expected := toolName
			if len(refs) > 0 {
				expected = refs[0]
			}
			if expected == "" || r.Subject == "" || r.Subject != expected {
				continue
			}
		default:
			continue
		}
		return r, true
	}
	return Record{}, false
}
