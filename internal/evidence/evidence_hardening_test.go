package evidence

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func signedReceiptAt(t *testing.T, s *Signer, seq int64, prev *string) *Receipt {
	t.Helper()
	r := sampleReceipt(t, s)
	r.Seq = seq
	r.PrevHash = prev
	if err := r.Sign(s); err != nil {
		t.Fatalf("Sign: %v", err)
	}
	return r
}

func TestSignerRejectsMismatchedPublicKeyFile(t *testing.T) {
	dir := t.TempDir()
	s, err := LoadOrCreateSigner(dir)
	if err != nil {
		t.Fatal(err)
	}
	pubPath := filepath.Join(dir, SigningPubFile)
	goodPub, err := os.ReadFile(pubPath)
	if err != nil {
		t.Fatal(err)
	}
	// Corrupt/foreign public key must not be silently used or overwritten.
	otherDir := t.TempDir()
	if _, err := LoadOrCreateSigner(otherDir); err != nil {
		t.Fatal(err)
	}
	otherPub, err := os.ReadFile(filepath.Join(otherDir, SigningPubFile))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pubPath, otherPub, 0o644); err != nil {
		t.Fatal(err)
	}
	if s2, err := LoadOrCreateSigner(dir); err == nil {
		t.Fatalf("mismatched signing.pub accepted: %+v", s2)
	} else if !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("unexpected mismatch error: %v", err)
	}
	after, _ := os.ReadFile(pubPath)
	if !bytes.Equal(after, otherPub) {
		t.Fatal("mismatched signing.pub was overwritten")
	}

	// Garbage public key file is also rejected.
	if err := os.WriteFile(pubPath, []byte("not a pem"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreateSigner(dir); err == nil {
		t.Fatal("corrupt signing.pub accepted")
	}

	// Missing public key is regenerated from the private key.
	if err := os.Remove(pubPath); err != nil {
		t.Fatal(err)
	}
	s3, err := LoadOrCreateSigner(dir)
	if err != nil {
		t.Fatalf("missing signing.pub not recreated: %v", err)
	}
	rebuilt, err := os.ReadFile(pubPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(rebuilt, goodPub) {
		t.Fatal("rebuilt signing.pub does not match original key")
	}
	if pub, err := LoadPublicKeyFile(pubPath); err != nil || !pub.Equal(s.Public) || !s3.Public.Equal(s.Public) {
		t.Fatalf("reloaded signer/public key mismatch: %v", err)
	}
}

func TestReceiptLargeSeqDistinctHashesAndExactPayload(t *testing.T) {
	s, err := LoadOrCreateSigner(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	const base = int64(1) << 53
	r1 := signedReceiptAt(t, s, base, nil)
	r2 := signedReceiptAt(t, s, base+1, nil)
	if r1.Hash == r2.Hash {
		t.Fatalf("seq %d and %d produced the same hash %s", r1.Seq, r2.Seq, r1.Hash)
	}
	p1, _ := r1.CanonicalPayload()
	p2, _ := r2.CanonicalPayload()
	if bytes.Equal(p1, p2) {
		t.Fatal("canonical payloads collide above 2^53")
	}
	if !strings.Contains(string(p1), `"seq":9007199254740992`) || !strings.Contains(string(p2), `"seq":9007199254740993`) {
		t.Fatalf("canonical payload lost integer precision: %s / %s", p1, p2)
	}
	if err := r1.Verify(s.Public); err != nil {
		t.Fatalf("r1 verify: %v", err)
	}
	if err := r2.Verify(s.Public); err != nil {
		t.Fatalf("r2 verify: %v", err)
	}
	// A receipt copied from r1 with r2's sequence must fail verification.
	tampered := *r1
	tampered.Seq = r2.Seq
	if err := tampered.Verify(s.Public); err == nil {
		t.Fatal("tampered large seq accepted")
	}
}

func TestParseReceiptRejectsUnknownFieldsTrailingAndBadTimestamp(t *testing.T) {
	s, _ := LoadOrCreateSigner(t.TempDir())
	r := sampleReceipt(t, s)
	rb, _ := json.Marshal(r)
	var m map[string]any
	if err := json.Unmarshal(rb, &m); err != nil {
		t.Fatal(err)
	}
	m["extra"] = "unexpected"
	withExtra, _ := json.Marshal(m)
	if _, err := VerifyReceiptData(withExtra, s.Public); err == nil {
		t.Fatal("standalone receipt with unknown field accepted")
	}
	line, _ := json.Marshal(DecisionEntry{Receipt: *r, Facts: json.RawMessage(`{"a":1}`)})
	var lm map[string]any
	if err := json.Unmarshal(line, &lm); err != nil {
		t.Fatal(err)
	}
	lm["extra"] = true
	logExtra, _ := json.Marshal(lm)
	if _, err := VerifyReceiptData(logExtra, s.Public); err == nil {
		t.Fatal("log line with unknown top-level field accepted")
	}
	inner := lm["receipt"].(map[string]any)
	delete(lm, "extra")
	inner["bogus"] = 1
	logInnerExtra, _ := json.Marshal(lm)
	if _, err := VerifyReceiptData(logInnerExtra, s.Public); err == nil {
		t.Fatal("log line with unknown receipt field accepted")
	}
	if _, err := VerifyReceiptData(append(append([]byte(nil), rb...), []byte(" {}")...), s.Public); err == nil {
		t.Fatal("receipt with trailing JSON accepted")
	}
	if _, err := VerifyReceiptData(append(append([]byte(nil), rb...), []byte(" garbage")...), s.Public); err == nil {
		t.Fatal("receipt with trailing garbage accepted")
	}

	bad := *r
	bad.Timestamp = "2026-12-23 10:00:00"
	if err := bad.Sign(s); err != nil {
		t.Fatal(err)
	}
	if err := bad.Verify(s.Public); err == nil || !strings.Contains(err.Error(), "timestamp") {
		t.Fatalf("non-RFC3339 timestamp accepted: %v", err)
	}
	if _, err := VerifyReceiptData(append([]byte(nil), mustJSON(t, &bad)...), s.Public); err == nil {
		t.Fatal("VerifyReceiptData accepted non-RFC3339 timestamp")
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestDecisionLogStaleHandleAndDirectEditRejected(t *testing.T) {
	s, _ := LoadOrCreateSigner(t.TempDir())
	path := filepath.Join(t.TempDir(), "decisions.jsonl")
	log1, err := OpenDecisionLog(path)
	if err != nil {
		t.Fatal(err)
	}
	log2, err := OpenDecisionLog(path)
	if err != nil {
		t.Fatal(err)
	}
	r1 := signedReceiptAt(t, s, 1, nil)
	if err := log1.Append(DecisionEntry{Receipt: *r1, Facts: json.RawMessage(`{"n":1}`)}); err != nil {
		t.Fatalf("append via log1: %v", err)
	}
	// log2 has a stale in-memory view that still expects seq=1, prev=nil.
	// It must refuse to write instead of duplicating the first entry.
	if err := log2.Append(DecisionEntry{Receipt: *r1, Facts: json.RawMessage(`{"n":1}`)}); err == nil {
		t.Fatal("duplicate writer handle appended to log")
	}
	seq, prev := log2.NextState()
	if seq != 1 || prev != nil {
		t.Fatalf("failed stale append changed log2 state: %d %v", seq, prev)
	}
	entries, err := readLogFile(path)
	if err != nil || len(entries) != 1 {
		t.Fatalf("log corrupted after rejected append: %d %v", len(entries), err)
	}

	// A handle whose file was modified externally (even by a blank line) must
	// detect the change before writing.
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString("\n"); err != nil {
		t.Fatal(err)
	}
	f.Close()
	r2 := signedReceiptAt(t, s, 2, &r1.Hash)
	if err := log1.Append(DecisionEntry{Receipt: *r2, Facts: json.RawMessage(`{"n":2}`)}); err == nil {
		t.Fatal("append succeeded after external modification")
	} else if !strings.Contains(err.Error(), "changed") {
		t.Fatalf("unexpected external modification error: %v", err)
	}
	if entries, err := readLogFile(path); err != nil || len(entries) != 1 {
		t.Fatalf("log corrupted after external edit rejection: %d %v", len(entries), err)
	}
}

func readLogFile(path string) ([]DecisionEntry, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return ReadDecisionLog(f)
}

func TestDecisionLogAppendRejectsBrokenChainState(t *testing.T) {
	s, _ := LoadOrCreateSigner(t.TempDir())
	path := filepath.Join(t.TempDir(), "decisions.jsonl")
	log, err := OpenDecisionLog(path)
	if err != nil {
		t.Fatal(err)
	}
	wrongPrev := "sha256:" + strings.Repeat("9", 64)
	bad := []*Receipt{
		signedReceiptAt(t, s, 2, nil),
		signedReceiptAt(t, s, 1, &wrongPrev),
		signedReceiptAt(t, s, 0, nil),
	}
	for i, r := range bad {
		if err := log.Append(DecisionEntry{Receipt: *r}); err == nil {
			t.Fatalf("broken chain entry %d accepted", i)
		}
	}
	if seq, prev := log.NextState(); seq != 1 || prev != nil {
		t.Fatalf("failed appends changed state: %d %v", seq, prev)
	}
	r1 := signedReceiptAt(t, s, 1, nil)
	if err := log.Append(DecisionEntry{Receipt: *r1}); err != nil {
		t.Fatalf("valid append: %v", err)
	}
	// Same seq again, and seq 3 with stale prev, are both rejected.
	if err := log.Append(DecisionEntry{Receipt: *signedReceiptAt(t, s, 1, nil)}); err == nil {
		t.Fatal("duplicate seq accepted")
	}
	if err := log.Append(DecisionEntry{Receipt: *signedReceiptAt(t, s, 3, &r1.Hash)}); err == nil {
		t.Fatal("skipped seq accepted")
	}
	if err := log.Append(DecisionEntry{Receipt: *signedReceiptAt(t, s, 2, nil)}); err == nil {
		t.Fatal("missing prev_hash accepted")
	}
	if err := log.Append(DecisionEntry{Receipt: *signedReceiptAt(t, s, 2, &wrongPrev)}); err == nil {
		t.Fatal("wrong prev_hash accepted")
	}
}

func TestDecisionLogFailedPartialWriteRollsBackFile(t *testing.T) {
	s, _ := LoadOrCreateSigner(t.TempDir())
	path := filepath.Join(t.TempDir(), "decisions.jsonl")
	log, err := OpenDecisionLog(path)
	if err != nil {
		t.Fatal(err)
	}
	r1 := signedReceiptAt(t, s, 1, nil)
	if err := log.Append(DecisionEntry{Receipt: *r1, Facts: json.RawMessage(`{"n":1}`)}); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	orig := writeDecisionLine
	writeDecisionLine = func(f *os.File, p []byte) (int, error) {
		// Tear the line: write half of it, then fail.
		n, werr := f.Write(p[:len(p)/2])
		if werr != nil {
			return n, werr
		}
		return n, os.ErrClosed
	}
	defer func() { writeDecisionLine = orig }()

	r2 := signedReceiptAt(t, s, 2, &r1.Hash)
	if err := log.Append(DecisionEntry{Receipt: *r2, Facts: json.RawMessage(`{"n":2}`)}); err == nil {
		t.Fatal("partial write failure reported success")
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(after, before) {
		t.Fatalf("torn append was not rolled back: size %d want %d", len(after), len(before))
	}
	if seq, prev := log.NextState(); seq != 2 || prev == nil || *prev != r1.Hash {
		t.Fatalf("failed append changed state: %d %v", seq, prev)
	}
	// After restoring the writer the same log handle continues cleanly.
	writeDecisionLine = orig
	if err := log.Append(DecisionEntry{Receipt: *r2, Facts: json.RawMessage(`{"n":2}`)}); err != nil {
		t.Fatalf("append after rollback: %v", err)
	}
	entries, err := readLogFile(path)
	if err != nil || len(entries) != 2 {
		t.Fatalf("log after rollback recovery: %d %v", len(entries), err)
	}
}

func TestOpenDecisionLogLimits(t *testing.T) {
	dir := t.TempDir()
	longLine := filepath.Join(dir, "long.jsonl")
	if err := os.WriteFile(longLine, bytes.Repeat([]byte("x"), maxDecisionLogLineBytes+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenDecisionLog(longLine); err == nil {
		t.Fatal("oversized log line accepted")
	}
	big := filepath.Join(dir, "big.jsonl")
	f, err := os.Create(big)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(maxDecisionLogBytes + 1); err != nil {
		f.Close()
		t.Fatal(err)
	}
	f.Close()
	if _, err := OpenDecisionLog(big); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("oversized log file accepted: %v", err)
	}
}
