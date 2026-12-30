package transcript

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func sampleRecord(seq int64, direction, operation string, frame []byte) Record {
	return Record{
		Schema: SchemaV1, ReceiptID: fmt.Sprintf("rcpt_%024x", seq), Seq: seq,
		SessionID: "sess_1", Direction: direction, Operation: operation, Frame: frame,
		ClockTS: "2026-12-23T10:00:00Z", Mode: "enforce", WatermarkBefore: "user",
	}
}

func TestKeyLoadCreateAndInvalid(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "nested", KeyFile)
	k1, err := LoadOrCreateKey(keyPath)
	if err != nil || len(k1) != 32 {
		t.Fatalf("create key: %d %v", len(k1), err)
	}
	k2, err := LoadOrCreateKey(keyPath)
	if err != nil || !bytes.Equal(k1, k2) {
		t.Fatalf("reload key mismatch: %v", err)
	}
	info, err := os.Stat(keyPath)
	if err != nil || info.Size() == 0 {
		t.Fatal(err)
	}
	if _, err := LoadKey(keyPath); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadKey(filepath.Join(dir, "missing")); err == nil {
		t.Fatal("missing key accepted")
	}
	bad := filepath.Join(dir, "bad.key")
	if err := os.WriteFile(bad, []byte("not-a-key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreateKey(bad); err == nil {
		t.Fatal("bad key accepted")
	}
	if _, err := Open(filepath.Join(dir, "t.enc"), []byte("short")); err == nil {
		t.Fatal("short key accepted")
	}
}

func TestStoreRoundTripAndPersistence(t *testing.T) {
	dir := t.TempDir()
	key := bytes.Repeat([]byte{7}, 32)
	path := filepath.Join(dir, "state", "transcripts.enc")
	s, err := Open(path, key)
	if err != nil {
		t.Fatal(err)
	}
	if s.Path() != path {
		t.Fatalf("path = %q", s.Path())
	}
	frame := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"text":"CANARY-RAW-SECRET"}}}`)
	if err := s.Append(sampleRecord(1, "client", "tools/call", frame)); err != nil {
		t.Fatal(err)
	}
	if err := s.Append(sampleRecord(2, "server", "tools/list", []byte(`{"jsonrpc":"2.0","id":2,"result":{"tools":[]}}`))); err != nil {
		t.Fatal(err)
	}
	// On disk the raw secret never appears in plaintext.
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "CANARY-RAW-SECRET") {
		t.Fatal("raw frame stored in plaintext")
	}
	if !strings.Contains(string(raw), `"alg":"AES-256-GCM"`) {
		t.Fatalf("missing envelope metadata: %s", raw)
	}
	recs, err := ReadAll(path, key)
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 2 || recs[0].Seq != 1 || !bytes.Equal(recs[0].Frame, frame) || recs[1].Direction != "server" {
		t.Fatalf("unexpected records: %+v", recs)
	}
	idx, err := BySeq(recs)
	if err != nil || idx[2].Operation != "tools/list" {
		t.Fatalf("BySeq: %v %+v", err, idx)
	}
	// Random nonces mean two identical records have different ciphertexts.
	s2, _ := Open(path, key)
	rec := sampleRecord(3, "client", "tools/call", frame)
	if err := s2.Append(rec); err != nil {
		t.Fatal(err)
	}
	raw2, _ := os.ReadFile(path)
	lines := strings.Split(strings.TrimSpace(string(raw2)), "\n")
	var e1, e2 envelope
	_ = json.Unmarshal([]byte(lines[0]), &e1)
	// line 0 is record 1; record 3 frame equals record 1 frame at line 2.
	_ = json.Unmarshal([]byte(lines[2]), &e2)
	if e1.Ciphertext == e2.Ciphertext {
		t.Fatal("identical plaintext produced identical ciphertext (nonce reuse)")
	}
}

func TestStoreTamperWrongKeyAndValidation(t *testing.T) {
	dir := t.TempDir()
	key := bytes.Repeat([]byte{9}, 32)
	path := filepath.Join(dir, "transcripts.enc")
	s, err := Open(path, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Append(sampleRecord(1, "client", "tools/call", []byte(`{"id":1}`))); err != nil {
		t.Fatal(err)
	}
	// Wrong key fails.
	if _, err := ReadAll(path, bytes.Repeat([]byte{8}, 32)); err == nil || !strings.Contains(err.Error(), "decryption failed") {
		t.Fatalf("wrong key error: %v", err)
	}
	// Tampered ciphertext fails authentication.
	raw, _ := os.ReadFile(path)
	var env envelope
	if err := json.Unmarshal(bytes.TrimSpace(raw), &env); err != nil {
		t.Fatal(err)
	}
	ct, err := base64.StdEncoding.DecodeString(env.Ciphertext)
	if err != nil {
		t.Fatal(err)
	}
	ct[len(ct)-1] ^= 0x01
	env.Ciphertext = base64.StdEncoding.EncodeToString(ct)
	tampered, _ := json.Marshal(env)
	if err := os.WriteFile(path, append(tampered, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadAll(path, key); err == nil || !strings.Contains(err.Error(), "decryption failed") {
		t.Fatalf("tamper error: %v", err)
	}
	// Corrupt envelope and wrong alg fail.
	if err := os.WriteFile(path, []byte("{bad\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadAll(path, key); err == nil {
		t.Fatal("bad envelope accepted")
	}
	if err := os.WriteFile(path, []byte(`{"v":1,"alg":"none","nonce":"","ciphertext":""}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadAll(path, key); err == nil {
		t.Fatal("unsupported alg accepted")
	}
	// Missing store is an error.
	if _, err := ReadAll(filepath.Join(dir, "missing.enc"), key); err == nil {
		t.Fatal("missing store accepted")
	}
	// Invalid records are refused before writing.
	bad := []Record{
		{},
		sampleRecord(0, "client", "tools/call", []byte("x")),
		sampleRecord(1, "sideways", "tools/call", []byte("x")),
		sampleRecord(1, "client", "tools/call", nil),
		func() Record {
			r := sampleRecord(1, "client", "tools/call", []byte("x"))
			r.WatermarkBefore = ""
			return r
		}(),
	}
	s3, _ := Open(filepath.Join(dir, "other.enc"), key)
	for i, r := range bad {
		if err := s3.Append(r); err == nil {
			t.Fatalf("bad record %d accepted", i)
		}
	}
	// Nil store is a no-op.
	var nilStore *Store
	if err := nilStore.Append(sampleRecord(1, "client", "tools/call", []byte("x"))); err != nil {
		t.Fatal(err)
	}
	recs := []Record{sampleRecord(1, "client", "tools/call", []byte("x")), sampleRecord(1, "client", "tools/call", []byte("y"))}
	if _, err := BySeq(recs); err == nil {
		t.Fatal("duplicate seq accepted")
	}
	sameID := sampleRecord(2, "client", "tools/call", []byte("x"))
	sameID.ReceiptID = recs[0].ReceiptID
	if _, err := BySeq([]Record{recs[0], sameID}); err == nil {
		t.Fatal("duplicate receipt_id accepted by BySeq")
	}
}

func TestConcurrentKeyCreationInstallsOneKey(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "nested", KeyFile)
	const n = 16
	keys := make([][]byte, n)
	errs := make([]error, n)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			keys[i], errs[i] = LoadOrCreateKey(path)
		}(i)
	}
	close(start)
	wg.Wait()
	for i := 0; i < n; i++ {
		if errs[i] != nil {
			t.Fatalf("goroutine %d: %v", i, errs[i])
		}
		if len(keys[i]) != 32 || !bytes.Equal(keys[i], keys[0]) {
			t.Fatalf("goroutine %d got a different key", i)
		}
	}
	onDisk, err := LoadKey(path)
	if err != nil || !bytes.Equal(onDisk, keys[0]) {
		t.Fatalf("installed key mismatch: %v", err)
	}
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != KeyFile {
		t.Fatalf("leftover temp files in key dir: %v", entries)
	}
}

func TestReadAllRejectsDuplicateSeqAndReceiptID(t *testing.T) {
	dir := t.TempDir()
	key := bytes.Repeat([]byte{5}, 32)

	dupSeqPath := filepath.Join(dir, "dupseq.enc")
	s, err := Open(dupSeqPath, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Append(sampleRecord(1, "client", "tools/call", []byte(`{"id":1}`))); err != nil {
		t.Fatal(err)
	}
	dupSeq := sampleRecord(1, "client", "tools/call", []byte(`{"id":2}`))
	dupSeq.ReceiptID = "rcpt_different_0000000001"
	if err := s.Append(dupSeq); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadAll(dupSeqPath, key); err == nil || !strings.Contains(err.Error(), "duplicate seq") {
		t.Fatalf("duplicate seq accepted: %v", err)
	}

	dupIDPath := filepath.Join(dir, "dupid.enc")
	s2, err := Open(dupIDPath, key)
	if err != nil {
		t.Fatal(err)
	}
	r1 := sampleRecord(1, "client", "tools/call", []byte(`{"id":1}`))
	r2 := sampleRecord(2, "client", "tools/call", []byte(`{"id":2}`))
	r2.ReceiptID = r1.ReceiptID
	if err := s2.Append(r1); err != nil {
		t.Fatal(err)
	}
	if err := s2.Append(r2); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadAll(dupIDPath, key); err == nil || !strings.Contains(err.Error(), "duplicate receipt_id") {
		t.Fatalf("duplicate receipt_id accepted: %v", err)
	}
}
