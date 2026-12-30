package evidence

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/auditscan-sh/mcpproof/internal/facts"
)

func sampleReceipt(t *testing.T, s *Signer) *Receipt {
	t.Helper()
	prev := "sha256:" + strings.Repeat("a", 64)
	r := &Receipt{
		Schema:            ReceiptSchema,
		ReceiptID:         "rcpt_0123456789abcdef0123",
		SessionID:         "sess_test",
		Seq:               1,
		Timestamp:         "2026-12-23T10:00:00Z",
		EventHash:         strings.Repeat("b", 64),
		Decision:          "allow",
		MatchedRules:      []string{"policy.tool"},
		PolicyDigest:      "sha256:" + strings.Repeat("c", 64),
		RegistryDigest:    "sha256:" + strings.Repeat("d", 64),
		LockDigest:        "sha256:" + strings.Repeat("e", 64),
		ManifestDigest:    "sha256:" + strings.Repeat("f", 64),
		LabelsSummary:     facts.LabelsSummary{Trust: facts.TrustUser, SensitivityClasses: []string{}},
		ValueRefs:         []string{},
		EgressExtractions: []facts.EgressExtraction{},
		Enforcing:         true,
		Degraded:          false,
		PrevHash:          &prev,
		Limitations:       append([]string(nil), BaseLimitations...),
		Mode:              "enforce",
	}
	if err := r.Sign(s); err != nil {
		t.Fatalf("Sign: %v", err)
	}
	return r
}

func TestSignerRoundTripAndCommitmentKey(t *testing.T) {
	dir := t.TempDir()
	s1, err := LoadOrCreateSigner(dir)
	if err != nil {
		t.Fatalf("LoadOrCreateSigner: %v", err)
	}
	s2, err := LoadOrCreateSigner(dir)
	if err != nil {
		t.Fatalf("LoadOrCreateSigner twice: %v", err)
	}
	if !s1.Public.Equal(s2.Public) || s1.KeyID != s2.KeyID || !s1.Private.Equal(s2.Private) {
		t.Fatal("signer not persisted")
	}
	if !strings.HasPrefix(s1.KeyID, "k_") {
		t.Fatalf("unexpected key id %q", s1.KeyID)
	}
	pub, err := LoadPublicKeyFile(filepath.Join(dir, SigningPubFile))
	if err != nil || !pub.Equal(s1.Public) {
		t.Fatalf("LoadPublicKeyFile: %v", err)
	}
	k1, err := LoadOrCreateCommitmentKey(dir)
	if err != nil || len(k1) != 32 {
		t.Fatalf("commitment key: %d %v", len(k1), err)
	}
	k2, _ := LoadOrCreateCommitmentKey(dir)
	if string(k1) != string(k2) {
		t.Fatal("commitment key not persisted")
	}
	if len(k1) != 32 {
		t.Fatal("commitment key length")
	}
}

func TestReceiptSignVerifyAndTamper(t *testing.T) {
	s, err := LoadOrCreateSigner(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	r := sampleReceipt(t, s)
	if err := r.Verify(s.Public); err != nil {
		t.Fatalf("valid receipt rejected: %v", err)
	}
	if !strings.HasPrefix(r.Hash, "sha256:") || len(r.Hash) != len("sha256:")+64 {
		t.Fatalf("bad hash %q", r.Hash)
	}
	otherPub, _, _ := ed25519.GenerateKey(rand.Reader)
	if err := r.Verify(otherPub); err == nil {
		t.Fatal("wrong public key accepted")
	}

	clone := func() *Receipt {
		b, _ := json.Marshal(r)
		var c Receipt
		if err := json.Unmarshal(b, &c); err != nil {
			t.Fatal(err)
		}
		return &c
	}
	tampers := []struct {
		name string
		mut  func(*Receipt)
	}{
		{"decision", func(c *Receipt) { c.Decision = "deny" }},
		{"rule", func(c *Receipt) { c.MatchedRules = []string{"other"} }},
		{"value refs", func(c *Receipt) { c.ValueRefs = []string{"vref_0123456789ab"} }},
		{"egress", func(c *Receipt) {
			c.EgressExtractions = []facts.EgressExtraction{{Host: "evil.test", Scheme: "https", SourceField: "arguments.url", Kind: "url"}}
		}},
		{"policy digest", func(c *Receipt) { c.PolicyDigest = "sha256:" + strings.Repeat("0", 64) }},
		{"enforcing", func(c *Receipt) { c.Enforcing = false }},
		{"seq", func(c *Receipt) { c.Seq = 99 }},
		{"timestamp", func(c *Receipt) { c.Timestamp = "2027-01-01T00:00:00Z" }},
		{"limitations", func(c *Receipt) { c.Limitations = []string{"short"} }},
		{"hash", func(c *Receipt) { c.Hash = "sha256:" + strings.Repeat("1", 64) }},
		{"signature", func(c *Receipt) {
			raw, _ := base64.StdEncoding.DecodeString(c.Signatures[0].Sig)
			raw[0] ^= 0xff
			c.Signatures[0].Sig = base64.StdEncoding.EncodeToString(raw)
		}},
		{"keyid", func(c *Receipt) { c.Signatures[0].KeyID = "k_deadbeefdeadbeef" }},
		{"algorithm", func(c *Receipt) { c.Signatures[0].Alg = "RSA" }},
	}
	for _, tc := range tampers {
		t.Run(tc.name, func(t *testing.T) {
			c := clone()
			tc.mut(c)
			if err := c.Verify(s.Public); err == nil {
				t.Fatal("tampered receipt accepted")
			}
		})
	}
}

func TestParseReceiptLogLineAndBadInput(t *testing.T) {
	s, _ := LoadOrCreateSigner(t.TempDir())
	r := sampleReceipt(t, s)
	rb, _ := json.Marshal(r)
	line, _ := json.Marshal(DecisionEntry{Receipt: *r, Facts: json.RawMessage(`{"schema":"mcpproof/facts/v1"}`)})
	for name, data := range map[string][]byte{"receipt": rb, "log": line} {
		parsed, err := VerifyReceiptData(data, s.Public)
		if err != nil || parsed.ReceiptID != r.ReceiptID {
			t.Fatalf("%s: %v", name, err)
		}
	}
	for _, bad := range [][]byte{[]byte(""), []byte("[]"), []byte(`{"receipt":`), []byte(`{"schema":"x"}`)} {
		if _, err := VerifyReceiptData(bad, s.Public); err == nil {
			t.Fatalf("expected error for %q", bad)
		}
	}
}

func TestDecisionLogAppendChainAndFailure(t *testing.T) {
	s, _ := LoadOrCreateSigner(t.TempDir())
	path := filepath.Join(t.TempDir(), "decisions.jsonl")
	log, err := OpenDecisionLog(path)
	if err != nil {
		t.Fatalf("OpenDecisionLog: %v", err)
	}
	if log.LastHash() != nil {
		t.Fatal("empty log has hash")
	}
	seq, prev := log.NextState()
	if seq != 1 || prev != nil {
		t.Fatalf("initial state: %d %v", seq, prev)
	}
	r1 := sampleReceipt(t, s)
	r1.Seq = 1
	r1.PrevHash = nil
	if err := r1.Sign(s); err != nil {
		t.Fatal(err)
	}
	if err := log.Append(DecisionEntry{Receipt: *r1, Facts: json.RawMessage(`{"n":1}`)}); err != nil {
		t.Fatalf("append 1: %v", err)
	}
	seq, prev = log.NextState()
	if seq != 2 || prev == nil || *prev != r1.Hash {
		t.Fatalf("state after 1: seq=%d prev=%v", seq, prev)
	}
	r2 := sampleReceipt(t, s)
	r2.Seq = 2
	r2.PrevHash = prev
	if err := r2.Sign(s); err != nil {
		t.Fatal(err)
	}
	if err := log.Append(DecisionEntry{Receipt: *r2, Facts: json.RawMessage(`{"n":2}`)}); err != nil {
		t.Fatalf("append 2: %v", err)
	}
	reopened, err := OpenDecisionLog(path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	seq, prev = reopened.NextState()
	if seq != 3 || prev == nil || *prev != r2.Hash {
		t.Fatalf("reopened state: %d %v", seq, prev)
	}
	f, _ := os.Open(path)
	entries, err := ReadDecisionLog(f)
	f.Close()
	if err != nil || len(entries) != 2 || entries[0].Receipt.Hash != r1.Hash {
		t.Fatalf("read log: %d %v", len(entries), err)
	}

	// Simulate a write failure by replacing the log path with a directory.
	_ = os.Remove(path)
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := log.Append(DecisionEntry{Receipt: *r2, Facts: json.RawMessage(`{}`)}); err == nil {
		t.Fatal("append to directory succeeded")
	}
	seq, prev = log.NextState()
	if seq != 3 || prev == nil || *prev != r2.Hash {
		t.Fatalf("failed append changed state: %d %v", seq, prev)
	}
}

func TestDSSEPAEAndManifestDigest(t *testing.T) {
	got := string(DSSEPAE("application/x", []byte("hi")))
	want := "DSSEv1 13 application/x 2 hi"
	if got != want {
		t.Fatalf("PAE %q want %q", got, want)
	}
	d1, err := ManifestDigest(map[string]any{"b": 1, "a": "x"})
	if err != nil {
		t.Fatal(err)
	}
	d2, _ := ManifestDigest(map[string]any{"a": "x", "b": 1})
	if d1 != d2 || !strings.HasPrefix(d1, "sha256:") {
		t.Fatalf("digest not stable: %q %q", d1, d2)
	}
	_ = time.Now
	_ = errors.New
}
