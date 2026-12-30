package ledger

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/auditscan-sh/mcpproof/internal/evidence"
	"github.com/auditscan-sh/mcpproof/internal/facts"
)

func TestMerkleGoldenVectors(t *testing.T) {
	cases := []struct {
		name string
		data [][]byte
		want string
	}{
		{"empty", nil, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
		{"one empty", [][]byte{{}}, "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d"},
		{"alpha", [][]byte{[]byte("alpha")}, "2a158d8afd48e3f88cb4195dfdb2a9e4817d95fa57fd34440d93f9aae5c4f82b"},
		{"abcd", [][]byte{[]byte("a"), []byte("b"), []byte("c"), []byte("d")}, "33376a3bd63e9993708a84ddfe6c28ae58b83505dd1fed711bd924ec5a6239f0"},
		{"seven", [][]byte{[]byte("a"), []byte("b"), []byte("c"), []byte("d"), []byte("e"), []byte("f"), []byte("g")}, "4ae191939f548d9934740b88dea2c5cb89bb8870fc4505cd79dec6bbfaaee9cb"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := MerkleRootFromData(tc.data)
			if hexstr := strings.ToLower(string(mustHex(got[:]))); hexstr != tc.want {
				t.Fatalf("root %s want %s", hexstr, tc.want)
			}
		})
	}
	// Root over receipt hash strings is leaf-hash over each hash string.
	if got := RootHex([]string{"sha256:aaa", "sha256:bbb"}); len(got) != 64 || strings.ToLower(got) != got {
		t.Fatalf("bad RootHex %q", got)
	}
	if RootHex([]string{"sha256:aaa", "sha256:bbb"}) == RootHex([]string{"sha256:bbb", "sha256:aaa"}) {
		t.Fatal("root must depend on order")
	}
}

func mustHex(b []byte) []byte {
	const h = "0123456789abcdef"
	out := make([]byte, 0, len(b)*2)
	for _, x := range b {
		out = append(out, h[x>>4], h[x&0x0f])
	}
	return out
}

func sampleReceipts(t *testing.T, n int, signer *evidence.Signer) []evidence.DecisionEntry {
	t.Helper()
	entries := make([]evidence.DecisionEntry, 0, n)
	var prev *string
	for i := 0; i < n; i++ {
		r := &evidence.Receipt{
			Schema:            evidence.ReceiptSchema,
			ReceiptID:         "rcpt_0000000000000000000" + string(rune('a'+i)),
			SessionID:         "sess_test",
			Seq:               int64(i + 1),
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
			PrevHash:          prev,
			Limitations:       append([]string(nil), evidence.BaseLimitations...),
			Mode:              "enforce",
		}
		if err := r.Sign(signer); err != nil {
			t.Fatal(err)
		}
		h := r.Hash
		prev = &h
		entries = append(entries, evidence.DecisionEntry{Receipt: *r, Facts: json.RawMessage(`{"schema":"mcpproof/facts/v1"}`)})
	}
	return entries
}

func TestVerifyChainAndPinnedCheckpoint(t *testing.T) {
	s, err := evidence.LoadOrCreateSigner(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	n := 5
	entries := sampleReceipts(t, n, s)
	now := "2026-12-23T10:05:00Z"

	// No checkpoint: valid, reports limitation.
	rep, err := Verify(entries, s.Public, nil)
	if err != nil || !rep.VerifiedOrEntries(n) || rep.Pinned || len(rep.Limitations) != 1 || rep.Limitations[0] != LimitationNoPinnedCheckpoint {
		t.Fatalf("unpinned verify: %+v %v", rep, err)
	}
	if rep.RootHash != RootHex(hashesOf(entries)) {
		t.Fatalf("unexpected root %q", rep.RootHash)
	}

	// Pinned at 3, ledger has 5: prefix matches.
	cp3, err := SignCheckpoint(s, 3, RootHex(hashesOf(entries[:3])), now)
	if err != nil {
		t.Fatal(err)
	}
	rep, err = Verify(entries, s.Public, cp3)
	if err != nil || !rep.Pinned || rep.PinnedSize != 3 || rep.Truncated || rep.Rollback {
		t.Fatalf("pinned prefix verify: %+v %v", rep, err)
	}

	// Pinned at 5 and ledger truncated to 4 -> ErrTruncated.
	cp5, _ := SignCheckpoint(s, 5, RootHex(hashesOf(entries)), now)
	rep, err = Verify(entries[:4], s.Public, cp5)
	if !errors.Is(err, ErrTruncated) || !rep.Truncated || rep.Rollback {
		t.Fatalf("expected truncated: %+v %v", rep, err)
	}

	// Pinned root does not match current prefix -> ErrRollback.
	badCP, _ := SignCheckpoint(s, 3, strings.Repeat("0", 64), now)
	rep, err = Verify(entries, s.Public, badCP)
	if !errors.Is(err, ErrRollback) || !rep.Rollback {
		t.Fatalf("expected rollback: %+v %v", rep, err)
	}

	// Checkpoint signed by another key is rejected.
	other, _ := evidence.LoadOrCreateSigner(t.TempDir())
	foreign, _ := SignCheckpoint(other, 3, RootHex(hashesOf(entries[:3])), now)
	if _, err := Verify(entries, s.Public, foreign); err == nil {
		t.Fatal("foreign checkpoint accepted")
	}
	tampered := *cp3
	tampered.Size = 2
	if _, err := Verify(entries, s.Public, &tampered); err == nil {
		t.Fatal("tampered checkpoint accepted")
	}
	if err := VerifyCheckpoint(cp3, s.Public); err != nil {
		t.Fatalf("valid checkpoint rejected: %v", err)
	}
}

func hashesOf(entries []evidence.DecisionEntry) []string {
	out := make([]string, len(entries))
	for i, e := range entries {
		out[i] = e.Receipt.Hash
	}
	return out
}

func (r VerifyReport) VerifiedOrEntries(n int) bool { return r.Entries == n }

func TestVerifyChainTamper(t *testing.T) {
	s, _ := evidence.LoadOrCreateSigner(t.TempDir())
	entries := sampleReceipts(t, 4, s)
	cases := []struct {
		name string
		mut  func([]evidence.DecisionEntry)
	}{
		{"missing middle", func(e []evidence.DecisionEntry) { copy(e[1:], e[2:]); e = e[:3]; _ = e }},
		{"seq gap", func(e []evidence.DecisionEntry) {
			r := e[2].Receipt
			r.Seq = 9
			if err := r.Sign(s); err != nil {
				panic(err)
			}
			e[2].Receipt = r
		}},
		{"bad prev hash", func(e []evidence.DecisionEntry) {
			r := e[2].Receipt
			h := "sha256:" + strings.Repeat("0", 64)
			r.PrevHash = &h
			if err := r.Sign(s); err != nil {
				panic(err)
			}
			e[2].Receipt = r
		}},
		{"bad signature", func(e []evidence.DecisionEntry) { e[1].Receipt.Decision = "deny" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cp := append([]evidence.DecisionEntry(nil), entries...)
			if tc.name == "missing middle" {
				// Removing an entry leaves its successor's prev_hash broken.
				cp = append(cp[:1], cp[2:]...)
			} else {
				tc.mut(cp)
			}
			if _, err := VerifyEntries(cp, s.Public); !errors.Is(err, ErrChain) {
				t.Fatalf("expected ErrChain, got %v", err)
			}
		})
	}
	if _, err := VerifyEntries(entries, ed25519.PublicKey(make([]byte, 32))); err == nil {
		t.Fatal("wrong public key accepted")
	}
	// Empty ledger is valid.
	hashes, err := VerifyEntries(nil, s.Public)
	if err != nil || len(hashes) != 0 {
		t.Fatalf("empty ledger: %v", err)
	}
}

func TestCheckpointSaveLoadAndMalformed(t *testing.T) {
	s, _ := evidence.LoadOrCreateSigner(t.TempDir())
	cp, err := SignCheckpoint(s, 2, strings.Repeat("a", 64), "2026-12-23T10:05:00Z")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "nested", "checkpoint.json")
	if err := SaveCheckpoint(path, cp); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadCheckpoint(path)
	if err != nil || loaded.Size != 2 || loaded.RootHash != cp.RootHash || loaded.Signature != cp.Signature {
		t.Fatalf("LoadCheckpoint: %+v %v", loaded, err)
	}
	if err := VerifyCheckpoint(loaded, s.Public); err != nil {
		t.Fatalf("loaded checkpoint failed verify: %v", err)
	}
	bad := map[string]string{
		"missing":          `{"schema":"mcpproof/checkpoint/v1"}`,
		"unknown":          `{"schema":"mcpproof/checkpoint/v1","size":1,"root_hash":"` + strings.Repeat("a", 64) + `","timestamp":"2026-12-23T10:05:00Z","keyid":"k","signature":"x","extra":1}`,
		"trailing":         `{"schema":"mcpproof/checkpoint/v1","size":1,"root_hash":"` + strings.Repeat("a", 64) + `","timestamp":"2026-12-23T10:05:00Z","keyid":"k","signature":"x"} {}`,
		"trailing garbage": `{"schema":"mcpproof/checkpoint/v1","size":1,"root_hash":"` + strings.Repeat("a", 64) + `","timestamp":"2026-12-23T10:05:00Z","keyid":"k","signature":"x"} garbage`,
		"trailing text":    `{"schema":"mcpproof/checkpoint/v1","size":1,"root_hash":"` + strings.Repeat("a", 64) + `","timestamp":"2026-12-23T10:05:00Z","keyid":"k","signature":"x"}x`,
		"badjson":          `{`,
	}
	for name, content := range bad {
		t.Run(name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "cp.json")
			if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := LoadCheckpoint(p); err == nil {
				t.Fatal("expected load error")
			}
		})
	}
	if _, err := SignCheckpoint(s, -1, strings.Repeat("a", 64), "2026-12-23T10:05:00Z"); err == nil {
		t.Fatal("negative size accepted")
	}
	if _, err := SignCheckpoint(s, 1, "zz", "2026-12-23T10:05:00Z"); err == nil {
		t.Fatal("bad root accepted")
	}
	if _, err := SignCheckpoint(s, 1, strings.Repeat("a", 64), "not-time"); err == nil {
		t.Fatal("bad timestamp accepted")
	}
	emptyRoot := MerkleRootFromData(nil)
	emptyCP, _ := SignCheckpoint(s, 0, hex.EncodeToString(emptyRoot[:]), "2026-12-23T10:05:00Z")
	if err := VerifyCheckpoint(emptyCP, s.Public); err != nil {
		t.Fatalf("empty checkpoint verify: %v", err)
	}
}

func TestEmptyLedgerPinned(t *testing.T) {
	s, _ := evidence.LoadOrCreateSigner(t.TempDir())
	root := MerkleRootFromData(nil)
	cp, err := SignCheckpoint(s, 0, hex.EncodeToString(root[:]), "2026-12-23T10:05:00Z")
	if err != nil {
		t.Fatal(err)
	}
	rep, err := Verify(nil, s.Public, cp)
	if err != nil || !rep.Pinned || rep.Entries != 0 {
		t.Fatalf("empty pinned ledger: %+v %v", rep, err)
	}
}
