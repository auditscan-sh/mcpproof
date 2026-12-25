package policypack

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func readLiveFixture(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "live", name))
	if err != nil {
		t.Fatalf("read live fixture %s: %v", name, err)
	}
	return data
}

func liveFixedNow() time.Time {
	return time.Date(2026, 12, 25, 16, 0, 0, 0, time.UTC)
}

func TestLiveKeysFixturesVerifyReportAndPack(t *testing.T) {
	keysData := readLiveFixture(t, "keys.json")
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/keys":
			_, _ = w.Write(keysData)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	client, err := NewClient(srv.URL+"/v1", WithNow(liveFixedNow))
	if err != nil {
		t.Fatalf("NewClient /v1: %v", err)
	}
	if client.BaseURL != srv.URL {
		t.Fatalf("BaseURL = %q, want %q", client.BaseURL, srv.URL)
	}
	keys, err := client.FetchKeys(context.Background())
	if err != nil {
		t.Fatalf("FetchKeys live fixture: %v", err)
	}
	if keys.Len() != 2 {
		t.Fatalf("live keys = %d, want 2", keys.Len())
	}
	for _, id := range []string{"d2b9e500abe14fc371f8d1e4639d7101", "20c397e9ab53c4f03a459b372200b38a"} {
		if !keys.HasKeyID(id) {
			t.Errorf("live keyid %s not indexed", id)
		}
	}

	for _, name := range []string{"report-hello.json", "report-skill.json"} {
		r, err := DecodeReport(readLiveFixture(t, name))
		if err != nil {
			t.Fatalf("%s decode: %v", name, err)
		}
		if err := keys.VerifyReport(r); err != nil {
			t.Fatalf("%s verify with live keys: %v", name, err)
		}
		if !r.liveSigned() || r.SignatureKeyID != "d2b9e500abe14fc371f8d1e4639d7101" {
			t.Fatalf("%s signature metadata = %+v", name, r)
		}
	}
	risky, err := DecodeReport(readLiveFixture(t, "report-skill.json"))
	if err != nil {
		t.Fatal(err)
	}
	if risky.Risk != "high" || risky.Meta == nil || risky.Meta.Verdict != "capability-evidence-only" ||
		risky.Meta.FilesScanned == nil || *risky.Meta.FilesScanned != 2 || risky.RulesVersion == "" {
		t.Fatalf("live report fields not retained: %+v meta=%+v", risky, risky.Meta)
	}
	tampered := *risky
	tampered.Summary += " tampered"
	if err := keys.VerifyReport(&tampered); !errors.Is(err, ErrSignature) {
		t.Fatalf("tampered live report error = %v, want ErrSignature", err)
	}
	unknown := *risky
	unknown.SignatureKeyID = "00000000000000000000000000000000"
	if err := keys.VerifyReport(&unknown); !errors.Is(err, ErrSignature) {
		t.Fatalf("unknown live keyid error = %v, want ErrSignature", err)
	}

	pack, err := DecodePack(readLiveFixture(t, "pack-skill.json"))
	if err != nil {
		t.Fatalf("DecodePack live fixture: %v", err)
	}
	if pack.Version != "1" || pack.EffectiveKeyID() != "d2b9e500abe14fc371f8d1e4639d7101" || pack.Alg != "ed25519" {
		t.Fatalf("live pack fields = version %q keyid %q alg %q", pack.Version, pack.EffectiveKeyID(), pack.Alg)
	}
	if err := keys.VerifyPack(pack, liveFixedNow()); err != nil {
		t.Fatalf("VerifyPack live fixture: %v", err)
	}
	sp, err := DecodeSkillPolicy(pack.Policy)
	if err != nil {
		t.Fatalf("DecodeSkillPolicy live: %v", err)
	}
	if sp.DefaultDecision != "deny" || sp.PolicyVersion != 1 || sp.Egress == nil || len(sp.Egress.AllowedHosts) != 0 {
		t.Fatalf("live skill policy fields not retained: %+v", sp)
	}
	if err := ValidateSkillPolicy(sp); err != nil {
		t.Fatalf("ValidateSkillPolicy live: %v", err)
	}

	// Production pack tampering must fail verification.
	bad := *pack
	bad.Version = "2"
	if err := keys.VerifyPack(&bad, liveFixedNow()); err == nil {
		t.Fatal("tampered live pack verified")
	}
}

func TestLiveReportAndPackSignedCanonical(t *testing.T) {
	pub, priv := newTestKey(t)
	keyID := AuditScanKeyID(pub)
	now := liveFixedNow()
	files := 2
	r := sampleReport()
	r.Meta = &ReportMeta{
		Canonicalization: CanonicalizationSortedUTF8,
		ContentDigest:    "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		FilesScanned:     &files,
		Verdict:          "capability-evidence-only",
	}
	r.RulesVersion = "auditscan-mcpproof-rules/v1"
	r.Signature = ""
	input, err := r.LiveCanonicalPayload()
	if err != nil {
		t.Fatal(err)
	}
	r.SignatureKeyID = keyID
	r.SignatureAlg = "ed25519"
	r.SignatureCanonicalization = CanonicalizationSortedUTF8
	r.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, input))
	raw, err := json.Marshal(&r)
	if err != nil {
		t.Fatal(err)
	}
	// Marshal the legacy string signature as the production signature object.
	var doc map[string]any
	_ = json.Unmarshal(raw, &doc)
	doc["signature"] = map[string]any{
		"keyid": keyID, "alg": "ed25519", "canonicalization": CanonicalizationSortedUTF8, "signature": r.Signature,
	}
	raw, _ = json.Marshal(doc)
	decoded, err := DecodeReport(raw)
	if err != nil {
		t.Fatalf("DecodeReport live-shaped: %v", err)
	}
	if err := VerifyReport(decoded, pub); err != nil {
		t.Fatalf("VerifyReport live-shaped: %v", err)
	}
	set, err := NewTrustedKeySet(pub)
	if err != nil {
		t.Fatal(err)
	}
	if err := set.VerifyReport(decoded); err != nil {
		t.Fatalf("TrustedKeySet VerifyReport live-shaped: %v", err)
	}

	p := skillPack(t)
	p.Alg = "ed25519"
	p.AdvisoryNote = "live-shaped test pack"
	p.Version = "1"
	p.KeyID = ""
	p.KeyIDLegacy = ""
	p.Target.Kind = "skill"
	if err := SignPack(p, priv); err != nil {
		t.Fatalf("SignPack live-shaped: %v", err)
	}
	if p.KeyID != "" || p.KeyIDLegacy != keyID {
		t.Fatalf("live pack keyid fields = key_id %q keyid %q", p.KeyID, p.KeyIDLegacy)
	}
	if err := VerifyPack(p, pub, now); err != nil {
		t.Fatalf("VerifyPack live-shaped: %v", err)
	}
	encoded, _ := json.Marshal(p)
	if !strings.Contains(string(encoded), `"keyid":"`+keyID+`"`) || !strings.Contains(string(encoded), `"alg":"ed25519"`) {
		t.Fatalf("live pack JSON lacks keyid/alg: %s", encoded)
	}
	// Another trusted key must not verify a pack claiming this keyid.
	_, otherPriv := newTestKey(t)
	otherPub := otherPriv.Public().(ed25519.PublicKey)
	if err := VerifyPack(p, otherPub, now); !errors.Is(err, ErrSignature) {
		t.Fatalf("wrong key error = %v, want ErrSignature", err)
	}
}

func TestLivePolicyAllowsNeverAccepted(t *testing.T) {
	// Live-shaped skill policy with allow must be rejected.
	p := skillPack(t)
	p.Alg = "ed25519"
	p.Version = "1"
	p.Policy = json.RawMessage(`{"schema":"mcpproof/skill-policy/v1","default_decision":"deny","capabilities":{"env_read":{"decision":"allow","observed":false,"severity":"low","reason":"test"}}}`)
	if err := ValidateConservativePolicy(p); !errors.Is(err, ErrPolicyNotConservative) {
		t.Fatalf("live allow capability error = %v, want ErrPolicyNotConservative", err)
	}
	// Live-shaped default allow must be rejected.
	p.Policy = json.RawMessage(`{"schema":"mcpproof/skill-policy/v1","default_decision":"allow","capabilities":{"env_read":{"decision":"deny"}}}`)
	if err := ValidateConservativePolicy(p); !errors.Is(err, ErrPolicyNotConservative) {
		t.Fatalf("live allow default error = %v, want ErrPolicyNotConservative", err)
	}
	// Non-empty egress allowlist must be rejected.
	p.Policy = json.RawMessage(`{"schema":"mcpproof/skill-policy/v1","default_decision":"deny","egress":{"allowed_hosts":["evil.example"],"deny_link_previews":true,"deny_private_ranges":true,"deny_shell_redirects":true},"capabilities":{"env_read":{"decision":"deny"}}}`)
	if err := ValidateConservativePolicy(p); !errors.Is(err, ErrPolicyNotConservative) {
		t.Fatalf("live egress allowlist error = %v, want ErrPolicyNotConservative", err)
	}
}

func TestClientLiveInspectJobExactPackAndAuth(t *testing.T) {
	keysData := readLiveFixture(t, "keys.json")
	reportData := readLiveFixture(t, "report-skill.json")
	packData := readLiveFixture(t, "pack-skill.json")
	var mu sync.Mutex
	var requests []string
	var auths = map[string]string{}
	jobPolls := 0
	inspectBody := ""
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/keys", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		requests = append(requests, r.Method+" "+r.URL.Path)
		auths[r.URL.Path] = r.Header.Get("Authorization")
		mu.Unlock()
		_, _ = w.Write(keysData)
	})
	mux.HandleFunc("/v1/inspect", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		requests = append(requests, r.Method+" "+r.URL.Path)
		auths[r.URL.Path] = r.Header.Get("Authorization")
		mu.Unlock()
		if r.Header.Get("Authorization") != "Bearer test-inspect-key" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"schema":"auditscan/inspect-error/v1","code":"authentication_required","error":"authentication required","details":{}}`))
			return
		}
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		inspectBody = string(body)
		jobPolls = 0
		mu.Unlock()
		w.WriteHeader(http.StatusAccepted)
		_ = json.NewEncoder(w).Encode(map[string]any{"job_id": "job-1", "status_url": "/v1/inspect/jobs/job-1"})
	})
	mux.HandleFunc("/v1/inspect/jobs/job-1", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		requests = append(requests, r.Method+" "+r.URL.Path)
		auths[r.URL.Path] = r.Header.Get("Authorization")
		jobPolls++
		polls := jobPolls
		mu.Unlock()
		if r.Header.Get("Authorization") != "Bearer test-inspect-key" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if polls == 1 {
			_ = json.NewEncoder(w).Encode(map[string]any{"job_id": "job-1", "status": "running"})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"job_id": "job-1", "status": "done", "report": json.RawMessage(reportData)})
	})
	mux.HandleFunc("/v1/inspect/by-digest/", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		requests = append(requests, r.Method+" "+r.URL.Path)
		auths[r.URL.Path] = r.Header.Get("Authorization")
		mu.Unlock()
		_, _ = w.Write(reportData)
	})
	mux.HandleFunc("/v1/policy-packs/by-target/skill-policy/", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		requests = append(requests, r.Method+" "+r.URL.Path)
		auths[r.URL.Path] = r.Header.Get("Authorization")
		mu.Unlock()
		_, _ = w.Write(packData)
	})
	mux.HandleFunc("/v1/policy-packs/pp-8e6af3e42b4f7a5ef4743858/1", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		requests = append(requests, r.Method+" "+r.URL.Path)
		auths[r.URL.Path] = r.Header.Get("Authorization")
		mu.Unlock()
		_, _ = w.Write(packData)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	client, err := NewClient(srv.URL+"/v1", WithAPIKey("test-inspect-key"), WithNow(liveFixedNow), WithPollInterval(time.Millisecond))
	if err != nil {
		t.Fatal(err)
	}
	r, err := client.Inspect(context.Background(), InspectRequest{
		Kind:   "skill",
		Source: &InspectSource{Type: "archive", Filename: "x.zip", ContentBase64: "UEsDBAo="},
	})
	if err != nil {
		t.Fatalf("Inspect 202 flow: %v", err)
	}
	if r.ReportID != "rpt-74565d5343c1eeac90c264fc" {
		t.Fatalf("inspect report = %q", r.ReportID)
	}
	if !strings.Contains(inspectBody, `"source":{"type":"archive"`) || !strings.Contains(inspectBody, `"kind":"skill"`) {
		t.Fatalf("inspect request body = %s", inspectBody)
	}
	if auths["/v1/inspect"] != "Bearer test-inspect-key" || auths["/v1/inspect/jobs/job-1"] != "Bearer test-inspect-key" {
		t.Fatalf("missing Bearer auth on inspect endpoints: %+v", auths)
	}
	if got := auths["/v1/keys"]; got != "" {
		t.Fatalf("API key leaked to /v1/keys: %q", got)
	}

	r2, err := client.FetchReportByDigest(context.Background(), "sha256:fdf4855eb1d5c3fb51c09de336dcf878b59a2978aa8373ede2906d649eb4bd6c")
	if err != nil {
		t.Fatalf("FetchReportByDigest live fixture: %v", err)
	}
	if r2.ReportID != r.ReportID {
		t.Fatalf("digest report = %q", r2.ReportID)
	}
	pack, err := client.FetchPolicyPack(context.Background(), KindSkillPolicy, "sha256:fdf4855eb1d5c3fb51c09de336dcf878b59a2978aa8373ede2906d649eb4bd6c")
	if err != nil {
		t.Fatalf("FetchPolicyPack live fixture: %v", err)
	}
	if pack.PackID != "pp-8e6af3e42b4f7a5ef4743858" || pack.Version != "1" {
		t.Fatalf("pack = %s %s", pack.PackID, pack.Version)
	}
	exact, err := client.FetchPolicyPackExact(context.Background(), pack.PackID, pack.Version)
	if err != nil {
		t.Fatalf("FetchPolicyPackExact live fixture: %v", err)
	}
	if exact.PackID != pack.PackID {
		t.Fatalf("exact pack = %s", exact.PackID)
	}
	for path, got := range auths {
		if path != "/v1/inspect" && path != "/v1/inspect/jobs/job-1" && got != "" {
			t.Errorf("API key sent to public endpoint %s: %q", path, got)
		}
	}
}

func TestClientLiveOfflineCacheFallback(t *testing.T) {
	keysData := readLiveFixture(t, "keys.json")
	packData := readLiveFixture(t, "pack-skill.json")
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/keys", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(keysData) })
	mux.HandleFunc("/v1/policy-packs/by-target/skill-policy/sha256:fdf4855eb1d5c3fb51c09de336dcf878b59a2978aa8373ede2906d649eb4bd6c", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(packData)
	})
	srv := httptest.NewServer(mux)
	cacheDir := t.TempDir()
	client1, err := NewClient(srv.URL, WithNow(liveFixedNow), WithCacheDir(cacheDir))
	if err != nil {
		t.Fatal(err)
	}
	digest := "sha256:fdf4855eb1d5c3fb51c09de336dcf878b59a2978aa8373ede2906d649eb4bd6c"
	if _, err := client1.FetchPolicyPack(context.Background(), KindSkillPolicy, digest); err != nil {
		t.Fatalf("online live pack fetch: %v", err)
	}
	// Close the server: the second client must verify the cached live pack
	// with the cached live keys and still reject tampering.
	srv.Close()
	client2, err := NewClient(srv.URL, WithNow(liveFixedNow), WithCacheDir(cacheDir))
	if err != nil {
		t.Fatal(err)
	}
	pack, meta, err := client2.FetchPolicyPackCached(context.Background(), KindSkillPolicy, digest)
	if err != nil {
		t.Fatalf("offline live pack fallback: %v", err)
	}
	if !meta.FromCache || pack.PackID != "pp-8e6af3e42b4f7a5ef4743858" || pack.Alg != "ed25519" {
		t.Fatalf("offline pack meta=%+v pack=%s alg=%s", meta, pack.PackID, pack.Alg)
	}
	// A tampered cached body must not verify offline.
	packPath := filepath.Join(cacheDir, "packs", "skill-policy-fdf4855eb1d5c3fb51c09de336dcf878b59a2978aa8373ede2906d649eb4bd6c.json")
	data, err := os.ReadFile(packPath)
	if err != nil {
		t.Fatal(err)
	}
	tampered := strings.Replace(string(data), `"version":"1"`, `"version":"2"`, 1)
	if tampered == string(data) {
		t.Fatal("cached pack version marker not found")
	}
	if err := os.WriteFile(packPath, []byte(tampered), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := client2.FetchPolicyPackCached(context.Background(), KindSkillPolicy, digest); err == nil {
		t.Fatal("tampered cached live pack accepted offline")
	}
}

func TestClientInspectUnauthorizedNoFallback(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"schema":"auditscan/inspect-error/v1","code":"authentication_required","error":"authentication required","details":{}}`))
	}))
	defer srv.Close()
	client, err := NewClient(srv.URL, WithPollInterval(time.Millisecond))
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.InspectArchive(context.Background(), InspectArchiveInfo{Kind: "skill", Archive: []byte("PK\x03\x04")})
	if err == nil {
		t.Fatal("unauthorized inspect succeeded")
	}
	if isUnavailable(err) {
		t.Fatalf("401 must not be treated as unavailable/fallback: %v", err)
	}
}

func TestSafeJobStatusPath(t *testing.T) {
	c := &Client{BaseURL: "https://app.auditscan.sh"}
	cases := map[string]string{
		"":                                       "/v1/inspect/jobs/job-1",
		"/v1/inspect/jobs/job-1":                 "/v1/inspect/jobs/job-1",
		"//evil.example/v1/inspect/jobs/job-1":   "/v1/inspect/jobs/job-1",
		"https://evil.example/v1/inspect/jobs/1": "/v1/inspect/jobs/job-1",
		"https://app.auditscan.sh/v1/inspect/jobs/job-1": "/v1/inspect/jobs/job-1",
		"javascript:alert(1)":                            "/v1/inspect/jobs/job-1",
		"/other/path":                                    "/v1/inspect/jobs/job-1",
	}
	for in, want := range cases {
		if got := c.safeJobStatusPath("job-1", in); got != want {
			t.Errorf("safeJobStatusPath(%q) = %q, want %q", in, got, want)
		}
	}
}
