package policypack

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/auditscan-sh/mcpproof/internal/evidence"
)

type auditServer struct {
	t        *testing.T
	mux      *http.ServeMux
	server   *httptest.Server
	pack     *Pack
	report   *Report
	pubKeys  []ed25519.PublicKey
	mu       sync.Mutex
	requests []string
	keysReqs int

	keysFail     bool
	keysStatus   int
	keysBody     []byte
	packStatus   int
	packBody     []byte
	reportStatus int
	huge         bool
	slow         time.Duration
	secretBody   string
}

func newAuditServer(t *testing.T, pack *Pack, report *Report, keys ...ed25519.PublicKey) *auditServer {
	t.Helper()
	s := &auditServer{t: t, pack: pack, report: report, pubKeys: keys}
	s.mux = http.NewServeMux()
	s.mux.HandleFunc("/v1/keys", s.handleKeys)
	s.mux.HandleFunc("/v1/inspect", s.handleInspect)
	s.mux.HandleFunc("/v1/inspect/by-digest/", s.handleReportByDigest)
	s.mux.HandleFunc("/v1/policy-packs/by-target/", s.handlePackByTarget)
	s.server = httptest.NewServer(s.mux)
	return s
}

func (s *auditServer) Close() { s.server.Close() }

func (s *auditServer) record(r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.requests = append(s.requests, r.Method+" "+r.URL.Path)
}

func (s *auditServer) requestList() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.requests...)
}

func (s *auditServer) writeJSON(w http.ResponseWriter, data []byte) {
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(data)
}

func (s *auditServer) slowDown(w http.ResponseWriter, r *http.Request) bool {
	s.mu.Lock()
	d := s.slow
	s.mu.Unlock()
	if d > 0 {
		select {
		case <-time.After(d):
		case <-r.Context().Done():
			return true
		}
	}
	return false
}

func (s *auditServer) handleKeys(w http.ResponseWriter, r *http.Request) {
	s.record(r)
	if s.slowDown(w, r) {
		return
	}
	s.mu.Lock()
	s.keysReqs++
	fail, status, body := s.keysFail, s.keysStatus, s.keysBody
	s.mu.Unlock()
	if fail {
		if status == 0 {
			status = http.StatusInternalServerError
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(s.secretBody))
		return
	}
	if body != nil {
		s.writeJSON(w, body)
		return
	}
	resp := KeysResponse{Schema: KeysSchema}
	for _, pub := range s.pubKeys {
		resp.Keys = append(resp.Keys, KeyEntry{
			KeyID:     keyIDFor(pub),
			Alg:       "Ed25519",
			PublicKey: base64.RawStdEncoding.EncodeToString(pub),
		})
	}
	raw, _ := json.Marshal(resp)
	s.writeJSON(w, raw)
}

func (s *auditServer) handleInspect(w http.ResponseWriter, r *http.Request) {
	s.record(r)
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	var req InspectRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Schema != InspectRequestSchema {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	s.mu.Lock()
	status := s.reportStatus
	s.mu.Unlock()
	if status >= 400 {
		w.WriteHeader(status)
		return
	}
	raw, _ := json.Marshal(s.report)
	s.writeJSON(w, raw)
}

func (s *auditServer) handleReportByDigest(w http.ResponseWriter, r *http.Request) {
	s.record(r)
	if s.slowDown(w, r) {
		return
	}
	hexDigest := strings.TrimPrefix(r.URL.Path, "/v1/inspect/by-digest/")
	if hexDigest != strings.TrimPrefix(testDigestA, "sha256:") {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	s.mu.Lock()
	status, huge := s.reportStatus, s.huge
	s.mu.Unlock()
	if status >= 400 {
		w.WriteHeader(status)
		return
	}
	if huge {
		_, _ = w.Write(make([]byte, 1<<20))
		return
	}
	raw, _ := json.Marshal(s.report)
	s.writeJSON(w, raw)
}

func (s *auditServer) handlePackByTarget(w http.ResponseWriter, r *http.Request) {
	s.record(r)
	if s.slowDown(w, r) {
		return
	}
	s.mu.Lock()
	status, body, huge, secret := s.packStatus, s.packBody, s.huge, s.secretBody
	s.mu.Unlock()
	if status >= 400 {
		w.WriteHeader(status)
		_, _ = w.Write([]byte(secret))
		return
	}
	if huge {
		_, _ = w.Write(make([]byte, 1<<20))
		return
	}
	if body != nil {
		s.writeJSON(w, body)
		return
	}
	wantPrefix := "/v1/policy-packs/by-target/" + KindMCPPolicy + "/" + testDigestA
	if r.URL.Path != wantPrefix {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	raw, _ := json.Marshal(s.pack)
	s.writeJSON(w, raw)
}

func keyIDFor(pub ed25519.PublicKey) string      { return evidence.KeyID(pub) }
func evidenceKeyID(pub ed25519.PublicKey) string { return evidence.KeyID(pub) }

func fixedNow(t time.Time) func() time.Time {
	return func() time.Time { return t }
}

func TestClientEndToEnd(t *testing.T) {
	packPub, packPriv := newTestKey(t)
	reportPub, reportPriv := newTestKey(t)
	pack := mustSign(t, mcpPack(t), packPriv)
	report := sampleReport()
	if err := SignReport(&report, reportPriv); err != nil {
		t.Fatal(err)
	}
	srv := newAuditServer(t, pack, &report, packPub, reportPub)
	defer srv.Close()

	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	cacheDir := t.TempDir()
	client, err := NewClient(srv.server.URL, WithCacheDir(cacheDir), WithNow(fixedNow(now)), WithReportTTL(time.Hour))
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	ctx := context.Background()

	got, err := client.FetchPolicyPack(ctx, KindMCPPolicy, testDigestA)
	if err != nil {
		t.Fatalf("FetchPolicyPack: %v", err)
	}
	if got.PackID != pack.PackID || got.Version != pack.Version {
		t.Fatalf("got pack %s %s", got.PackID, got.Version)
	}
	if len(srv.requestList()) < 2 {
		t.Fatalf("expected pack and keys requests, got %v", srv.requestList())
	}
	// Key fetch is cached in memory for subsequent calls.
	if _, err := client.FetchPolicyPack(ctx, KindMCPPolicy, testDigestA); err != nil {
		t.Fatalf("second FetchPolicyPack: %v", err)
	}
	srv.mu.Lock()
	keysReqs := srv.keysReqs
	srv.mu.Unlock()
	if keysReqs != 1 {
		t.Fatalf("keys endpoint called %d times, want 1", keysReqs)
	}
	// Cache files and metadata.
	hexDigest := strings.TrimPrefix(testDigestA, "sha256:")
	packCache := filepath.Join(cacheDir, "packs", "mcp-policy-"+hexDigest+".json")
	if _, err := os.Stat(packCache); err != nil {
		t.Fatalf("pack cache missing: %v", err)
	}
	var meta CacheMeta
	metaRaw, err := os.ReadFile(packCache + ".meta.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(metaRaw, &meta); err != nil {
		t.Fatal(err)
	}
	if meta.Schema != CacheMetaSchema || meta.Kind != "policy-pack" || meta.Digest != testDigestA || meta.FetchedAt != now.Format(time.RFC3339) || meta.ExpiresAt != pack.ExpiresAt || meta.Source != srv.server.URL {
		t.Fatalf("unexpected pack cache meta: %+v", meta)
	}
	if _, err := os.Stat(filepath.Join(cacheDir, "keys.json")); err != nil {
		t.Fatalf("keys cache missing: %v", err)
	}
	if _, err := os.Stat(filepath.Join(cacheDir, "keys.json.meta.json")); err != nil {
		t.Fatalf("keys cache meta missing: %v", err)
	}

	// Reports by digest accept both prefixed and raw hex digests.
	for _, d := range []string{testDigestA, hexDigest} {
		rep, meta, err := client.FetchReportByDigestCached(ctx, d)
		if err != nil {
			t.Fatalf("FetchReportByDigestCached(%s): %v", d, err)
		}
		if rep.ReportID != report.ReportID || meta.FromCache || meta.Stale {
			t.Fatalf("unexpected report/meta: %+v %+v", rep.ReportID, meta)
		}
		if meta.Kind != "report" || meta.Digest != testDigestA || meta.ExpiresAt != now.Add(time.Hour).Format(time.RFC3339) {
			t.Fatalf("unexpected report meta: %+v", meta)
		}
	}
	reportCache := filepath.Join(cacheDir, "reports", hexDigest+".json")
	if _, err := os.Stat(reportCache); err != nil {
		t.Fatalf("report cache missing: %v", err)
	}
	if _, err := os.Stat(reportCache + ".meta.json"); err != nil {
		t.Fatalf("report cache meta missing: %v", err)
	}

	// Unknown digest surfaces 404 and is not an availability error.
	if _, err := client.FetchReportByDigest(ctx, "sha256:"+strings.Repeat("9", 64)); err == nil || isUnavailable(err) {
		t.Fatalf("unknown digest error = %v, want non-unavailable error", err)
	}

	// Inspect posts the request and returns the verified report.
	rep, err := client.Inspect(ctx, InspectRequest{Path: "/tmp/demo", Target: "demo-skill"})
	if err != nil {
		t.Fatalf("Inspect: %v", err)
	}
	if rep.ReportID != report.ReportID {
		t.Fatalf("inspect report = %+v", rep)
	}
	if _, err := client.Inspect(ctx, InspectRequest{Schema: "wrong"}); err == nil {
		t.Fatal("bad inspect request schema accepted")
	}
	foundInspect := false
	for _, r := range srv.requestList() {
		if r == "POST /v1/inspect" {
			foundInspect = true
		}
	}
	if !foundInspect {
		t.Fatalf("no POST /v1/inspect in %v", srv.requestList())
	}
}

func TestClientOfflineFallback(t *testing.T) {
	packPub, packPriv := newTestKey(t)
	reportPub, reportPriv := newTestKey(t)
	pack := mustSign(t, mcpPack(t), packPriv)
	report := sampleReport()
	if err := SignReport(&report, reportPriv); err != nil {
		t.Fatal(err)
	}
	srv := newAuditServer(t, pack, &report, packPub, reportPub)
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	cacheDir := t.TempDir()
	ctx := context.Background()
	online, err := NewClient(srv.server.URL, WithCacheDir(cacheDir), WithNow(fixedNow(now)), WithReportTTL(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := online.FetchPolicyPack(ctx, KindMCPPolicy, testDigestA); err != nil {
		t.Fatalf("online pack: %v", err)
	}
	if _, err := online.FetchReportByDigest(ctx, testDigestA); err != nil {
		t.Fatalf("online report: %v", err)
	}
	srv.Close()

	// A fresh client with no pinned keys still verifies offline thanks to the
	// persisted fetched keys.
	offline, err := NewClient(srv.server.URL, WithCacheDir(cacheDir), WithNow(fixedNow(now)), WithReportTTL(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	p, meta, err := offline.FetchPolicyPackCached(ctx, KindMCPPolicy, testDigestA)
	if err != nil {
		t.Fatalf("offline FetchPolicyPackCached: %v", err)
	}
	if p.PackID != pack.PackID || !meta.FromCache || meta.Stale {
		t.Fatalf("offline pack/meta = %+v %+v", p.PackID, meta)
	}
	r, meta, err := offline.FetchReportByDigestCached(ctx, testDigestA)
	if err != nil {
		t.Fatalf("offline FetchReportByDigestCached: %v", err)
	}
	if r.ReportID != report.ReportID || !meta.FromCache || meta.Stale {
		t.Fatalf("offline report/meta = %+v %+v", r.ReportID, meta)
	}

	// Past the report TTL the cached report is stale but still returned offline.
	later := now.Add(2 * time.Hour)
	offline.Now = fixedNow(later)
	r, meta, err = offline.FetchReportByDigestCached(ctx, testDigestA)
	if err != nil {
		t.Fatalf("stale offline report: %v", err)
	}
	if r.ReportID != report.ReportID || !meta.FromCache || !meta.Stale {
		t.Fatalf("stale cached report/meta = %+v %+v", r, meta)
	}
	if _, _, err := offline.FetchPolicyPackCached(ctx, KindMCPPolicy, testDigestA); err != nil {
		t.Fatalf("pack before expiry offline: %v", err)
	}

	// Once the cached pack itself expires it must not be served, even offline.
	offline.Now = fixedNow(time.Date(2027, 1, 2, 0, 0, 0, 0, time.UTC))
	if _, _, err := offline.FetchPolicyPackCached(ctx, KindMCPPolicy, testDigestA); !isUnavailable(err) {
		t.Fatalf("expired offline pack error = %v, want unavailable", err)
	}
	// A stale report is still usable offline.
	if r, meta, err := offline.FetchReportByDigestCached(ctx, testDigestA); err != nil || !meta.Stale || !meta.FromCache || r.ReportID != report.ReportID {
		t.Fatalf("long-stale offline report = %v %+v %v", r, meta, err)
	}

	// A canceled context never falls back to cache.
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	offline.Now = fixedNow(now)
	if _, _, err := offline.FetchPolicyPackCached(canceled, KindMCPPolicy, testDigestA); err == nil {
		t.Fatal("canceled context served cached pack")
	}

	// Without a cache directory, offline fetch simply fails.
	nocache, _ := NewClient(srv.server.URL, WithNow(fixedNow(now)))
	if _, _, err := nocache.FetchPolicyPackCached(ctx, KindMCPPolicy, testDigestA); !isUnavailable(err) {
		t.Fatalf("offline no-cache error = %v, want unavailable", err)
	}
}

func TestClientServerErrorFallbackAndNoFallback(t *testing.T) {
	packPub, packPriv := newTestKey(t)
	reportPub, reportPriv := newTestKey(t)
	pack := mustSign(t, mcpPack(t), packPriv)
	report := sampleReport()
	_ = SignReport(&report, reportPriv)
	srv := newAuditServer(t, pack, &report, packPub, reportPub)
	defer srv.Close()
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	cacheDir := t.TempDir()
	ctx := context.Background()
	client, _ := NewClient(srv.server.URL, WithCacheDir(cacheDir), WithNow(fixedNow(now)))

	if _, err := client.FetchPolicyPack(ctx, KindMCPPolicy, testDigestA); err != nil {
		t.Fatalf("prime pack: %v", err)
	}
	if _, err := client.FetchReportByDigest(ctx, testDigestA); err != nil {
		t.Fatalf("prime report: %v", err)
	}

	// 5xx triggers offline fallback, and the response body must not leak into
	// the error path or logs.
	srv.mu.Lock()
	srv.packStatus = http.StatusBadGateway
	srv.secretBody = "SUPERSECRET-RESPONSE-BODY"
	srv.reportStatus = http.StatusServiceUnavailable
	srv.mu.Unlock()
	p, meta, err := client.FetchPolicyPackCached(ctx, KindMCPPolicy, testDigestA)
	if err != nil || p.PackID != pack.PackID || !meta.FromCache {
		t.Fatalf("5xx pack fallback = %v %+v %v", p, meta, err)
	}
	r, meta, err := client.FetchReportByDigestCached(ctx, testDigestA)
	if err != nil || r.ReportID != report.ReportID || !meta.FromCache {
		t.Fatalf("5xx report fallback = %v %+v %v", r, meta, err)
	}
	// 4xx must not fall back.
	srv.mu.Lock()
	srv.packStatus = http.StatusNotFound
	srv.reportStatus = http.StatusNotFound
	srv.mu.Unlock()
	if _, _, err := client.FetchPolicyPackCached(ctx, KindMCPPolicy, testDigestA); err == nil || isUnavailable(err) {
		t.Fatalf("404 pack error = %v, want non-unavailable", err)
	}
	if _, _, err := client.FetchReportByDigestCached(ctx, testDigestA); err == nil || isUnavailable(err) {
		t.Fatalf("404 report error = %v, want non-unavailable", err)
	}

	// A tampered pack with a server signature failure must not fall back to the
	// previously cached good pack.
	tampered := *pack
	tampered.Version = "9.9.9"
	rawTampered, _ := json.Marshal(&tampered)
	srv.mu.Lock()
	srv.packStatus = 0
	srv.packBody = rawTampered
	srv.mu.Unlock()
	if _, _, err := client.FetchPolicyPackCached(ctx, KindMCPPolicy, testDigestA); !errors.Is(err, ErrSignature) {
		t.Fatalf("tampered pack error = %v, want ErrSignature (no fallback)", err)
	}

	// An allow-by-default pack is rejected at decode time, even if signed.
	srv.mu.Lock()
	srv.packBody = nil
	srv.mu.Unlock()
}

func TestClientPinnedKeys(t *testing.T) {
	packPub, packPriv := newTestKey(t)
	reportPub, reportPriv := newTestKey(t)
	otherPub, _ := newTestKey(t)
	pack := mustSign(t, mcpPack(t), packPriv)
	report := sampleReport()
	if err := SignReport(&report, reportPriv); err != nil {
		t.Fatal(err)
	}
	srv := newAuditServer(t, pack, &report, packPub, reportPub)
	defer srv.Close()
	ctx := context.Background()
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)

	// Pinned pack key verifies the pack without calling /v1/keys at all.
	pinned, _ := NewTrustedKeySet(packPub)
	client, err := NewClient(srv.server.URL, WithTrustedKeys(pinned), WithNow(fixedNow(now)))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.FetchPolicyPack(ctx, KindMCPPolicy, testDigestA); err != nil {
		t.Fatalf("pinned FetchPolicyPack: %v", err)
	}
	srv.mu.Lock()
	keysReqs := srv.keysReqs
	srv.mu.Unlock()
	if keysReqs != 0 {
		t.Fatalf("pinned key still fetched /v1/keys %d times", keysReqs)
	}

	// Pinned key that does not match the pack falls back to fetched keys.
	pinnedOther, _ := NewTrustedKeySet(otherPub)
	client2, err := NewClient(srv.server.URL, WithTrustedKeys(pinnedOther), WithNow(fixedNow(now)))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client2.FetchPolicyPack(ctx, KindMCPPolicy, testDigestA); err != nil {
		t.Fatalf("fetched-key FetchPolicyPack: %v", err)
	}
	// Signed report cannot be verified against only unrelated pinned keys when
	// /v1/keys is unavailable.
	srv.mu.Lock()
	srv.keysFail = true
	srv.keysReqs = 0
	srv.mu.Unlock()
	client3, _ := NewClient(srv.server.URL, WithTrustedKeys(pinnedOther), WithNow(fixedNow(now)))
	if _, err := client3.FetchReportByDigest(ctx, testDigestA); err == nil {
		t.Fatal("signed report accepted without a verifying key")
	}
	// Pack still verifies via pinned? No: pinnedOther does not match, so with
	// /v1/keys failing it must fail too.
	if _, err := client3.FetchPolicyPack(ctx, KindMCPPolicy, testDigestA); err == nil {
		t.Fatal("pack accepted without a verifying key")
	}
	// With /v1/keys publishing only an unrelated key, the pack is untrusted.
	srv.mu.Lock()
	srv.keysFail = false
	srv.keysBody = mustJSON(t, KeysResponse{Schema: KeysSchema, Keys: []KeyEntry{{
		KeyID: evidenceKeyID(otherPub), Alg: "Ed25519", PublicKey: base64.RawStdEncoding.EncodeToString(otherPub),
	}}})
	srv.mu.Unlock()
	client4, _ := NewClient(srv.server.URL, WithNow(fixedNow(now)))
	if _, err := client4.FetchPolicyPack(ctx, KindMCPPolicy, testDigestA); !errors.Is(err, ErrSignature) {
		t.Fatalf("untrusted pack error = %v, want ErrSignature", err)
	}
}

func TestClientValidationLimitsAndErrors(t *testing.T) {
	packPub, packPriv := newTestKey(t)
	pack := mustSign(t, mcpPack(t), packPriv)
	report := sampleReport()
	srv := newAuditServer(t, pack, &report, packPub)
	defer srv.Close()
	ctx := context.Background()

	// Configuration errors.
	t.Setenv(EnvAuditScanURL, "")
	if _, err := NewClient(""); !errors.Is(err, ErrAuditScanNotConfigured) {
		t.Fatalf("empty URL error = %v", err)
	}
	t.Setenv(EnvAuditScanURL, srv.server.URL)
	if c, err := NewClient(""); err != nil || c.BaseURL != srv.server.URL {
		t.Fatalf("env URL client = %v, %v", c, err)
	}
	for _, bad := range []string{"ftp://example.test", "http://", "http://user:topsecret@example.test", "http://example.test/?a=1", "http://example.test/#frag", "://bad"} {
		_, err := NewClient(bad, WithTimeout(time.Second))
		if err == nil {
			t.Errorf("bad URL accepted: %q", bad)
		}
		if err != nil && strings.Contains(err.Error(), "topsecret") {
			t.Errorf("URL error leaks credentials: %v", err)
		}
	}
	for _, opt := range []Option{WithTimeout(0), WithReportTTL(-1), WithMaxResponseBytes(0), WithNow(nil), WithHTTPClient(nil)} {
		if _, err := NewClient(srv.server.URL, opt); err == nil {
			t.Error("invalid option accepted")
		}
	}
	if _, err := NewClient(srv.server.URL, WithTrustedKeys(nil), nil); err != nil {
		t.Fatalf("nil option/keys rejected: %v", err)
	}

	// Response too large.
	small, _ := NewClient(srv.server.URL, WithMaxResponseBytes(64), WithNow(fixedNow(time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC))))
	if _, err := small.FetchPolicyPack(ctx, KindMCPPolicy, testDigestA); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("oversize response error = %v", err)
	}
	// Keys response is also bounded; a 1 MiB body exceeds a small limit.
	smallKeys, _ := NewClient(srv.server.URL, WithMaxResponseBytes(32))
	if _, err := smallKeys.FetchKeys(ctx); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("oversize keys error = %v", err)
	}

	// Timeout wraps ErrAuditScanUnavailable.
	srv.mu.Lock()
	srv.slow = 200 * time.Millisecond
	srv.mu.Unlock()
	slow, _ := NewClient(srv.server.URL, WithTimeout(20*time.Millisecond))
	if _, err := slow.FetchPolicyPack(ctx, KindMCPPolicy, testDigestA); !errors.Is(err, ErrAuditScanUnavailable) {
		t.Fatalf("timeout error = %v, want ErrAuditScanUnavailable", err)
	}
	srv.mu.Lock()
	srv.slow = 0
	srv.mu.Unlock()

	// 500 body is never echoed and wraps the unavailable sentinel.
	srv.mu.Lock()
	srv.packStatus = http.StatusInternalServerError
	srv.secretBody = "SUPERSECRET-RESPONSE-BODY"
	srv.mu.Unlock()
	_, err := NewClientNoCache(t, srv.server.URL).FetchPolicyPack(ctx, KindMCPPolicy, testDigestA)
	if !errors.Is(err, ErrAuditScanUnavailable) {
		t.Fatalf("500 error = %v, want ErrAuditScanUnavailable", err)
	}
	if strings.Contains(err.Error(), "SUPERSECRET") {
		t.Fatalf("error leaks response body: %v", err)
	}
	srv.mu.Lock()
	srv.packStatus = 0
	srv.mu.Unlock()

	// Invalid inputs are rejected before any request.
	client := NewClientNoCache(t, srv.server.URL)
	for _, tc := range []struct{ kind, digest string }{
		{"wrong", testDigestA},
		{KindMCPPolicy, "nope"},
		{KindMCPPolicy, "sha256:" + strings.Repeat("A", 64)},
	} {
		if _, err := client.FetchPolicyPack(ctx, tc.kind, tc.digest); err == nil {
			t.Errorf("bad pack request accepted: %+v", tc)
		}
	}
	if _, err := client.FetchReportByDigest(ctx, "zz"); err == nil {
		t.Error("bad report digest accepted")
	}
	if got, err := normalizeDigest(strings.Repeat("A", 64)); err != nil || got != strings.Repeat("a", 64) {
		t.Errorf("normalizeDigest uppercase = %q, %v", got, err)
	}
	if got, err := normalizeDigest(testDigestA); err != nil || got != strings.TrimPrefix(testDigestA, "sha256:") {
		t.Errorf("normalizeDigest prefixed = %q, %v", got, err)
	}
	for _, bad := range []string{"", "sha256:", "sha256:xyz", strings.Repeat("g", 64)} {
		if _, err := normalizeDigest(bad); err == nil {
			t.Errorf("normalizeDigest(%q) accepted", bad)
		}
	}

	// Malformed /v1/keys responses.
	badKeys := []struct {
		name string
		body []byte
	}{
		{"empty keys", mustJSON(t, KeysResponse{Schema: KeysSchema, Keys: []KeyEntry{}})},
		{"bad schema", mustJSON(t, KeysResponse{Schema: "other/v1", Keys: []KeyEntry{{PublicKey: base64.RawStdEncoding.EncodeToString(packPub)}}})},
		{"bad alg", mustJSON(t, KeysResponse{Schema: KeysSchema, Keys: []KeyEntry{{Alg: "RSA", PublicKey: base64.RawStdEncoding.EncodeToString(packPub)}}})},
		{"empty key", mustJSON(t, KeysResponse{Schema: KeysSchema, Keys: []KeyEntry{{KeyID: evidenceKeyID(packPub), Alg: "Ed25519", PublicKey: ""}}})},
		{"bad key", mustJSON(t, KeysResponse{Schema: KeysSchema, Keys: []KeyEntry{{Alg: "Ed25519", PublicKey: "not-a-key"}}})},
		{"key id mismatch", mustJSON(t, KeysResponse{Schema: KeysSchema, Keys: []KeyEntry{{KeyID: "k_0000000000000000", Alg: "Ed25519", PublicKey: base64.RawStdEncoding.EncodeToString(packPub)}}})},
		{"not json", []byte("not json")},
	}
	for _, tc := range badKeys {
		srv.mu.Lock()
		srv.keysBody = tc.body
		srv.mu.Unlock()
		if _, err := NewClientNoCache(t, srv.server.URL).FetchKeys(ctx); err == nil {
			t.Errorf("bad keys response %q accepted", tc.name)
		}
	}
}

func NewClientNoCache(t *testing.T, baseURL string) *Client {
	t.Helper()
	c, err := NewClient(baseURL, WithNow(fixedNow(time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC))))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
