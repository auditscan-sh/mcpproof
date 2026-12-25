package policypack

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/auditscan-sh/mcpproof/internal/evidence"
)

const (
	// EnvAuditScanURL names the environment variable that configures the
	// AuditScan API base URL when no explicit URL is given.
	EnvAuditScanURL = "MCPPROOF_AUDITSCAN_URL"

	// DefaultHTTPTimeout bounds every AuditScan API request.
	DefaultHTTPTimeout = 15 * time.Second
	// DefaultMaxResponseBytes bounds every AuditScan API response body.
	DefaultMaxResponseBytes int64 = 8 << 20
	// DefaultReportTTL is the cache freshness window recorded for reports.
	DefaultReportTTL = 24 * time.Hour

	// KeysSchema is the expected schema of GET /v1/keys responses.
	KeysSchema = "auditscan/keys/v1"
	// InspectRequestSchema is the schema of POST /v1/inspect requests.
	InspectRequestSchema = "auditscan/inspect-request/v1"
	// CacheMetaSchema is the schema of cache metadata sidecar files.
	CacheMetaSchema = "mcpproof/cache-meta/v1"
)

var (
	// ErrAuditScanUnavailable marks transport failures and 5xx responses, the
	// only failures that trigger an offline cache fallback.
	ErrAuditScanUnavailable = errors.New("policypack: auditscan unavailable")
	// ErrAuditScanNotConfigured means no base URL was given or configured.
	ErrAuditScanNotConfigured = errors.New("policypack: auditscan URL is not configured")
)

// KeyEntry is one published AuditScan signing key.
type KeyEntry struct {
	KeyID       string `json:"key_id,omitempty"`
	KeyIDLegacy string `json:"keyid,omitempty"`
	Alg         string `json:"alg,omitempty"`
	PublicKey   string `json:"public_key"`
}

func (k KeyEntry) effectiveKeyID() string {
	if strings.TrimSpace(k.KeyID) != "" {
		return k.KeyID
	}
	return k.KeyIDLegacy
}

// KeysResponse is GET /v1/keys.
type KeysResponse struct {
	Schema string     `json:"schema,omitempty"`
	Keys   []KeyEntry `json:"keys"`
}

// InspectRequest is the POST /v1/inspect body.
type InspectRequest struct {
	Schema string `json:"schema"`
	Path   string `json:"path,omitempty"`
	Target string `json:"target,omitempty"`
}

// CacheMeta is the sidecar metadata stored next to a cached report or pack.
// FetchedAt and ExpiresAt are RFC 3339 UTC timestamps. For reports ExpiresAt
// is FetchedAt + ReportTTL; for packs it is the pack's expires_at when set.
// FromCache and Stale are runtime-only and never persisted.
type CacheMeta struct {
	Schema    string `json:"schema"`
	Kind      string `json:"kind"`
	Digest    string `json:"digest"`
	FetchedAt string `json:"fetched_at"`
	ExpiresAt string `json:"expires_at,omitempty"`
	Source    string `json:"source,omitempty"`

	FromCache bool `json:"-"`
	Stale     bool `json:"-"`
}

// Option configures a Client.
type Option func(*Client) error

// WithHTTPClient replaces the HTTP client (for tests or custom transports).
func WithHTTPClient(h *http.Client) Option {
	return func(c *Client) error {
		if h == nil {
			return errors.New("policypack: nil HTTP client")
		}
		c.HTTP = h
		return nil
	}
}

// WithTimeout sets the request timeout on the default HTTP client.
func WithTimeout(d time.Duration) Option {
	return func(c *Client) error {
		if d <= 0 {
			return errors.New("policypack: timeout must be positive")
		}
		c.HTTP = &http.Client{Timeout: d}
		return nil
	}
}

// WithTrustedKeys pins trusted signing keys in addition to any keys fetched
// from GET /v1/keys.
func WithTrustedKeys(keys *TrustedKeySet) Option {
	return func(c *Client) error {
		c.Keys = keys
		return nil
	}
}

// WithCacheDir enables the on-disk cache in dir.
func WithCacheDir(dir string) Option {
	return func(c *Client) error {
		c.CacheDir = dir
		return nil
	}
}

// WithNow injects the clock used for cache metadata and expiry checks.
func WithNow(fn func() time.Time) Option {
	return func(c *Client) error {
		if fn == nil {
			return errors.New("policypack: nil clock")
		}
		c.Now = fn
		return nil
	}
}

// WithReportTTL sets the cache freshness window recorded for reports.
func WithReportTTL(d time.Duration) Option {
	return func(c *Client) error {
		if d <= 0 {
			return errors.New("policypack: report TTL must be positive")
		}
		c.ReportTTL = d
		return nil
	}
}

// WithMaxResponseBytes sets the response size limit.
func WithMaxResponseBytes(n int64) Option {
	return func(c *Client) error {
		if n <= 0 {
			return errors.New("policypack: max response bytes must be positive")
		}
		c.MaxResponseBytes = n
		return nil
	}
}

// Client talks to the AuditScan API. It never logs and never puts response
// bodies, headers, or query strings into errors.
type Client struct {
	BaseURL          string
	HTTP             *http.Client
	Keys             *TrustedKeySet
	CacheDir         string
	Now              func() time.Time
	ReportTTL        time.Duration
	MaxResponseBytes int64

	mu          sync.Mutex
	fetchedKeys *TrustedKeySet
}

// NewClient builds a Client. baseURL may be empty, in which case the
// MCPPROOF_AUDITSCAN_URL environment variable is used. Only http and https
// base URLs are accepted, and embedded credentials (userinfo) are rejected so
// they cannot leak into error messages or cache metadata.
func NewClient(baseURL string, opts ...Option) (*Client, error) {
	if strings.TrimSpace(baseURL) == "" {
		baseURL = os.Getenv(EnvAuditScanURL)
	}
	baseURL = strings.TrimSpace(baseURL)
	if baseURL == "" {
		return nil, ErrAuditScanNotConfigured
	}
	u, err := url.Parse(baseURL)
	if err != nil {
		return nil, errors.New("policypack: invalid auditscan URL")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, errors.New("policypack: auditscan URL must use http or https")
	}
	if u.Host == "" {
		return nil, errors.New("policypack: auditscan URL must include a host")
	}
	if u.User != nil {
		return nil, errors.New("policypack: auditscan URL must not embed credentials")
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("policypack: auditscan URL must not include a query or fragment")
	}
	c := &Client{
		BaseURL:          strings.TrimRight(u.String(), "/"),
		HTTP:             &http.Client{Timeout: DefaultHTTPTimeout},
		Now:              time.Now,
		ReportTTL:        DefaultReportTTL,
		MaxResponseBytes: DefaultMaxResponseBytes,
	}
	for _, opt := range opts {
		if opt == nil {
			continue
		}
		if err := opt(c); err != nil {
			return nil, err
		}
	}
	return c, nil
}

func (c *Client) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

func (c *Client) maxResponse() int64 {
	if c.MaxResponseBytes <= 0 {
		return DefaultMaxResponseBytes
	}
	return c.MaxResponseBytes
}

type httpStatusError struct {
	status int
	method string
	path   string
}

func (e *httpStatusError) Error() string {
	return fmt.Sprintf("policypack: auditscan %s %s returned HTTP %d", e.method, e.path, e.status)
}

// do performs one API request and returns the bounded body for a 2xx status.
// Transport errors and 5xx responses wrap ErrAuditScanUnavailable.
func (c *Client) do(ctx context.Context, method, path string, body []byte) ([]byte, error) {
	contentType := ""
	if body != nil {
		contentType = "application/json"
	}
	return c.doWithContentType(ctx, method, path, body, contentType)
}

func (c *Client) doWithContentType(ctx context.Context, method, path string, body []byte, contentType string) ([]byte, error) {
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, reader)
	if err != nil {
		return nil, fmt.Errorf("policypack: build auditscan request %s %s failed", method, path)
	}
	req.Header.Set("Accept", "application/json")
	if body != nil && contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: %s %s: %v", ErrAuditScanUnavailable, method, path, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		statusErr := &httpStatusError{status: resp.StatusCode, method: method, path: path}
		if resp.StatusCode >= 500 {
			return nil, fmt.Errorf("%w: %v", ErrAuditScanUnavailable, statusErr)
		}
		return nil, statusErr
	}
	limit := c.maxResponse()
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, fmt.Errorf("%w: %s %s: read response: %v", ErrAuditScanUnavailable, method, path, err)
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("policypack: auditscan %s %s response exceeds %d bytes", method, path, limit)
	}
	return data, nil
}

func isUnavailable(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, ErrAuditScanUnavailable) {
		return true
	}
	var se *httpStatusError
	return errors.As(err, &se) && se.status >= 500
}

// FetchKeys retrieves the AuditScan signing keys from GET /v1/keys.
func (c *Client) FetchKeys(ctx context.Context) (*TrustedKeySet, error) {
	data, err := c.do(ctx, http.MethodGet, "/v1/keys", nil)
	if err != nil {
		return nil, err
	}
	var resp KeysResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, errors.New("policypack: decode auditscan keys response failed")
	}
	if resp.Schema != "" && resp.Schema != KeysSchema {
		return nil, fmt.Errorf("policypack: unexpected auditscan keys schema %q", resp.Schema)
	}
	if len(resp.Keys) == 0 {
		return nil, errors.New("policypack: auditscan returned no signing keys")
	}
	set := &TrustedKeySet{}
	for i, entry := range resp.Keys {
		if entry.Alg != "" && !strings.EqualFold(entry.Alg, "Ed25519") {
			return nil, fmt.Errorf("policypack: auditscan key[%d] uses unsupported alg %q", i, entry.Alg)
		}
		raw := strings.TrimSpace(entry.PublicKey)
		if raw == "" {
			return nil, fmt.Errorf("policypack: auditscan key[%d] has an empty public_key", i)
		}
		keys, err := ParsePublicKeys([]byte(raw))
		if err != nil {
			return nil, fmt.Errorf("policypack: auditscan key[%d]: %w", i, err)
		}
		for _, pub := range keys {
			if kid := entry.effectiveKeyID(); kid != "" && kid != evidence.KeyID(pub) {
				return nil, fmt.Errorf("policypack: auditscan key[%d] key_id does not match public key", i)
			}
			set.Add(pub)
		}
	}
	if set.Len() == 0 {
		return nil, errors.New("policypack: auditscan returned no usable signing keys")
	}
	return set, nil
}

func (c *Client) fetchedKeySet(ctx context.Context) (*TrustedKeySet, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.fetchedKeys != nil {
		return c.fetchedKeys, nil
	}
	keys, err := c.FetchKeys(ctx)
	if err != nil {
		return nil, err
	}
	c.fetchedKeys = keys
	c.writeCachedKeys(keys)
	return keys, nil
}

const keysCacheName = "keys.json"

// writeCachedKeys persists fetched signing keys so offline fallback can still
// verify cached packs and reports. Failures are ignored: the cache is an
// optimization, not part of verification.
func (c *Client) writeCachedKeys(keys *TrustedKeySet) {
	if strings.TrimSpace(c.CacheDir) == "" || keys == nil || keys.Len() == 0 {
		return
	}
	resp := KeysResponse{Schema: KeysSchema}
	for _, pub := range keys.Keys {
		resp.Keys = append(resp.Keys, KeyEntry{
			KeyID:     evidence.KeyID(pub),
			Alg:       "Ed25519",
			PublicKey: base64.RawStdEncoding.EncodeToString(pub),
		})
	}
	data, err := json.MarshalIndent(resp, "", "  ")
	if err != nil {
		return
	}
	now := c.now()
	meta := CacheMeta{
		Kind:      "keys",
		FetchedAt: now.UTC().Format(time.RFC3339),
		ExpiresAt: now.Add(7 * 24 * time.Hour).UTC().Format(time.RFC3339),
		Source:    c.BaseURL,
	}
	_ = c.writeCacheEntry(c.CacheDir, keysCacheName, append(data, '\n'), meta)
}

// readCachedKeys loads previously persisted fetched keys. On any problem it
// returns nil; callers then have no cached keys to trust offline.
func (c *Client) readCachedKeys() *TrustedKeySet {
	data, _, err := c.readCacheEntry(c.CacheDir, keysCacheName, 1<<20)
	if err != nil {
		return nil
	}
	var resp KeysResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil
	}
	set := &TrustedKeySet{}
	for _, entry := range resp.Keys {
		if entry.Alg != "" && !strings.EqualFold(entry.Alg, "Ed25519") {
			return nil
		}
		keys, err := ParsePublicKeys([]byte(strings.TrimSpace(entry.PublicKey)))
		if err != nil {
			return nil
		}
		for _, pub := range keys {
			if kid := entry.effectiveKeyID(); kid != "" && kid != evidence.KeyID(pub) {
				return nil
			}
			set.Add(pub)
		}
	}
	if set.Len() == 0 {
		return nil
	}
	return set
}

// verifyPackOffline verifies a cached pack without any network access, using
// pinned keys, in-memory fetched keys, or keys persisted from an earlier
// online /v1/keys call.
func (c *Client) verifyPackOffline(p *Pack, now time.Time) error {
	if err := p.ValidateAt(now); err != nil {
		return err
	}
	if err := ValidateConservativePolicy(p); err != nil {
		return err
	}
	keyID := p.EffectiveKeyID()
	if c.Keys != nil && c.Keys.HasKeyID(keyID) {
		return c.Keys.VerifyPack(p, now)
	}
	c.mu.Lock()
	mem := c.fetchedKeys
	c.mu.Unlock()
	if mem != nil && mem.HasKeyID(keyID) {
		return mem.VerifyPack(p, now)
	}
	if disk := c.readCachedKeys(); disk != nil && disk.HasKeyID(keyID) {
		return disk.VerifyPack(p, now)
	}
	return fmt.Errorf("%w: no trusted key available offline for key_id %q", ErrSignature, keyID)
}

// verifyReportOffline verifies a cached report signature without network
// access. Unsigned reports are accepted.
func (c *Client) verifyReportOffline(r *Report) error {
	if r.Signature == "" {
		return nil
	}
	if c.Keys != nil && c.Keys.Len() > 0 {
		if err := c.Keys.VerifyReport(r); err == nil {
			return nil
		}
	}
	c.mu.Lock()
	mem := c.fetchedKeys
	c.mu.Unlock()
	if mem != nil {
		if err := mem.VerifyReport(r); err == nil {
			return nil
		}
	}
	if disk := c.readCachedKeys(); disk != nil {
		if err := disk.VerifyReport(r); err == nil {
			return nil
		}
	}
	return fmt.Errorf("%w: no trusted key verifies the cached report", ErrSignature)
}

// verifyPack checks structure, conservative policy, expiry at the client
// clock, and signature using pinned keys first and keys fetched from
// GET /v1/keys otherwise.
func (c *Client) verifyPack(ctx context.Context, p *Pack) error {
	if err := p.ValidateAt(c.now()); err != nil {
		return err
	}
	if err := ValidateConservativePolicy(p); err != nil {
		return err
	}
	keyID := p.EffectiveKeyID()
	if c.Keys != nil && c.Keys.HasKeyID(keyID) {
		return c.Keys.VerifyPack(p, c.now())
	}
	fetched, err := c.fetchedKeySet(ctx)
	if err != nil {
		return fmt.Errorf("policypack: cannot obtain trusted keys to verify pack: %w", err)
	}
	if fetched.HasKeyID(keyID) {
		return fetched.VerifyPack(p, c.now())
	}
	return fmt.Errorf("%w: untrusted key_id %q", ErrSignature, keyID)
}

// verifyReportSignatureIfPresent verifies a non-empty report signature using
// pinned keys and, if needed, keys fetched from GET /v1/keys. Unsigned
// reports are accepted because the contract allows local unsigned reports.
func (c *Client) verifyReportSignatureIfPresent(ctx context.Context, r *Report) error {
	if r.Signature == "" {
		return nil
	}
	if c.Keys != nil && c.Keys.Len() > 0 {
		if err := c.Keys.VerifyReport(r); err == nil {
			return nil
		}
	}
	fetched, err := c.fetchedKeySet(ctx)
	if err != nil {
		return fmt.Errorf("policypack: cannot obtain trusted keys to verify report: %w", err)
	}
	return fetched.VerifyReport(r)
}

// Inspect calls POST /v1/inspect and returns the validated report. A signed
// report is verified against pinned or fetched keys before it is returned.
func (c *Client) Inspect(ctx context.Context, req InspectRequest) (*Report, error) {
	if req.Schema == "" {
		req.Schema = InspectRequestSchema
	}
	if req.Schema != InspectRequestSchema {
		return nil, fmt.Errorf("policypack: inspect request schema must be %q", InspectRequestSchema)
	}
	body, err := json.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("policypack: encode inspect request: %w", err)
	}
	data, err := c.do(ctx, http.MethodPost, "/v1/inspect", body)
	if err != nil {
		return nil, err
	}
	r, err := DecodeReport(data)
	if err != nil {
		return nil, err
	}
	if err := c.verifyReportSignatureIfPresent(ctx, r); err != nil {
		return nil, err
	}
	return r, nil
}

// MaxInspectArchiveBytes bounds a local skill/MCP archive uploaded for remote
// inspection.
const MaxInspectArchiveBytes = 32 << 20

// InspectRequest is the JSON form of POST /v1/inspect for a referenced target
// (for example a package or git repository). Local directory inspection uses
// InspectArchive multipart upload instead.
type InspectArchiveInfo struct {
	Kind     string
	Name     string
	Filename string
	Archive  []byte
}

// InspectArchive uploads a local skill or MCP archive to POST /v1/inspect as
// multipart/form-data (fields schema, kind, name and file part archive) and
// returns the validated report. Signed reports are verified against pinned or
// fetched AuditScan keys.
func (c *Client) InspectArchive(ctx context.Context, info InspectArchiveInfo) (*Report, error) {
	kind := strings.TrimSpace(info.Kind)
	if kind == "" {
		kind = "skill"
	}
	if kind != "skill" && kind != "mcp-server" {
		return nil, fmt.Errorf("policypack: inspect kind must be skill or mcp-server, got %q", kind)
	}
	if len(info.Archive) == 0 {
		return nil, errors.New("policypack: inspect archive is empty")
	}
	if len(info.Archive) > MaxInspectArchiveBytes {
		return nil, fmt.Errorf("policypack: inspect archive exceeds %d bytes", MaxInspectArchiveBytes)
	}
	filename := strings.TrimSpace(info.Filename)
	if filename == "" {
		filename = "artifact.zip"
	}
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	if err := mw.WriteField("schema", InspectRequestSchema); err != nil {
		return nil, err
	}
	if err := mw.WriteField("kind", kind); err != nil {
		return nil, err
	}
	if strings.TrimSpace(info.Name) != "" {
		if err := mw.WriteField("name", strings.TrimSpace(info.Name)); err != nil {
			return nil, err
		}
	}
	part, err := mw.CreateFormFile("archive", filename)
	if err != nil {
		return nil, err
	}
	if _, err := part.Write(info.Archive); err != nil {
		return nil, err
	}
	if err := mw.Close(); err != nil {
		return nil, err
	}
	data, err := c.doWithContentType(ctx, http.MethodPost, "/v1/inspect", buf.Bytes(), mw.FormDataContentType())
	if err != nil {
		return nil, err
	}
	r, err := DecodeReport(data)
	if err != nil {
		return nil, err
	}
	if err := c.verifyReportSignatureIfPresent(ctx, r); err != nil {
		return nil, err
	}
	return r, nil
}

func normalizeDigest(digest string) (string, error) {
	d := strings.TrimSpace(digest)
	if strings.HasPrefix(d, "sha256:") {
		d = strings.TrimPrefix(d, "sha256:")
	}
	if len(d) != 64 {
		return "", errors.New("policypack: digest must be 64 hex characters, optionally prefixed with sha256:")
	}
	if _, err := hex.DecodeString(d); err != nil {
		return "", errors.New("policypack: digest must be 64 hex characters, optionally prefixed with sha256:")
	}
	d = strings.ToLower(d)
	return d, nil
}

func reportCacheName(hexDigest string) string { return hexDigest + ".json" }
func packCacheName(kind, hexDigest string) string {
	return kind + "-" + hexDigest + ".json"
}

func (c *Client) cacheSubdir(sub string) string {
	if strings.TrimSpace(c.CacheDir) == "" {
		return ""
	}
	return filepath.Join(c.CacheDir, sub)
}

func (c *Client) writeCacheEntry(dir, name string, data []byte, meta CacheMeta) error {
	if dir == "" {
		return nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	meta.Schema = CacheMetaSchema
	metaJSON, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return err
	}
	metaJSON = append(metaJSON, '\n')
	if err := writeFileAtomic(filepath.Join(dir, name), data, 0o600); err != nil {
		return err
	}
	return writeFileAtomic(filepath.Join(dir, name+".meta.json"), metaJSON, 0o600)
}

func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := func() {
		tmp.Close()
		os.Remove(tmpName)
	}
	if err := tmp.Chmod(mode); err != nil && !errors.Is(err, os.ErrPermission) {
		cleanup()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		os.Remove(tmpName)
		return err
	}
	return nil
}

func (c *Client) readCacheEntry(dir, name string, maxBytes int64) ([]byte, CacheMeta, error) {
	if dir == "" {
		return nil, CacheMeta{}, errors.New("policypack: cache disabled")
	}
	path := filepath.Join(dir, name)
	info, err := os.Lstat(path)
	if err != nil {
		return nil, CacheMeta{}, err
	}
	if !info.Mode().IsRegular() || info.Size() > maxBytes {
		return nil, CacheMeta{}, errors.New("policypack: cache entry is not a bounded regular file")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, CacheMeta{}, err
	}
	metaPath := path + ".meta.json"
	metaInfo, err := os.Lstat(metaPath)
	if err != nil {
		return nil, CacheMeta{}, err
	}
	if !metaInfo.Mode().IsRegular() || metaInfo.Size() > 64<<10 {
		return nil, CacheMeta{}, errors.New("policypack: cache metadata is not a bounded regular file")
	}
	metaRaw, err := os.ReadFile(metaPath)
	if err != nil {
		return nil, CacheMeta{}, err
	}
	var meta CacheMeta
	if err := json.Unmarshal(metaRaw, &meta); err != nil {
		return nil, CacheMeta{}, errors.New("policypack: cache metadata is invalid")
	}
	if meta.Schema != CacheMetaSchema {
		return nil, CacheMeta{}, errors.New("policypack: cache metadata schema mismatch")
	}
	if meta.FetchedAt != "" {
		if _, err := time.Parse(time.RFC3339, meta.FetchedAt); err != nil {
			return nil, CacheMeta{}, errors.New("policypack: cache metadata fetched_at is invalid")
		}
	}
	if meta.ExpiresAt != "" {
		if _, err := time.Parse(time.RFC3339, meta.ExpiresAt); err != nil {
			return nil, CacheMeta{}, errors.New("policypack: cache metadata expires_at is invalid")
		}
	}
	return data, meta, nil
}

func metaStale(meta CacheMeta, now time.Time) bool {
	if meta.ExpiresAt == "" {
		return false
	}
	expires, err := time.Parse(time.RFC3339, meta.ExpiresAt)
	if err != nil {
		return true
	}
	return !now.Before(expires)
}

// FetchReportByDigest retrieves a report by content digest
// (GET /v1/inspect/by-digest/{sha256}) with offline cache fallback.
func (c *Client) FetchReportByDigest(ctx context.Context, digest string) (*Report, error) {
	r, _, err := c.FetchReportByDigestCached(ctx, digest)
	return r, err
}

// FetchReportByDigestCached is FetchReportByDigest with cache metadata. If
// the network fails or the server returns 5xx, a valid cached report is
// returned with FromCache set (and Stale set when its TTL has passed).
func (c *Client) FetchReportByDigestCached(ctx context.Context, digest string) (*Report, CacheMeta, error) {
	hexDigest, err := normalizeDigest(digest)
	if err != nil {
		return nil, CacheMeta{}, err
	}
	canonicalDigest := "sha256:" + hexDigest
	sub := c.cacheSubdir("reports")
	name := reportCacheName(hexDigest)
	now := c.now()
	data, netErr := c.do(ctx, http.MethodGet, "/v1/inspect/by-digest/"+hexDigest, nil)
	if netErr == nil {
		r, err := DecodeReport(data)
		if err != nil {
			return nil, CacheMeta{}, err
		}
		if err := c.verifyReportSignatureIfPresent(ctx, r); err != nil {
			return nil, CacheMeta{}, err
		}
		meta := CacheMeta{
			Kind:      "report",
			Digest:    canonicalDigest,
			FetchedAt: now.UTC().Format(time.RFC3339),
			ExpiresAt: now.Add(c.ReportTTL).UTC().Format(time.RFC3339),
			Source:    c.BaseURL,
		}
		// A cache write failure must not hide a verified network response.
		_ = c.writeCacheEntry(sub, name, data, meta)
		return r, meta, nil
	}
	if ctx.Err() == nil && isUnavailable(netErr) {
		if cached, meta, cacheErr := c.readCacheEntry(sub, name, MaxReportBytes); cacheErr == nil {
			r, err := DecodeReport(cached)
			if err == nil {
				err = c.verifyReportOffline(r)
			}
			if err == nil {
				meta.FromCache = true
				meta.Stale = metaStale(meta, now)
				return r, meta, nil
			}
		}
	}
	return nil, CacheMeta{}, netErr
}

// FetchPolicyPack retrieves and verifies the policy pack for a target
// (GET /v1/policy-packs/by-target/{kind}/{digest}) with offline cache
// fallback.
func (c *Client) FetchPolicyPack(ctx context.Context, kind, identityDigest string) (*Pack, error) {
	p, _, err := c.FetchPolicyPackCached(ctx, kind, identityDigest)
	return p, err
}

// FetchPolicyPackCached is FetchPolicyPack with cache metadata. If the
// network fails or the server returns 5xx, a cached pack is returned only
// when it still decodes, verifies under trusted keys, and is unexpired at the
// client clock. Signature failures and 4xx responses never fall back.
func (c *Client) FetchPolicyPackCached(ctx context.Context, kind, identityDigest string) (*Pack, CacheMeta, error) {
	if !ValidTargetKind(kind) {
		return nil, CacheMeta{}, fmt.Errorf("policypack: kind must be %q or %q, got %q", KindMCPPolicy, KindSkillPolicy, kind)
	}
	if err := ValidateDigest(identityDigest); err != nil {
		return nil, CacheMeta{}, fmt.Errorf("policypack: target digest: %w", err)
	}
	hexDigest, err := normalizeDigest(identityDigest)
	if err != nil {
		return nil, CacheMeta{}, err
	}
	sub := c.cacheSubdir("packs")
	name := packCacheName(kind, hexDigest)
	now := c.now()
	path := "/v1/policy-packs/by-target/" + url.PathEscape(kind) + "/" + url.PathEscape(identityDigest)
	data, netErr := c.do(ctx, http.MethodGet, path, nil)
	if netErr == nil {
		p, err := DecodePack(data)
		if err != nil {
			return nil, CacheMeta{}, err
		}
		if err := c.verifyPack(ctx, p); err != nil {
			return nil, CacheMeta{}, err
		}
		if err := packMatchesTarget(p, kind, identityDigest); err != nil {
			return nil, CacheMeta{}, err
		}
		meta := CacheMeta{
			Kind:      "policy-pack",
			Digest:    identityDigest,
			FetchedAt: now.UTC().Format(time.RFC3339),
			ExpiresAt: p.ExpiresAt,
			Source:    c.BaseURL,
		}
		// Store canonical JSON so cached bytes always round-trip cleanly.
		stored, err := json.Marshal(p)
		if err == nil {
			_ = c.writeCacheEntry(sub, name, stored, meta)
		}
		return p, meta, nil
	}
	if ctx.Err() == nil && isUnavailable(netErr) {
		if cached, meta, cacheErr := c.readCacheEntry(sub, name, MaxPackBytes); cacheErr == nil {
			p, err := DecodePack(cached)
			if err == nil {
				err = c.verifyPackOffline(p, now)
			}
			if err == nil {
				err = packMatchesTarget(p, kind, identityDigest)
			}
			if err == nil {
				meta.FromCache = true
				meta.Stale = metaStale(meta, now)
				return p, meta, nil
			}
		}
	}
	return nil, CacheMeta{}, netErr
}

// packMatchesTarget rejects a validly signed pack that was issued for a
// different kind or target identity than the one requested.
func packMatchesTarget(p *Pack, kind, identityDigest string) error {
	if p.Kind != kind || p.Target.Kind != kind {
		return fmt.Errorf("policypack: pack %s kind %q does not match requested kind %q", p.PackID, p.Kind, kind)
	}
	if p.Target.IdentityDigest != identityDigest {
		return fmt.Errorf("policypack: pack %s target digest does not match requested target", p.PackID)
	}
	return nil
}

// TrustedKeySetFromKeys is a convenience for building a pinned key set from
// parsed keys.
func TrustedKeySetFromKeys(keys ...ed25519.PublicKey) (*TrustedKeySet, error) {
	return NewTrustedKeySet(keys...)
}
