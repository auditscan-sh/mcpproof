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
	// EnvInspectURL is the AuditScan production integration's base URL
	// environment variable, also accepted when MCPPROOF_AUDITSCAN_URL is unset.
	EnvInspectURL = "AUDITSCAN_INSPECT_URL"
	// EnvInspectKey is the AuditScan inspection API key environment variable.
	// The key is only sent as a Bearer token to /inspect and /inspect/jobs.
	EnvInspectKey = "AUDITSCAN_INSPECT_KEY"

	// DefaultHTTPTimeout bounds every AuditScan API request.
	DefaultHTTPTimeout = 15 * time.Second
	// DefaultMaxResponseBytes bounds every AuditScan API response body.
	DefaultMaxResponseBytes int64 = 8 << 20
	// DefaultReportTTL is the cache freshness window recorded for reports.
	DefaultReportTTL = 24 * time.Hour
	// DefaultPollInterval is the delay between inspection job status polls.
	DefaultPollInterval = 500 * time.Millisecond
	// MaxInspectJobWait bounds asynchronous inspection job polling even when
	// the caller supplies a context without a deadline.
	MaxInspectJobWait = 2 * time.Minute

	// KeysSchema is the expected schema of legacy GET /v1/keys responses.
	KeysSchema = "auditscan/keys/v1"
	// SigningKeysSchema is the production AuditScan GET /v1/keys schema.
	SigningKeysSchema = "auditscan/signing-keys/v1"
	// InspectRequestSchema is the schema of legacy POST /v1/inspect requests.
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

// KeyEntry is one published AuditScan signing key. Production responses use
// keyid + public_key_pem (and carry extra rotation metadata that is ignored
// here); legacy fixtures use key_id + public_key raw base64.
type KeyEntry struct {
	KeyID        string `json:"key_id,omitempty"`
	KeyIDLegacy  string `json:"keyid,omitempty"`
	Alg          string `json:"alg,omitempty"`
	PublicKey    string `json:"public_key,omitempty"`
	PublicKeyPEM string `json:"public_key_pem,omitempty"`
}

func (k KeyEntry) effectiveKeyID() string {
	if strings.TrimSpace(k.KeyID) != "" {
		return k.KeyID
	}
	return k.KeyIDLegacy
}

func (k KeyEntry) effectivePublicKey() string {
	if strings.TrimSpace(k.PublicKeyPEM) != "" {
		return k.PublicKeyPEM
	}
	return k.PublicKey
}

// KeysResponse is GET /v1/keys. Production AuditScan responses use schema
// auditscan/signing-keys/v1 with keyid/public_key_pem and extra rotation
// metadata; legacy responses use auditscan/keys/v1 with key_id/public_key.
type KeysResponse struct {
	Schema string     `json:"schema,omitempty"`
	Keys   []KeyEntry `json:"keys"`
}

// InspectSource selects what POST /v1/inspect analyzes. Archive uploads use
// type "archive" with filename + content_base64 (or newline-separated base64
// for very large payloads); npm and git sources use type "npm" or "git".
type InspectSource struct {
	Type          string `json:"type"`
	Filename      string `json:"filename,omitempty"`
	ContentBase64 string `json:"content_base64,omitempty"`
	Name          string `json:"name,omitempty"`
	Version       string `json:"version,omitempty"`
	URL           string `json:"url,omitempty"`
	Commit        string `json:"commit,omitempty"`
}

// InspectRequest is the JSON body of POST /v1/inspect. Production AuditScan
// accepts kind + source (archive, npm or git). Schema/Path/Target are legacy
// compatibility fields.
type InspectRequest struct {
	Schema string         `json:"schema,omitempty"`
	Path   string         `json:"path,omitempty"`
	Target string         `json:"target,omitempty"`
	Kind   string         `json:"kind,omitempty"`
	Source *InspectSource `json:"source,omitempty"`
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

// WithAPIKey configures the Bearer key sent only to authenticated inspection
// endpoints (/v1/inspect and /v1/inspect/jobs). It is never sent to public
// key, digest, or policy-pack endpoints and never logged.
func WithAPIKey(key string) Option {
	return func(c *Client) error {
		c.APIKey = strings.TrimSpace(key)
		return nil
	}
}

// WithPollInterval sets the delay between asynchronous inspection job polls.
func WithPollInterval(d time.Duration) Option {
	return func(c *Client) error {
		if d <= 0 {
			return errors.New("policypack: poll interval must be positive")
		}
		c.PollInterval = d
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
	APIKey           string
	Now              func() time.Time
	ReportTTL        time.Duration
	MaxResponseBytes int64
	PollInterval     time.Duration

	mu          sync.Mutex
	fetchedKeys *TrustedKeySet
}

// NewClient builds a Client. baseURL may be empty, in which case
// MCPPROOF_AUDITSCAN_URL then AUDITSCAN_INSPECT_URL are consulted. The base
// URL may be the API origin (https://app.auditscan.sh) or include the /v1
// prefix (https://app.auditscan.sh/v1); both address the same endpoints. Only
// http and https base URLs are accepted, and embedded credentials (userinfo)
// are rejected so they cannot leak into error messages or cache metadata.
func NewClient(baseURL string, opts ...Option) (*Client, error) {
	if strings.TrimSpace(baseURL) == "" {
		baseURL = strings.TrimSpace(os.Getenv(EnvAuditScanURL))
		if baseURL == "" {
			baseURL = strings.TrimSpace(os.Getenv(EnvInspectURL))
		}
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
	// Accept both https://host and https://host/v1 (and a path prefix ending
	// in /v1) because endpoints below are addressed from the API root.
	path := strings.TrimRight(u.Path, "/")
	if path == "/v1" {
		path = ""
	} else if strings.HasSuffix(path, "/v1") {
		path = strings.TrimSuffix(path, "/v1")
	}
	u.Path = path
	u.RawPath = ""
	c := &Client{
		BaseURL:          strings.TrimRight(u.String(), "/"),
		HTTP:             &http.Client{Timeout: DefaultHTTPTimeout},
		Now:              time.Now,
		ReportTTL:        DefaultReportTTL,
		MaxResponseBytes: DefaultMaxResponseBytes,
		PollInterval:     DefaultPollInterval,
	}
	for _, opt := range opts {
		if opt == nil {
			continue
		}
		if err := opt(c); err != nil {
			return nil, err
		}
	}
	if c.APIKey == "" {
		c.APIKey = strings.TrimSpace(os.Getenv(EnvInspectKey))
	}
	if c.PollInterval <= 0 {
		c.PollInterval = DefaultPollInterval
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
	_, data, err := c.doRequest(ctx, method, path, body, contentType, false)
	return data, err
}

// doRequest performs one API request and returns the status code and bounded
// body for any 2xx response (including 202). Transport errors and 5xx
// responses wrap ErrAuditScanUnavailable. The Bearer API key is attached only
// when authorized is true.
func (c *Client) doRequest(ctx context.Context, method, path string, body []byte, contentType string, authorized bool) (int, []byte, error) {
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, reader)
	if err != nil {
		return 0, nil, fmt.Errorf("policypack: build auditscan request %s %s failed", method, path)
	}
	req.Header.Set("Accept", "application/json")
	if body != nil && contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if authorized && c.APIKey != "" {
		req.Header.Set("Authorization", "Bearer "+c.APIKey)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return 0, nil, fmt.Errorf("%w: %s %s: %v", ErrAuditScanUnavailable, method, path, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		statusErr := &httpStatusError{status: resp.StatusCode, method: method, path: path}
		if resp.StatusCode >= 500 {
			return 0, nil, fmt.Errorf("%w: %v", ErrAuditScanUnavailable, statusErr)
		}
		return 0, nil, statusErr
	}
	limit := c.maxResponse()
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return 0, nil, fmt.Errorf("%w: %s %s: read response: %v", ErrAuditScanUnavailable, method, path, err)
	}
	if int64(len(data)) > limit {
		return 0, nil, fmt.Errorf("policypack: auditscan %s %s response exceeds %d bytes", method, path, limit)
	}
	return resp.StatusCode, data, nil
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
	if resp.Schema != "" && resp.Schema != KeysSchema && resp.Schema != SigningKeysSchema {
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
		raw := strings.TrimSpace(entry.effectivePublicKey())
		if raw == "" {
			return nil, fmt.Errorf("policypack: auditscan key[%d] has an empty public key", i)
		}
		keys, err := ParsePublicKeys([]byte(raw))
		if err != nil {
			return nil, fmt.Errorf("policypack: auditscan key[%d]: %w", i, err)
		}
		for _, pub := range keys {
			if kid := entry.effectiveKeyID(); kid != "" && kid != AuditScanKeyID(pub) && kid != evidence.KeyID(pub) {
				return nil, fmt.Errorf("policypack: auditscan key[%d] key id does not match public key", i)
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
		keys, err := ParsePublicKeys([]byte(strings.TrimSpace(entry.effectivePublicKey())))
		if err != nil {
			return nil
		}
		for _, pub := range keys {
			if kid := entry.effectiveKeyID(); kid != "" && kid != AuditScanKeyID(pub) && kid != evidence.KeyID(pub) {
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

// Inspect calls POST /v1/inspect with the production JSON request shape
// (kind + source) or a legacy schema/path/target request. The configured API
// key is sent as a Bearer token. A 200 response is a signed report; a 202
// response is polled through GET /v1/inspect/jobs/{job_id} until done or
// error. Signed reports are verified against pinned or fetched keys before
// they are returned.
func (c *Client) Inspect(ctx context.Context, req InspectRequest) (*Report, error) {
	if req.Schema != "" && req.Schema != InspectRequestSchema {
		return nil, fmt.Errorf("policypack: inspect request schema must be %q", InspectRequestSchema)
	}
	if req.Schema == "" && req.Source == nil {
		req.Schema = InspectRequestSchema
	}
	body, err := json.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("policypack: encode inspect request: %w", err)
	}
	status, data, err := c.doRequest(ctx, http.MethodPost, "/v1/inspect", body, "application/json", true)
	if err != nil {
		return nil, err
	}
	return c.reportFromInspectResponse(ctx, status, data)
}

// MaxInspectArchiveBytes bounds a local skill/MCP archive uploaded for remote
// inspection. Production AuditScan accepts archives up to 10 MB by default.
const MaxInspectArchiveBytes = 10 << 20

// InspectArchiveInfo describes a local archive uploaded to POST /v1/inspect.
type InspectArchiveInfo struct {
	Kind     string
	Name     string
	Filename string
	Archive  []byte
}

// InspectArchiveJSON uploads an archive as a JSON source.type=archive request
// (base64 content) to POST /v1/inspect.
func (c *Client) InspectArchiveJSON(ctx context.Context, kind, filename string, archive []byte) (*Report, error) {
	kind = strings.TrimSpace(kind)
	if kind == "" {
		kind = "skill"
	}
	if kind != "skill" && kind != "mcp-server" {
		return nil, fmt.Errorf("policypack: inspect kind must be skill or mcp-server, got %q", kind)
	}
	if len(archive) == 0 {
		return nil, errors.New("policypack: inspect archive is empty")
	}
	if len(archive) > MaxInspectArchiveBytes {
		return nil, fmt.Errorf("policypack: inspect archive exceeds %d bytes", MaxInspectArchiveBytes)
	}
	filename = strings.TrimSpace(filename)
	if filename == "" {
		filename = "artifact.zip"
	}
	return c.Inspect(ctx, InspectRequest{
		Kind: kind,
		Source: &InspectSource{
			Type:          "archive",
			Filename:      filename,
			ContentBase64: base64.StdEncoding.EncodeToString(archive),
		},
	})
}

// InspectArchive uploads a local skill or MCP archive to POST /v1/inspect as
// multipart/form-data (fields schema, kind, name and file part archive) and
// returns the validated report. Signed reports are verified against pinned or
// fetched AuditScan keys. A 202 job response is polled to completion.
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
	status, data, err := c.doRequest(ctx, http.MethodPost, "/v1/inspect", buf.Bytes(), mw.FormDataContentType(), true)
	if err != nil {
		return nil, err
	}
	return c.reportFromInspectResponse(ctx, status, data)
}

func (c *Client) reportFromInspectResponse(ctx context.Context, status int, data []byte) (*Report, error) {
	if status == http.StatusAccepted {
		return c.waitForInspectJob(ctx, data)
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

type inspectJobResponse struct {
	JobID     string          `json:"job_id,omitempty"`
	Status    string          `json:"status,omitempty"`
	StatusURL string          `json:"status_url,omitempty"`
	Report    json.RawMessage `json:"report,omitempty"`
	Error     string          `json:"error,omitempty"`
	Code      string          `json:"code,omitempty"`
}

// waitForInspectJob polls GET /v1/inspect/jobs/{job_id} (Bearer key) until
// status is done or error. Polling is bounded by max(ctx deadline, 2 minutes).
func (c *Client) waitForInspectJob(ctx context.Context, accepted []byte) (*Report, error) {
	var job inspectJobResponse
	if err := json.Unmarshal(accepted, &job); err != nil {
		return nil, errors.New("policypack: decode inspect job response failed")
	}
	if strings.TrimSpace(job.JobID) == "" {
		return nil, errors.New("policypack: inspect job response missing job_id")
	}
	path := c.safeJobStatusPath(job.JobID, job.StatusURL)
	waitCtx, cancel := context.WithTimeout(ctx, MaxInspectJobWait)
	defer cancel()
	interval := c.PollInterval
	if interval <= 0 {
		interval = DefaultPollInterval
	}
	for {
		status, data, err := c.doRequest(waitCtx, http.MethodGet, path, nil, "", true)
		if err != nil {
			return nil, err
		}
		if status != http.StatusOK {
			return nil, fmt.Errorf("policypack: auditscan inspect job returned HTTP %d", status)
		}
		raw := bytes.TrimSpace(data)
		var env inspectJobResponse
		if err := json.Unmarshal(raw, &env); err != nil {
			return nil, errors.New("policypack: decode inspect job status failed")
		}
		switch strings.ToLower(strings.TrimSpace(env.Status)) {
		case "done", "completed", "succeeded":
			reportData := bytes.TrimSpace(env.Report)
			if len(reportData) == 0 || bytes.Equal(reportData, []byte("null")) {
				reportData = raw
			}
			r, err := DecodeReport(reportData)
			if err != nil {
				return nil, err
			}
			if err := c.verifyReportSignatureIfPresent(waitCtx, r); err != nil {
				return nil, err
			}
			return r, nil
		case "error", "failed", "cancelled", "canceled":
			code := strings.TrimSpace(env.Code)
			if code == "" {
				code = "inspect_job_failed"
			}
			return nil, fmt.Errorf("policypack: auditscan inspect job failed: %s", code)
		case "", "queued", "pending", "running", "processing", "accepted", "in_progress":
			if env.Status == "" {
				if r, derr := DecodeReport(raw); derr == nil {
					if verr := c.verifyReportSignatureIfPresent(waitCtx, r); verr == nil {
						return r, nil
					}
				}
			}
		default:
			return nil, fmt.Errorf("policypack: auditscan inspect job returned unknown status %q", env.Status)
		}
		timer := time.NewTimer(interval)
		select {
		case <-waitCtx.Done():
			timer.Stop()
			return nil, fmt.Errorf("%w: inspect job polling: %v", ErrAuditScanUnavailable, waitCtx.Err())
		case <-timer.C:
		}
	}
}

// safeJobStatusPath returns status_url only when it is a same-origin API path
// under /v1/; otherwise it falls back to the documented job endpoint for the
// job id. The API key is never sent to another origin.
func (c *Client) safeJobStatusPath(jobID, statusURL string) string {
	fallback := "/v1/inspect/jobs/" + url.PathEscape(jobID)
	s := strings.TrimSpace(statusURL)
	if s == "" || strings.ContainsAny(s, "\r\n") {
		return fallback
	}
	if strings.HasPrefix(s, "/") && !strings.HasPrefix(s, "//") {
		if strings.HasPrefix(s, "/v1/") {
			return s
		}
		return fallback
	}
	u, err := url.Parse(s)
	if err != nil || u.User != nil {
		return fallback
	}
	base, err := url.Parse(c.BaseURL)
	if err != nil || u.Scheme != base.Scheme || !strings.EqualFold(u.Host, base.Host) {
		return fallback
	}
	if !strings.HasPrefix(u.Path, "/v1/") {
		return fallback
	}
	out := u.EscapedPath()
	if u.RawQuery != "" {
		out += "?" + u.RawQuery
	}
	return out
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

// FetchPolicyPackExact retrieves and verifies an exact immutable active pack
// by id and version (GET /v1/policy-packs/{pack_id}/{version}). Missing,
// expired, revoked, or disabled packs return 404 and no cache fallback is
// used. The returned pack must be the requested pack id and version.
func (c *Client) FetchPolicyPackExact(ctx context.Context, packID, version string) (*Pack, error) {
	packID = strings.TrimSpace(packID)
	version = strings.TrimSpace(version)
	if packID == "" {
		return nil, errors.New("policypack: pack id must not be empty")
	}
	if version == "" {
		return nil, errors.New("policypack: pack version must not be empty")
	}
	if _, err := ParseVersion(version); err != nil {
		return nil, err
	}
	path := "/v1/policy-packs/" + url.PathEscape(packID) + "/" + url.PathEscape(version)
	data, err := c.do(ctx, http.MethodGet, path, nil)
	if err != nil {
		return nil, err
	}
	p, err := DecodePack(data)
	if err != nil {
		return nil, err
	}
	if err := c.verifyPack(ctx, p); err != nil {
		return nil, err
	}
	if p.PackID != packID || p.Version != version {
		return nil, fmt.Errorf("policypack: auditscan returned pack %q version %q, want %q version %q", p.PackID, p.Version, packID, version)
	}
	return p, nil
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

// targetKindMatches reports whether a pack's target.kind matches the
// requested policy kind. Production packs use source-artifact kinds ("skill"
// / "mcp-server"); legacy packs use the policy kinds.
func targetKindMatches(targetKind, kind string) bool {
	if targetKind == kind {
		return true
	}
	switch kind {
	case KindSkillPolicy:
		return targetKind == "skill"
	case KindMCPPolicy:
		return targetKind == "mcp-server"
	}
	return false
}

// packMatchesTarget rejects a validly signed pack that was issued for a
// different kind or target identity than the one requested.
func packMatchesTarget(p *Pack, kind, identityDigest string) error {
	if p.Kind != kind || !targetKindMatches(p.Target.Kind, kind) {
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
