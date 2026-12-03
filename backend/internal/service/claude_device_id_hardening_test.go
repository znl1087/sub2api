package service

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/config"
	"github.com/Wei-Shaw/sub2api/internal/pkg/claude"
	"github.com/Wei-Shaw/sub2api/internal/pkg/tlsfingerprint"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

type hardeningIdentityCache struct {
	mu               sync.Mutex
	fingerprints     map[int64]*Fingerprint
	maskedSessions   map[int64]string
	sessionBindings  map[string]*OutboundSessionBinding
	messageOwners    map[string]int64
	responsesAnchors map[string]string
	getErr           error
	setErr           error
	sessionGetErr    error
	sessionSetErr    error
	setCalls         int
	setNXCalls       int
	forceSetNXFalse  bool
}

func newHardeningIdentityCache() *hardeningIdentityCache {
	return &hardeningIdentityCache{
		fingerprints:     make(map[int64]*Fingerprint),
		maskedSessions:   make(map[int64]string),
		sessionBindings:  make(map[string]*OutboundSessionBinding),
		messageOwners:    make(map[string]int64),
		responsesAnchors: make(map[string]string),
	}
}

func (c *hardeningIdentityCache) GetFingerprint(_ context.Context, accountID int64) (*Fingerprint, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.getErr != nil {
		return nil, c.getErr
	}
	fp, ok := c.fingerprints[accountID]
	if !ok || fp == nil {
		return nil, ErrIdentityCacheMiss
	}
	clone := *fp
	return &clone, nil
}

func (c *hardeningIdentityCache) SetFingerprint(_ context.Context, accountID int64, fp *Fingerprint) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.setCalls++
	if c.setErr != nil {
		return c.setErr
	}
	clone := *fp
	c.fingerprints[accountID] = &clone
	return nil
}

func (c *hardeningIdentityCache) GetMaskedSessionID(_ context.Context, accountID int64) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.maskedSessions[accountID], nil
}

func (c *hardeningIdentityCache) SetMaskedSessionID(_ context.Context, accountID int64, sessionID string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.maskedSessions[accountID] = sessionID
	return nil
}

func (c *hardeningIdentityCache) GetOutboundSessionBinding(_ context.Context, sessionKey string) (*OutboundSessionBinding, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.sessionGetErr != nil {
		return nil, c.sessionGetErr
	}
	return GetOutboundSessionBindingInMemory(nil, c.sessionBindings, sessionKey), nil
}

func (c *hardeningIdentityCache) ResolveAndBindOutboundSession(
	_ context.Context,
	sessionKey string,
	accountID int64,
	initialUUID string,
	rotatedUUID string,
	opts OutboundSessionResolveOptions,
	_ time.Duration,
) (*OutboundSessionResolution, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.sessionGetErr != nil {
		return nil, c.sessionGetErr
	}
	if c.sessionSetErr != nil {
		return nil, c.sessionSetErr
	}
	if c.sessionBindings == nil {
		c.sessionBindings = make(map[string]*OutboundSessionBinding)
	}
	return ResolveAndBindOutboundSessionInMemory(nil, c.sessionBindings, sessionKey, accountID, initialUUID, rotatedUUID, opts)
}

func (c *hardeningIdentityCache) SetOutboundMessageAccount(_ context.Context, messageKey string, accountID int64, _ time.Duration) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.messageOwners == nil {
		c.messageOwners = make(map[string]int64)
	}
	c.messageOwners[messageKey] = accountID
	return nil
}

func (c *hardeningIdentityCache) GetOutboundMessageAccount(_ context.Context, messageKey string) (int64, bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	accID, ok := c.messageOwners[messageKey]
	return accID, ok, nil
}

func (c *hardeningIdentityCache) SetResponsesSessionAnchor(_ context.Context, anchorKey string, rootSessionKey string, _ time.Duration) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.responsesAnchors == nil {
		c.responsesAnchors = make(map[string]string)
	}
	c.responsesAnchors[anchorKey] = rootSessionKey
	return nil
}

func (c *hardeningIdentityCache) GetResponsesSessionAnchor(_ context.Context, anchorKey string) (string, bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	val, ok := c.responsesAnchors[anchorKey]
	return val, ok, nil
}

type hardeningIdentityNXCache struct {
	*hardeningIdentityCache
}

func (c *hardeningIdentityNXCache) SetFingerprintNX(_ context.Context, accountID int64, fp *Fingerprint) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.setNXCalls++
	if c.setErr != nil {
		return false, c.setErr
	}
	if c.forceSetNXFalse {
		return false, nil
	}
	if existing, ok := c.fingerprints[accountID]; ok && existing != nil {
		return false, nil
	}
	clone := *fp
	c.fingerprints[accountID] = &clone
	return true, nil
}

type fakeClaudeDeviceIDStore struct {
	mu          sync.Mutex
	values      map[int64]string
	getErr      error
	ensureErr   error
	getCalls    atomic.Int32
	ensureCalls atomic.Int32
	ensureDelay time.Duration
}

func newFakeClaudeDeviceIDStore() *fakeClaudeDeviceIDStore {
	return &fakeClaudeDeviceIDStore{
		values: make(map[int64]string),
	}
}

func (s *fakeClaudeDeviceIDStore) GetClaudeDeviceID(_ context.Context, accountID int64) (string, error) {
	s.getCalls.Add(1)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.getErr != nil {
		return "", s.getErr
	}
	return s.values[accountID], nil
}

func (s *fakeClaudeDeviceIDStore) EnsureClaudeDeviceID(_ context.Context, accountID int64, candidate string) (string, error) {
	s.ensureCalls.Add(1)
	if s.ensureDelay > 0 {
		time.Sleep(s.ensureDelay)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ensureErr != nil {
		return "", s.ensureErr
	}
	if existing := s.values[accountID]; existing != "" {
		return existing, nil
	}
	canonical, ok := CanonicalClaudeDeviceID(candidate)
	if !ok {
		return "", errors.New("invalid claude device id")
	}
	s.values[accountID] = canonical
	return canonical, nil
}

type recordingClaudeTestUpstream struct {
	mu       sync.Mutex
	requests []*http.Request
	bodies   [][]byte
}

func (u *recordingClaudeTestUpstream) Do(req *http.Request, _ string, _ int64, _ int) (*http.Response, error) {
	return u.recordAndRespond(req)
}

func (u *recordingClaudeTestUpstream) DoWithTLS(req *http.Request, _ string, _ int64, _ int, _ *tlsfingerprint.Profile) (*http.Response, error) {
	return u.recordAndRespond(req)
}

func (u *recordingClaudeTestUpstream) recordAndRespond(req *http.Request) (*http.Response, error) {
	var bodyBytes []byte
	if req.Body != nil {
		bodyBytes, _ = io.ReadAll(req.Body)
	}
	u.mu.Lock()
	u.requests = append(u.requests, req.Clone(req.Context()))
	u.bodies = append(u.bodies, bodyBytes)
	u.mu.Unlock()

	sse := "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\"ok\"}}\n\nevent: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": []string{"text/event-stream"}},
		Body:       io.NopCloser(strings.NewReader(sse)),
	}, nil
}

func newHardeningGinContext(t *testing.T, headers http.Header) (*gin.Context, *httptest.ResponseRecorder) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	req := httptest.NewRequest(http.MethodPost, "/v1/messages", nil)
	for k, vals := range headers {
		for _, v := range vals {
			req.Header.Add(k, v)
		}
	}
	c.Request = req
	return c, rec
}

type hardeningSettingRepo struct {
	values map[string]string
}

func (r *hardeningSettingRepo) Get(_ context.Context, key string) (*Setting, error) {
	if v, ok := r.values[key]; ok {
		return &Setting{Key: key, Value: v}, nil
	}
	return nil, ErrSettingNotFound
}
func (r *hardeningSettingRepo) GetValue(_ context.Context, key string) (string, error) {
	if v, ok := r.values[key]; ok {
		return v, nil
	}
	return "", ErrSettingNotFound
}
func (r *hardeningSettingRepo) Set(_ context.Context, key, value string) error {
	if r.values == nil {
		r.values = map[string]string{}
	}
	r.values[key] = value
	return nil
}
func (r *hardeningSettingRepo) GetMultiple(_ context.Context, keys []string) (map[string]string, error) {
	out := make(map[string]string, len(keys))
	for _, k := range keys {
		if v, ok := r.values[k]; ok {
			out[k] = v
		}
	}
	return out, nil
}
func (r *hardeningSettingRepo) SetMultiple(_ context.Context, settings map[string]string) error {
	return nil
}
func (r *hardeningSettingRepo) GetAll(_ context.Context) (map[string]string, error) {
	return r.values, nil
}
func (r *hardeningSettingRepo) Delete(_ context.Context, _ string) error {
	return nil
}

func withGatewayForwardingSettings(t *testing.T, enableFP, enableMPT bool) *SettingService {
	t.Helper()
	prev := gatewayForwardingCache.Load()
	gatewayForwardingCache.Store(&cachedGatewayForwardingSettings{
		openAITTFTMode:                   OpenAITTFTModeSemantic,
		fingerprintUnification:           enableFP,
		metadataPassthrough:              enableMPT,
		claudeOAuthSystemPromptInjection: true,
		expiresAt:                        time.Now().Add(time.Minute).UnixNano(),
	})
	t.Cleanup(func() {
		if prev == nil {
			gatewayForwardingCache.Store((*cachedGatewayForwardingSettings)(nil))
			return
		}
		gatewayForwardingCache.Store(prev)
	})
	return NewSettingService(&hardeningSettingRepo{values: map[string]string{}}, &config.Config{})
}

// ============ P0 #1: Empty account_uuid must NOT skip device_id unification & session masking ============

func TestRewriteUserID_EmptyAccountUUID_UnifiesDeviceIDAndMasksSession(t *testing.T) {
	cache := newHardeningIdentityCache()
	svc := NewIdentityService(cache)

	accountDeviceID := strings.Repeat("1a", 32)
	clientDeviceID := strings.Repeat("9f", 32)
	clientAccountUUID := "foreign-client-account-uuid"
	clientSessionID := "11111111-2222-4333-8444-555555555555"

	rawUserID := FormatMetadataUserID(clientDeviceID, clientAccountUUID, clientSessionID, "2.1.120")
	body := []byte(`{"model":"claude-sonnet-4-6","metadata":{"user_id":` + strconvQuote(rawUserID) + `},"messages":[]}`)

	// Without masking (explicitly disabled): device_id unified, foreign client account_uuid cleared to "",
	// and cold-start outbound session_id uses a random UUID v4 bound to the account (never resurrecting deterministic A UUID after TTL expiry).
	accountNoMask := &Account{
		ID:       101,
		Platform: PlatformAnthropic,
		Type:     AccountTypeSetupToken,
		Extra: map[string]any{
			"session_id_masking_enabled": false,
		},
	}
	rewritten, err := svc.RewriteUserIDWithMasking(context.Background(), body, accountNoMask, "", accountDeviceID, "claude-cli/2.1.120 (external, cli)")
	require.NoError(t, err)
	rewritten2, err := svc.RewriteUserIDWithMasking(context.Background(), body, accountNoMask, "", accountDeviceID, "claude-cli/2.1.120 (external, cli)")
	require.NoError(t, err)

	gotUID := gjson.GetBytes(rewritten, "metadata.user_id").String()
	parsed := ParseMetadataUserID(gotUID)
	require.NotNil(t, parsed)
	require.Equal(t, accountDeviceID, parsed.DeviceID)
	require.Equal(t, "", parsed.AccountUUID, "empty account_uuid must not leak client's account_uuid")
	require.NotEqual(t, clientSessionID, parsed.SessionID)
	require.Regexp(t, `^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`, parsed.SessionID)
	require.Equal(t, gotUID, gjson.GetBytes(rewritten2, "metadata.user_id").String(), "same session on same account must stay stable")

	// With masking enabled: session_id is replaced with a per-session random UUID v4
	// (distinct from raw client session_id and stable on repeat turns) even when account_uuid is empty.
	cacheMasked := newHardeningIdentityCache()
	svcMasked := NewIdentityService(cacheMasked)
	accountWithMask := &Account{
		ID:       101,
		Platform: PlatformAnthropic,
		Type:     AccountTypeSetupToken,
		Extra: map[string]any{
			"session_id_masking_enabled": true,
		},
	}
	masked, err := svcMasked.RewriteUserIDWithMasking(context.Background(), body, accountWithMask, "", accountDeviceID, "claude-cli/2.1.120 (external, cli)")
	require.NoError(t, err)
	masked2, err := svcMasked.RewriteUserIDWithMasking(context.Background(), body, accountWithMask, "", accountDeviceID, "claude-cli/2.1.120 (external, cli)")
	require.NoError(t, err)

	gotMaskedUID := gjson.GetBytes(masked, "metadata.user_id").String()
	parsedMasked := ParseMetadataUserID(gotMaskedUID)
	require.NotNil(t, parsedMasked)
	require.Equal(t, accountDeviceID, parsedMasked.DeviceID)
	require.Equal(t, "", parsedMasked.AccountUUID)
	require.NotEqual(t, clientSessionID, parsedMasked.SessionID)
	require.Regexp(t, `^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`, parsedMasked.SessionID)
	require.Equal(t, gotMaskedUID, gjson.GetBytes(masked2, "metadata.user_id").String(), "same session on same account must stay stable")
}

func TestBuildUpstreamRequest_EmptyAccountUUID_RewritesDeviceIDAndMasksSession(t *testing.T) {
	cache := newHardeningIdentityCache()
	accountDeviceID := strings.Repeat("2b", 32)
	idSvc := NewIdentityService(cache)

	account := &Account{
		ID:       202,
		Platform: PlatformAnthropic,
		Type:     AccountTypeSetupToken,
		Extra: map[string]any{
			ClaudeDeviceIDExtraKey:       accountDeviceID,
			"session_id_masking_enabled": true,
		},
	}

	gw := &GatewayService{
		cfg:             &config.Config{},
		identityService: idSvc,
		settingService:  withGatewayForwardingSettings(t, true, false),
	}

	clientSessionID := "77777777-8888-4999-8aaa-bbbbbbbbbbbb"
	clientUID := FormatMetadataUserID(strings.Repeat("cc", 32), "client-leaked-uuid", clientSessionID, "2.1.120")
	body := []byte(`{"model":"claude-sonnet-4-6","max_tokens":1024,"metadata":{"user_id":` + strconvQuote(clientUID) + `},"messages":[{"role":"user","content":"hi"}]}`)
	c, _ := newHardeningGinContext(t, http.Header{"User-Agent": []string{"claude-cli/2.1.120 (external, cli)"}})

	req, wireBody, err := gw.buildUpstreamRequest(context.Background(), c, account, body, "oauth-tok", "oauth", "claude-sonnet-4-6", true, false)
	require.NoError(t, err)

	parsed := ParseMetadataUserID(gjson.GetBytes(wireBody, "metadata.user_id").String())
	require.NotNil(t, parsed)
	require.Equal(t, accountDeviceID, parsed.DeviceID)
	require.Equal(t, "", parsed.AccountUUID)
	require.NotEqual(t, clientSessionID, parsed.SessionID)
	require.Regexp(t, `^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`, parsed.SessionID)
	require.Equal(t, parsed.SessionID, getHeaderRaw(req.Header, "X-Claude-Code-Session-Id"))
}

func TestBuildCountTokensRequest_EmptyAccountUUID_RewritesDeviceIDAndMasksSession(t *testing.T) {
	cache := newHardeningIdentityCache()
	accountDeviceID := strings.Repeat("3c", 32)
	idSvc := NewIdentityService(cache)

	account := &Account{
		ID:       203,
		Platform: PlatformAnthropic,
		Type:     AccountTypeSetupToken,
		Extra: map[string]any{
			ClaudeDeviceIDExtraKey:       accountDeviceID,
			"session_id_masking_enabled": true,
		},
	}

	gw := &GatewayService{
		cfg:             &config.Config{},
		identityService: idSvc,
		settingService:  withGatewayForwardingSettings(t, true, false),
	}

	clientSessionID := "88888888-9999-4aaa-8bbb-cccccccccccc"
	clientUID := FormatMetadataUserID(strings.Repeat("dd", 32), "client-leaked-uuid", clientSessionID, "2.1.120")
	body := []byte(`{"model":"claude-sonnet-4-6","metadata":{"user_id":` + strconvQuote(clientUID) + `},"messages":[{"role":"user","content":"hi"}]}`)
	c, _ := newHardeningGinContext(t, http.Header{"User-Agent": []string{"claude-cli/2.1.120 (external, cli)"}})

	req, wireBody, err := gw.buildCountTokensRequest(context.Background(), c, account, body, "oauth-tok", "oauth", "claude-sonnet-4-6", false)
	require.NoError(t, err)

	parsed := ParseMetadataUserID(gjson.GetBytes(wireBody, "metadata.user_id").String())
	require.NotNil(t, parsed)
	require.Equal(t, accountDeviceID, parsed.DeviceID)
	require.Equal(t, "", parsed.AccountUUID)
	require.NotEqual(t, clientSessionID, parsed.SessionID)
	require.Regexp(t, `^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`, parsed.SessionID)
	require.Equal(t, parsed.SessionID, getHeaderRaw(req.Header, "X-Claude-Code-Session-Id"))
}

// ============ P0 #2: DB persistence + zero-drift Redis backfill + Redis fault tolerance ============

func TestIdentityService_PersistDeviceID_SurvivesRedisExpiry(t *testing.T) {
	cache := newHardeningIdentityCache()
	store := newFakeClaudeDeviceIDStore()
	svc := NewIdentityService(cache)
	svc.SetDeviceIDStore(store)

	account := &Account{ID: 301, Platform: PlatformAnthropic, Type: AccountTypeOAuth, Extra: map[string]any{}}

	// Cold start creates 64-hex device_id and persists it to DB + Redis.
	fp1, err := svc.GetOrCreateFingerprintForAccount(context.Background(), account, http.Header{})
	require.NoError(t, err)
	canonical1, ok := CanonicalClaudeDeviceID(fp1.ClientID)
	require.True(t, ok)
	require.Equal(t, canonical1, store.values[301])
	require.True(t, fp1.DeviceIDPersisted)

	// Simulate Redis 7-day expiry / eviction + reloaded account from DB.
	delete(cache.fingerprints, 301)
	reloadedAccount := &Account{
		ID:       301,
		Platform: PlatformAnthropic,
		Type:     AccountTypeOAuth,
		Extra:    map[string]any{ClaudeDeviceIDExtraKey: store.values[301]},
	}

	fp2, err := svc.GetOrCreateFingerprintForAccount(context.Background(), reloadedAccount, http.Header{})
	require.NoError(t, err)
	require.Equal(t, canonical1, fp2.ClientID, "device_id must survive Redis expiry via DB persistence")
	require.Equal(t, int32(1), store.ensureCalls.Load(), "reloaded account with DB key should not need DB write")
}

func TestIdentityService_ZeroDriftBackfill_AdoptsExistingRedisClientID(t *testing.T) {
	cache := newHardeningIdentityCache()
	store := newFakeClaudeDeviceIDStore()
	existingRedisID := strings.Repeat("4d", 32)
	cache.fingerprints[302] = &Fingerprint{
		ClientID:  existingRedisID,
		UserAgent: "claude-cli/" + claude.CLICurrentVersion + " (external, cli)",
		UpdatedAt: time.Now().Unix(),
		// DeviceIDPersisted is false, simulating an existing online account before rollout.
	}

	svc := NewIdentityService(cache)
	svc.SetDeviceIDStore(store)

	account := &Account{ID: 302, Platform: PlatformAnthropic, Type: AccountTypeOAuth, Extra: map[string]any{}}

	fp1, err := svc.GetOrCreateFingerprintForAccount(context.Background(), account, http.Header{})
	require.NoError(t, err)
	require.Equal(t, existingRedisID, fp1.ClientID, "must preserve live Redis device_id without drift")
	require.Equal(t, existingRedisID, store.values[302], "must backfill Redis device_id to DB")
	require.True(t, fp1.DeviceIDPersisted)
	require.Equal(t, int32(1), store.ensureCalls.Load())

	// Subsequent request (even with stale snapshot lacking extra['claude_device_id']) hits fast path with 0 DB calls.
	fp2, err := svc.GetOrCreateFingerprintForAccount(context.Background(), account, http.Header{})
	require.NoError(t, err)
	require.Equal(t, existingRedisID, fp2.ClientID)
	require.Equal(t, int32(1), store.ensureCalls.Load(), "subsequent hit should not re-query DB")
}

func TestIdentityService_RedisError_NoRandomDrift(t *testing.T) {
	redisDownErr := errors.New("dial tcp 127.0.0.1:6379: i/o timeout")

	t.Run("uses account persisted DB device_id during Redis outage", func(t *testing.T) {
		cache := newHardeningIdentityCache()
		cache.getErr = redisDownErr
		store := newFakeClaudeDeviceIDStore()
		svc := NewIdentityService(cache)
		svc.SetDeviceIDStore(store)

		dbID := strings.Repeat("5e", 32)
		account := &Account{
			ID:       303,
			Platform: PlatformAnthropic,
			Type:     AccountTypeOAuth,
			Extra:    map[string]any{ClaudeDeviceIDExtraKey: dbID},
		}

		fp1, err := svc.GetOrCreateFingerprintForAccount(context.Background(), account, http.Header{})
		require.NoError(t, err)
		fp2, err := svc.GetOrCreateFingerprintForAccount(context.Background(), account, http.Header{})
		require.NoError(t, err)

		require.Equal(t, dbID, fp1.ClientID)
		require.Equal(t, dbID, fp2.ClientID)
		require.Zero(t, cache.setCalls, "must not write to failing Redis")
		require.Zero(t, store.ensureCalls.Load(), "must not write to DB when already persisted")
	})

	t.Run("reads DB read-only when account snapshot lacks key during Redis outage", func(t *testing.T) {
		cache := newHardeningIdentityCache()
		cache.getErr = redisDownErr
		store := newFakeClaudeDeviceIDStore()
		dbID := strings.Repeat("6f", 32)
		store.values[304] = dbID
		svc := NewIdentityService(cache)
		svc.SetDeviceIDStore(store)

		account := &Account{ID: 304, Platform: PlatformAnthropic, Type: AccountTypeOAuth, Extra: map[string]any{}}

		fp, err := svc.GetOrCreateFingerprintForAccount(context.Background(), account, http.Header{})
		require.NoError(t, err)
		require.Equal(t, dbID, fp.ClientID)
		require.Equal(t, int32(1), store.getCalls.Load())
		require.Zero(t, store.ensureCalls.Load())
		require.Zero(t, cache.setCalls)
	})

	t.Run("falls back to deterministic 64-hex when Redis errors and DB has no value", func(t *testing.T) {
		cache := newHardeningIdentityCache()
		cache.getErr = redisDownErr
		store := newFakeClaudeDeviceIDStore()
		store.getErr = errors.New("postgres read timeout")
		svc := NewIdentityService(cache)
		svc.SetDeviceIDStore(store)

		account := &Account{ID: 305, Platform: PlatformAnthropic, Type: AccountTypeOAuth, Extra: map[string]any{}}

		fp1, err := svc.GetOrCreateFingerprintForAccount(context.Background(), account, http.Header{})
		require.NoError(t, err)
		fp2, err := svc.GetOrCreateFingerprintForAccount(context.Background(), account, http.Header{})
		require.NoError(t, err)

		_, ok := CanonicalClaudeDeviceID(fp1.ClientID)
		require.True(t, ok, "deterministic fallback must be canonical 64-hex")
		require.Equal(t, fp1.ClientID, fp2.ClientID, "must never drift randomly during outage")
		require.Equal(t, deriveDeterministicClaudeDeviceID(305), fp1.ClientID)
		require.Zero(t, store.ensureCalls.Load(), "must not pollute DB during Redis outage")
		require.Zero(t, cache.setCalls)
	})
}

func TestIdentityService_DBWriteFailureOnCacheMiss_DeterministicNoCachePoison(t *testing.T) {
	cache := newHardeningIdentityCache()
	store := newFakeClaudeDeviceIDStore()
	store.ensureErr = errors.New("postgres write failed")
	svc := NewIdentityService(cache)
	svc.SetDeviceIDStore(store)

	account := &Account{ID: 306, Platform: PlatformAnthropic, Type: AccountTypeOAuth, Extra: map[string]any{}}

	fp1, err := svc.GetOrCreateFingerprintForAccount(context.Background(), account, http.Header{})
	require.NoError(t, err)
	fp2, err := svc.GetOrCreateFingerprintForAccount(context.Background(), account, http.Header{})
	require.NoError(t, err)

	require.Equal(t, deriveDeterministicClaudeDeviceID(306), fp1.ClientID)
	require.Equal(t, fp1.ClientID, fp2.ClientID)
	require.Zero(t, cache.setCalls, "degraded DB-error fallback must not be cached in Redis")
}

// ============ P1 #3: Non-standard metadata.user_id forced normalization & MPT passthrough ============

func TestRewriteUserID_NonStandardUserID_NormalizedAndMasked(t *testing.T) {
	cache := newHardeningIdentityCache()
	svc := NewIdentityService(cache)

	deviceID := strings.Repeat("7a", 32)
	accountUUID := "acc-uuid-401"

	for _, tc := range []struct {
		name string
		body string
	}{
		{"plain string", `{"model":"claude-sonnet-4-6","metadata":{"user_id":"user-123"},"messages":[]}`},
		{"malformed json", `{"model":"claude-sonnet-4-6","metadata":{"user_id":"{\"foo\":\"bar\"}"},"messages":[]}`},
		{"non-string number", `{"model":"claude-sonnet-4-6","metadata":{"user_id":12345},"messages":[]}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out1, err := svc.RewriteUserID([]byte(tc.body), 401, accountUUID, deviceID, "claude-cli/2.1.120 (external, cli)")
			require.NoError(t, err)
			out2, err := svc.RewriteUserID([]byte(tc.body), 401, accountUUID, deviceID, "claude-cli/2.1.120 (external, cli)")
			require.NoError(t, err)

			uid1 := gjson.GetBytes(out1, "metadata.user_id").String()
			uid2 := gjson.GetBytes(out2, "metadata.user_id").String()
			require.Equal(t, uid1, uid2, "non-standard user_id normalization must be deterministic")

			parsed := ParseMetadataUserID(uid1)
			require.NotNil(t, parsed)
			require.Equal(t, deviceID, parsed.DeviceID)
			require.Equal(t, accountUUID, parsed.AccountUUID)
			require.Regexp(t, `^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`, parsed.SessionID)

			// Masking also applies after normalizing non-standard user_id (per-session isolated & stable).
			maskedAccount := &Account{ID: 401, Platform: PlatformAnthropic, Type: AccountTypeOAuth, Extra: map[string]any{"session_id_masking_enabled": true}}
			maskedOut, err := svc.RewriteUserIDWithMasking(context.Background(), []byte(tc.body), maskedAccount, "", deviceID, "claude-cli/2.1.120 (external, cli)")
			require.NoError(t, err)
			maskedOut2, err := svc.RewriteUserIDWithMasking(context.Background(), []byte(tc.body), maskedAccount, "", deviceID, "claude-cli/2.1.120 (external, cli)")
			require.NoError(t, err)
			parsedMasked := ParseMetadataUserID(gjson.GetBytes(maskedOut, "metadata.user_id").String())
			require.NotNil(t, parsedMasked)
			require.Equal(t, deviceID, parsedMasked.DeviceID)
			require.Equal(t, "", parsedMasked.AccountUUID)
			require.Regexp(t, `^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`, parsedMasked.SessionID)
			require.Equal(t, gjson.GetBytes(maskedOut, "metadata.user_id").String(), gjson.GetBytes(maskedOut2, "metadata.user_id").String())
		})
	}
}

func TestStageA_NonStandardMetadataUserID_Overwritten(t *testing.T) {
	deviceID := strings.Repeat("8b", 32)
	account := &Account{
		ID:       402,
		Platform: PlatformAnthropic,
		Type:     AccountTypeOAuth,
		Extra:    map[string]any{ClaudeDeviceIDExtraKey: deviceID, "account_uuid": "acc-402"},
	}
	fp := &Fingerprint{ClientID: deviceID, UserAgent: "claude-cli/2.1.120 (external, cli)"}
	gw := &GatewayService{}

	rawBody := []byte(`{"model":"claude-sonnet-4-6","metadata":{"user_id":"user-123"},"messages":[{"role":"user","content":"hello"}]}`)
	parsed, err := ParseGatewayRequest(NewRequestBodyRef(rawBody), PlatformAnthropic)
	require.NoError(t, err)
	require.Equal(t, "user-123", parsed.MetadataUserID)

	uidA := gw.buildOAuthMetadataUserID(parsed, account, fp)
	require.NotEmpty(t, uidA)
	pA := ParseMetadataUserID(uidA)
	require.NotNil(t, pA)
	require.Equal(t, deviceID, pA.DeviceID)
	require.Equal(t, "acc-402", pA.AccountUUID)

	uidFromBody := gw.buildOAuthMetadataUserIDFromBody(context.Background(), account, fp, rawBody)
	require.NotEmpty(t, uidFromBody)
	pFromBody := ParseMetadataUserID(uidFromBody)
	require.NotNil(t, pFromBody)
	require.Equal(t, deviceID, pFromBody.DeviceID)

	updated, changed := ensureClaudeOAuthMetadataUserID(rawBody, uidA)
	require.True(t, changed, "non-standard metadata.user_id must be overwritten by ensureClaudeOAuthMetadataUserID")
	require.Equal(t, uidA, gjson.GetBytes(updated, "metadata.user_id").String())
}

func TestBuildUpstreamRequest_NonStandardMetadataUserID_NormalizedUnlessMPTEnabled(t *testing.T) {
	deviceID := strings.Repeat("9c", 32)
	account := &Account{
		ID:       403,
		Platform: PlatformAnthropic,
		Type:     AccountTypeOAuth,
		Extra:    map[string]any{ClaudeDeviceIDExtraKey: deviceID},
	}
	body := []byte(`{"model":"claude-sonnet-4-6","max_tokens":1024,"metadata":{"user_id":"user-123"},"messages":[{"role":"user","content":"hi"}]}`)

	t.Run("enableMPT=false normalizes user-123", func(t *testing.T) {
		gw := &GatewayService{
			cfg:             &config.Config{},
			identityService: NewIdentityService(newHardeningIdentityCache()),
			settingService:  withGatewayForwardingSettings(t, true, false),
		}
		c, _ := newHardeningGinContext(t, http.Header{"User-Agent": []string{"third-party/1.0"}})

		req, wireBody, err := gw.buildUpstreamRequest(context.Background(), c, account, body, "oauth-tok", "oauth", "claude-sonnet-4-6", true, true)
		require.NoError(t, err)

		gotUID := gjson.GetBytes(wireBody, "metadata.user_id").String()
		require.NotEqual(t, "user-123", gotUID)
		parsed := ParseMetadataUserID(gotUID)
		require.NotNil(t, parsed)
		require.Equal(t, deviceID, parsed.DeviceID)
		require.Equal(t, "", parsed.AccountUUID)
		require.Equal(t, parsed.SessionID, getHeaderRaw(req.Header, "X-Claude-Code-Session-Id"))
	})

	t.Run("enableMPT=true preserves user-123 verbatim", func(t *testing.T) {
		gw := &GatewayService{
			cfg:             &config.Config{},
			identityService: NewIdentityService(newHardeningIdentityCache()),
			settingService:  withGatewayForwardingSettings(t, true, true),
		}
		c, _ := newHardeningGinContext(t, http.Header{"User-Agent": []string{"third-party/1.0"}})

		_, wireBody, err := gw.buildUpstreamRequest(context.Background(), c, account, body, "oauth-tok", "oauth", "claude-sonnet-4-6", true, true)
		require.NoError(t, err)

		require.Equal(t, "user-123", gjson.GetBytes(wireBody, "metadata.user_id").String())
	})
}

// ============ P1 #4: AccountTestService reuses unified fingerprint & device_id ============

func TestAccountTestService_ClaudeOAuthReusesUnifiedFingerprintAndDeviceID(t *testing.T) {
	cache := newHardeningIdentityCache()
	store := newFakeClaudeDeviceIDStore()
	deviceID := strings.Repeat("ab", 32)
	cache.fingerprints[501] = &Fingerprint{
		ClientID:                deviceID,
		UserAgent:               "claude-cli/2.1.332 (external, cli)",
		StainlessLang:           "js",
		StainlessPackageVersion: "0.80.0",
		StainlessOS:             "Darwin",
		StainlessArch:           "arm64",
		StainlessRuntime:        "node",
		StainlessRuntimeVersion: "v24.3.0",
		UpdatedAt:               time.Now().Unix(),
		DeviceIDPersisted:       true,
	}

	idSvc := NewIdentityService(cache)
	idSvc.SetDeviceIDStore(store)

	upstream := &recordingClaudeTestUpstream{}
	testSvc := NewAccountTestService(nil, nil, nil, nil, nil, upstream, &config.Config{}, nil)
	testSvc.SetIdentityService(idSvc)

	account := &Account{
		ID:          501,
		Platform:    PlatformAnthropic,
		Type:        AccountTypeOAuth,
		Credentials: map[string]any{"access_token": "oauth-access-token"},
		Extra: map[string]any{
			ClaudeDeviceIDExtraKey:       deviceID,
			"account_uuid":               "acc-uuid-501",
			"session_id_masking_enabled": true,
		},
	}

	for i := 0; i < 2; i++ {
		c, rec := newHardeningGinContext(t, http.Header{})
		require.NoError(t, testSvc.testClaudeAccountConnection(c, account, "claude-sonnet-4-6"))
		require.Contains(t, rec.Body.String(), `"type":"test_complete"`)
	}

	require.Len(t, upstream.requests, 2)
	for i := 0; i < 2; i++ {
		req := upstream.requests[i]
		body := upstream.bodies[i]

		require.Equal(t, "claude-cli/2.1.332 (external, cli)", getHeaderRaw(req.Header, "User-Agent"))
		require.Equal(t, "Darwin", getHeaderRaw(req.Header, "X-Stainless-OS"))
		require.Equal(t, "arm64", getHeaderRaw(req.Header, "X-Stainless-Arch"))
		require.Equal(t, "0.80.0", getHeaderRaw(req.Header, "X-Stainless-Package-Version"))
		require.Equal(t, "v24.3.0", getHeaderRaw(req.Header, "X-Stainless-Runtime-Version"))

		uid := gjson.GetBytes(body, "metadata.user_id").String()
		parsed := ParseMetadataUserID(uid)
		require.NotNil(t, parsed)
		require.Equal(t, deviceID, parsed.DeviceID)
		require.Equal(t, "acc-uuid-501", parsed.AccountUUID)
		require.Regexp(t, `^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`, parsed.SessionID)
		require.Equal(t, parsed.SessionID, getHeaderRaw(req.Header, "X-Claude-Code-Session-Id"))
	}
}

func TestAccountTestService_ClaudeAPIKeyUnchanged(t *testing.T) {
	cache := newHardeningIdentityCache()
	idSvc := NewIdentityService(cache)
	upstream := &recordingClaudeTestUpstream{}
	testSvc := NewAccountTestService(nil, nil, nil, nil, nil, upstream, &config.Config{}, nil)
	testSvc.SetIdentityService(idSvc)

	account := &Account{
		ID:          502,
		Platform:    PlatformAnthropic,
		Type:        AccountTypeAPIKey,
		Credentials: map[string]any{"api_key": "sk-ant-test-key"},
	}

	c, rec := newHardeningGinContext(t, http.Header{})
	require.NoError(t, testSvc.testClaudeAccountConnection(c, account, "claude-haiku-4-5"))
	require.Contains(t, rec.Body.String(), `"type":"test_complete"`)
	require.Len(t, upstream.requests, 1)
	require.Equal(t, "sk-ant-test-key", upstream.requests[0].Header.Get("x-api-key"))
	require.Equal(t, claude.APIKeyBetaHeader, upstream.requests[0].Header.Get("anthropic-beta"))
	require.Empty(t, upstream.requests[0].Header.Get("X-Claude-Code-Session-Id"))
	require.Zero(t, cache.setCalls, "API key test must not touch OAuth identity cache")
}

// ============ P2 #5: Stage A and Stage B share single canonical device_id source ============

func TestStageAAndStageB_UnifiedDeviceIDSource(t *testing.T) {
	legacyHex := strings.Repeat("cd", 32)
	otherCacheID := strings.Repeat("ef", 32)

	cache := newHardeningIdentityCache()
	cache.fingerprints[601] = &Fingerprint{
		ClientID:  otherCacheID,
		UserAgent: "claude-cli/2.1.120 (external, cli)",
		UpdatedAt: time.Now().Unix(),
	}
	idSvc := NewIdentityService(cache)

	account := &Account{
		ID:       601,
		Platform: PlatformAnthropic,
		Type:     AccountTypeOAuth,
		Extra: map[string]any{
			"claude_user_id": legacyHex,
			"account_uuid":   "acc-601",
		},
	}
	gw := &GatewayService{
		cfg:             &config.Config{},
		identityService: idSvc,
		settingService:  withGatewayForwardingSettings(t, true, false),
	}

	rawBody := []byte(`{"model":"claude-sonnet-4-6","max_tokens":1024,"messages":[{"role":"user","content":"hello"}]}`)
	parsed, err := ParseGatewayRequest(NewRequestBodyRef(rawBody), PlatformAnthropic)
	require.NoError(t, err)

	// Stage A gets fingerprint and builds metadata.user_id.
	fp, err := idSvc.GetOrCreateFingerprintForAccount(context.Background(), account, http.Header{})
	require.NoError(t, err)
	require.Equal(t, legacyHex, fp.ClientID, "IdentityService should align fp.ClientID with legacy claude_user_id")

	stageAUID := gw.buildOAuthMetadataUserID(parsed, account, fp)
	stageAParsed := ParseMetadataUserID(stageAUID)
	require.NotNil(t, stageAParsed)
	require.Equal(t, legacyHex, stageAParsed.DeviceID)

	bodyAfterStageA, changed := ensureClaudeOAuthMetadataUserID(rawBody, stageAUID)
	require.True(t, changed)

	// Stage B runs buildUpstreamRequest and must produce the EXACT same device_id.
	c, _ := newHardeningGinContext(t, http.Header{"User-Agent": []string{"third-party/1.0"}})
	_, wireBody, err := gw.buildUpstreamRequest(context.Background(), c, account, bodyAfterStageA, "oauth-tok", "oauth", "claude-sonnet-4-6", true, true)
	require.NoError(t, err)

	stageBParsed := ParseMetadataUserID(gjson.GetBytes(wireBody, "metadata.user_id").String())
	require.NotNil(t, stageBParsed)
	require.Equal(t, stageAParsed.DeviceID, stageBParsed.DeviceID, "Stage A and Stage B must agree on canonical device_id")
	require.Equal(t, "acc-601", stageBParsed.AccountUUID)
}

// ============ P2 #6: Cold-start concurrency (singleflight + SET NX) ============

func TestIdentityService_ColdStartConcurrency_SingleflightProducesSingleDeviceID(t *testing.T) {
	cache := &hardeningIdentityNXCache{hardeningIdentityCache: newHardeningIdentityCache()}
	store := newFakeClaudeDeviceIDStore()
	store.ensureDelay = 25 * time.Millisecond

	svc := NewIdentityService(cache)
	svc.SetDeviceIDStore(store)

	account := &Account{ID: 701, Platform: PlatformAnthropic, Type: AccountTypeOAuth, Extra: map[string]any{}}

	const workers = 20
	var (
		wg      sync.WaitGroup
		startCh = make(chan struct{})
		results = make([]*Fingerprint, workers)
		errs    = make([]error, workers)
	)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-startCh
			results[idx], errs[idx] = svc.GetOrCreateFingerprintForAccount(context.Background(), account, http.Header{})
		}(i)
	}
	close(startCh)
	wg.Wait()

	require.Equal(t, int32(1), store.ensureCalls.Load(), "singleflight must coalesce concurrent cold-start DB writes to 1")
	require.Equal(t, 1, cache.setNXCalls, "singleflight must coalesce concurrent cold-start Redis writes to 1")

	expectedID := results[0].ClientID
	_, ok := CanonicalClaudeDeviceID(expectedID)
	require.True(t, ok)
	for i := 0; i < workers; i++ {
		require.NoError(t, errs[i])
		require.NotNil(t, results[i])
		require.Equal(t, expectedID, results[i].ClientID)
	}

	// Returned pointers must be independent clones so callers cannot race on mutating one.
	results[0].UserAgent = "mutated"
	require.NotEqual(t, "mutated", results[1].UserAgent)
}

func TestIdentityService_MultiInstanceSetNXRace(t *testing.T) {
	t.Run("redis-only setup adopts SET NX winner", func(t *testing.T) {
		winnerID := strings.Repeat("12", 32)
		inner := newHardeningIdentityCache()
		cache := &raceMockNXCache{
			hardeningIdentityCache: inner,
			onSetNX: func(accountID int64) {
				inner.fingerprints[accountID] = &Fingerprint{
					ClientID:  winnerID,
					UserAgent: "claude-cli/" + claude.CLICurrentVersion + " (external, cli)",
					UpdatedAt: time.Now().Unix(),
				}
			},
		}
		svc := NewIdentityService(cache)
		account := &Account{ID: 702, Platform: PlatformAnthropic, Type: AccountTypeOAuth, Extra: map[string]any{}}

		fp, err := svc.GetOrCreateFingerprintForAccount(context.Background(), account, http.Header{})
		require.NoError(t, err)
		require.Equal(t, winnerID, fp.ClientID, "loser of SET NX race must adopt winner's ClientID")
	})

	t.Run("DB-backed setup reconciles non-authoritative SET NX winner to DB value", func(t *testing.T) {
		dbID := strings.Repeat("34", 32)
		rogueRedisID := strings.Repeat("56", 32)
		inner := newHardeningIdentityCache()
		cache := &raceMockNXCache{
			hardeningIdentityCache: inner,
			onSetNX: func(accountID int64) {
				inner.fingerprints[accountID] = &Fingerprint{
					ClientID:  rogueRedisID,
					UserAgent: "claude-cli/" + claude.CLICurrentVersion + " (external, cli)",
					UpdatedAt: time.Now().Unix(),
				}
			},
		}
		store := newFakeClaudeDeviceIDStore()
		store.values[703] = dbID
		svc := NewIdentityService(cache)
		svc.SetDeviceIDStore(store)

		account := &Account{ID: 703, Platform: PlatformAnthropic, Type: AccountTypeOAuth, Extra: map[string]any{}}

		fp, err := svc.GetOrCreateFingerprintForAccount(context.Background(), account, http.Header{})
		require.NoError(t, err)
		require.Equal(t, dbID, fp.ClientID)
		require.Equal(t, dbID, inner.fingerprints[703].ClientID, "Redis cache must be reconciled to DB authoritative device_id")
	})
}

type raceMockNXCache struct {
	*hardeningIdentityCache
	onSetNX func(accountID int64)
}

func (c *raceMockNXCache) SetFingerprintNX(_ context.Context, accountID int64, _ *Fingerprint) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.setNXCalls++
	if c.onSetNX != nil {
		c.onSetNX(accountID)
	}
	return false, nil
}
