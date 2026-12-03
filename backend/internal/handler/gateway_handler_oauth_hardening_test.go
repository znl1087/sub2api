//go:build unit

package handler

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"github.com/Wei-Shaw/sub2api/internal/config"
	"github.com/Wei-Shaw/sub2api/internal/pkg/claude"
	"github.com/Wei-Shaw/sub2api/internal/pkg/ctxkey"
	"github.com/Wei-Shaw/sub2api/internal/pkg/tlsfingerprint"
	"github.com/Wei-Shaw/sub2api/internal/repository"
	middleware "github.com/Wei-Shaw/sub2api/internal/server/middleware"
	"github.com/Wei-Shaw/sub2api/internal/service"
	"github.com/alicebob/miniredis/v2"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

var handlerTestUUIDv4Re = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

type handlerTestIdentityCache struct {
	mu               sync.Mutex
	fingerprints     map[int64]*service.Fingerprint
	maskedSessions   map[int64]string
	sessionBindings  map[string]*service.OutboundSessionBinding
	messageOwners    map[string]int64
	responsesAnchors map[string]string
	sessionErr       error
}

func newHandlerTestIdentityCache() *handlerTestIdentityCache {
	return &handlerTestIdentityCache{
		fingerprints:     make(map[int64]*service.Fingerprint),
		maskedSessions:   make(map[int64]string),
		sessionBindings:  make(map[string]*service.OutboundSessionBinding),
		messageOwners:    make(map[string]int64),
		responsesAnchors: make(map[string]string),
	}
}

func (c *handlerTestIdentityCache) GetFingerprint(_ context.Context, accountID int64) (*service.Fingerprint, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	fp, ok := c.fingerprints[accountID]
	if !ok || fp == nil {
		return nil, service.ErrIdentityCacheMiss
	}
	clone := *fp
	return &clone, nil
}

func (c *handlerTestIdentityCache) SetFingerprint(_ context.Context, accountID int64, fp *service.Fingerprint) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	clone := *fp
	c.fingerprints[accountID] = &clone
	return nil
}

func (c *handlerTestIdentityCache) GetMaskedSessionID(_ context.Context, accountID int64) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.maskedSessions[accountID], nil
}

func (c *handlerTestIdentityCache) SetMaskedSessionID(_ context.Context, accountID int64, sessionID string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.maskedSessions[accountID] = sessionID
	return nil
}

func (c *handlerTestIdentityCache) GetOutboundSessionBinding(_ context.Context, sessionKey string) (*service.OutboundSessionBinding, error) {
	c.mu.Lock()
	err := c.sessionErr
	c.mu.Unlock()
	if err != nil {
		return nil, err
	}
	return service.GetOutboundSessionBindingInMemory(&c.mu, c.sessionBindings, sessionKey), nil
}

func (c *handlerTestIdentityCache) ResolveAndBindOutboundSession(
	_ context.Context,
	sessionKey string,
	accountID int64,
	initialUUID string,
	rotatedUUID string,
	opts service.OutboundSessionResolveOptions,
	_ time.Duration,
) (*service.OutboundSessionResolution, error) {
	c.mu.Lock()
	err := c.sessionErr
	c.mu.Unlock()
	if err != nil {
		return nil, err
	}
	return service.ResolveAndBindOutboundSessionInMemory(&c.mu, c.sessionBindings, sessionKey, accountID, initialUUID, rotatedUUID, opts)
}

func (c *handlerTestIdentityCache) SetOutboundMessageAccount(_ context.Context, messageKey string, accountID int64, _ time.Duration) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.messageOwners == nil {
		c.messageOwners = make(map[string]int64)
	}
	c.messageOwners[messageKey] = accountID
	return nil
}

func (c *handlerTestIdentityCache) GetOutboundMessageAccount(_ context.Context, messageKey string) (int64, bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	accID, ok := c.messageOwners[messageKey]
	return accID, ok, nil
}

func (c *handlerTestIdentityCache) SetResponsesSessionAnchor(_ context.Context, anchorKey string, rootSessionKey string, _ time.Duration) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.responsesAnchors == nil {
		c.responsesAnchors = make(map[string]string)
	}
	c.responsesAnchors[anchorKey] = rootSessionKey
	return nil
}

func (c *handlerTestIdentityCache) GetResponsesSessionAnchor(_ context.Context, anchorKey string) (string, bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	val, ok := c.responsesAnchors[anchorKey]
	return val, ok, nil
}

type handlerTestSchedulerCache struct {
	*fakeSchedulerCache
	mu          sync.Mutex
	rateLimited map[int64]bool
	allAccounts []*service.Account
}

func newHandlerTestSchedulerCache(accounts ...*service.Account) *handlerTestSchedulerCache {
	return &handlerTestSchedulerCache{
		fakeSchedulerCache: &fakeSchedulerCache{accounts: accounts},
		rateLimited:        make(map[int64]bool),
		allAccounts:        accounts,
	}
}

func (c *handlerTestSchedulerCache) markRateLimited(accountID int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.rateLimited[accountID] = true
}

func (c *handlerTestSchedulerCache) GetSnapshot(_ context.Context, _ service.SchedulerBucket) ([]*service.Account, bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]*service.Account, 0, len(c.allAccounts))
	for _, acc := range c.allAccounts {
		if acc == nil || c.rateLimited[acc.ID] {
			continue
		}
		cp := *acc
		out = append(out, &cp)
	}
	return out, true, nil
}

func (c *handlerTestSchedulerCache) GetAccount(_ context.Context, id int64) (*service.Account, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, acc := range c.allAccounts {
		if acc != nil && acc.ID == id {
			cp := *acc
			if c.rateLimited[id] {
				future := time.Now().Add(5 * time.Minute)
				cp.RateLimitResetAt = &future
				cp.Schedulable = false
			}
			return &cp, nil
		}
	}
	return nil, nil
}

type handlerTestRateLimitAccountRepo struct {
	service.AccountRepository
	sched *handlerTestSchedulerCache
}

func (r *handlerTestRateLimitAccountRepo) SetRateLimited(_ context.Context, id int64, _ time.Time) error {
	if r.sched != nil {
		r.sched.markRateLimited(id)
	}
	return nil
}
func (r *handlerTestRateLimitAccountRepo) UpdateSessionWindow(context.Context, int64, *time.Time, *time.Time, string) error {
	return nil
}
func (r *handlerTestRateLimitAccountRepo) SetOverloaded(context.Context, int64, time.Time) error {
	return nil
}
func (r *handlerTestRateLimitAccountRepo) SetError(context.Context, int64, string) error {
	return nil
}
func (r *handlerTestRateLimitAccountRepo) SetTempUnschedulable(context.Context, int64, time.Time, string) error {
	return nil
}
func (r *handlerTestRateLimitAccountRepo) UpdateExtra(context.Context, int64, map[string]any) error {
	return nil
}

type handlerTestSettingRepo struct {
	service.SettingRepository
}

func (r *handlerTestSettingRepo) GetValue(_ context.Context, _ string) (string, error) {
	return "", service.ErrSettingNotFound
}
func (r *handlerTestSettingRepo) GetMultiple(_ context.Context, _ []string) (map[string]string, error) {
	return map[string]string{}, nil
}
func (r *handlerTestSettingRepo) GetAll(_ context.Context) (map[string]string, error) {
	return map[string]string{}, nil
}
func (r *handlerTestSettingRepo) SetMultiple(_ context.Context, _ map[string]string) error {
	return nil
}

type handlerTestUsageLogRepo struct {
	service.UsageLogRepository
	createCalls atomic.Int32
}

func (r *handlerTestUsageLogRepo) Create(_ context.Context, _ *service.UsageLog) (bool, error) {
	r.createCalls.Add(1)
	return true, nil
}

type handlerTestUpstream struct {
	mu         sync.Mutex
	responses  []*http.Response
	accountIDs []int64
	requests   []*http.Request
	bodies     [][]byte
}

func (u *handlerTestUpstream) Do(req *http.Request, _ string, accountID int64, _ int) (*http.Response, error) {
	return u.handle(req, accountID)
}

func (u *handlerTestUpstream) DoWithTLS(req *http.Request, _ string, accountID int64, _ int, _ *tlsfingerprint.Profile) (*http.Response, error) {
	return u.handle(req, accountID)
}

func (u *handlerTestUpstream) handle(req *http.Request, accountID int64) (*http.Response, error) {
	var bodyBytes []byte
	if req.Body != nil {
		bodyBytes, _ = io.ReadAll(req.Body)
	}
	u.mu.Lock()
	idx := len(u.requests)
	u.accountIDs = append(u.accountIDs, accountID)
	u.requests = append(u.requests, req.Clone(req.Context()))
	u.bodies = append(u.bodies, bodyBytes)
	var resp *http.Response
	if idx < len(u.responses) {
		resp = u.responses[idx]
	}
	u.mu.Unlock()

	if resp != nil {
		return resp, nil
	}
	if strings.Contains(req.URL.Path, "count_tokens") {
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{"application/json"}},
			Body:       io.NopCloser(strings.NewReader(`{"input_tokens":123}`)),
		}, nil
	}
	if gjson.GetBytes(bodyBytes, "stream").Bool() {
		sse := "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_ok\",\"type\":\"message\",\"role\":\"assistant\",\"model\":\"claude-opus-5-5\",\"content\":[],\"stop_reason\":null,\"stop_sequence\":null,\"usage\":{\"input_tokens\":10,\"output_tokens\":0}}}\n\n" +
			"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n" +
			"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"ok\"}}\n\n" +
			"event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n" +
			"event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\",\"stop_sequence\":null},\"usage\":{\"output_tokens\":5}}\n\n" +
			"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{"text/event-stream"}},
			Body:       io.NopCloser(strings.NewReader(sse)),
		}, nil
	}
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader(`{"id":"msg_ok","type":"message","role":"assistant","model":"claude-opus-5-5","content":[{"type":"text","text":"ok"}],"usage":{"input_tokens":10,"output_tokens":5}}`)),
	}, nil
}

func newHandlerOAuthAccount(id, groupID int64, priority int, deviceHex, accUUID string) *service.Account {
	acc := &service.Account{
		ID:          id,
		Name:        fmt.Sprintf("oauth-%d", id),
		Platform:    service.PlatformAnthropic,
		Type:        service.AccountTypeOAuth,
		Priority:    priority,
		Concurrency: 10,
		Status:      service.StatusActive,
		Schedulable: true,
		Credentials: map[string]any{"access_token": fmt.Sprintf("tok-%d", id)},
		Extra: map[string]any{
			service.ClaudeDeviceIDExtraKey: deviceHex,
			"account_uuid":                 accUUID,
		},
		AccountGroups: []service.AccountGroup{{AccountID: id, GroupID: groupID}},
	}
	acc.SetClaudeVersionProfile(claude.BuildVersionProfile("2.1.332"))
	return acc
}

func makeHandlerResp(status int, body string) *http.Response {
	return &http.Response{
		StatusCode: status,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader(body)),
	}
}

func buildTestGatewayHandlerForHardening(
	t *testing.T,
	group *service.Group,
	schedCache *handlerTestSchedulerCache,
	idCache *handlerTestIdentityCache,
	upstream *handlerTestUpstream,
	usageRepo *handlerTestUsageLogRepo,
) *GatewayHandler {
	t.Helper()
	cfg := &config.Config{
		RunMode: config.RunModeSimple,
		Gateway: config.GatewayConfig{
			MaxLineSize:        10 * 1024 * 1024,
			MaxAccountSwitches: 3,
		},
	}
	rateLimitRepo := &handlerTestRateLimitAccountRepo{sched: schedCache}
	rateLimitSvc := service.NewRateLimitService(rateLimitRepo, nil, cfg, nil, nil)
	concSvc := service.NewConcurrencyService(&fakeConcurrencyCache{})
	billingCacheSvc := service.NewBillingCacheService(nil, nil, nil, nil, nil, nil, cfg, nil)
	t.Cleanup(billingCacheSvc.Stop)
	deferredSvc := &service.DeferredService{}

	settingSvc := service.NewSettingService(&handlerTestSettingRepo{}, cfg)
	gwSvc := service.NewGatewayService(
		rateLimitRepo,
		&groupMapRepo{fakeGroupRepo: &fakeGroupRepo{}, groups: map[int64]*service.Group{group.ID: group}},
		usageRepo,
		nil, nil, nil, nil, nil,
		cfg,
		service.NewSchedulerSnapshotService(schedCache, nil, nil, nil, nil),
		concSvc,
		nil,
		rateLimitSvc,
		billingCacheSvc,
		service.NewIdentityService(idCache),
		upstream,
		deferredSvc,
		nil, nil, nil, nil, settingSvc, nil, nil, nil, nil, nil, nil, nil,
	)

	return &GatewayHandler{
		gatewayService:      gwSvc,
		billingCacheService: billingCacheSvc,
		concurrencyHelper:   NewConcurrencyHelper(concSvc, SSEPingFormatClaude, 0),
		maxAccountSwitches:  3,
		cfg:                 cfg,
	}
}

// ============================================================================
// B2 (Handler E2E) · A -> B (503 backoff) -> B Same-Account Retry Reuses sid_B
// Across ALL FOUR Handlers: Messages, CountTokens, ChatCompletions, Responses
// ============================================================================

func TestHandler_B2_FailoverAToBToB_ReusesSidB_AllFourEntrypoints(t *testing.T) {
	gin.SetMode(gin.TestMode)

	const groupID = int64(9400)
	rawSID := "22223333-4444-4555-8666-777788889999"
	clientUID := service.FormatMetadataUserID(strings.Repeat("cc", 32), "client-acc", rawSID, "2.1.332")

	endpoints := []struct {
		name    string
		path    string
		body    string
		headers http.Header
		call    func(*GatewayHandler, *gin.Context)
	}{
		{
			name: "messages",
			path: "/v1/messages",
			body: fmt.Sprintf(`{"model":"claude-opus-5-5","stream":false,"metadata":{"user_id":%q},"messages":[{"role":"user","content":"b2 handler test"}]}`, clientUID),
			headers: http.Header{
				"User-Agent":                    []string{"claude-cli/2.1.332 (external, cli)"},
				"X-Claude-Code-Session-Id":      []string{rawSID},
				"X-Claude-Code-Prev-Message-Id": []string{"msg_prev_a"},
			},
			call: (*GatewayHandler).Messages,
		},
		{
			name: "count_tokens",
			path: "/v1/messages/count_tokens",
			body: fmt.Sprintf(`{"model":"claude-opus-5-5","metadata":{"user_id":%q},"messages":[{"role":"user","content":"b2 handler ct test"}]}`, clientUID),
			headers: http.Header{
				"User-Agent":                    []string{"claude-cli/2.1.332 (external, cli)"},
				"X-Claude-Code-Session-Id":      []string{rawSID},
				"X-Claude-Code-Prev-Message-Id": []string{"msg_prev_a"},
			},
			call: (*GatewayHandler).CountTokens,
		},
		{
			name: "chat_completions",
			path: "/v1/chat/completions",
			body: `{"model":"claude-opus-5-5","stream":false,"messages":[{"role":"user","content":"b2 handler chat test"}]}`,
			headers: http.Header{
				"User-Agent":                    []string{"openai-python/1.50.0"},
				"X-Claude-Code-Session-Id":      []string{rawSID},
				"X-Claude-Code-Prev-Message-Id": []string{"msg_prev_a"},
			},
			call: (*GatewayHandler).ChatCompletions,
		},
		{
			name: "responses",
			path: "/v1/responses",
			body: fmt.Sprintf(`{"model":"claude-opus-5-5","stream":false,"metadata":{"user_id":%q},"input":"b2 handler responses test"}`, clientUID),
			headers: http.Header{
				"User-Agent":                    []string{"openai-python/1.50.0"},
				"X-Claude-Code-Prev-Message-Id": []string{"msg_prev_a"},
			},
			call: (*GatewayHandler).Responses,
		},
	}

	for _, ep := range endpoints {
		t.Run(ep.name, func(t *testing.T) {
			group := &service.Group{
				ID:       groupID,
				Hydrated: true,
				Platform: service.PlatformAnthropic,
				Status:   service.StatusActive,
			}
			accA := newHandlerOAuthAccount(9401, groupID, 1, strings.Repeat("aa", 32), "uuid-a")
			accB := newHandlerOAuthAccount(9402, groupID, 2, strings.Repeat("bb", 32), "uuid-b")
			schedCache := newHandlerTestSchedulerCache(accA, accB)
			idCache := newHandlerTestIdentityCache()
			upstream := &handlerTestUpstream{
				responses: []*http.Response{
					// Attempt 1 (Account A): 429 -> marks A rate-limited, switches to B (SwitchCount=1)
					makeHandlerResp(http.StatusTooManyRequests, `{"type":"error","error":{"type":"rate_limit_error","message":"a 429"}}`),
					// Attempt 2 (Account B): 503 -> both excluded -> HandleSelectionExhausted clears exclusions -> A still rate-limited -> re-selects B (SwitchCount=2)!
					makeHandlerResp(http.StatusServiceUnavailable, `{"type":"error","error":{"type":"overloaded_error","message":"b 503"}}`),
					// Attempt 3 (Account B retry): 200 OK
					nil,
				},
			}
			usageRepo := &handlerTestUsageLogRepo{}
			h := buildTestGatewayHandlerForHardening(t, group, schedCache, idCache, upstream, usageRepo)

			gid := groupID
			apiKey := &service.APIKey{
				ID:      9420,
				UserID:  9430,
				GroupID: &gid,
				Group:   group,
				Status:  service.StatusActive,
				User:    &service.User{ID: 9430, Concurrency: 10, Balance: 100},
			}
			rec := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(rec)
			ctx := context.WithValue(context.Background(), ctxkey.Group, group)
			req := httptest.NewRequest(http.MethodPost, ep.path, bytes.NewBufferString(ep.body)).WithContext(ctx)
			req.Header.Set("Content-Type", "application/json")
			for k, vals := range ep.headers {
				for _, v := range vals {
					req.Header.Add(k, v)
				}
			}
			c.Request = req
			c.Set(string(middleware.ContextKeyAPIKey), apiKey)
			c.Set(string(middleware.ContextKeyUser), middleware.AuthSubject{UserID: apiKey.UserID, Concurrency: 10})

			ep.call(h, c)

			require.Equal(t, http.StatusOK, rec.Code, "body=%s", rec.Body.String())
			require.Equal(t, []int64{accA.ID, accB.ID, accB.ID}, upstream.accountIDs, "must execute exact A -> B -> B sequence")

			extractSID := func(idx int) string {
				uid := service.ParseMetadataUserID(gjson.GetBytes(upstream.bodies[idx], "metadata.user_id").String())
				require.NotNil(t, uid)
				require.Equal(t, uid.SessionID, upstream.requests[idx].Header.Get("X-Claude-Code-Session-Id"))
				return uid.SessionID
			}

			sidA := extractSID(0)
			sidB1 := extractSID(1)
			sidB2 := extractSID(2)

			require.Regexp(t, handlerTestUUIDv4Re, sidA)
			require.Regexp(t, handlerTestUUIDv4Re, sidB1)
			require.NotEqual(t, sidA, sidB1, "A -> B switch must rotate to fresh sid_B")
			require.Equal(t, sidB1, sidB2, "B -> B retry after 503 backoff with historical SwitchCount>0 must emit the EXACT same sid_B")
			require.Empty(t, upstream.requests[1].Header.Get("X-Claude-Code-Prev-Message-Id"))
			require.Empty(t, upstream.requests[2].Header.Get("X-Claude-Code-Prev-Message-Id"))
		})
	}
}

// ============================================================================
// B5 (Handler E2E) · CountTokens Failover A(429) -> B(200) + 400 Thinking Signature Retry
// ============================================================================

func TestHandler_B5_CountTokensFailoverAndThinkingSignatureRetry(t *testing.T) {
	gin.SetMode(gin.TestMode)

	const groupID = int64(9500)

	t.Run("429_on_A_switches_to_B_200_fresh_UUID_clean_state_and_no_billing", func(t *testing.T) {
		group := &service.Group{
			ID:       groupID,
			Hydrated: true,
			Platform: service.PlatformAnthropic,
			Status:   service.StatusActive,
		}
		devA := strings.Repeat("5a", 32)
		devB := strings.Repeat("5b", 32)
		accA := newHandlerOAuthAccount(9501, groupID, 1, devA, "uuid-5a")
		accB := newHandlerOAuthAccount(9502, groupID, 2, devB, "uuid-5b")
		schedCache := newHandlerTestSchedulerCache(accA, accB)
		idCache := newHandlerTestIdentityCache()
		upstream := &handlerTestUpstream{
			responses: []*http.Response{
				makeHandlerResp(http.StatusTooManyRequests, `{"type":"error","error":{"type":"rate_limit_error","message":"account A rate limited"}}`),
				makeHandlerResp(http.StatusOK, `{"input_tokens":789}`),
			},
		}
		usageRepo := &handlerTestUsageLogRepo{}
		h := buildTestGatewayHandlerForHardening(t, group, schedCache, idCache, upstream, usageRepo)

		gid := groupID
		apiKey := &service.APIKey{
			ID: 9520, UserID: 9530, GroupID: &gid, Group: group, Status: service.StatusActive,
			User: &service.User{ID: 9530, Concurrency: 10, Balance: 100},
		}
		rawSID := "55555555-1111-4222-8333-444444444444"
		reqBody := `{"model":"claude-opus-5-5","messages":[{"role":"user","content":"count tokens failover"}]}`
		rec := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(rec)
		ctx := context.WithValue(context.Background(), ctxkey.Group, group)
		req := httptest.NewRequest(http.MethodPost, "/v1/messages/count_tokens", bytes.NewBufferString(reqBody)).WithContext(ctx)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", "claude-cli/2.1.332 (external, cli)")
		req.Header.Set("X-Claude-Code-Session-Id", rawSID)
		req.Header.Set("X-Claude-Code-Prev-Message-Id", "msg_from_a")
		c.Request = req
		c.Set(string(middleware.ContextKeyAPIKey), apiKey)
		c.Set(string(middleware.ContextKeyUser), middleware.AuthSubject{UserID: apiKey.UserID, Concurrency: 10})

		h.CountTokens(c)

		require.Equal(t, http.StatusOK, rec.Code)
		require.Equal(t, int64(789), gjson.GetBytes(rec.Body.Bytes(), "input_tokens").Int())
		require.Equal(t, []int64{accA.ID, accB.ID}, upstream.accountIDs)
		require.Equal(t, int32(0), usageRepo.createCalls.Load(), "count_tokens must remain non-billing")

		uidA := service.ParseMetadataUserID(gjson.GetBytes(upstream.bodies[0], "metadata.user_id").String())
		uidB := service.ParseMetadataUserID(gjson.GetBytes(upstream.bodies[1], "metadata.user_id").String())
		require.NotNil(t, uidA)
		require.NotNil(t, uidB)
		require.Equal(t, devA, uidA.DeviceID)
		require.Equal(t, "uuid-5a", uidA.AccountUUID)
		require.Equal(t, devB, uidB.DeviceID, "Account B must not inherit Account A device_id")
		require.Equal(t, "uuid-5b", uidB.AccountUUID, "Account B must not inherit Account A account_uuid")
		require.Regexp(t, handlerTestUUIDv4Re, uidB.SessionID)
		require.NotEqual(t, uidA.SessionID, uidB.SessionID, "count_tokens failover A -> B must generate fresh UUID v4")
		require.NotEqual(t, rawSID, uidB.SessionID)
		require.Equal(t, uidB.SessionID, upstream.requests[1].Header.Get("X-Claude-Code-Session-Id"))
		require.Empty(t, upstream.requests[1].Header.Get("X-Claude-Code-Prev-Message-Id"))
	})

	t.Run("400_thinking_signature_preserves_same_account_retry_without_rotating_session", func(t *testing.T) {
		group := &service.Group{
			ID:       groupID,
			Hydrated: true,
			Platform: service.PlatformAnthropic,
			Status:   service.StatusActive,
		}
		devA := strings.Repeat("5c", 32)
		accA := newHandlerOAuthAccount(9503, groupID, 1, devA, "uuid-5c")
		accB := newHandlerOAuthAccount(9504, groupID, 2, strings.Repeat("5d", 32), "uuid-5d")
		schedCache := newHandlerTestSchedulerCache(accA, accB)
		idCache := newHandlerTestIdentityCache()
		upstream := &handlerTestUpstream{
			responses: []*http.Response{
				makeHandlerResp(http.StatusBadRequest, `{"type":"error","error":{"type":"invalid_request_error","message":"messages.1.content.0: Invalid signature in thinking block"}}`),
				makeHandlerResp(http.StatusOK, `{"input_tokens":321}`),
			},
		}
		usageRepo := &handlerTestUsageLogRepo{}
		h := buildTestGatewayHandlerForHardening(t, group, schedCache, idCache, upstream, usageRepo)

		gid := groupID
		apiKey := &service.APIKey{
			ID: 9521, UserID: 9531, GroupID: &gid, Group: group, Status: service.StatusActive,
			User: &service.User{ID: 9531, Concurrency: 10, Balance: 100},
		}
		reqBody := `{"model":"claude-opus-5-5","messages":[{"role":"user","content":"q1"},{"role":"assistant","content":[{"type":"thinking","thinking":"hmm","signature":"bad-sig"},{"type":"text","text":"a1"}]},{"role":"user","content":"q2"}]}`
		rec := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(rec)
		ctx := context.WithValue(context.Background(), ctxkey.Group, group)
		req := httptest.NewRequest(http.MethodPost, "/v1/messages/count_tokens", bytes.NewBufferString(reqBody)).WithContext(ctx)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", "claude-cli/2.1.332 (external, cli)")
		req.Header.Set("X-Claude-Code-Session-Id", "55556666-1111-4222-8333-444444444444")
		c.Request = req
		c.Set(string(middleware.ContextKeyAPIKey), apiKey)
		c.Set(string(middleware.ContextKeyUser), middleware.AuthSubject{UserID: apiKey.UserID, Concurrency: 10})

		h.CountTokens(c)

		require.Equal(t, http.StatusOK, rec.Code)
		require.Equal(t, int64(321), gjson.GetBytes(rec.Body.Bytes(), "input_tokens").Int())
		require.Equal(t, []int64{accA.ID, accA.ID}, upstream.accountIDs, "400 thinking signature error must retry on the SAME Account A")
		uid1 := service.ParseMetadataUserID(gjson.GetBytes(upstream.bodies[0], "metadata.user_id").String())
		uid2 := service.ParseMetadataUserID(gjson.GetBytes(upstream.bodies[1], "metadata.user_id").String())
		require.NotNil(t, uid1)
		require.NotNil(t, uid2)
		require.Equal(t, uid1.SessionID, uid2.SessionID, "400 same-account retry must keep the same session_id")
		require.NotContains(t, string(upstream.bodies[1]), `"bad-sig"`, "retry body must strip invalid thinking signature")
	})
}

// ============================================================================
// B7 (Handler E2E) · Redis Session Outage Returns HTTP 503 with Zero Upstream Requests
// ============================================================================

func TestHandler_B7_RedisSessionOutageReturns503ZeroUpstreamCalls(t *testing.T) {
	gin.SetMode(gin.TestMode)

	const groupID = int64(9700)
	for _, tc := range []struct {
		name string
		path string
		call func(*GatewayHandler, *gin.Context)
	}{
		{"messages", "/v1/messages", (*GatewayHandler).Messages},
		{"count_tokens", "/v1/messages/count_tokens", (*GatewayHandler).CountTokens},
	} {
		t.Run(tc.name, func(t *testing.T) {
			group := &service.Group{
				ID:       groupID,
				Hydrated: true,
				Platform: service.PlatformAnthropic,
				Status:   service.StatusActive,
			}
			accA := newHandlerOAuthAccount(9701, groupID, 1, strings.Repeat("7a", 32), "uuid-7a")
			schedCache := newHandlerTestSchedulerCache(accA)
			idCache := newHandlerTestIdentityCache()
			idCache.sessionErr = errors.New("redis down")
			upstream := &handlerTestUpstream{}
			usageRepo := &handlerTestUsageLogRepo{}
			h := buildTestGatewayHandlerForHardening(t, group, schedCache, idCache, upstream, usageRepo)

			gid := groupID
			apiKey := &service.APIKey{
				ID: 9720, UserID: 9730, GroupID: &gid, Group: group, Status: service.StatusActive,
				User: &service.User{ID: 9730, Concurrency: 10, Balance: 100},
			}
			reqBody := `{"model":"claude-opus-5-5","messages":[{"role":"user","content":"redis down test"}]}`
			rec := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(rec)
			ctx := context.WithValue(context.Background(), ctxkey.Group, group)
			req := httptest.NewRequest(http.MethodPost, tc.path, bytes.NewBufferString(reqBody)).WithContext(ctx)
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("User-Agent", "claude-cli/2.1.332 (external, cli)")
			req.Header.Set("X-Claude-Code-Session-Id", "77778888-1111-4222-8333-444444444444")
			c.Request = req
			c.Set(string(middleware.ContextKeyAPIKey), apiKey)
			c.Set(string(middleware.ContextKeyUser), middleware.AuthSubject{UserID: apiKey.UserID, Concurrency: 10})

			tc.call(h, c)

			require.Equal(t, http.StatusServiceUnavailable, rec.Code)
			require.Empty(t, upstream.requests, "Redis outage must fail closed before reaching upstream")
		})
	}
}

// ============================================================================
// R2-1 (Handler E2E) · Queue SSE Heartbeat -> Outbound Session Failure Emits Protocol Terminal Error
// ============================================================================

type r2TrackingRateLimitRepo struct {
	handlerTestRateLimitAccountRepo
	mutations atomic.Int32
}

func (r *r2TrackingRateLimitRepo) SetError(_ context.Context, _ int64, _ string) error {
	r.mutations.Add(1)
	return nil
}

func (r *r2TrackingRateLimitRepo) SetTempUnschedulable(_ context.Context, _ int64, _ time.Time, _ string) error {
	r.mutations.Add(1)
	return nil
}

type r2CountingConcurrencyCache struct {
	fakeConcurrencyCache
	accountIn  atomic.Int32
	accountOut atomic.Int32
	userIn     atomic.Int32
	userOut    atomic.Int32
}

func (f *r2CountingConcurrencyCache) AcquireAccountSlot(context.Context, int64, int, string) (bool, error) {
	f.accountIn.Add(1)
	return true, nil
}

func (f *r2CountingConcurrencyCache) ReleaseAccountSlot(context.Context, int64, string) error {
	f.accountOut.Add(1)
	return nil
}

func (f *r2CountingConcurrencyCache) AcquireUserSlot(context.Context, int64, int, string) (bool, error) {
	f.userIn.Add(1)
	return true, nil
}

func (f *r2CountingConcurrencyCache) ReleaseUserSlot(context.Context, int64, string) error {
	f.userOut.Add(1)
	return nil
}

type r2DelayedUserSlotCache struct {
	r2CountingConcurrencyCache
	firstAttempted atomic.Bool
}

func (f *r2DelayedUserSlotCache) AcquireUserSlot(ctx context.Context, id int64, cap int, key string) (bool, error) {
	if !f.firstAttempted.Swap(true) {
		return false, nil
	}
	return f.r2CountingConcurrencyCache.AcquireUserSlot(ctx, id, cap, key)
}

func buildR2TestGatewayHandler(
	t *testing.T,
	group *service.Group,
	sched *handlerTestSchedulerCache,
	idCache *handlerTestIdentityCache,
	upstream *handlerTestUpstream,
	sessionLimits service.SessionLimitCache,
	usageRepo *handlerTestUsageLogRepo,
	userSlotCache service.ConcurrencyCache,
	pingInterval time.Duration,
) (*GatewayHandler, *r2CountingConcurrencyCache, *r2TrackingRateLimitRepo) {
	t.Helper()
	cfg := &config.Config{
		RunMode: config.RunModeSimple,
		Gateway: config.GatewayConfig{
			MaxLineSize:        10 * 1024 * 1024,
			MaxAccountSwitches: 3,
		},
	}
	rateRepo := &r2TrackingRateLimitRepo{handlerTestRateLimitAccountRepo: handlerTestRateLimitAccountRepo{sched: sched}}
	rateLimitSvc := service.NewRateLimitService(rateRepo, nil, cfg, nil, nil)
	acctConcCache := &r2CountingConcurrencyCache{}
	acctConcSvc := service.NewConcurrencyService(acctConcCache)
	userConcSvc := acctConcSvc
	if userSlotCache != nil {
		userConcSvc = service.NewConcurrencyService(userSlotCache)
	}
	billingSvc := service.NewBillingCacheService(nil, nil, nil, nil, nil, nil, cfg, nil)
	t.Cleanup(billingSvc.Stop)
	settingSvc := service.NewSettingService(&handlerTestSettingRepo{}, cfg)

	gw := service.NewGatewayService(
		rateRepo,
		&groupMapRepo{fakeGroupRepo: &fakeGroupRepo{}, groups: map[int64]*service.Group{group.ID: group}},
		usageRepo,
		nil, nil, nil, nil, nil,
		cfg,
		service.NewSchedulerSnapshotService(sched, nil, nil, nil, nil),
		acctConcSvc,
		nil,
		rateLimitSvc,
		billingSvc,
		service.NewIdentityService(idCache),
		upstream,
		&service.DeferredService{},
		nil,
		sessionLimits,
		nil, nil,
		settingSvc,
		nil, nil, nil, nil, nil, nil, nil,
	)

	return &GatewayHandler{
		gatewayService:      gw,
		concurrencyHelper:   NewConcurrencyHelper(userConcSvc, SSEPingFormatClaude, pingInterval),
		billingCacheService: billingSvc,
		cfg:                 cfg,
		maxAccountSwitches:  3,
	}, acctConcCache, rateRepo
}

func makeR2HandlerGinContext(group *service.Group, path, body string, apiKeyID int64) (*gin.Context, *httptest.ResponseRecorder) {
	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	ctx := context.WithValue(context.Background(), ctxkey.Group, group)
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body)).WithContext(ctx)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "claude-cli/2.1.332 (external, cli)")
	req.Header.Set("X-Claude-Code-Session-Id", "aba24242-1111-4222-8333-444444444444")
	c.Request = req
	gid := group.ID
	c.Set(string(middleware.ContextKeyAPIKey), &service.APIKey{
		ID: apiKeyID, UserID: 210, GroupID: &gid, Group: group, Status: service.StatusActive,
		User: &service.User{ID: 210, Concurrency: 10, Balance: 100},
	})
	c.Set(string(middleware.ContextKeyUser), middleware.AuthSubject{UserID: 210, Concurrency: 10})
	return c, rec
}

func TestHandler_R2_1_QueueHeartbeatThenSessionStoreErrorEmitsProtocolTerminalEvent(t *testing.T) {
	gin.SetMode(gin.TestMode)

	endpoints := []struct {
		name string
		path string
		body string
		call func(*GatewayHandler, *gin.Context)
	}{
		{
			name: "messages",
			path: "/v1/messages",
			body: `{"model":"claude-opus-5-5","stream":true,"max_tokens":64,"messages":[{"role":"user","content":"heartbeat test"}]}`,
			call: (*GatewayHandler).Messages,
		},
		{
			name: "chat_completions",
			path: "/v1/chat/completions",
			body: `{"model":"claude-opus-5-5","stream":true,"messages":[{"role":"user","content":"heartbeat test"}]}`,
			call: (*GatewayHandler).ChatCompletions,
		},
		{
			name: "responses",
			path: "/v1/responses",
			body: `{"model":"claude-opus-5-5","stream":true,"input":"heartbeat test"}`,
			call: (*GatewayHandler).Responses,
		},
	}

	errCases := []struct {
		name string
		err  error
	}{
		{"store_unavailable", errors.New("redis connection refused")},
		{"cas_conflict", service.ErrOutboundSessionConflict},
	}

	for _, ep := range endpoints {
		for _, ec := range errCases {
			t.Run(ep.name+"_"+ec.name, func(t *testing.T) {
				group := &service.Group{ID: 9800, Hydrated: true, Platform: service.PlatformAnthropic, Status: service.StatusActive}
				acc := newHandlerOAuthAccount(9801, group.ID, 1, strings.Repeat("8a", 32), "r21-a")
				idCache := newHandlerTestIdentityCache()
				idCache.sessionErr = ec.err
				upstream := &handlerTestUpstream{}
				usageRepo := &handlerTestUsageLogRepo{}
				pendingUserCache := &r2DelayedUserSlotCache{}

				h, acctConc, rateRepo := buildR2TestGatewayHandler(
					t, group, newHandlerTestSchedulerCache(acc), idCache, upstream, nil, usageRepo, pendingUserCache, 3*time.Millisecond,
				)
				c, rec := makeR2HandlerGinContext(group, ep.path, ep.body, 9820)
				ep.call(h, c)

				require.Equal(t, http.StatusOK, rec.Code, "queue ping committed HTTP 200")
				require.True(t, rec.Flushed, "queue ping must flush response")
				rawBody := rec.Body.String()
				require.Contains(t, rawBody, string(SSEPingFormatClaude), "queue ping heartbeat must be present")
				afterHeartbeats := strings.TrimSpace(strings.ReplaceAll(rawBody, string(SSEPingFormatClaude), ""))
				require.NotEmpty(t, afterHeartbeats, "must emit protocol terminal error frame after heartbeats instead of silent EOF")

				switch ep.name {
				case "messages":
					require.Contains(t, afterHeartbeats, "event: error\n")
					_, payload, found := strings.Cut(afterHeartbeats, "data: ")
					require.True(t, found)
					require.Equal(t, "error", gjson.Get(payload, "type").String())
					require.Equal(t, "service_unavailable", gjson.Get(payload, "error.type").String())
				case "chat_completions":
					require.Contains(t, afterHeartbeats, "event: error\n")
					require.NotContains(t, afterHeartbeats, "[DONE]", "error stream must not emit [DONE]")
					_, payload, found := strings.Cut(afterHeartbeats, "data: ")
					require.True(t, found)
					require.Equal(t, "service_unavailable", gjson.Get(payload, "error.type").String())
				case "responses":
					require.Contains(t, afterHeartbeats, "event: response.failed\n")
					_, payload, found := strings.Cut(afterHeartbeats, "data: ")
					require.True(t, found)
					require.Equal(t, "response.failed", gjson.Get(payload, "type").String())
					require.Equal(t, "failed", gjson.Get(payload, "response.status").String())
					require.Equal(t, "service_unavailable", gjson.Get(payload, "response.error.code").String())
				}

				require.Empty(t, upstream.accountIDs, "zero upstream calls allowed")
				require.Zero(t, usageRepo.createCalls.Load())
				require.Zero(t, rateRepo.mutations.Load(), "must not mark account error or temp-unschedulable")
				require.Equal(t, int32(1), acctConc.accountIn.Load())
				require.Equal(t, acctConc.accountIn.Load(), acctConc.accountOut.Load(), "account concurrency slots must balance")
				require.Equal(t, int32(1), pendingUserCache.userIn.Load())
				require.Equal(t, pendingUserCache.userIn.Load(), pendingUserCache.userOut.Load(), "user concurrency slots must balance")
			})
		}
	}

	// Verify already-committed semantic stream is NOT corrupted by a duplicate error frame.
	t.Run("already_committed_semantic_stream_not_appended", func(t *testing.T) {
		group := &service.Group{ID: 9810, Hydrated: true, Platform: service.PlatformAnthropic, Status: service.StatusActive}
		c, rec := makeR2HandlerGinContext(group, "/v1/messages", `{}`, 9821)
		h := &GatewayHandler{}
		_, _ = fmt.Fprint(c.Writer, "event: message_start\ndata: {\"type\":\"message_start\"}\n\n")
		before := rec.Body.String()
		h.handleOutboundSessionError(c, nil, 1, service.ErrOutboundSessionUnavailable, EndpointMessages, true)
		require.Equal(t, before, rec.Body.String(), "semantic stream must not receive extra error frame")
	})
}

// ============================================================================
// R2-2 (Handler E2E) · CountTokens Must NEVER Delete Pre-Registered Active Messages Session Slot
// ============================================================================

func TestHandler_R2_2_CountTokensNeverDeletesActiveMessagesSessionSlot(t *testing.T) {
	gin.SetMode(gin.TestMode)

	const sid = "aba24242-1111-4222-8333-444444444444"
	uid := service.FormatMetadataUserID(strings.Repeat("7d", 32), "", sid, "2.1.332")
	body := fmt.Sprintf(`{"model":"claude-opus-5-5","max_tokens":64,"metadata":{"user_id":%q},"messages":[{"role":"user","content":"count tokens preserve slot"}]}`, uid)

	for _, tc := range []struct {
		name       string
		responses  []*http.Response
		wantStatus int
		wantAccs   []int64
	}{
		{
			name: "failover_A_503_to_B_200_preserves_A_session",
			responses: []*http.Response{
				makeHandlerResp(http.StatusServiceUnavailable, `{"type":"error","error":{"type":"overloaded_error","message":"temp A"}}`),
				makeHandlerResp(http.StatusOK, `{"input_tokens":88}`),
			},
			wantStatus: http.StatusOK,
			wantAccs:   []int64{9901, 9902},
		},
		{
			name: "all_accounts_fail_preserves_A_session",
			responses: []*http.Response{
				makeHandlerResp(http.StatusServiceUnavailable, `{"type":"error","error":{"type":"overloaded_error","message":"temp A"}}`),
				makeHandlerResp(http.StatusServiceUnavailable, `{"type":"error","error":{"type":"overloaded_error","message":"temp B"}}`),
				makeHandlerResp(http.StatusServiceUnavailable, `{"type":"error","error":{"type":"overloaded_error","message":"temp A2"}}`),
				makeHandlerResp(http.StatusServiceUnavailable, `{"type":"error","error":{"type":"overloaded_error","message":"temp B2"}}`),
			},
			wantStatus: http.StatusServiceUnavailable,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mr := miniredis.RunT(t)
			rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
			t.Cleanup(func() { _ = rdb.Close() })
			limits := repository.NewSessionLimitCache(rdb, 5)

			group := &service.Group{ID: 9900, Hydrated: true, Platform: service.PlatformAnthropic, Status: service.StatusActive}
			accA := newHandlerOAuthAccount(9901, group.ID, 1, strings.Repeat("9a", 32), "r22-a")
			accA.Extra["max_sessions"] = 1
			accB := newHandlerOAuthAccount(9902, group.ID, 2, strings.Repeat("9b", 32), "r22-b")
			accB.Extra["max_sessions"] = 1

			// Pre-register active messages session on Account A using real SessionLimitCache!
			allowed, err := limits.RegisterSession(context.Background(), accA.ID, sid, 1, 5*time.Minute)
			require.NoError(t, err)
			require.True(t, allowed)

			upstream := &handlerTestUpstream{responses: tc.responses}
			usageRepo := &handlerTestUsageLogRepo{}
			h, acctConc, _ := buildR2TestGatewayHandler(
				t, group, newHandlerTestSchedulerCache(accA, accB), newHandlerTestIdentityCache(), upstream, limits, usageRepo, nil, 0,
			)

			c, rec := makeR2HandlerGinContext(group, "/v1/messages/count_tokens", body, 9920)
			h.CountTokens(c)

			require.Equal(t, tc.wantStatus, rec.Code, rec.Body.String())
			if len(tc.wantAccs) > 0 {
				require.Equal(t, tc.wantAccs, upstream.accountIDs)
			}
			active, err := limits.IsSessionActive(context.Background(), accA.ID, sid)
			require.NoError(t, err)
			require.True(t, active, "count_tokens must NEVER ZREM pre-existing active messages session on Account A")
			require.Zero(t, acctConc.accountIn.Load())
			require.Zero(t, acctConc.accountOut.Load())
			require.Zero(t, usageRepo.createCalls.Load())
		})
	}
}

// ============================================================================
// R2-3 (Handler E2E) · Delayed A Request Observing A/gen1 Rejected After B/gen2 Commits
// ============================================================================

type r2BlockingAccountSlotCache struct {
	r2CountingConcurrencyCache
	blockOnce atomic.Bool
	entered   chan struct{}
	release   chan struct{}
}

func (f *r2BlockingAccountSlotCache) AcquireAccountSlot(ctx context.Context, id int64, cap int, key string) (bool, error) {
	if f.blockOnce.CompareAndSwap(true, false) {
		close(f.entered)
		<-f.release
	}
	return f.r2CountingConcurrencyCache.AcquireAccountSlot(ctx, id, cap, key)
}

func TestHandler_R2_3_DelayedARequestRejectedAfterBCommits(t *testing.T) {
	gin.SetMode(gin.TestMode)

	group := &service.Group{ID: 9950, Hydrated: true, Platform: service.PlatformAnthropic, Status: service.StatusActive}
	accA := newHandlerOAuthAccount(9951, group.ID, 1, strings.Repeat("aa", 32), "r23-h-a")
	accB := newHandlerOAuthAccount(9952, group.ID, 2, strings.Repeat("bb", 32), "r23-h-b")

	sharedCache := newHandlerTestIdentityCache()
	upstreamA := &handlerTestUpstream{}
	upstreamB := &handlerTestUpstream{}
	usageRepo := &handlerTestUsageLogRepo{}

	// Handler 1 routes to Account A (with an optional barrier inside account slot acquire after ObserveClaudeOAuthSessionBinding)
	blockingSlot := &r2BlockingAccountSlotCache{
		entered: make(chan struct{}),
		release: make(chan struct{}),
	}
	cfg := &config.Config{
		RunMode: config.RunModeSimple,
		Gateway: config.GatewayConfig{MaxLineSize: 10 * 1024 * 1024, MaxAccountSwitches: 3},
	}
	schedA := newHandlerTestSchedulerCache(accA)
	rateRepoA := &r2TrackingRateLimitRepo{handlerTestRateLimitAccountRepo: handlerTestRateLimitAccountRepo{sched: schedA}}
	concA := service.NewConcurrencyService(blockingSlot)
	billingA := service.NewBillingCacheService(nil, nil, nil, nil, nil, nil, cfg, nil)
	t.Cleanup(billingA.Stop)
	gwA := service.NewGatewayService(
		rateRepoA,
		&groupMapRepo{fakeGroupRepo: &fakeGroupRepo{}, groups: map[int64]*service.Group{group.ID: group}},
		usageRepo,
		nil, nil, nil, nil, nil,
		cfg,
		service.NewSchedulerSnapshotService(schedA, nil, nil, nil, nil),
		concA, nil,
		service.NewRateLimitService(rateRepoA, nil, cfg, nil, nil),
		billingA,
		service.NewIdentityService(sharedCache),
		upstreamA,
		&service.DeferredService{},
		nil, nil, nil, nil,
		service.NewSettingService(&handlerTestSettingRepo{}, cfg),
		nil, nil, nil, nil, nil, nil, nil,
	)
	hA := &GatewayHandler{
		gatewayService:      gwA,
		concurrencyHelper:   NewConcurrencyHelper(concA, SSEPingFormatClaude, 0),
		billingCacheService: billingA,
		cfg:                 cfg,
		maxAccountSwitches:  3,
	}

	// Handler 2 routes to Account B sharing the exact same IdentityCache
	hB, _, _ := buildR2TestGatewayHandler(t, group, newHandlerTestSchedulerCache(accB), sharedCache, upstreamB, nil, usageRepo, nil, 0)

	reqBody := `{"model":"claude-opus-5-5","max_tokens":64,"messages":[{"role":"user","content":"cas test"}]}`

	// 1. Seed A/gen1 via Handler A
	cSeed, recSeed := makeR2HandlerGinContext(group, "/v1/messages", reqBody, 9960)
	hA.Messages(cSeed)
	require.Equal(t, http.StatusOK, recSeed.Code, recSeed.Body.String())
	require.Len(t, upstreamA.accountIDs, 1)

	// 2. Start delayed request on Handler A (observes A/gen1 before routing, then blocks on account slot acquire)
	blockingSlot.blockOnce.Store(true)
	cDelayed, recDelayed := makeR2HandlerGinContext(group, "/v1/messages", reqBody, 9960)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		hA.Messages(cDelayed)
	}()
	<-blockingSlot.entered

	// 3. While delayed A is paused, Handler B observes A/gen1 and commits B/gen2!
	cB, recB := makeR2HandlerGinContext(group, "/v1/messages", reqBody, 9960)
	hB.Messages(cB)
	require.Equal(t, http.StatusOK, recB.Code, recB.Body.String())
	require.Len(t, upstreamB.accountIDs, 1)

	// 4. Release delayed A -> MUST fail with 503 conflict, ZERO extra upstream calls on A, and shared binding stays B/gen2!
	close(blockingSlot.release)
	wg.Wait()
	require.Equal(t, http.StatusServiceUnavailable, recDelayed.Code, recDelayed.Body.String())
	require.Len(t, upstreamA.accountIDs, 1, "delayed A must be rejected before calling upstream")
	require.Zero(t, rateRepoA.mutations.Load())
	require.Equal(t, blockingSlot.accountIn.Load(), blockingSlot.accountOut.Load())
	require.Equal(t, blockingSlot.userIn.Load(), blockingSlot.userOut.Load())

	// Confirm shared store still holds B/gen2
	bObs, err := service.NewIdentityService(sharedCache).ObserveOutboundSession(context.Background(), "ak:9960|sess:aba24242-1111-4222-8333-444444444444")
	require.NoError(t, err)
	require.NotNil(t, bObs)
	require.Equal(t, accB.ID, bObs.AccountID)
	require.Equal(t, int64(2), bObs.Gen)
}

type r3UpstreamHook func(*http.Request) (*http.Response, error)

func (f r3UpstreamHook) Do(req *http.Request, _ string, _ int64, _ int) (*http.Response, error) {
	return f(req)
}

func (f r3UpstreamHook) DoWithTLS(req *http.Request, _ string, _ int64, _ int, _ *tlsfingerprint.Profile) (*http.Response, error) {
	return f(req)
}

func runHandlerR3_1SignatureRetryRedisSuite(t *testing.T, rdbFirst, rdbSecond *redis.Client) {
	t.Helper()
	gin.SetMode(gin.TestMode)

	endpoints := []struct {
		path string
		call func(*GatewayHandler, *gin.Context)
		ok   string
	}{
		{"/v1/messages", (*GatewayHandler).Messages, `{"id":"msg_r31_handler_ok","type":"message","role":"assistant","model":"claude-opus-5-5","content":[{"type":"text","text":"ok"}],"stop_reason":"end_turn","usage":{"input_tokens":10,"output_tokens":2}}`},
		{"/v1/messages/count_tokens", (*GatewayHandler).CountTokens, `{"input_tokens":21}`},
	}

	for _, ep := range endpoints {
		for _, advanced := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/advanced_%t", strings.TrimPrefix(ep.path, "/v1/"), advanced), func(t *testing.T) {
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()

				group := &service.Group{ID: 9880, Hydrated: true, Platform: service.PlatformAnthropic, Status: service.StatusActive}
				accA := newHandlerOAuthAccount(9881, group.ID, 1, strings.Repeat("3a", 32), "r31-h-a")
				accB := newHandlerOAuthAccount(9882, group.ID, 2, strings.Repeat("3b", 32), "r31-h-b")

				actor := service.NewIdentityService(repository.NewIdentityCache(rdbSecond))
				raw := `{"model":"claude-opus-5-5","max_tokens":64,"messages":[{"role":"user","content":"q1"},{"role":"assistant","content":[{"type":"thinking","thinking":"test","signature":"old"},{"type":"text","text":"a1"}]},{"role":"user","content":"q2"}]}`
				c, rec := makeR2HandlerGinContext(group, ep.path, raw, 9883)
				c.Request.Header.Set("X-Claude-Code-Session-Id", fmt.Sprintf("r31-handler-%s-%t", ep.path, advanced))
				key := service.ExtractRawOAuthSessionIdentity(c, []byte(raw), nil).ClientSessionKey

				seed, err := actor.ResolveOutboundSessionID(ctx, accA, key, false)
				require.NoError(t, err)
				require.Equal(t, int64(1), seed.Gen)

				type advanceReport struct {
					observed string
					latest   service.OutboundSessionResolution
					err      error
				}
				firstSend := make(chan string, 1)
				resumed := make(chan advanceReport, 1)
				if advanced {
					go func() {
						select {
						case sid := <-firstSend:
							obs, err := actor.ObserveOutboundSession(ctx, key)
							if err != nil || obs == nil {
								resumed <- advanceReport{err: fmt.Errorf("read B/gen2: obs=%+v err=%v", obs, err)}
								return
							}
							if obs.AccountID != accB.ID || obs.Gen != 2 || obs.SessionID != sid {
								resumed <- advanceReport{err: fmt.Errorf("unexpected B/gen2 binding=%+v sid=%s", obs, sid)}
								return
							}
							a3, err := actor.ResolveOutboundSessionIDWithOptions(ctx, accA, key, service.OutboundSessionResolveOptions{
								ExpectedAccountID:    obs.AccountID,
								ExpectedGen:          obs.Gen,
								ExpectedVersionToken: obs.VersionToken,
							})
							if err != nil || a3.Gen != 3 {
								resumed <- advanceReport{err: fmt.Errorf("commit A/gen3: res=%+v err=%v", a3, err)}
								return
							}
							b4, err := actor.ResolveOutboundSessionIDWithOptions(ctx, accB, key, service.OutboundSessionResolveOptions{
								ExpectedAccountID:    accA.ID,
								ExpectedGen:          a3.Gen,
								ExpectedVersionToken: a3.VersionToken,
							})
							resumed <- advanceReport{observed: sid, latest: b4, err: err}
						case <-ctx.Done():
							resumed <- advanceReport{err: ctx.Err()}
						}
					}()
				}

				var (
					capturedMu sync.Mutex
					captured   []string
					rep        advanceReport
				)
				hook := r3UpstreamHook(func(req *http.Request) (*http.Response, error) {
					sid := req.Header.Get("X-Claude-Code-Session-Id")
					capturedMu.Lock()
					captured = append(captured, sid)
					n := len(captured)
					capturedMu.Unlock()
					if n == 1 {
						if advanced {
							firstSend <- sid
							select {
							case rep = <-resumed:
								if rep.err != nil {
									return nil, rep.err
								}
							case <-ctx.Done():
								return nil, ctx.Err()
							}
						}
						return makeHandlerResp(http.StatusBadRequest, `{"type":"error","error":{"type":"invalid_request_error","message":"messages.1.content.0: Invalid signature in thinking block"}}`), nil
					}
					return makeHandlerResp(http.StatusOK, ep.ok), nil
				})

				counts := &r2CountingConcurrencyCache{}
				cfg := &config.Config{
					RunMode: config.RunModeSimple,
					Gateway: config.GatewayConfig{MaxLineSize: 10 * 1024 * 1024, MaxAccountSwitches: 3},
				}
				sched := newHandlerTestSchedulerCache(accB)
				rateRepo := &handlerTestRateLimitAccountRepo{sched: sched}
				conc := service.NewConcurrencyService(counts)
				billing := service.NewBillingCacheService(nil, nil, nil, nil, nil, nil, cfg, nil)
				t.Cleanup(billing.Stop)
				gw := service.NewGatewayService(
					rateRepo,
					&groupMapRepo{fakeGroupRepo: &fakeGroupRepo{}, groups: map[int64]*service.Group{group.ID: group}},
					&handlerTestUsageLogRepo{},
					nil, nil, nil, nil, nil,
					cfg, service.NewSchedulerSnapshotService(sched, nil, nil, nil, nil), conc, nil,
					service.NewRateLimitService(rateRepo, nil, cfg, nil, nil), billing,
					service.NewIdentityService(repository.NewIdentityCache(rdbFirst)), hook, &service.DeferredService{},
					nil, nil, nil, nil,
					service.NewSettingService(&handlerTestSettingRepo{}, cfg),
					nil, nil, nil, nil, nil, nil, nil,
				)
				h := &GatewayHandler{
					gatewayService:      gw,
					concurrencyHelper:   NewConcurrencyHelper(conc, SSEPingFormatClaude, 0),
					billingCacheService: billing,
					cfg:                 cfg,
					maxAccountSwitches:  3,
				}

				ep.call(h, c)
				require.Equal(t, counts.accountIn.Load(), counts.accountOut.Load())
				require.Equal(t, counts.userIn.Load(), counts.userOut.Load())

				capturedMu.Lock()
				gotCaptured := append([]string(nil), captured...)
				capturedMu.Unlock()

				if advanced {
					require.NoError(t, rep.err)
					require.Equal(t, int64(4), rep.latest.Gen)
					require.NotEqual(t, rep.observed, rep.latest.SessionID)
					require.Equal(t, http.StatusServiceUnavailable, rec.Code, rec.Body.String())
					require.Len(t, gotCaptured, 1, "B/gen2 400 retry must abort after B/gen4 committed")
					return
				}

				require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
				require.Len(t, gotCaptured, 2)
				require.Equal(t, gotCaptured[0], gotCaptured[1], "unchanged B/gen2 400 retry must reuse same SID")
			})
		}
	}
}

func TestHandler_R3_1_Miniredis_InService400RetryRevalidatesSharedCAS(t *testing.T) {
	mr := miniredis.RunT(t)
	rdbFirst := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	rdbSecond := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() {
		_ = rdbFirst.Close()
		_ = rdbSecond.Close()
	})
	runHandlerR3_1SignatureRetryRedisSuite(t, rdbFirst, rdbSecond)
}

func TestHandler_R3_1_RealRedisSocket_InService400RetryRevalidatesSharedCAS(t *testing.T) {
	socket := os.Getenv("PR5_R2_REDIS_SOCKET")
	if socket == "" {
		t.Skip("PR5_R2_REDIS_SOCKET not set; skipping real Redis socket verification")
	}
	rdbFirst := redis.NewClient(&redis.Options{Network: "unix", Addr: socket})
	rdbSecond := redis.NewClient(&redis.Options{Network: "unix", Addr: socket})
	t.Cleanup(func() {
		_ = rdbFirst.Close()
		_ = rdbSecond.Close()
	})
	require.NoError(t, rdbFirst.Ping(context.Background()).Err())
	require.NoError(t, rdbSecond.Ping(context.Background()).Err())
	runHandlerR3_1SignatureRetryRedisSuite(t, rdbFirst, rdbSecond)
}

type handlerR3AnchorErrIdentityCache struct {
	*handlerTestIdentityCache
	failNextRead  atomic.Bool
	failNextWrite atomic.Bool
}

func (c *handlerR3AnchorErrIdentityCache) GetResponsesSessionAnchor(ctx context.Context, key string) (string, bool, error) {
	if c.failNextRead.Swap(false) {
		return "", false, errors.New("simulated Redis anchor GET failure")
	}
	return c.handlerTestIdentityCache.GetResponsesSessionAnchor(ctx, key)
}

func (c *handlerR3AnchorErrIdentityCache) SetResponsesSessionAnchor(ctx context.Context, key, value string, ttl time.Duration) error {
	if c.failNextWrite.Swap(false) {
		return errors.New("simulated Redis anchor SET failure")
	}
	return c.handlerTestIdentityCache.SetResponsesSessionAnchor(ctx, key, value, ttl)
}

func TestHandler_R3_6_ResponsesAnchorReadWriteFailClosed(t *testing.T) {
	gin.SetMode(gin.TestMode)
	group := &service.Group{ID: 9890, Hydrated: true, Platform: service.PlatformAnthropic, Status: service.StatusActive}
	accA := newHandlerOAuthAccount(9891, group.ID, 1, strings.Repeat("4a", 32), "r36-h-a")

	idCache := &handlerR3AnchorErrIdentityCache{handlerTestIdentityCache: newHandlerTestIdentityCache()}
	var upstreamCalls atomic.Int32
	hook := r3UpstreamHook(func(_ *http.Request) (*http.Response, error) {
		n := upstreamCalls.Add(1)
		sse := fmt.Sprintf(
			"event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_r36_h_%d\",\"type\":\"message\",\"role\":\"assistant\",\"model\":\"claude-opus-5-5\",\"content\":[],\"usage\":{\"input_tokens\":10,\"output_tokens\":1}}}\n\n"+
				"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n"+
				"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"ok\"}}\n\n"+
				"event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n"+
				"event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":2}}\n\n"+
				"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
			n,
		)
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{"text/event-stream"}},
			Body:       io.NopCloser(strings.NewReader(sse)),
		}, nil
	})
	usageRepo := &handlerTestUsageLogRepo{}
	slots := &r2CountingConcurrencyCache{}
	cfg := &config.Config{
		RunMode: config.RunModeSimple,
		Gateway: config.GatewayConfig{MaxLineSize: 10 * 1024 * 1024, MaxAccountSwitches: 3},
	}
	sched := newHandlerTestSchedulerCache(accA)
	rateRepo := &handlerTestRateLimitAccountRepo{sched: sched}
	conc := service.NewConcurrencyService(slots)
	billing := service.NewBillingCacheService(nil, nil, nil, nil, nil, nil, cfg, nil)
	t.Cleanup(billing.Stop)
	gw := service.NewGatewayService(
		rateRepo,
		&groupMapRepo{fakeGroupRepo: &fakeGroupRepo{}, groups: map[int64]*service.Group{group.ID: group}},
		usageRepo,
		nil, nil, nil, nil, nil,
		cfg, service.NewSchedulerSnapshotService(sched, nil, nil, nil, nil), conc, nil,
		service.NewRateLimitService(rateRepo, nil, cfg, nil, nil), billing,
		service.NewIdentityService(idCache), hook, &service.DeferredService{},
		nil, nil, nil, nil,
		service.NewSettingService(&handlerTestSettingRepo{}, cfg),
		nil, nil, nil, nil, nil, nil, nil,
	)
	h := &GatewayHandler{
		gatewayService:      gw,
		concurrencyHelper:   NewConcurrencyHelper(conc, SSEPingFormatClaude, 0),
		billingCacheService: billing,
		cfg:                 cfg,
		maxAccountSwitches:  3,
	}

	makeRespCtx := func(body string, apiKeyID int64) (*gin.Context, *httptest.ResponseRecorder) {
		c, rec := makeR2HandlerGinContext(group, "/v1/responses", body, apiKeyID)
		c.Request.Header.Del("X-Claude-Code-Session-Id")
		c.Request.Header.Set("User-Agent", "resp-client/1.0")
		return c, rec
	}

	// 1. Healthy turn 1 -> 200 with response ID
	c1, rec1 := makeRespCtx(`{"model":"claude-opus-5-5","input":"hi","stream":false}`, 9892)
	h.Responses(c1)
	require.Equal(t, http.StatusOK, rec1.Code, rec1.Body.String())
	respID1 := gjson.GetBytes(rec1.Body.Bytes(), "id").String()
	require.NotEmpty(t, respID1)

	// 2. Anchor GET error on continuation -> 503 JSON, zero extra upstream calls
	callsBefore := upstreamCalls.Load()
	idCache.failNextRead.Store(true)
	c2, rec2 := makeRespCtx(fmt.Sprintf(`{"model":"claude-opus-5-5","input":"follow","previous_response_id":%q,"stream":false}`, respID1), 9892)
	h.Responses(c2)
	require.Equal(t, http.StatusServiceUnavailable, rec2.Code, rec2.Body.String())
	require.Equal(t, callsBefore, upstreamCalls.Load(), "anchor GET error must issue zero upstream calls")

	// 2b. Anchor GET error on streaming continuation after queue heartbeat -> response.failed SSE frame, zero extra upstream calls
	idCache.failNextRead.Store(true)
	c2s, rec2s := makeRespCtx(fmt.Sprintf(`{"model":"claude-opus-5-5","input":"follow stream","previous_response_id":%q,"stream":true}`, respID1), 9892)
	delayedSlots := &r2DelayedUserSlotCache{}
	hWait := &GatewayHandler{
		gatewayService:      gw,
		concurrencyHelper:   NewConcurrencyHelper(service.NewConcurrencyService(delayedSlots), SSEPingFormatClaude, 5*time.Millisecond),
		billingCacheService: billing,
		cfg:                 cfg,
		maxAccountSwitches:  3,
	}
	hWait.Responses(c2s)
	require.Contains(t, rec2s.Body.String(), "event: response.failed", rec2s.Body.String())
	require.Equal(t, callsBefore, upstreamCalls.Load(), "streaming anchor GET error must issue zero upstream calls")
	require.Equal(t, delayedSlots.accountIn.Load(), delayedSlots.accountOut.Load())
	require.Equal(t, delayedSlots.userIn.Load(), delayedSlots.userOut.Load())

	// 3. Anchor SET error on non-streaming Responses -> 503 JSON, no response.id published
	idCache.failNextWrite.Store(true)
	c3, rec3 := makeRespCtx(`{"model":"claude-opus-5-5","input":"new","stream":false}`, 9892)
	h.Responses(c3)
	require.Equal(t, http.StatusServiceUnavailable, rec3.Code, rec3.Body.String())
	require.Empty(t, gjson.GetBytes(rec3.Body.Bytes(), "id").String())

	// 4. Anchor SET error on streaming Responses -> response.failed emitted, no response.created / response.completed
	idCache.failNextWrite.Store(true)
	c4, rec4 := makeRespCtx(`{"model":"claude-opus-5-5","input":"new stream","stream":true}`, 9892)
	h.Responses(c4)
	body4 := rec4.Body.String()
	require.Contains(t, body4, "event: response.failed", body4)
	require.Contains(t, body4, `"status":"failed"`, body4)
	require.NotContains(t, body4, "event: response.created", body4)
	require.NotContains(t, body4, "event: response.completed", body4)

	require.Equal(t, slots.accountIn.Load(), slots.accountOut.Load())
	require.Equal(t, slots.userIn.Load(), slots.userOut.Load())
}

// ============================================================================
// Round 4 Handler + Redis Regressions:
//   - Blocker 1 (R3-1): Retry CAS after GetOutboundMessageAccount + ACL EVAL/EVALSHA denial
//   - Blocker 4 (R3-4): Cold MPT affirmative association (standard metadata & header-only + follower)
//   - Non-blocker: Repeated upstream message_start preserves anchored response ID
// ============================================================================

type handlerR4PreviousOwnerBarrier struct {
	service.IdentityCache
	mu         sync.Mutex
	beforeRead func()
}

func (c *handlerR4PreviousOwnerBarrier) SetBeforeRead(fn func()) {
	c.mu.Lock()
	c.beforeRead = fn
	c.mu.Unlock()
}

func (c *handlerR4PreviousOwnerBarrier) GetOutboundMessageAccount(ctx context.Context, key string) (int64, bool, error) {
	c.mu.Lock()
	fn := c.beforeRead
	c.beforeRead = nil
	c.mu.Unlock()
	if fn != nil {
		fn()
	}
	return c.IdentityCache.GetOutboundMessageAccount(ctx, key)
}

type handlerR4MPTSettingRepo struct{ handlerTestSettingRepo }

func (r *handlerR4MPTSettingRepo) GetMultiple(context.Context, []string) (map[string]string, error) {
	return map[string]string{service.SettingKeyEnableMetadataPassthrough: "true"}, nil
}

func (r *handlerR4MPTSettingRepo) GetAll(context.Context) (map[string]string, error) {
	return map[string]string{service.SettingKeyEnableMetadataPassthrough: "true"}, nil
}

func buildHandlerR4WithCache(
	t *testing.T,
	group *service.Group,
	account *service.Account,
	slots *r2CountingConcurrencyCache,
	identity service.IdentityCache,
	settingRepo service.SettingRepository,
	upstream service.HTTPUpstream,
) *GatewayHandler {
	t.Helper()
	if slots == nil {
		slots = &r2CountingConcurrencyCache{}
	}
	if settingRepo == nil {
		settingRepo = &handlerTestSettingRepo{}
	}
	cfg := &config.Config{
		RunMode: config.RunModeSimple,
		Gateway: config.GatewayConfig{MaxLineSize: 10 * 1024 * 1024, MaxAccountSwitches: 3},
	}
	settingSvc := service.NewSettingService(settingRepo, cfg)
	if stored, err := settingSvc.GetAllSettings(context.Background()); err == nil {
		require.NoError(t, settingSvc.UpdateSettings(context.Background(), stored))
		t.Cleanup(func() {
			defSvc := service.NewSettingService(&handlerTestSettingRepo{}, cfg)
			if def, err := defSvc.GetAllSettings(context.Background()); err == nil {
				_ = defSvc.UpdateSettings(context.Background(), def)
			}
		})
	}
	sched := newHandlerTestSchedulerCache(account)
	rateRepo := &handlerTestRateLimitAccountRepo{sched: sched}
	conc := service.NewConcurrencyService(slots)
	billing := service.NewBillingCacheService(nil, nil, nil, nil, nil, nil, cfg, nil)
	t.Cleanup(billing.Stop)
	gw := service.NewGatewayService(
		rateRepo,
		&groupMapRepo{fakeGroupRepo: &fakeGroupRepo{}, groups: map[int64]*service.Group{group.ID: group}},
		&handlerTestUsageLogRepo{},
		nil, nil, nil, nil, nil,
		cfg, service.NewSchedulerSnapshotService(sched, nil, nil, nil, nil), conc, nil,
		service.NewRateLimitService(rateRepo, nil, cfg, nil, nil), billing,
		service.NewIdentityService(identity), upstream, &service.DeferredService{},
		nil, nil, nil, nil,
		settingSvc,
		nil, nil, nil, nil, nil, nil, nil,
	)
	return &GatewayHandler{
		gatewayService:      gw,
		concurrencyHelper:   NewConcurrencyHelper(conc, SSEPingFormatClaude, 0),
		billingCacheService: billing,
		cfg:                 cfg,
		maxAccountSwitches:  3,
	}
}

func runHandlerR4RetryAdvanceDuringBuildSuite(t *testing.T, rdbFirst, rdbSecond *redis.Client) {
	t.Helper()
	gin.SetMode(gin.TestMode)

	endpoints := []struct {
		name, path, success string
		call                func(*GatewayHandler, *gin.Context)
	}{
		{"messages", "/v1/messages", `{"id":"msg_r4_second","type":"message","role":"assistant","model":"claude-opus-5-5","content":[{"type":"text","text":"ok"}],"stop_reason":"end_turn","usage":{"input_tokens":10,"output_tokens":2}}`, (*GatewayHandler).Messages},
		{"count_tokens", "/v1/messages/count_tokens", `{"input_tokens":21}`, (*GatewayHandler).CountTokens},
	}

	for _, ep := range endpoints {
		t.Run(ep.name, func(t *testing.T) {
			ctx := context.Background()
			actor := service.NewIdentityService(repository.NewIdentityCache(rdbSecond))
			group := &service.Group{ID: 9930, Hydrated: true, Platform: service.PlatformAnthropic, Status: service.StatusActive}
			accA := newHandlerOAuthAccount(9931, group.ID, 1, strings.Repeat("3a", 32), "r4-build-a")
			accB := newHandlerOAuthAccount(9932, group.ID, 2, strings.Repeat("3b", 32), "r4-build-b")
			const apiKey = 9933
			const previous = "msg_r4_h_owned_by_b"
			clientSID := uuid.NewString()
			inbound := service.FormatMetadataUserID(strings.Repeat("3b", 32), "r4-build-b", clientSID, "2.1.332")
			raw := fmt.Sprintf(`{"model":"claude-opus-5-5","max_tokens":64,"metadata":{"user_id":%q},"messages":[{"role":"user","content":"q1"},{"role":"assistant","content":[{"type":"thinking","thinking":"test","signature":"old"},{"type":"text","text":"a1"}]},{"role":"user","content":"q2"}]}`, inbound)
			c, rec := makeR2HandlerGinContext(group, ep.path, raw, apiKey)
			c.Request.Header.Set("X-Claude-Code-Session-Id", clientSID)
			c.Request.Header.Set("X-Claude-Code-Prev-Message-Id", previous)
			key := service.ExtractRawOAuthSessionIdentity(c, []byte(raw), nil).ClientSessionKey

			seed, err := actor.ResolveOutboundSessionID(ctx, accA, key, false)
			require.NoError(t, err)
			start, err := actor.ResolveOutboundSessionIDWithOptions(ctx, accB, key, service.OutboundSessionResolveOptions{
				ExpectedAccountID:    accA.ID,
				ExpectedGen:          seed.Gen,
				ExpectedVersionToken: seed.VersionToken,
			})
			require.NoError(t, err)
			require.EqualValues(t, 2, start.Gen)
			actor.RecordOutboundMessageOwner(ctx, apiKey, previous, accB.ID)

			cache := &handlerR4PreviousOwnerBarrier{IdentityCache: repository.NewIdentityCache(rdbFirst)}
			var (
				reqMu    sync.Mutex
				requests []string
				advanced service.OutboundSessionResolution
			)
			hook := r3UpstreamHook(func(req *http.Request) (*http.Response, error) {
				reqMu.Lock()
				requests = append(requests, req.Header.Get("X-Claude-Code-Session-Id"))
				n := len(requests)
				reqMu.Unlock()
				if n == 1 {
					require.Equal(t, previous, req.Header.Get("X-Claude-Code-Prev-Message-Id"))
					cache.SetBeforeRead(func() {
						bounce, err := actor.ResolveOutboundSessionIDWithOptions(ctx, accA, key, service.OutboundSessionResolveOptions{
							ExpectedAccountID:    accB.ID,
							ExpectedGen:          start.Gen,
							ExpectedVersionToken: start.VersionToken,
						})
						require.NoError(t, err)
						require.EqualValues(t, 3, bounce.Gen)
						advanced, err = actor.ResolveOutboundSessionIDWithOptions(ctx, accB, key, service.OutboundSessionResolveOptions{
							ExpectedAccountID:    accA.ID,
							ExpectedGen:          bounce.Gen,
							ExpectedVersionToken: bounce.VersionToken,
						})
						require.NoError(t, err)
						require.EqualValues(t, 4, advanced.Gen)
					})
					return makeHandlerResp(http.StatusBadRequest, `{"type":"error","error":{"type":"invalid_request_error","message":"messages.1.content.0: Invalid signature in thinking block"}}`), nil
				}
				return makeHandlerResp(http.StatusOK, ep.success), nil
			})
			slots := &r2CountingConcurrencyCache{}
			h := buildHandlerR4WithCache(t, group, accB, slots, cache, nil, hook)
			ep.call(h, c)

			require.EqualValues(t, 4, advanced.Gen, "second client must advance B/gen2 -> A/gen3 -> B/gen4 during GetOutboundMessageAccount")
			require.NotEqual(t, start.SessionID, advanced.SessionID)
			reqMu.Lock()
			gotReqs := append([]string(nil), requests...)
			reqMu.Unlock()
			require.Len(t, gotReqs, 1, "retry must abort with 503 after generation advances during request building")
			require.Equal(t, http.StatusServiceUnavailable, rec.Code, rec.Body.String())
			require.Equal(t, slots.accountIn.Load(), slots.accountOut.Load())
			require.Equal(t, slots.userIn.Load(), slots.userOut.Load())
		})
	}
}

func runHandlerR4ColdMPTSuite(t *testing.T, rdbAdmin, rdbClient *redis.Client) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	ctx := context.Background()
	actor := service.NewIdentityService(repository.NewIdentityCache(rdbAdmin))
	group := &service.Group{ID: 9940, Hydrated: true, Platform: service.PlatformAnthropic, Status: service.StatusActive}
	accA := newHandlerOAuthAccount(9941, group.ID, 1, strings.Repeat("aa", 32), "")
	const apiKey = 9949
	const shortMsgs = `[{"role":"user","content":"short"}]`
	const historyMsgs = `[{"role":"user","content":"first"},{"role":"assistant","content":"answer"},{"role":"user","content":"second"}]`

	for _, tc := range []struct{ name, bUUID string }{
		{"B_with_UUID", "review-b"},
		{"B_without_UUID", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			accB := newHandlerOAuthAccount(9942, group.ID, 2, strings.Repeat("bb", 32), tc.bUUID)
			sid := uuid.NewString()
			inbound := service.FormatMetadataUserID(strings.Repeat("aa", 32), "", sid, "2.1.332")

			var (
				wireMu       sync.Mutex
				wireMetadata string
				wireSID      string
				calls        int
			)
			hook := r3UpstreamHook(func(req *http.Request) (*http.Response, error) {
				wire, err := io.ReadAll(req.Body)
				require.NoError(t, err)
				wireMu.Lock()
				calls++
				callNum := calls
				wireMetadata = gjson.GetBytes(wire, "metadata.user_id").String()
				wireSID = req.Header.Get("X-Claude-Code-Session-Id")
				wireMu.Unlock()
				if strings.HasSuffix(req.URL.Path, "/count_tokens") {
					return makeHandlerResp(http.StatusOK, `{"input_tokens":21}`), nil
				}
				return makeHandlerResp(http.StatusOK, fmt.Sprintf(`{"id":"msg_r4_mpt_%d","type":"message","role":"assistant","model":"claude-opus-5-5","content":[{"type":"text","text":"ok"}],"stop_reason":"end_turn","usage":{"input_tokens":10,"output_tokens":2}}`, callNum)), nil
			})
			hA := buildHandlerR4WithCache(t, group, accA, nil, repository.NewIdentityCache(rdbClient), &handlerR4MPTSettingRepo{}, hook)
			hB := buildHandlerR4WithCache(t, group, accB, nil, repository.NewIdentityCache(rdbClient), &handlerR4MPTSettingRepo{}, hook)

			send := func(h *GatewayHandler, path, messages string, omitMetadata bool) (*service.OutboundSessionBinding, string, string) {
				t.Helper()
				metaField := ""
				if !omitMetadata {
					metaField = fmt.Sprintf(`"metadata":{"user_id":%q},`, inbound)
				}
				payload := fmt.Sprintf(`{"model":"claude-opus-5-5","max_tokens":64,%s"messages":%s}`, metaField, messages)
				c, rec := makeR2HandlerGinContext(group, path, payload, apiKey)
				c.Request.Header.Set("X-Claude-Code-Session-Id", sid)
				if strings.HasSuffix(path, "/count_tokens") {
					h.CountTokens(c)
				} else {
					h.Messages(c)
				}
				require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
				key := service.ExtractRawOAuthSessionIdentity(c, []byte(payload), nil).ClientSessionKey
				observed, err := actor.ObserveOutboundSession(ctx, key)
				require.NoError(t, err)
				require.NotNil(t, observed)
				wireMu.Lock()
				gotMeta, gotSID := wireMetadata, wireSID
				wireMu.Unlock()
				return observed, gotMeta, gotSID
			}

			clearBinding := func() {
				key := fmt.Sprintf("ak:%d|sess:%s", apiKey, sid)
				hashed := sha256.Sum256([]byte("sub2api:claude-outbound-session:v1:" + key))
				removed, err := rdbAdmin.Del(ctx, fmt.Sprintf("claude_outbound_session:%x", hashed)).Result()
				require.NoError(t, err)
				require.EqualValues(t, 1, removed)
			}

			// 1. Single-turn Messages on A (matching device_id, empty UUID) establishes A/gen1 passthrough
			first, gotMeta, gotSID := send(hA, "/v1/messages", shortMsgs, false)
			require.EqualValues(t, 1, first.Gen)
			require.Equal(t, sid, gotSID)
			require.Equal(t, inbound, gotMeta)

			// 2. Switch to B on multi-turn history -> B/gen2 rotated
			switched, _, gotSID := send(hB, "/v1/messages", historyMsgs, false)
			require.Equal(t, accB.ID, switched.AccountID)
			require.EqualValues(t, 2, switched.Gen)
			require.NotEqual(t, sid, gotSID)
			clearBinding()

			// 3. Cold short CountTokens on B -> B/gen2 rotated, follower reuses B/gen2
			counted, gotMeta, gotSID := send(hB, "/v1/messages/count_tokens", shortMsgs, false)
			require.EqualValues(t, 2, counted.Gen)
			require.Equal(t, counted.SessionID, gotSID)
			require.NotEqual(t, sid, gotSID)
			require.NotEqual(t, inbound, gotMeta)

			follower, gotMeta, gotSID := send(hB, "/v1/messages", historyMsgs, false)
			require.Equal(t, counted.VersionToken, follower.VersionToken)
			require.Equal(t, counted.SessionID, gotSID)
			require.NotEqual(t, inbound, gotMeta)
			clearBinding()

			// 4. Cold single-turn Messages with standard metadata on B -> B/gen2 rotated (no raw passthrough)
			unverified, gotMeta, gotSID := send(hB, "/v1/messages", shortMsgs, false)
			require.Greater(t, unverified.Gen, int64(1))
			require.NotEqual(t, sid, gotSID)
			require.NotEqual(t, inbound, gotMeta)
			clearBinding()

			// 5. Cold single-turn header-only Messages on B -> B/gen2 rotated, and transparent multi-turn follower stays rotated
			hdrOnly, gotMeta, gotSID := send(hB, "/v1/messages", shortMsgs, true)
			require.Greater(t, hdrOnly.Gen, int64(1))
			require.NotEqual(t, sid, gotSID)
			require.NotEqual(t, inbound, gotMeta)

			hdrFollower, gotMeta, gotSID := send(hB, "/v1/messages", historyMsgs, false)
			require.Equal(t, hdrOnly.VersionToken, hdrFollower.VersionToken)
			require.Equal(t, hdrOnly.SessionID, gotSID)
			require.NotEqual(t, sid, gotSID)
			require.NotEqual(t, inbound, gotMeta)
		})
	}
}

// runHandlerR5ColdPassthroughAllShapesSuite verifies Blocker 2 (R3-4) across all 7 cold-start
// session identification shapes plus generic session-id / partial legacy metadata under both
// empty and configured account UUIDs, while keeping genuine opaque user IDs distinct.
func runHandlerR5ColdPassthroughAllShapesSuite(t *testing.T, rdbAdmin, rdbClient *redis.Client) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	ctx := context.Background()
	actor := service.NewIdentityService(repository.NewIdentityCache(rdbAdmin))
	group := &service.Group{ID: 9960, Hydrated: true, Platform: service.PlatformAnthropic, Status: service.StatusActive}
	accA := newHandlerOAuthAccount(9961, group.ID, 1, strings.Repeat("aa", 32), "")
	const apiKey = 9969
	const messagesPath = "/v1/messages"
	const countPath = "/v1/messages/count_tokens"
	const single = `[{"role":"user","content":"one"}]`
	const history = `[{"role":"user","content":"one"},{"role":"assistant","content":"two"},{"role":"user","content":"three"}]`

	type wireIdentity struct{ metadata, sid string }
	shapes := []string{
		"standard",
		"header_only",
		"multi_turn",
		"count_tokens",
		"missing_device_with_header",
		"missing_device_without_header",
		"generic_session_header_only",
		"x_session_id",
		"conversation_id",
		"session_dash_id",
		"session_affinity",
		"native_session",
		"conversation_header",
		"metadata_only",
		"json_nonstring_device",
		"json_short_device_with_matching_uuid",
		"json_malformed_without_device",
		"partial_legacy_account",
		"partial_legacy_suffix",
		"opaque",
	}

	for _, bUUID := range []struct{ label, uuid string }{{"both_empty", ""}, {"B_configured", "40f94a1d-8f5a-42fa-bb33-b86cf6ec722b"}} {
		for _, shape := range shapes {
			t.Run(bUUID.label+"/"+shape, func(t *testing.T) {
				accB := newHandlerOAuthAccount(9962, group.ID, 2, strings.Repeat("bb", 32), bUUID.uuid)
				sid := uuid.NewString()
				inbound := service.FormatMetadataUserID(strings.Repeat("aa", 32), "", sid, "2.1.332")
				unverifiedJSON := fmt.Sprintf(`{"account_uuid":"","session_id":%q}`, sid)

				var (
					wireMu sync.Mutex
					calls  int
					wire   wireIdentity
				)
				upstream := r3UpstreamHook(func(req *http.Request) (*http.Response, error) {
					body, err := io.ReadAll(req.Body)
					if err != nil {
						return nil, err
					}
					wireMu.Lock()
					calls++
					callNum := calls
					wire = wireIdentity{
						metadata: gjson.GetBytes(body, "metadata.user_id").String(),
						sid:      req.Header.Get("X-Claude-Code-Session-Id"),
					}
					wireMu.Unlock()
					if req.URL.Path == countPath {
						return makeHandlerResp(http.StatusOK, `{"input_tokens":21}`), nil
					}
					return makeHandlerResp(http.StatusOK, fmt.Sprintf(`{"id":"msg_r5_%s_%d","type":"message","role":"assistant","model":"claude-opus-5-5","content":[{"type":"text","text":"ok"}],"stop_reason":"end_turn","usage":{"input_tokens":10,"output_tokens":2}}`, sid, callNum)), nil
				})
				hA := buildHandlerR4WithCache(t, group, accA, nil, repository.NewIdentityCache(rdbClient), &handlerR4MPTSettingRepo{}, upstream)
				hB := buildHandlerR4WithCache(t, group, accB, nil, repository.NewIdentityCache(rdbClient), &handlerR4MPTSettingRepo{}, upstream)

				send := func(h *GatewayHandler, path, turns, metadata string, ccHeader bool, extraHeaderName string) (*service.OutboundSessionBinding, wireIdentity, string) {
					t.Helper()
					field := ""
					if metadata != "" {
						field = fmt.Sprintf(`"metadata":{"user_id":%q},`, metadata)
					}
					body := fmt.Sprintf(`{"model":"claude-opus-5-5","max_tokens":64,%s"messages":%s}`, field, turns)
					c, rec := makeR2HandlerGinContext(group, path, body, apiKey)
					if ccHeader {
						c.Request.Header.Set("X-Claude-Code-Session-Id", sid)
					} else {
						c.Request.Header.Del("X-Claude-Code-Session-Id")
					}
					if extraHeaderName != "" {
						c.Request.Header.Set(extraHeaderName, sid)
					}
					key := service.ExtractRawOAuthSessionIdentity(c, []byte(body), nil).ClientSessionKey
					wireMu.Lock()
					prevCalls := calls
					wireMu.Unlock()
					if path == countPath {
						h.CountTokens(c)
					} else {
						h.Messages(c)
					}
					require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
					wireMu.Lock()
					gotCalls, gotWire := calls, wire
					wireMu.Unlock()
					require.Equal(t, prevCalls+1, gotCalls)
					current, err := actor.ObserveOutboundSession(ctx, key)
					require.NoError(t, err)
					require.NotNil(t, current)
					return current, gotWire, key
				}

				first, firstWire, rootKey := send(hA, messagesPath, single, inbound, true, "")
				require.EqualValues(t, accA.ID, first.AccountID)
				require.EqualValues(t, 1, first.Gen)
				require.Equal(t, wireIdentity{inbound, sid}, firstWire)

				switched, switchedWire, _ := send(hB, messagesPath, history, inbound, true, "")
				require.EqualValues(t, accB.ID, switched.AccountID)
				require.EqualValues(t, 2, switched.Gen)
				require.Equal(t, switched.SessionID, switchedWire.sid)
				require.NotEqual(t, sid, switchedWire.sid)

				redisKey := fmt.Sprintf("claude_outbound_session:%x", sha256.Sum256([]byte("sub2api:claude-outbound-session:v1:"+rootKey)))
				removed, err := rdbAdmin.Del(ctx, redisKey).Result()
				require.NoError(t, err)
				require.EqualValues(t, 1, removed)

				path, turns, metadata, ccHeader, extraHdr := messagesPath, single, inbound, true, ""
				followerMetadata, followerHeader := inbound, true
				switch shape {
				case "header_only":
					metadata = ""
				case "multi_turn":
					turns = history
				case "count_tokens":
					path = countPath
				case "generic_session_header_only", "x_session_id", "conversation_id", "session_dash_id", "session_affinity", "native_session", "conversation_header":
					metadata, ccHeader = "", false
					extraHdr = map[string]string{
						"generic_session_header_only": "session_id",
						"x_session_id":                "x-session-id",
						"conversation_id":             "conversation_id",
						"session_dash_id":             "session-id",
						"session_affinity":            "x-session-affinity",
						"native_session":              "x-opencode-session",
						"conversation_header":         "x-conversation-id",
					}[shape]
				case "metadata_only":
					ccHeader = false
				case "missing_device_with_header":
					metadata = unverifiedJSON
				case "missing_device_without_header":
					metadata, ccHeader = unverifiedJSON, false
					followerMetadata, followerHeader = unverifiedJSON, false
				case "json_nonstring_device":
					metadata, ccHeader = fmt.Sprintf(`{"account_uuid":%q,"device_id":123,"session_id":%q}`, bUUID.uuid, sid), false
					followerMetadata, followerHeader = metadata, false
				case "json_short_device_with_matching_uuid":
					metadata, ccHeader = fmt.Sprintf(`{"account_uuid":%q,"device_id":"bad","session_id":%q}`, bUUID.uuid, sid), false
					followerMetadata, followerHeader = metadata, false
				case "json_malformed_without_device":
					metadata, ccHeader = fmt.Sprintf(`{"account_uuid":%q,"session_id":%q`, bUUID.uuid, sid), false
					followerMetadata, followerHeader = metadata, false
				case "partial_legacy_account":
					metadata, ccHeader = "user_bad_account__session_"+sid, false
					followerMetadata, followerHeader = metadata, false
				case "partial_legacy_suffix":
					metadata, ccHeader = "_session_"+sid, false
					followerMetadata, followerHeader = metadata, false
				case "opaque":
					opaque := "alice_session_1_" + uuid.NewString()
					cold, coldWire, coldKey := send(hB, messagesPath, single, opaque, false, "")
					follower, followerWire, followerKey := send(hB, messagesPath, history, opaque, false, "")
					require.Contains(t, coldKey, "|uid_raw:")
					require.Equal(t, coldKey, followerKey)
					require.EqualValues(t, 1, cold.Gen)
					require.Equal(t, cold.VersionToken, follower.VersionToken)
					require.Equal(t, wireIdentity{metadata: opaque}, coldWire)
					require.Equal(t, coldWire, followerWire)
					return
				}

				cold, coldWire, coldKey := send(hB, path, turns, metadata, ccHeader, extraHdr)
				follower, followerWire, followerKey := send(hB, messagesPath, history, followerMetadata, followerHeader, "")

				require.Equal(t, rootKey, coldKey)
				require.Equal(t, coldKey, followerKey)
				require.EqualValues(t, accB.ID, cold.AccountID)
				require.Greater(t, cold.Gen, int64(1), "unverified cold inbound SID must not establish gen=1 passthrough")
				require.NotEqual(t, switched.VersionToken, cold.VersionToken)
				require.NotEqual(t, switched.SessionID, cold.SessionID)
				require.NotEqual(t, sid, cold.SessionID)
				require.Equal(t, cold.SessionID, coldWire.sid)
				require.NotContains(t, coldWire.metadata, sid)
				rewritten := service.ParseMetadataUserID(coldWire.metadata)
				require.NotNil(t, rewritten)
				require.Equal(t, cold.SessionID, rewritten.SessionID)
				require.Equal(t, strings.Repeat("bb", 32), rewritten.DeviceID)
				require.Equal(t, bUUID.uuid, rewritten.AccountUUID)
				require.Equal(t, cold.VersionToken, follower.VersionToken)
				require.Equal(t, cold.SessionID, followerWire.sid)
				require.NotContains(t, followerWire.metadata, sid)
				wireMu.Lock()
				totalCalls := calls
				wireMu.Unlock()
				require.Equal(t, 4, totalCalls)
			})
		}
	}

	// Control: genuine opaque metadata.user_id (no session headers, not structured Claude metadata)
	// remains cleanly distinct under uid_raw: and preserves gen=1 passthrough on cold single-turn,
	// while still rotating to gen=2 on account switch A -> B.
	t.Run("genuine_opaque_user_id_remains_distinct", func(t *testing.T) {
		accB := newHandlerOAuthAccount(9963, group.ID, 2, strings.Repeat("cc", 32), "r5-opaque-B")
		opaqueID := "custom-opaque-user-" + uuid.NewString()
		var (
			wireMu sync.Mutex
			wire   wireIdentity
		)
		upstream := r3UpstreamHook(func(req *http.Request) (*http.Response, error) {
			body, err := io.ReadAll(req.Body)
			if err != nil {
				return nil, err
			}
			wireMu.Lock()
			wire = wireIdentity{
				metadata: gjson.GetBytes(body, "metadata.user_id").String(),
				sid:      req.Header.Get("X-Claude-Code-Session-Id"),
			}
			wireMu.Unlock()
			return makeHandlerResp(http.StatusOK, `{"id":"msg_r5_opaque","type":"message","role":"assistant","model":"claude-opus-5-5","content":[{"type":"text","text":"ok"}],"stop_reason":"end_turn","usage":{"input_tokens":10,"output_tokens":2}}`), nil
		})
		hA := buildHandlerR4WithCache(t, group, accA, nil, repository.NewIdentityCache(rdbClient), &handlerR4MPTSettingRepo{}, upstream)
		hB := buildHandlerR4WithCache(t, group, accB, nil, repository.NewIdentityCache(rdbClient), &handlerR4MPTSettingRepo{}, upstream)

		body := fmt.Sprintf(`{"model":"claude-opus-5-5","max_tokens":64,"metadata":{"user_id":%q},"messages":%s}`, opaqueID, single)
		c1, rec1 := makeR2HandlerGinContext(group, messagesPath, body, apiKey)
		c1.Request.Header.Del("X-Claude-Code-Session-Id")
		key := service.ExtractRawOAuthSessionIdentity(c1, []byte(body), nil).ClientSessionKey
		require.Equal(t, fmt.Sprintf("ak:%d|uid_raw:%s", apiKey, opaqueID), key)

		hA.Messages(c1)
		require.Equal(t, http.StatusOK, rec1.Code, rec1.Body.String())
		obs1, err := actor.ObserveOutboundSession(ctx, key)
		require.NoError(t, err)
		require.NotNil(t, obs1)
		require.EqualValues(t, 1, obs1.Gen)
		wireMu.Lock()
		w1 := wire
		wireMu.Unlock()
		require.Equal(t, opaqueID, w1.metadata, "genuine opaque user_id should stay intact on cold gen=1 passthrough")

		// Switching to Account B still rotates to gen=2 and rewrites metadata.user_id
		c2, rec2 := makeR2HandlerGinContext(group, messagesPath, body, apiKey)
		c2.Request.Header.Del("X-Claude-Code-Session-Id")
		hB.Messages(c2)
		require.Equal(t, http.StatusOK, rec2.Code, rec2.Body.String())
		obs2, err := actor.ObserveOutboundSession(ctx, key)
		require.NoError(t, err)
		require.NotNil(t, obs2)
		require.EqualValues(t, accB.ID, obs2.AccountID)
		require.EqualValues(t, 2, obs2.Gen)
		wireMu.Lock()
		w2 := wire
		wireMu.Unlock()
		require.Equal(t, obs2.SessionID, w2.sid)
		require.NotContains(t, w2.metadata, opaqueID)
	})
}

func runHandlerR4RepeatedMessageStartSuite(t *testing.T, rdbAdmin, rdbClient *redis.Client) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	ctx := context.Background()
	actor := service.NewIdentityService(repository.NewIdentityCache(rdbAdmin))
	group := &service.Group{ID: 9920, Hydrated: true, Platform: service.PlatformAnthropic, Status: service.StatusActive}
	account := newHandlerOAuthAccount(9921, group.ID, 1, strings.Repeat("4b", 32), "r4-dup-start")
	const apiKey = 9922

	sse := "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_r4_start_one\",\"type\":\"message\",\"role\":\"assistant\",\"model\":\"claude-opus-5-5\",\"content\":[],\"usage\":{\"input_tokens\":10,\"output_tokens\":1}}}\n\n" +
		"event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_r4_start_two\",\"type\":\"message\",\"role\":\"assistant\",\"model\":\"claude-opus-5-5\",\"content\":[],\"usage\":{\"input_tokens\":10,\"output_tokens\":1}}}\n\n" +
		"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n" +
		"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"ok\"}}\n\n" +
		"event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n" +
		"event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":2}}\n\n" +
		"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"

	h := buildHandlerR4WithCache(t, group, account, nil, repository.NewIdentityCache(rdbClient), nil, r3UpstreamHook(func(_ *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": {"text/event-stream"}},
			Body:       io.NopCloser(strings.NewReader(sse)),
		}, nil
	}))

	c, rec := makeR2HandlerGinContext(group, "/v1/responses", `{"model":"claude-opus-5-5","input":"sample","stream":true}`, apiKey)
	c.Request.Header.Del("X-Claude-Code-Session-Id")
	h.Responses(c)

	var created, completed string
	for _, line := range strings.Split(rec.Body.String(), "\n") {
		if payload, ok := strings.CutPrefix(line, "data: "); ok {
			evt := gjson.Parse(payload)
			switch evt.Get("type").String() {
			case "response.created":
				created = evt.Get("response.id").String()
			case "response.completed":
				completed = evt.Get("response.id").String()
			}
		}
	}
	require.Equal(t, "msg_r4_start_one", created)
	require.Equal(t, "msg_r4_start_one", completed)
	_, anchored, err := actor.LookupResponsesSessionAnchor(ctx, apiKey, created)
	require.NoError(t, err)
	require.True(t, anchored, "emitted anchored response ID must be persisted")
}

func TestHandler_R4_Miniredis_RetryBuildBarrierColdMPTAndRepeatedStart(t *testing.T) {
	mr := miniredis.RunT(t)
	rdbFirst := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	rdbSecond := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() {
		_ = rdbFirst.Close()
		_ = rdbSecond.Close()
	})
	t.Run("retry_advance_during_build", func(t *testing.T) {
		runHandlerR4RetryAdvanceDuringBuildSuite(t, rdbFirst, rdbSecond)
	})
	t.Run("cold_mpt", func(t *testing.T) {
		runHandlerR4ColdMPTSuite(t, rdbSecond, rdbFirst)
	})
	t.Run("repeated_message_start", func(t *testing.T) {
		runHandlerR4RepeatedMessageStartSuite(t, rdbSecond, rdbFirst)
	})
}

func TestHandler_R4_RealRedisSocket_RetryBuildBarrierACLEvalDenialColdMPTAndRepeatedStart(t *testing.T) {
	socket := os.Getenv("PR5_R2_REDIS_SOCKET")
	if socket == "" {
		t.Skip("PR5_R2_REDIS_SOCKET not set; skipping real Redis socket verification")
	}
	rdbFirst := redis.NewClient(&redis.Options{Network: "unix", Addr: socket})
	rdbSecond := redis.NewClient(&redis.Options{Network: "unix", Addr: socket})
	t.Cleanup(func() {
		_ = rdbFirst.Close()
		_ = rdbSecond.Close()
	})
	require.NoError(t, rdbFirst.Ping(context.Background()).Err())
	require.NoError(t, rdbSecond.Ping(context.Background()).Err())

	t.Run("retry_advance_during_build", func(t *testing.T) {
		runHandlerR4RetryAdvanceDuringBuildSuite(t, rdbFirst, rdbSecond)
	})
	t.Run("cold_mpt", func(t *testing.T) {
		runHandlerR4ColdMPTSuite(t, rdbSecond, rdbFirst)
	})
	t.Run("repeated_message_start", func(t *testing.T) {
		runHandlerR4RepeatedMessageStartSuite(t, rdbSecond, rdbFirst)
	})

	// Real Redis 6 ACL denial of EVAL/EVALSHA at retry CAS (after request build) MUST fail closed with 503 and 1 upstream call.
	t.Run("acl_eval_denial_at_retry_cas", func(t *testing.T) {
		gin.SetMode(gin.TestMode)
		for _, ep := range []struct {
			name, path string
			call       func(*GatewayHandler, *gin.Context)
		}{
			{"messages", "/v1/messages", (*GatewayHandler).Messages},
			{"count_tokens", "/v1/messages/count_tokens", (*GatewayHandler).CountTokens},
		} {
			t.Run(ep.name, func(t *testing.T) {
				ctx := context.Background()
				username := "r4retry_perm_" + ep.name
				require.NoError(t, rdbSecond.Do(ctx, "ACL", "SETUSER", username, "reset", "on", ">local-test", "allcommands", "allkeys").Err())
				aclClient := redis.NewClient(&redis.Options{Network: "unix", Addr: socket, Username: username, Password: "local-test"})
				require.NoError(t, aclClient.Ping(ctx).Err())
				t.Cleanup(func() {
					_ = aclClient.Close()
					_ = rdbSecond.Do(context.Background(), "ACL", "DELUSER", username).Err()
				})
				require.NoError(t, rdbSecond.ACLLogReset(ctx).Err())

				group := &service.Group{ID: 9900, Hydrated: true, Platform: service.PlatformAnthropic, Status: service.StatusActive}
				accA := newHandlerOAuthAccount(9901, group.ID, 1, strings.Repeat("3a", 32), "r4-acl-a")
				accB := newHandlerOAuthAccount(9902, group.ID, 2, strings.Repeat("3b", 32), "r4-acl-b")
				actor := service.NewIdentityService(repository.NewIdentityCache(rdbSecond))
				const raw = `{"model":"claude-opus-5-5","max_tokens":64,"messages":[{"role":"user","content":"q1"},{"role":"assistant","content":[{"type":"thinking","thinking":"test","signature":"old"},{"type":"text","text":"a1"}]},{"role":"user","content":"q2"}]}`
				c, rec := makeR2HandlerGinContext(group, ep.path, raw, 9903)
				c.Request.Header.Set("X-Claude-Code-Session-Id", "r4-acl-outage-"+ep.name+"-"+uuid.NewString())
				key := service.ExtractRawOAuthSessionIdentity(c, []byte(raw), nil).ClientSessionKey
				seed, err := actor.ResolveOutboundSessionID(ctx, accA, key, false)
				require.NoError(t, err)
				require.EqualValues(t, 1, seed.Gen)

				var calls atomic.Int32
				hook := r3UpstreamHook(func(req *http.Request) (*http.Response, error) {
					if calls.Add(1) > 1 {
						return makeHandlerResp(http.StatusOK, `{"input_tokens":21}`), nil
					}
					current, err := actor.ObserveOutboundSession(ctx, key)
					require.NoError(t, err)
					require.Equal(t, accB.ID, current.AccountID)
					require.EqualValues(t, 2, current.Gen)
					require.Equal(t, current.SessionID, req.Header.Get("X-Claude-Code-Session-Id"))
					require.NoError(t, rdbSecond.Do(ctx, "ACL", "SETUSER", username, "-eval", "-evalsha").Err())
					return makeHandlerResp(http.StatusBadRequest, `{"type":"error","error":{"type":"invalid_request_error","message":"messages.1.content.0: Invalid signature in thinking block"}}`), nil
				})
				slots := &r2CountingConcurrencyCache{}
				h := buildHandlerR4WithCache(t, group, accB, slots, repository.NewIdentityCache(aclClient), nil, hook)
				ep.call(h, c)

				require.Equal(t, http.StatusServiceUnavailable, rec.Code, rec.Body.String())
				require.Contains(t, rec.Body.String(), "Session binding store unavailable")
				require.Equal(t, int32(1), calls.Load())
				entries, err := rdbSecond.ACLLog(ctx, 10).Result()
				require.NoError(t, err)
				require.Condition(t, func() bool {
					for _, entry := range entries {
						if entry.Username == username && entry.Reason == "command" && strings.HasPrefix(entry.Object, "eval") {
							return true
						}
					}
					return false
				}, "Redis ACL must reject the retry CAS EVAL/EVALSHA command")
				require.Equal(t, slots.accountIn.Load(), slots.accountOut.Load())
				require.Equal(t, slots.userIn.Load(), slots.userOut.Load())
			})
		}
	})
}

func TestHandler_R5_Miniredis_ColdPassthroughAllShapes(t *testing.T) {
	mr := miniredis.RunT(t)
	rdbAdmin := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	rdbClient := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() {
		_ = rdbAdmin.Close()
		_ = rdbClient.Close()
	})
	runHandlerR5ColdPassthroughAllShapesSuite(t, rdbAdmin, rdbClient)
}

func TestHandler_R5_RealRedisSocket_ColdPassthroughAllShapes(t *testing.T) {
	socket := os.Getenv("PR5_R2_REDIS_SOCKET")
	if socket == "" {
		t.Skip("PR5_R2_REDIS_SOCKET not set; skipping real Redis socket verification")
	}
	rdbAdmin := redis.NewClient(&redis.Options{Network: "unix", Addr: socket})
	rdbClient := redis.NewClient(&redis.Options{Network: "unix", Addr: socket})
	t.Cleanup(func() {
		_ = rdbAdmin.Close()
		_ = rdbClient.Close()
	})
	require.NoError(t, rdbAdmin.Ping(context.Background()).Err())
	require.NoError(t, rdbClient.Ping(context.Background()).Err())
	runHandlerR5ColdPassthroughAllShapesSuite(t, rdbAdmin, rdbClient)
}

const (
	handlerR6MessagesOK = `{"id":"msg_r6_dispatch","type":"message","role":"assistant","model":"claude-opus-5-5","content":[{"type":"text","text":"ok"}],"stop_reason":"end_turn","usage":{"input_tokens":10,"output_tokens":2}}`
	handlerR6StreamOK   = "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_r6_dispatch_stream\",\"type\":\"message\",\"role\":\"assistant\",\"model\":\"claude-opus-5-5\",\"content\":[],\"usage\":{\"input_tokens\":10,\"output_tokens\":1}}}\n\n" +
		"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n" +
		"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"ok\"}}\n\n" +
		"event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n" +
		"event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":2}}\n\n" +
		"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"
)

type handlerR6DispatchCache struct {
	service.IdentityCache
	resolves        atomic.Int64
	onFingerprint   func()
	onBeforeResolve func(int64)
	onAfterResolve  func(int64, *service.OutboundSessionResolution, error)
}

func (c *handlerR6DispatchCache) GetFingerprint(ctx context.Context, accountID int64) (*service.Fingerprint, error) {
	if c.onFingerprint != nil {
		c.onFingerprint()
	}
	return c.IdentityCache.GetFingerprint(ctx, accountID)
}

func (c *handlerR6DispatchCache) ResolveAndBindOutboundSession(
	ctx context.Context,
	key string,
	accountID int64,
	initialID string,
	rotatedID string,
	opts service.OutboundSessionResolveOptions,
	ttl time.Duration,
) (*service.OutboundSessionResolution, error) {
	index := c.resolves.Add(1)
	if c.onBeforeResolve != nil {
		c.onBeforeResolve(index)
	}
	out, err := c.IdentityCache.ResolveAndBindOutboundSession(ctx, key, accountID, initialID, rotatedID, opts, ttl)
	if c.onAfterResolve != nil {
		c.onAfterResolve(index, out, err)
	}
	return out, err
}

type handlerR6RotatedAccountRepo struct {
	handlerTestRateLimitAccountRepo
	original, rotated *service.Account
	useRotated        atomic.Bool
	reloads           atomic.Int64
}

func (r *handlerR6RotatedAccountRepo) GetByID(_ context.Context, id int64) (*service.Account, error) {
	if id != r.original.ID {
		return nil, nil
	}
	if r.useRotated.Load() {
		r.reloads.Add(1)
		return r.rotated, nil
	}
	return r.original, nil
}

func buildHandlerR6DispatchHandler(
	t *testing.T,
	group *service.Group,
	account *service.Account,
	identity service.IdentityCache,
	upstream service.HTTPUpstream,
	slots *r2CountingConcurrencyCache,
) (*GatewayHandler, *handlerR6RotatedAccountRepo) {
	t.Helper()
	rotated := newHandlerOAuthAccount(account.ID, group.ID, account.Priority, account.GetClaudeDeviceID(), account.GetExtraString("account_uuid"))
	rotated.Credentials["access_token"] = "fresh-r6-test-token"
	sched := newHandlerTestSchedulerCache(account)
	accounts := &handlerR6RotatedAccountRepo{
		handlerTestRateLimitAccountRepo: handlerTestRateLimitAccountRepo{sched: sched},
		original:                        account,
		rotated:                         rotated,
	}
	cfg := &config.Config{
		RunMode: config.RunModeSimple,
		Gateway: config.GatewayConfig{MaxLineSize: 10 * 1024 * 1024, MaxAccountSwitches: 3},
	}
	settings := service.NewSettingService(&handlerTestSettingRepo{}, cfg)
	current, err := settings.GetAllSettings(context.Background())
	require.NoError(t, err)
	require.NoError(t, settings.UpdateSettings(context.Background(), current))
	concurrency := service.NewConcurrencyService(slots)
	billing := service.NewBillingCacheService(nil, nil, nil, nil, nil, nil, cfg, nil)
	t.Cleanup(billing.Stop)
	gw := service.NewGatewayService(
		accounts,
		&groupMapRepo{fakeGroupRepo: &fakeGroupRepo{}, groups: map[int64]*service.Group{group.ID: group}},
		&handlerTestUsageLogRepo{},
		nil, nil, nil, nil, nil,
		cfg, service.NewSchedulerSnapshotService(sched, nil, nil, nil, nil), concurrency, nil,
		service.NewRateLimitService(accounts, nil, cfg, nil, nil), billing,
		service.NewIdentityService(identity), upstream, &service.DeferredService{},
		nil, nil, nil, nil,
		settings, nil, nil, nil, nil, nil, nil, nil,
	)
	return &GatewayHandler{
		gatewayService:      gw,
		concurrencyHelper:   NewConcurrencyHelper(concurrency, SSEPingFormatClaude, 0),
		billingCacheService: billing,
		cfg:                 cfg,
		maxAccountSwitches:  3,
	}, accounts
}

func handlerR6Resolve(t *testing.T, actor *service.IdentityService, account *service.Account, key string, expectedID int64, expected service.OutboundSessionResolution) service.OutboundSessionResolution {
	t.Helper()
	out, err := actor.ResolveOutboundSessionIDWithOptions(context.Background(), account, key, service.OutboundSessionResolveOptions{
		ExpectedAbsent:       expectedID == 0,
		ExpectedAccountID:    expectedID,
		ExpectedGen:          expected.Gen,
		ExpectedVersionToken: expected.VersionToken,
	})
	require.NoError(t, err)
	return out
}

func handlerR6StartB(t *testing.T, actor *service.IdentityService, a, b *service.Account, key string) service.OutboundSessionResolution {
	t.Helper()
	first := handlerR6Resolve(t, actor, a, key, 0, service.OutboundSessionResolution{})
	second := handlerR6Resolve(t, actor, b, key, a.ID, first)
	require.EqualValues(t, 2, second.Gen)
	return second
}

func handlerR6Bounce(t *testing.T, actor *service.IdentityService, a, b *service.Account, key string, start service.OutboundSessionResolution) service.OutboundSessionResolution {
	t.Helper()
	a3 := handlerR6Resolve(t, actor, a, key, b.ID, start)
	b4 := handlerR6Resolve(t, actor, b, key, a.ID, a3)
	require.EqualValues(t, 4, b4.Gen)
	require.NotEqual(t, start.SessionID, b4.SessionID)
	return b4
}

func handlerR6MessagesBody(sid, model string) string {
	inbound := service.FormatMetadataUserID(strings.Repeat("3b", 32), "", sid, "2.1.332")
	return fmt.Sprintf(`{"model":%q,"max_tokens":64,"metadata":{"user_id":%q},"messages":[{"role":"user","content":"q1"},{"role":"assistant","content":[{"type":"thinking","thinking":"test","signature":"old"},{"type":"text","text":"a1"}]},{"role":"user","content":"q2"}]}`, model, inbound)
}

func handlerR6Wait(t *testing.T, signal <-chan struct{}, reason string) {
	t.Helper()
	select {
	case <-signal:
	case <-time.After(4 * time.Second):
		t.Fatal(reason)
	}
}

func runHandlerR6InitialMimicFingerprintAfterCASSuite(t *testing.T, rdbAdmin, rdbClient *redis.Client) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	actor := service.NewIdentityService(repository.NewIdentityCache(rdbAdmin))
	for _, ep := range []struct {
		path string
		body string
		call func(*GatewayHandler, *gin.Context)
	}{
		{"/v1/messages", "", (*GatewayHandler).Messages},
		{"/v1/chat/completions", `{"model":"claude-opus-5-5","messages":[{"role":"user","content":"hello"}],"stream":false}`, (*GatewayHandler).ChatCompletions},
		{"/v1/responses", `{"model":"claude-opus-5-5","input":"hello","stream":false}`, (*GatewayHandler).Responses},
	} {
		t.Run(ep.path, func(t *testing.T) {
			t.Setenv("SUB2API_DEBUG_GATEWAY_BODY", "")
			t.Setenv("SUB2API_DEBUG_CLAUDE_MIMIC", "")
			group := &service.Group{ID: 99680, Hydrated: true, Platform: service.PlatformAnthropic, Status: service.StatusActive}
			a := newHandlerOAuthAccount(99681, group.ID, 1, strings.Repeat("3a", 32), "")
			b := newHandlerOAuthAccount(99682, group.ID, 2, strings.Repeat("3b", 32), "")
			sid := uuid.NewString()
			raw := ep.body
			if raw == "" {
				raw = handlerR6MessagesBody(sid, "claude-opus-5-5")
			}
			c, rec := makeR2HandlerGinContext(group, ep.path, raw, 99689)
			c.Request.Header.Set("User-Agent", "review-client/1.0")
			c.Request.Header.Set("X-Claude-Code-Session-Id", sid)
			key := service.ExtractRawOAuthSessionIdentity(c, []byte(raw), nil).ClientSessionKey
			start := handlerR6StartB(t, actor, a, b, key)

			var resolved atomic.Bool
			held, resume := make(chan struct{}), make(chan struct{})
			release := sync.OnceFunc(func() { close(resume) })
			cache := &handlerR6DispatchCache{IdentityCache: repository.NewIdentityCache(rdbClient)}
			cache.onAfterResolve = func(index int64, got *service.OutboundSessionResolution, err error) {
				if index == 1 && err == nil && got != nil && got.VersionToken == start.VersionToken {
					resolved.Store(true)
				}
			}
			pause := sync.OnceFunc(func() { close(held); <-resume })
			cache.onFingerprint = func() {
				if resolved.Load() {
					pause()
				}
			}
			var (
				sentMu sync.Mutex
				sent   []string
			)
			upstream := r3UpstreamHook(func(req *http.Request) (*http.Response, error) {
				sentMu.Lock()
				sent = append(sent, req.Header.Get("X-Claude-Code-Session-Id"))
				sentMu.Unlock()
				if ep.path == "/v1/messages" {
					return makeHandlerResp(http.StatusOK, handlerR6MessagesOK), nil
				}
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Content-Type": {"text/event-stream"}},
					Body:       io.NopCloser(strings.NewReader(handlerR6StreamOK)),
				}, nil
			})
			slots := &r2CountingConcurrencyCache{}
			h, _ := buildHandlerR6DispatchHandler(t, group, b, cache, upstream, slots)
			done := make(chan struct{})
			go func() { defer close(done); ep.call(h, c) }()
			defer func() {
				release()
				select {
				case <-done:
				case <-time.After(4 * time.Second):
				}
			}()

			handlerR6Wait(t, held, "did not hit the later fingerprint lookup after initial CAS")
			_ = handlerR6Bounce(t, actor, a, b, key, start)
			release()
			handlerR6Wait(t, done, "handler timed out after the fingerprint lookup resumed")

			require.Equal(t, http.StatusServiceUnavailable, rec.Code, rec.Body.String())
			sentMu.Lock()
			gotSent := append([]string(nil), sent...)
			sentMu.Unlock()
			require.Empty(t, gotSent, "initial mimicry must not dispatch stale SID after binding advances during fingerprint lookup")
			require.Equal(t, slots.accountIn.Load(), slots.accountOut.Load())
			require.Equal(t, slots.userIn.Load(), slots.userOut.Load())
		})
	}
}

func runHandlerR6DispatchCASContextLockSuite(t *testing.T, rdbAdmin, rdbClient *redis.Client) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	actor := service.NewIdentityService(repository.NewIdentityCache(rdbAdmin))

	t.Run("signature_retry_zero_post_cas_gin_lock", func(t *testing.T) {
		t.Setenv("SUB2API_DEBUG_GATEWAY_BODY", "")
		group := &service.Group{ID: 99680, Hydrated: true, Platform: service.PlatformAnthropic, Status: service.StatusActive}
		a := newHandlerOAuthAccount(99681, group.ID, 1, strings.Repeat("3a", 32), "")
		b := newHandlerOAuthAccount(99682, group.ID, 2, strings.Repeat("3b", 32), "")
		sid := uuid.NewString()
		raw := handlerR6MessagesBody(sid, "claude-opus-5-5")
		c, rec := makeR2HandlerGinContext(group, "/v1/messages", raw, 99689)
		c.Request.Header.Set("X-Claude-Code-Session-Id", sid)
		key := service.ExtractRawOAuthSessionIdentity(c, []byte(raw), nil).ClientSessionKey
		start := handlerR6StartB(t, actor, a, b, key)

		field := reflect.ValueOf(c).Elem().FieldByName("mu")
		require.Equal(t, reflect.TypeFor[sync.RWMutex](), field.Type())
		mu := (*sync.RWMutex)(unsafe.Pointer(field.UnsafeAddr()))
		var armed, locked atomic.Bool
		unlock := func() {
			if locked.CompareAndSwap(true, false) {
				mu.Unlock()
			}
		}
		defer unlock()

		type casResult struct {
			out *service.OutboundSessionResolution
			err error
		}
		casDone := make(chan casResult, 1)
		casOnly := sync.OnceFunc(func() { mu.Lock(); locked.Store(true) })
		cache := &handlerR6DispatchCache{IdentityCache: repository.NewIdentityCache(rdbClient)}
		cache.onBeforeResolve = func(_ int64) {
			if armed.Load() {
				casOnly()
			}
		}
		cache.onAfterResolve = func(_ int64, got *service.OutboundSessionResolution, err error) {
			if armed.Load() && locked.Load() {
				select {
				case casDone <- casResult{got, err}:
				default:
				}
			}
		}

		secondSend := make(chan struct{})
		var (
			sentMu sync.Mutex
			sent   []string
		)
		upstream := r3UpstreamHook(func(req *http.Request) (*http.Response, error) {
			sentMu.Lock()
			sent = append(sent, req.Header.Get("X-Claude-Code-Session-Id"))
			n := len(sent)
			sentMu.Unlock()
			if n == 1 {
				armed.Store(true)
				return makeHandlerResp(http.StatusBadRequest, `{"type":"error","error":{"type":"invalid_request_error","message":"messages.1.content.0: Invalid signature in thinking block"}}`), nil
			}
			close(secondSend)
			return makeHandlerResp(http.StatusOK, handlerR6MessagesOK), nil
		})
		slots := &r2CountingConcurrencyCache{}
		h, _ := buildHandlerR6DispatchHandler(t, group, b, cache, upstream, slots)
		done := make(chan struct{})
		go func() { defer close(done); h.Messages(c) }()
		defer func() {
			unlock()
			select {
			case <-done:
			case <-time.After(4 * time.Second):
			}
		}()

		select {
		case check := <-casDone:
			require.NoError(t, check.err)
			require.NotNil(t, check.out)
			require.Equal(t, start.VersionToken, check.out.VersionToken)
		case <-time.After(4 * time.Second):
			t.Fatal("signature retry did not complete its Redis CAS")
		}

		select {
		case <-secondSend:
			unlock()
			handlerR6Wait(t, done, "retry did not complete")
			require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
			require.Equal(t, slots.accountIn.Load(), slots.accountOut.Load())
			require.Equal(t, slots.userIn.Load(), slots.userOut.Load())
		case <-time.After(200 * time.Millisecond):
			unlock()
			t.Fatal("post-CAS execution blocked on Gin keys mutex before DoWithTLS")
		}
	})

	t.Run("initial_dispatch_zero_post_cas_gin_lock", func(t *testing.T) {
		for _, ua := range []struct{ name, val string }{
			{"passthrough", "claude-cli/2.1.332 (external, cli)"},
			{"mimicry", "review-client/1.0"},
		} {
			t.Run(ua.name, func(t *testing.T) {
				t.Setenv("SUB2API_DEBUG_GATEWAY_BODY", "")
				group := &service.Group{ID: 99680, Hydrated: true, Platform: service.PlatformAnthropic, Status: service.StatusActive}
				a := newHandlerOAuthAccount(99681, group.ID, 1, strings.Repeat("3a", 32), "")
				b := newHandlerOAuthAccount(99682, group.ID, 2, strings.Repeat("3b", 32), "")
				sid := uuid.NewString()
				raw := handlerR6MessagesBody(sid, "claude-opus-5-5")
				c, rec := makeR2HandlerGinContext(group, "/v1/messages", raw, 99689)
				c.Request.Header.Set("User-Agent", ua.val)
				c.Request.Header.Set("X-Claude-Code-Session-Id", sid)
				key := service.ExtractRawOAuthSessionIdentity(c, []byte(raw), nil).ClientSessionKey
				start := handlerR6StartB(t, actor, a, b, key)

				field := reflect.ValueOf(c).Elem().FieldByName("mu")
				require.Equal(t, reflect.TypeFor[sync.RWMutex](), field.Type())
				mu := (*sync.RWMutex)(unsafe.Pointer(field.UnsafeAddr()))
				var locked atomic.Bool
				unlock := func() {
					if locked.CompareAndSwap(true, false) {
						mu.Unlock()
					}
				}
				defer unlock()

				casDone := make(chan error, 1)
				lockFinal := sync.OnceFunc(func() { mu.Lock(); locked.Store(true) })
				cache := &handlerR6DispatchCache{IdentityCache: repository.NewIdentityCache(rdbClient)}
				cache.onBeforeResolve = func(index int64) {
					if index == 2 {
						lockFinal()
					}
				}
				cache.onAfterResolve = func(index int64, got *service.OutboundSessionResolution, err error) {
					if index == 2 && locked.Load() {
						if err != nil {
							casDone <- err
							return
						}
						if got == nil || got.VersionToken != start.VersionToken {
							casDone <- fmt.Errorf("unexpected resolution %+v", got)
							return
						}
						casDone <- nil
					}
				}

				firstSend := make(chan struct{})
				upstream := r3UpstreamHook(func(_ *http.Request) (*http.Response, error) {
					close(firstSend)
					return makeHandlerResp(http.StatusOK, handlerR6MessagesOK), nil
				})
				slots := &r2CountingConcurrencyCache{}
				h, _ := buildHandlerR6DispatchHandler(t, group, b, cache, upstream, slots)
				done := make(chan struct{})
				go func() { defer close(done); h.Messages(c) }()
				defer func() {
					unlock()
					select {
					case <-done:
					case <-time.After(4 * time.Second):
					}
				}()

				select {
				case err := <-casDone:
					require.NoError(t, err)
				case <-time.After(4 * time.Second):
					t.Fatal("initial dispatch did not reach final Redis CAS")
				}

				select {
				case <-firstSend:
					unlock()
					handlerR6Wait(t, done, "initial request did not complete")
					require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
					require.Equal(t, slots.accountIn.Load(), slots.accountOut.Load())
					require.Equal(t, slots.userIn.Load(), slots.userOut.Load())
				case <-time.After(200 * time.Millisecond):
					unlock()
					t.Fatal("initial dispatch blocked on Gin keys mutex after final Redis CAS")
				}
			})
		}
	})
}

func TestHandler_R6_Miniredis_InitialMimicFingerprintAfterCAS(t *testing.T) {
	mr := miniredis.RunT(t)
	rdbAdmin := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	rdbClient := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() {
		_ = rdbAdmin.Close()
		_ = rdbClient.Close()
	})
	runHandlerR6InitialMimicFingerprintAfterCASSuite(t, rdbAdmin, rdbClient)
}

func TestHandler_R6_RealRedisSocket_InitialMimicFingerprintAfterCAS(t *testing.T) {
	socket := os.Getenv("PR5_R2_REDIS_SOCKET")
	if socket == "" {
		t.Skip("PR5_R2_REDIS_SOCKET not set; skipping real Redis socket verification")
	}
	rdbAdmin := redis.NewClient(&redis.Options{Network: "unix", Addr: socket})
	rdbClient := redis.NewClient(&redis.Options{Network: "unix", Addr: socket})
	t.Cleanup(func() {
		_ = rdbAdmin.Close()
		_ = rdbClient.Close()
	})
	require.NoError(t, rdbAdmin.Ping(context.Background()).Err())
	require.NoError(t, rdbClient.Ping(context.Background()).Err())
	runHandlerR6InitialMimicFingerprintAfterCASSuite(t, rdbAdmin, rdbClient)
}

func TestHandler_R6_Miniredis_DispatchCASContextLock(t *testing.T) {
	mr := miniredis.RunT(t)
	rdbAdmin := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	rdbClient := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() {
		_ = rdbAdmin.Close()
		_ = rdbClient.Close()
	})
	runHandlerR6DispatchCASContextLockSuite(t, rdbAdmin, rdbClient)
}

func TestHandler_R6_RealRedisSocket_DispatchCASContextLock(t *testing.T) {
	socket := os.Getenv("PR5_R2_REDIS_SOCKET")
	if socket == "" {
		t.Skip("PR5_R2_REDIS_SOCKET not set; skipping real Redis socket verification")
	}
	rdbAdmin := redis.NewClient(&redis.Options{Network: "unix", Addr: socket})
	rdbClient := redis.NewClient(&redis.Options{Network: "unix", Addr: socket})
	t.Cleanup(func() {
		_ = rdbAdmin.Close()
		_ = rdbClient.Close()
	})
	require.NoError(t, rdbAdmin.Ping(context.Background()).Err())
	require.NoError(t, rdbClient.Ping(context.Background()).Err())
	runHandlerR6DispatchCASContextLockSuite(t, rdbAdmin, rdbClient)
}
