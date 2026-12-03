//go:build unit

package handler

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/config"
	"github.com/Wei-Shaw/sub2api/internal/pkg/claude"
	"github.com/Wei-Shaw/sub2api/internal/pkg/ctxkey"
	"github.com/Wei-Shaw/sub2api/internal/pkg/tlsfingerprint"
	middleware "github.com/Wei-Shaw/sub2api/internal/server/middleware"
	"github.com/Wei-Shaw/sub2api/internal/service"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

var handlerTestUUIDv4Re = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

type handlerTestIdentityCache struct {
	mu              sync.Mutex
	fingerprints    map[int64]*service.Fingerprint
	maskedSessions  map[int64]string
	sessionBindings map[string]*service.OutboundSessionBinding
	sessionErr      error
}

func newHandlerTestIdentityCache() *handlerTestIdentityCache {
	return &handlerTestIdentityCache{
		fingerprints:    make(map[int64]*service.Fingerprint),
		maskedSessions:  make(map[int64]string),
		sessionBindings: make(map[string]*service.OutboundSessionBinding),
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

func (c *handlerTestIdentityCache) ResolveAndBindOutboundSession(
	_ context.Context,
	sessionKey string,
	accountID int64,
	initialUUID string,
	rotatedUUID string,
	forceRotate bool,
	_ time.Duration,
) (*service.OutboundSessionResolution, error) {
	c.mu.Lock()
	err := c.sessionErr
	c.mu.Unlock()
	if err != nil {
		return nil, err
	}
	return service.ResolveAndBindOutboundSessionInMemory(&c.mu, c.sessionBindings, sessionKey, accountID, initialUUID, rotatedUUID, forceRotate), nil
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
