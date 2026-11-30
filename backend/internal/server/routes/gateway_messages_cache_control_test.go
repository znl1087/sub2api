package routes

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Wei-Shaw/sub2api/internal/config"
	"github.com/Wei-Shaw/sub2api/internal/handler"
	"github.com/Wei-Shaw/sub2api/internal/pkg/ctxkey"
	"github.com/Wei-Shaw/sub2api/internal/pkg/tlsfingerprint"
	servermiddleware "github.com/Wei-Shaw/sub2api/internal/server/middleware"
	"github.com/Wei-Shaw/sub2api/internal/service"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

type messagesCacheControlAccountRepo struct {
	service.AccountRepository
	account service.Account
}

func (r *messagesCacheControlAccountRepo) ListSchedulableByGroupIDAndPlatforms(context.Context, int64, []string) ([]service.Account, error) {
	return []service.Account{r.account}, nil
}

type messagesCacheControlUpstream struct {
	request *http.Request
	body    []byte
}

func (u *messagesCacheControlUpstream) Do(req *http.Request, _ string, _ int64, _ int) (*http.Response, error) {
	defer req.Body.Close()
	body, err := io.ReadAll(req.Body)
	if err != nil {
		return nil, err
	}
	u.request, u.body = req, body
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": {"application/json"}, "X-Request-Id": {"req_cache_test"}},
		Body: io.NopCloser(strings.NewReader(`{
			"id":"msg_cache_test", "type":"message", "role":"assistant", "model":"claude-sonnet-4-6",
			"content":[{"type":"text","text":"Paris"}], "stop_reason":"end_turn", "stop_sequence":null,
			"usage":{"input_tokens":24,"output_tokens":1}
		}`)),
	}, nil
}

func (u *messagesCacheControlUpstream) DoWithTLS(req *http.Request, proxy string, accountID int64, concurrency int, _ *tlsfingerprint.Profile) (*http.Response, error) {
	return u.Do(req, proxy, accountID, concurrency)
}

func TestGatewayRoutesAnthropicAPIKeyMessagesPreservesCacheControl(t *testing.T) {
	gin.SetMode(gin.TestMode)

	const messagesPath = "/v1/messages"
	group := &service.Group{ID: 1, Platform: service.PlatformAnthropic, Status: service.StatusActive, Hydrated: true}
	user := &service.User{ID: 2, Status: service.StatusActive}
	apiKey := &service.APIKey{ID: 3, UserID: user.ID, User: user, GroupID: &group.ID, Group: group, Status: service.StatusActive}
	accounts := &messagesCacheControlAccountRepo{account: service.Account{
		ID: 4, Platform: service.PlatformAnthropic, Type: service.AccountTypeAPIKey,
		Status: service.StatusActive, Schedulable: true, Concurrency: 1,
		Credentials: map[string]any{"api_key": "synthetic-upstream-key", "base_url": "https://anthropic.invalid"},
	}}
	upstream := &messagesCacheControlUpstream{}
	cfg := &config.Config{
		RunMode: config.RunModeSimple,
		Gateway: config.GatewayConfig{MaxBodySize: 1 << 20},
	}
	billingCache := service.NewBillingCacheService(nil, nil, nil, nil, nil, nil, cfg, nil)
	t.Cleanup(billingCache.Stop)
	gateway := service.NewGatewayService(
		accounts, nil, nil, nil, nil, nil, nil, nil, cfg,
		nil, nil, service.NewBillingService(cfg, nil), &service.RateLimitService{}, nil, nil,
		upstream, &service.DeferredService{}, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil,
	)
	h := &handler.Handlers{
		Gateway: handler.NewGatewayHandler(gateway, nil, nil, nil, nil, service.NewConcurrencyService(nil),
			billingCache, nil, nil, nil, nil, nil, nil, cfg, nil),
		OpenAIGateway: &handler.OpenAIGatewayHandler{},
		AsyncImage:    handler.NewAsyncImageHandler(nil, nil),
	}
	router := gin.New()
	auth := servermiddleware.APIKeyAuthMiddleware(func(c *gin.Context) {
		c.Set(string(servermiddleware.ContextKeyAPIKey), apiKey)
		c.Set(string(servermiddleware.ContextKeyUser), servermiddleware.AuthSubject{UserID: user.ID})
		c.Request = c.Request.WithContext(context.WithValue(c.Request.Context(), ctxkey.Group, group))
		c.Next()
	})
	RegisterGatewayRoutes(router, h, auth, nil, nil, nil, nil, nil, cfg)

	const (
		fiveMinutes = `,"cache_control":{"type":"ephemeral","ttl":"5m"}`
		oneHour     = `,"cache_control":{"type":"ephemeral","ttl":"1h"}`
		omittedTTL  = `,"cache_control":{"type":"ephemeral"}`
		request     = `{
			"model":"claude-sonnet-4-6",
			"max_tokens":64%s,
			"tools":[{"name":"lookup_city","input_schema":{"type":"object","properties":{}}%s}],
			"system":[{"type":"text","text":"Answer concisely."%s}],
			"messages":[{"role":"user","content":[
				{"type":"text","text":"The example city is Paris."%s},
				{"type":"text","text":"What city was given?"}
			]}]
		}`
	)
	for _, tc := range []struct {
		name                             string
		automatic, tool, system, message string
	}{
		{name: "automatic_5m", automatic: fiveMinutes},
		{name: "automatic_1h", automatic: oneHour},
		{name: "automatic_ttl_omitted", automatic: omittedTTL},
		{name: "blocks_5m", tool: fiveMinutes, system: fiveMinutes, message: fiveMinutes},
		{name: "blocks_1h", tool: oneHour, system: oneHour, message: oneHour},
		{name: "blocks_ttl_omitted", tool: omittedTTL, system: omittedTTL, message: omittedTTL},
		// Anthropic processes tools, system, then messages. The 1h breakpoint
		// comes first, and automatic caching applies to the final text block.
		{name: "automatic_and_blocks", automatic: omittedTTL, tool: oneHour, system: fiveMinutes, message: omittedTTL},
		{name: "no_cache_control"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			*upstream = messagesCacheControlUpstream{}
			body := fmt.Sprintf(request, tc.automatic, tc.tool, tc.system, tc.message)
			req := httptest.NewRequest(http.MethodPost, messagesPath, strings.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Anthropic-Version", "2023-06-01")
			w := httptest.NewRecorder()
			router.ServeHTTP(w, req)

			require.Equal(t, http.StatusOK, w.Code, w.Body.String())
			require.NotNil(t, upstream.request)
			require.Equal(t, http.MethodPost, upstream.request.Method)
			require.Equal(t, messagesPath, upstream.request.URL.Path)
			require.JSONEq(t, body, string(upstream.body))
		})
	}
}
