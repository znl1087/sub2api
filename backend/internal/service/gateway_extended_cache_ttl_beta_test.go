//go:build unit

package service

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Wei-Shaw/sub2api/internal/config"
	"github.com/Wei-Shaw/sub2api/internal/pkg/claude"
	"github.com/Wei-Shaw/sub2api/internal/pkg/claude/firstparty"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

const (
	extendedTTLTestBody5m = `{"model":"claude-sonnet-5","system":[{"type":"text","text":"sys","cache_control":{"type":"ephemeral","ttl":"5m"}}],"messages":[{"role":"user","content":"hi"}]}`
	extendedTTLTestBody1h = `{"model":"claude-sonnet-5","system":[{"type":"text","text":"sys","cache_control":{"type":"ephemeral","ttl":"1h"}}],"messages":[{"role":"user","content":"hi"}]}`
)

func extendedTTLTestOAuthAccount() *Account {
	return &Account{
		ID: 901, Name: "claude-oauth", Platform: PlatformAnthropic, Type: AccountTypeOAuth,
		Status: StatusActive, Schedulable: true, Concurrency: 1,
		Credentials: map[string]any{"access_token": "oauth-token"},
	}
}

func extendedTTLDropSet() map[string]struct{} {
	return map[string]struct{}{claude.BetaExtendedCacheTTL: {}}
}

// count_tokens 透传 OAuth + 客户端未传 anthropic-beta：body 含 1h 时不能提前返回
// CountTokensBetaHeader 而漏掉 extended-cache-ttl。
func TestComputeFinalCountTokensAnthropicBeta_NoClientBetaFollowsBodyTTL(t *testing.T) {
	s := &GatewayService{}
	h := http.Header{}
	h.Set("User-Agent", "claude-cli/2.1.311 (external, cli)")

	beta5m, shouldSet := s.computeFinalCountTokensAnthropicBeta("oauth", false, "claude-sonnet-5", h, []byte(extendedTTLTestBody5m), nil)
	require.True(t, shouldSet)
	require.Equal(t, claude.CountTokensBetaHeader, beta5m, "5m body 维持原有默认集合")

	beta1h, shouldSet := s.computeFinalCountTokensAnthropicBeta("oauth", false, "claude-sonnet-5", h, []byte(extendedTTLTestBody1h), nil)
	require.True(t, shouldSet)
	require.True(t, containsBetaToken(beta1h, claude.BetaExtendedCacheTTL), "1h body 必须带 extended-cache-ttl: %s", beta1h)
	require.True(t, containsBetaToken(beta1h, claude.BetaTokenCounting))
	require.True(t, containsBetaToken(beta1h, claude.BetaOAuth))

	dropped, _ := s.computeFinalCountTokensAnthropicBeta("oauth", false, "claude-sonnet-5", h, []byte(extendedTTLTestBody1h), extendedTTLDropSet())
	require.False(t, containsBetaToken(dropped, claude.BetaExtendedCacheTTL), "effectiveDropSet 优先: %s", dropped)
	require.True(t, containsBetaToken(dropped, claude.BetaTokenCounting))
}

// mimic 路径（messages + count_tokens）同样按最终 body 决定：5m 不带，1h 必带，
// 客户端显式传参保留，effectiveDropSet 始终优先。
func TestComputeFinalAnthropicBeta_MimicFollowsBodyTTL(t *testing.T) {
	s := &GatewayService{}
	h := http.Header{}
	h.Set("User-Agent", "some-sdk/1.0")
	explicit := h.Clone()
	explicit.Set("anthropic-beta", claude.BetaExtendedCacheTTL)
	profileWithoutExtended := dropBetaTokens(claude.FullClaudeCodeMimicryBetas(), claude.BetaExtendedCacheTTL)

	compute := map[string]func(headers http.Header, body string, drop map[string]struct{}, override ...[]string) string{
		"messages": func(headers http.Header, body string, drop map[string]struct{}, override ...[]string) string {
			beta, shouldSet := s.computeFinalAnthropicBeta("oauth", true, "claude-sonnet-5", headers, []byte(body), drop, override...)
			require.True(t, shouldSet)
			return beta
		},
		"count_tokens": func(headers http.Header, body string, drop map[string]struct{}, override ...[]string) string {
			beta, shouldSet := s.computeFinalCountTokensAnthropicBeta("oauth", true, "claude-sonnet-5", headers, []byte(body), drop, override...)
			require.True(t, shouldSet)
			require.True(t, containsBetaToken(beta, claude.BetaTokenCounting))
			return beta
		},
	}
	for name, run := range compute {
		t.Run(name, func(t *testing.T) {
			require.True(t, containsBetaToken(strings.Join(claude.FullClaudeCodeMimicryBetas(), ","), claude.BetaExtendedCacheTTL), "前提：mimic 基础集合自带该 token")

			beta5m := run(h, extendedTTLTestBody5m, nil)
			require.False(t, containsBetaToken(beta5m, claude.BetaExtendedCacheTTL), "5m body 不得带: %s", beta5m)
			require.True(t, containsBetaToken(beta5m, claude.BetaOAuth))

			require.True(t, containsBetaToken(run(h, extendedTTLTestBody1h, nil), claude.BetaExtendedCacheTTL), "1h body 必须带")
			require.True(t, containsBetaToken(run(h, extendedTTLTestBody1h, nil, profileWithoutExtended), claude.BetaExtendedCacheTTL), "版本 profile 不含该 token 时 1h body 也要补齐")
			require.True(t, containsBetaToken(run(explicit, extendedTTLTestBody5m, nil), claude.BetaExtendedCacheTTL), "客户端显式传参保留")

			require.False(t, containsBetaToken(run(h, extendedTTLTestBody1h, extendedTTLDropSet()), claude.BetaExtendedCacheTTL), "effectiveDropSet 优先于 1h body")
			require.False(t, containsBetaToken(run(explicit, extendedTTLTestBody5m, extendedTTLDropSet()), claude.BetaExtendedCacheTTL), "effectiveDropSet 优先于客户端显式传参")
		})
	}
}

func TestReconcileExtendedCacheTTLBetaTokens(t *testing.T) {
	base := []string{"a", claude.BetaExtendedCacheTTL, "b"}
	require.Equal(t, []string{"a", "b"}, reconcileExtendedCacheTTLBetaTokens(base, false))
	require.Equal(t, base, reconcileExtendedCacheTTLBetaTokens(base, true), "已有时保持 canonical 位置")
	require.Equal(t, []string{"a", "b", claude.BetaExtendedCacheTTL}, reconcileExtendedCacheTTLBetaTokens([]string{"a", "b"}, true))
	require.Equal(t, []string{"a", claude.BetaExtendedCacheTTL, "b"}, base, "入参不得被改写")
}

func extendedTTLTestBuildMessages(t *testing.T, c *gin.Context, body []byte) *http.Request {
	t.Helper()
	svc := &GatewayService{cfg: &config.Config{}}
	req, _, err := svc.buildUpstreamRequest(context.Background(), c, extendedTTLTestOAuthAccount(), body, "oauth-token", "oauth", "claude-sonnet-5", false, true)
	require.NoError(t, err)
	return req
}

// 第一方整形关闭（gin context 里没有信封状态）时的 mimic Messages：出站头只看最终 body。
func TestBuildUpstreamRequest_MimicWithoutFirstPartyShapingFollowsBodyTTL(t *testing.T) {
	gin.SetMode(gin.TestMode)
	newCtx := func() *gin.Context {
		c, _ := gin.CreateTestContext(httptest.NewRecorder())
		c.Request = httptest.NewRequest(http.MethodPost, "/v1/messages", nil)
		c.Request.Header.Set("User-Agent", "some-sdk/1.0")
		return c
	}

	req5m := extendedTTLTestBuildMessages(t, newCtx(), []byte(extendedTTLTestBody5m))
	require.False(t, containsBetaToken(getHeaderRaw(req5m.Header, "anthropic-beta"), claude.BetaExtendedCacheTTL), "5m body 不得带: %s", getHeaderRaw(req5m.Header, "anthropic-beta"))

	req1h := extendedTTLTestBuildMessages(t, newCtx(), []byte(extendedTTLTestBody1h))
	require.True(t, containsBetaToken(getHeaderRaw(req1h.Header, "anthropic-beta"), claude.BetaExtendedCacheTTL))
}

// 信封阶段看到 1h 断点（state.OneHour=true），随后 compaction 把断点降回 5m：
// 出站头必须按最终 body 判定，不能沿用过时的 state.OneHour。
func TestBuildUpstreamRequest_CompactionDowngradeDropsExtendedCacheTTL(t *testing.T) {
	gin.SetMode(gin.TestMode)
	compactionBody := []byte(`{"model":"claude-sonnet-5","system":[{"type":"text","text":"sys","cache_control":{"type":"ephemeral","ttl":"1h"}}],"messages":[{"role":"user","content":[{"type":"text","text":"` +
		`CRITICAL: Respond with TEXT ONLY. Do NOT call any tools.\n\nSummarize the conversation."}]}]}`)
	require.True(t, isClaudeCodeCompactionRequest(compactionBody))

	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/messages", nil)
	c.Request.Header.Set("User-Agent", "some-sdk/1.0")

	svc := &GatewayService{cfg: &config.Config{}}
	enveloped := svc.applyClaudeFirstPartyEnvelope(context.Background(), c, extendedTTLTestOAuthAccount(), compactionBody, "claude-sonnet-5", true)
	state := firstPartyStateFrom(c)
	require.NotNil(t, state, "前提：第一方信封已生效")
	require.True(t, state.OneHour, "前提：信封阶段看到的是 1h 断点")

	// 与 Forward 同序：信封之后才做全局 1h 注入，compaction 请求在这里被写成 5m。
	final := injectAnthropicCacheControlTTL1h(enveloped)
	require.False(t, firstparty.HasLongTTL(final), "前提：最终 body 已无 1h 断点")

	req := extendedTTLTestBuildMessages(t, c, final)
	beta := getHeaderRaw(req.Header, "anthropic-beta")
	require.False(t, containsBetaToken(beta, claude.BetaExtendedCacheTTL), "过时的 state.OneHour 不得让 5m body 带上 extended-cache-ttl: %s", beta)

	// 对照：未降级的普通请求仍然带。
	c2, _ := gin.CreateTestContext(httptest.NewRecorder())
	c2.Request = httptest.NewRequest(http.MethodPost, "/v1/messages", nil)
	c2.Request.Header.Set("User-Agent", "some-sdk/1.0")
	normal := svc.applyClaudeFirstPartyEnvelope(context.Background(), c2, extendedTTLTestOAuthAccount(), []byte(extendedTTLTestBody1h), "claude-sonnet-5", true)
	normal = injectAnthropicCacheControlTTL1h(normal)
	require.True(t, firstparty.HasLongTTL(normal))
	reqNormal := extendedTTLTestBuildMessages(t, c2, normal)
	require.True(t, containsBetaToken(getHeaderRaw(reqNormal.Header, "anthropic-beta"), claude.BetaExtendedCacheTTL))
}

// count_tokens 与 Forward 同序执行全局 1h 注入：开关打开时出站 body 为 1h 且头带
// extended-cache-ttl，关闭时保持 5m 且头不带。
func TestForwardCountTokens_GlobalCacheTTL1hInjectionSwitch(t *testing.T) {
	gin.SetMode(gin.TestMode)
	run := func(t *testing.T, injection string, claudeCodeClient bool) (*http.Request, []byte) {
		t.Helper()
		resetGatewayForwardingSettingsCacheForTest(t)
		upstream := &anthropicHTTPUpstreamRecorder{resp: &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{"application/json"}},
			Body:       io.NopCloser(strings.NewReader(`{"input_tokens":42}`)),
		}}
		svc := &GatewayService{
			cfg:              &config.Config{Gateway: config.GatewayConfig{MaxLineSize: defaultMaxLineSize}},
			httpUpstream:     upstream,
			rateLimitService: &RateLimitService{},
			settingService: NewSettingService(&gatewayTTLSettingRepo{data: map[string]string{
				SettingKeyEnableAnthropicCacheTTL1hInjection: injection,
			}}, &config.Config{}),
		}
		c, _ := gin.CreateTestContext(httptest.NewRecorder())
		c.Request = httptest.NewRequest(http.MethodPost, "/v1/messages/count_tokens", nil)
		ctx := context.Background()
		if claudeCodeClient {
			// 真 Claude Code 透传，且客户端未传 anthropic-beta。
			c.Request.Header.Set("User-Agent", "claude-cli/2.1.311 (external, cli)")
			ctx = SetClaudeCodeClient(ctx, true)
		} else {
			c.Request.Header.Set("User-Agent", "some-sdk/1.0")
		}
		parsed := &ParsedRequest{Body: NewRequestBodyRef([]byte(extendedTTLTestBody5m)), Model: "claude-sonnet-5"}

		require.NoError(t, svc.ForwardCountTokens(ctx, c, extendedTTLTestOAuthAccount(), parsed))
		require.NotNil(t, upstream.lastReq)
		return upstream.lastReq, upstream.lastBody
	}

	for _, client := range []struct {
		name       string
		claudeCode bool
	}{{"claude code passthrough without client beta", true}, {"mimic", false}} {
		t.Run(client.name, func(t *testing.T) {
			req, body := run(t, "true", client.claudeCode)
			require.Equal(t, "1h", gjson.GetBytes(body, "system.0.cache_control.ttl").String(), "开关打开：count_tokens 出站 body 应被注入 1h")
			beta := getHeaderRaw(req.Header, "anthropic-beta")
			require.True(t, containsBetaToken(beta, claude.BetaExtendedCacheTTL), "1h body 必须带 extended-cache-ttl: %s", beta)
			require.True(t, containsBetaToken(beta, claude.BetaTokenCounting))

			req, body = run(t, "false", client.claudeCode)
			require.False(t, firstparty.HasLongTTL(body), "开关关闭：出站 body 不得出现 1h 断点")
			beta = getHeaderRaw(req.Header, "anthropic-beta")
			require.False(t, containsBetaToken(beta, claude.BetaExtendedCacheTTL), "无 1h body 不得带 extended-cache-ttl: %s", beta)
		})
	}
}
