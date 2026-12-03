package service

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/config"
	"github.com/Wei-Shaw/sub2api/internal/pkg/claude"
	"github.com/Wei-Shaw/sub2api/internal/pkg/tlsfingerprint"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

var uuidv4Pattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

type noopRateLimitAccountRepo struct {
	AccountRepository
}

func (r *noopRateLimitAccountRepo) SetRateLimited(context.Context, int64, time.Time) error {
	return nil
}
func (r *noopRateLimitAccountRepo) UpdateSessionWindow(context.Context, int64, *time.Time, *time.Time, string) error {
	return nil
}
func (r *noopRateLimitAccountRepo) SetOverloaded(context.Context, int64, time.Time) error {
	return nil
}
func (r *noopRateLimitAccountRepo) SetError(context.Context, int64, string) error {
	return nil
}
func (r *noopRateLimitAccountRepo) SetTempUnschedulable(context.Context, int64, time.Time, string) error {
	return nil
}
func (r *noopRateLimitAccountRepo) UpdateExtra(context.Context, int64, map[string]any) error {
	return nil
}

type sequencedClaudeUpstream struct {
	mu        sync.Mutex
	responses []*http.Response
	requests  []*http.Request
	bodies    [][]byte
}

func (u *sequencedClaudeUpstream) Do(req *http.Request, _ string, _ int64, _ int) (*http.Response, error) {
	return u.handle(req)
}

func (u *sequencedClaudeUpstream) DoWithTLS(req *http.Request, _ string, _ int64, _ int, _ *tlsfingerprint.Profile) (*http.Response, error) {
	return u.handle(req)
}

func (u *sequencedClaudeUpstream) handle(req *http.Request) (*http.Response, error) {
	var bodyBytes []byte
	if req.Body != nil {
		bodyBytes, _ = io.ReadAll(req.Body)
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	idx := len(u.requests)
	u.requests = append(u.requests, req.Clone(req.Context()))
	u.bodies = append(u.bodies, bodyBytes)
	if idx < len(u.responses) {
		return u.responses[idx], nil
	}
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader(`{"id":"msg_ok","type":"message","role":"assistant","model":"claude-opus-5-5","content":[{"type":"text","text":"ok"}],"usage":{"input_tokens":10,"output_tokens":5}}`)),
	}, nil
}

func newOAuthAccountWithVersion(id int64, deviceHex, accountUUID, version string, extraOverrides map[string]any) *Account {
	extra := map[string]any{
		ClaudeDeviceIDExtraKey: deviceHex,
		"account_uuid":         accountUUID,
	}
	for k, v := range extraOverrides {
		extra[k] = v
	}
	acc := &Account{
		ID:          id,
		Name:        fmt.Sprintf("oauth-%d", id),
		Platform:    PlatformAnthropic,
		Type:        AccountTypeOAuth,
		Concurrency: 5,
		Credentials: map[string]any{"access_token": fmt.Sprintf("oauth-tok-%d", id)},
		Extra:       extra,
		Status:      StatusActive,
		Schedulable: true,
	}
	if version != "" {
		acc.SetClaudeVersionProfile(claude.BuildVersionProfile(version))
	}
	return acc
}

func newGinContextWithAPIKey(t *testing.T, path string, headers http.Header, apiKeyID int64) (*gin.Context, *httptest.ResponseRecorder) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	req := httptest.NewRequest(http.MethodPost, path, nil)
	req.RemoteAddr = "203.0.113.10:12345"
	for k, vals := range headers {
		for _, v := range vals {
			req.Header.Add(k, v)
		}
	}
	c.Request = req
	if apiKeyID > 0 {
		c.Set("api_key", &APIKey{ID: apiKeyID})
	}
	return c, rec
}

// ============================================================================
// P0-R1: 禁止第三方 agent-sdk / harness 后缀毒化账号指纹 & UA/cc_entrypoint 严格一致
// ============================================================================

func TestP0R1_ThirdPartyAgentSDKDoesNotPoisonFingerprintOnCreateOrUpgrade(t *testing.T) {
	profile325 := claude.BuildVersionProfile("2.1.325")
	cases := []struct {
		name   string
		inUA   string
		wantUA string
	}{
		{
			name:   "t3-code agent-sdk",
			inUA:   "claude-cli/2.1.334 (external, t3-code, agent-sdk/0.3.321)",
			wantUA: "claude-cli/2.1.334 (external, sdk-cli)",
		},
		{
			name:   "orca agent-sdk",
			inUA:   "claude-cli/2.1.333 (external, orca, agent-sdk/0.3.330)",
			wantUA: "claude-cli/2.1.333 (external, sdk-cli)",
		},
		{
			name:   "claude-desktop-3p",
			inUA:   "claude-cli/2.1.334 (external, claude-desktop-3p, agent-sdk/0.3.321)",
			wantUA: "claude-cli/2.1.334 (external, sdk-cli)",
		},
		{
			name:   "sdk-ts",
			inUA:   "claude-cli/2.1.334 (external, sdk-ts)",
			wantUA: "claude-cli/2.1.334 (external, sdk-cli)",
		},
	}

	for _, tc := range cases {
		t.Run("create/"+tc.name, func(t *testing.T) {
			cache := newHardeningIdentityCache()
			svc := NewIdentityService(cache)
			acc := newOAuthAccountWithVersion(59, strings.Repeat("11", 32), "acc-59", profile325.Version, nil)

			fp, err := svc.GetOrCreateFingerprintForAccount(context.Background(), acc, headersWithUA(tc.inUA))
			require.NoError(t, err)
			require.Equal(t, tc.wantUA, fp.UserAgent)
			require.Equal(t, tc.wantUA, cache.fingerprints[59].UserAgent)
			require.NotContains(t, cache.fingerprints[59].UserAgent, "agent-sdk")
			require.NotContains(t, cache.fingerprints[59].UserAgent, "t3-code")
			require.NotContains(t, cache.fingerprints[59].UserAgent, "orca")
		})

		t.Run("upgrade/"+tc.name, func(t *testing.T) {
			cache := newHardeningIdentityCache()
			cache.fingerprints[57] = &Fingerprint{
				ClientID:  strings.Repeat("22", 32),
				UserAgent: "claude-cli/2.1.332 (external, cli)",
				UpdatedAt: time.Now().Unix(),
			}
			svc := NewIdentityService(cache)
			acc := newOAuthAccountWithVersion(57, strings.Repeat("22", 32), "acc-57", "2.1.332", nil)

			fp, err := svc.GetOrCreateFingerprintForAccount(context.Background(), acc, headersWithUA(tc.inUA))
			require.NoError(t, err)
			require.Equal(t, tc.wantUA, fp.UserAgent)
			require.Equal(t, tc.wantUA, cache.fingerprints[57].UserAgent)
			require.Equal(t, 1, cache.setCalls)
		})
	}
}

func TestP0R1_PoisonedRedisFingerprintAutoHealsOnRead(t *testing.T) {
	cache := newHardeningIdentityCache()
	cache.fingerprints[59] = &Fingerprint{
		ClientID:                strings.Repeat("59", 32),
		UserAgent:               "claude-cli/2.1.334 (external, t3-code, agent-sdk/0.3.321)",
		StainlessOS:             "MacOS",
		StainlessArch:           "arm64",
		StainlessPackageVersion: "0.128.0",
		StainlessRuntimeVersion: "v26.12.1",
		UpdatedAt:               time.Now().Unix(),
	}
	svc := NewIdentityService(cache)
	acc := newOAuthAccountWithVersion(59, strings.Repeat("59", 32), "acc-59", "2.1.326", nil)

	fp, err := svc.GetOrCreateFingerprintForAccount(context.Background(), acc, headersWithUA("claude-cli/2.1.332 (external, cli)"))
	require.NoError(t, err)
	require.Equal(t, "claude-cli/2.1.334 (external, sdk-cli)", fp.UserAgent)
	require.Equal(t, "claude-cli/2.1.334 (external, sdk-cli)", cache.fingerprints[59].UserAgent)
	require.Equal(t, 1, cache.setCalls, "poisoned cached fingerprint must be healed and written back immediately")
}

func TestP0R1_OutboundUAAndCCEntrypointStrictlyAligned_MessagesAndCountTokens(t *testing.T) {
	for _, endpoint := range []string{"messages", "count_tokens"} {
		t.Run(endpoint+"/third_party_t3_code_normalized_to_sdk_cli", func(t *testing.T) {
			cache := newHardeningIdentityCache()
			idSvc := NewIdentityService(cache)
			gw := &GatewayService{
				cfg:             &config.Config{},
				identityService: idSvc,
				settingService:  withGatewayForwardingSettings(t, true, false),
			}
			acc := newOAuthAccountWithVersion(59, strings.Repeat("aa", 32), "acc-59", "2.1.326", nil)

			rawBody := []byte(`{"model":"claude-opus-5-5","system":[{"type":"text","text":"x-anthropic-billing-header: cc_version=2.1.334.000; cc_entrypoint=t3-code;"},{"type":"text","text":"You are a Claude agent, built on Anthropic's Claude Agent SDK."}],"messages":[{"role":"user","content":"hello t3-code world"}]}`)
			c, _ := newGinContextWithAPIKey(t, "/v1/"+endpoint, http.Header{
				"User-Agent": []string{"claude-cli/2.1.334 (external, t3-code, agent-sdk/0.3.321)"},
			}, 50)

			var (
				req      *http.Request
				wireBody []byte
				err      error
			)
			if endpoint == "messages" {
				req, wireBody, err = gw.buildUpstreamRequest(context.Background(), c, acc, rawBody, "tok", "oauth", "claude-opus-5-5", true, false)
			} else {
				req, wireBody, err = gw.buildCountTokensRequest(context.Background(), c, acc, rawBody, "tok", "oauth", "claude-opus-5-5", false)
			}
			require.NoError(t, err)
			require.Equal(t, "claude-cli/2.1.334 (external, sdk-cli)", getHeaderRaw(req.Header, "User-Agent"))
			billing := gjson.GetBytes(wireBody, "system.0.text").String()
			require.Contains(t, billing, "cc_entrypoint=sdk-cli;")
			require.NotContains(t, billing, "t3-code")
			require.Contains(t, billing, "cc_version=2.1.334."+computeClaudeCodeFingerprint(wireBody, "2.1.334")+";")
			// Cached fingerprint is clean too.
			require.Equal(t, "claude-cli/2.1.334 (external, sdk-cli)", cache.fingerprints[59].UserAgent)
		})

		t.Run(endpoint+"/orca_normalized_even_with_fp_disabled", func(t *testing.T) {
			cache := newHardeningIdentityCache()
			idSvc := NewIdentityService(cache)
			gw := &GatewayService{
				cfg:             &config.Config{},
				identityService: idSvc,
				settingService:  withGatewayForwardingSettings(t, false, false),
			}
			acc := newOAuthAccountWithVersion(58, strings.Repeat("bb", 32), "acc-58", "2.1.326", nil)

			rawBody := []byte(`{"model":"claude-opus-5-5","system":[{"type":"text","text":"x-anthropic-billing-header: cc_version=2.1.333.123; cc_entrypoint=orca;"}],"messages":[{"role":"user","content":"hello orca test message"}]}`)
			c, _ := newGinContextWithAPIKey(t, "/v1/"+endpoint, http.Header{
				"User-Agent": []string{"claude-cli/2.1.333 (external, orca, agent-sdk/0.3.330)"},
			}, 6)

			var (
				req      *http.Request
				wireBody []byte
				err      error
			)
			if endpoint == "messages" {
				req, wireBody, err = gw.buildUpstreamRequest(context.Background(), c, acc, rawBody, "tok", "oauth", "claude-opus-5-5", true, false)
			} else {
				req, wireBody, err = gw.buildCountTokensRequest(context.Background(), c, acc, rawBody, "tok", "oauth", "claude-opus-5-5", false)
			}
			require.NoError(t, err)
			require.Equal(t, "claude-cli/2.1.333 (external, sdk-cli)", getHeaderRaw(req.Header, "User-Agent"))
			billing := gjson.GetBytes(wireBody, "system.0.text").String()
			require.Contains(t, billing, "cc_entrypoint=sdk-cli;")
			require.NotContains(t, billing, "orca")
			require.Contains(t, billing, "cc_version=2.1.333."+computeClaudeCodeFingerprint(wireBody, "2.1.333")+";")
		})

		t.Run(endpoint+"/real_interactive_cli_not_clobbered_by_cached_sdk_cli_or_poisoned_fp", func(t *testing.T) {
			cache := newHardeningIdentityCache()
			cache.fingerprints[59] = &Fingerprint{
				ClientID:  strings.Repeat("59", 32),
				UserAgent: "claude-cli/2.1.334 (external, t3-code, agent-sdk/0.3.321)",
				UpdatedAt: time.Now().Unix(),
			}
			idSvc := NewIdentityService(cache)
			gw := &GatewayService{
				cfg:             &config.Config{},
				identityService: idSvc,
				settingService:  withGatewayForwardingSettings(t, true, false),
			}
			acc := newOAuthAccountWithVersion(59, strings.Repeat("59", 32), "acc-59", "2.1.326", nil)

			rawBody := []byte(`{"model":"claude-fable-5-2","system":[{"type":"text","text":"x-anthropic-billing-header: cc_version=2.1.332.aaa; cc_entrypoint=cli;"},{"type":"text","text":"You are Claude Code, Anthropic's official CLI for Claude."}],"messages":[{"role":"user","content":"hello interactive cli user"}]}`)
			c, _ := newGinContextWithAPIKey(t, "/v1/"+endpoint, http.Header{
				"User-Agent": []string{"claude-cli/2.1.332 (external, cli)"},
			}, 7)

			var (
				req      *http.Request
				wireBody []byte
				err      error
			)
			if endpoint == "messages" {
				req, wireBody, err = gw.buildUpstreamRequest(context.Background(), c, acc, rawBody, "tok", "oauth", "claude-fable-5-2", true, false)
			} else {
				req, wireBody, err = gw.buildCountTokensRequest(context.Background(), c, acc, rawBody, "tok", "oauth", "claude-fable-5-2", false)
			}
			require.NoError(t, err)
			// Cache healed to sdk-cli, while this real interactive 2.1.332 CLI outbound request keeps
			// its own 2.1.332 version + (external, cli) + cc_entrypoint=cli (never clobbered by Redis 2.1.334).
			require.Equal(t, "claude-cli/2.1.334 (external, sdk-cli)", cache.fingerprints[59].UserAgent)
			require.Equal(t, "claude-cli/2.1.332 (external, cli)", getHeaderRaw(req.Header, "User-Agent"))
			billing := gjson.GetBytes(wireBody, "system.0.text").String()
			require.Contains(t, billing, "cc_entrypoint=cli;")
			require.Contains(t, billing, "cc_version=2.1.332."+computeClaudeCodeFingerprint(wireBody, "2.1.332")+";")
		})
	}
}

// ============================================================================
// P0-R2: 消除旧 accountProfile 覆盖真 CC system[1]/system[2] 与 Fable 退化模板
// ============================================================================

func TestP0R2_RealClaudeCodePassthroughDoesNotOverwriteSystemWithStaleAccountProfile(t *testing.T) {
	cache := newHardeningIdentityCache()
	idSvc := NewIdentityService(cache)
	gw := &GatewayService{
		cfg:             &config.Config{},
		identityService: idSvc,
		settingService:  withGatewayForwardingSettings(t, true, false),
	}
	// 账号绑定旧版 2.1.325，而真实客户端是 2.1.334。
	acc := newOAuthAccountWithVersion(59, strings.Repeat("59", 32), "acc-59", "2.1.325", nil)

	const (
		cliIdentity = "You are Claude Code, Anthropic's official CLI for Claude."
		opus334Body = "You are an agent working with the user on 2.1.334 opus-5-5 with <pasted_content> support."
		fableBody   = "You are an agent working with the user on 2.1.334 claude-fable-5-2."
	)

	for _, tc := range []struct {
		name   string
		model  string
		prompt string
	}{
		{"opus_5_5_2.1.334", "claude-opus-5-5", opus334Body},
		{"fable_5_2_2.1.334", "claude-fable-5-2", fableBody},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clientUID := FormatMetadataUserID(strings.Repeat("cc", 32), "client-acc", "31f61e48-1111-4222-8333-444444444444", "2.1.334")
			rawBody := []byte(`{"model":"` + tc.model + `","metadata":{"user_id":` + strconvQuote(clientUID) + `},"system":[{"type":"text","text":"x-anthropic-billing-header: cc_version=2.1.334.abc; cc_entrypoint=cli;"},{"type":"text","text":` + strconvQuote(cliIdentity) + `},{"type":"text","text":` + strconvQuote(tc.prompt) + `}],"messages":[{"role":"user","content":"real cc turn"}]}`)
			c, _ := newGinContextWithAPIKey(t, "/v1/messages", http.Header{
				"User-Agent":     []string{"claude-cli/2.1.334 (external, cli)"},
				"Anthropic-Beta": []string{claude.BetaClaudeCode + "," + claude.BetaOAuth},
			}, 7)

			req, wireBody, err := gw.buildUpstreamRequest(context.Background(), c, acc, rawBody, "tok", "oauth", tc.model, true, false)
			require.NoError(t, err)
			require.Equal(t, "claude-cli/2.1.334 (external, cli)", getHeaderRaw(req.Header, "User-Agent"))
			require.Equal(t, cliIdentity, gjson.GetBytes(wireBody, "system.1.text").String(), "真 CLI 身份句严禁被旧 profile 改成 Agent SDK")
			require.Equal(t, tc.prompt, gjson.GetBytes(wireBody, "system.2.text").String(), "真 CLI 主 prompt 严禁被旧 profile 或 default 4.5 模板覆写")
			require.False(t, gjson.GetBytes(wireBody, "tools").Exists(), "真 CC 透传路径不应凭旧 profile 注入 tools")
		})
	}
}

func TestP0R2_ApplyClaudeVersionSystemPromptGuards(t *testing.T) {
	p325, ok := claude.LookupVersionProfile("2.1.325")
	require.True(t, ok)

	t.Run("rejects_cross_version_overwrite_by_outbound_version", func(t *testing.T) {
		body := bodyWithSystem(t,
			"x-anthropic-billing-header: cc_version=2.1.334.1a2; cc_entrypoint=sdk-cli;",
			"You are Claude Code, Anthropic's official CLI for Claude.",
			"You are an agent working with the user on 2.1.334.",
		)
		got := applyClaudeVersionSystemPromptForVersion(body, p325, "claude-opus-5-5", "2.1.334")
		require.Equal(t, string(body), string(got))
	})

	t.Run("rejects_cross_version_overwrite_by_billing_block_version", func(t *testing.T) {
		body := bodyWithSystem(t,
			"x-anthropic-billing-header: cc_version=2.1.334.1a2; cc_entrypoint=sdk-cli;",
			"You are Claude Code, Anthropic's official CLI for Claude.",
			"You are an agent working with the user on 2.1.334.",
		)
		got := applyClaudeVersionSystemPrompt(body, p325, "claude-opus-5-5")
		require.Equal(t, string(body), string(got))
	})

	t.Run("never_falls_back_to_default_4_5_template_for_fable", func(t *testing.T) {
		body := bodyWithSystem(t,
			"x-anthropic-billing-header: cc_version=2.1.325.1a2; cc_entrypoint=sdk-cli;",
			"You are a Claude agent, built on Anthropic's Claude Agent SDK.",
			"You are an agent working with the user on Fable 5.2.",
		)
		got := applyClaudeVersionSystemPromptForVersion(body, p325, "claude-fable-5-2", "2.1.325")
		require.Equal(t, string(body), string(got), "Fable 无显式 variant 时严禁落回 4.5 代 default/prompt.txt")
	})

	t.Run("never_overwrites_cli_identity_to_agent_sdk_when_entrypoint_is_cli", func(t *testing.T) {
		cliIdentity := "You are Claude Code, Anthropic's official CLI for Claude."
		body := bodyWithSystem(t,
			"x-anthropic-billing-header: cc_version=2.1.325.1a2; cc_entrypoint=cli;",
			cliIdentity,
			"You are an agent working with the user on 2.1.325.",
		)
		got := applyClaudeVersionSystemPromptForVersion(body, p325, "claude-opus-5-5", "2.1.325")
		require.Equal(t, cliIdentity, gjson.GetBytes(got, "system.1.text").String(), "cc_entrypoint=cli 时严禁把 CLI 身份句改成 Agent SDK")
	})

	t.Run("mimicry_path_stays_coherent_with_single_account_profile", func(t *testing.T) {
		cache := newHardeningIdentityCache()
		gw := &GatewayService{
			cfg:             &config.Config{},
			identityService: NewIdentityService(cache),
			settingService:  withGatewayForwardingSettings(t, true, false),
		}
		acc := newOAuthAccountWithVersion(60, strings.Repeat("60", 32), "acc-60", "2.1.325", nil)
		body := []byte(`{"model":"claude-opus-5-5","system":[{"type":"text","text":"x-anthropic-billing-header: cc_version=2.1.81.000; cc_entrypoint=t3-code;"},{"type":"text","text":"You are Claude Code, Anthropic's official CLI for Claude."},{"type":"text","text":"You are an agent working with the user, stale prompt."}],"messages":[{"role":"user","content":"mimicry coherence check"}]}`)
		c, _ := newGinContextWithAPIKey(t, "/v1/messages", http.Header{"User-Agent": []string{"opencode/1.0.0"}}, 10)

		req, wireBody, err := gw.buildUpstreamRequest(context.Background(), c, acc, body, "tok", "oauth", "claude-opus-5-5", true, true)
		require.NoError(t, err)

		require.Equal(t, p325.UserAgent(), getHeaderRaw(req.Header, "User-Agent"))
		billing := gjson.GetBytes(wireBody, "system.0.text").String()
		require.Contains(t, billing, "cc_version=2.1.325."+computeClaudeCodeFingerprint(wireBody, "2.1.325")+";")
		require.Contains(t, billing, "cc_entrypoint=sdk-cli;")
		wantID, wantPrompt, _ := p325.PromptForModel("claude-opus-5-5")
		require.Equal(t, wantID, gjson.GetBytes(wireBody, "system.1.text").String())
		require.Equal(t, wantPrompt, gjson.GetBytes(wireBody, "system.2.text").String())
	})
}

// ============================================================================
// P0-R3: 同账号并发多用户/多会话严禁合流为同一 session_id，且头体双向一致
// ============================================================================

func TestP0R3_ConcurrentSessionsOnSameAccountNeverMergeAndStayStable(t *testing.T) {
	cache := newHardeningIdentityCache()
	gw := &GatewayService{
		cfg:             &config.Config{},
		identityService: NewIdentityService(cache),
		settingService:  withGatewayForwardingSettings(t, true, false),
	}
	// 默认 session_id_masking_enabled 缺省为 true
	acc := newOAuthAccountWithVersion(59, strings.Repeat("59", 32), "acc-59", "2.1.332", nil)
	require.True(t, acc.IsSessionIDMaskingEnabled())

	user7RawSID := "31f61e48-0000-4000-8000-000000000007"
	user50RawSID := "583ef923-0000-4000-8000-000000000050"

	send := func(apiKeyID int64, rawSID, model, ua string) (bodySID, hdrSID string) {
		uid := FormatMetadataUserID(strings.Repeat("ee", 32), "", rawSID, "2.1.334")
		body := []byte(`{"model":"` + model + `","metadata":{"user_id":` + strconvQuote(uid) + `},"messages":[{"role":"user","content":"turn"}]}`)
		c, _ := newGinContextWithAPIKey(t, "/v1/messages", http.Header{
			"User-Agent":               []string{ua},
			"X-Claude-Code-Session-Id": []string{rawSID},
		}, apiKeyID)
		req, wireBody, err := gw.buildUpstreamRequest(context.Background(), c, acc, body, "tok", "oauth", model, true, false)
		require.NoError(t, err)
		parsed := ParseMetadataUserID(gjson.GetBytes(wireBody, "metadata.user_id").String())
		require.NotNil(t, parsed)
		return parsed.SessionID, getHeaderRaw(req.Header, "X-Claude-Code-Session-Id")
	}

	u7Body1, u7Hdr1 := send(7, user7RawSID, "claude-fable-5-2", "claude-cli/2.1.334 (external, cli)")
	u50Body1, u50Hdr1 := send(50, user50RawSID, "claude-opus-5-5", "claude-cli/2.1.334 (external, sdk-cli)")

	require.Regexp(t, uuidv4Pattern, u7Body1)
	require.Regexp(t, uuidv4Pattern, u50Body1)
	require.Equal(t, u7Body1, u7Hdr1)
	require.Equal(t, u50Body1, u50Hdr1)
	require.NotEqual(t, user7RawSID, u7Body1)
	require.NotEqual(t, user50RawSID, u50Body1)
	require.NotEqual(t, u7Body1, u50Body1, "同账号并发两个用户必须获得各自独立的出站 session_id")

	// 各自多轮续聊分别保持稳定。
	u7Body2, u7Hdr2 := send(7, user7RawSID, "claude-fable-5-2", "claude-cli/2.1.334 (external, cli)")
	u50Body2, u50Hdr2 := send(50, user50RawSID, "claude-opus-5-5", "claude-cli/2.1.334 (external, sdk-cli)")
	require.Equal(t, u7Body1, u7Body2)
	require.Equal(t, u7Hdr1, u7Hdr2)
	require.Equal(t, u50Body1, u50Body2)
	require.Equal(t, u50Hdr1, u50Hdr2)

	// count_tokens 仅带 X-Claude-Code-Session-Id 不带 metadata.user_id，仍与同会话 messages 共享同一出站 UUID 且绝不透传原值。
	ctBody := []byte(`{"model":"claude-fable-5-2","messages":[{"role":"user","content":"turn"}]}`)
	cCT, _ := newGinContextWithAPIKey(t, "/v1/messages/count_tokens", http.Header{
		"User-Agent":               []string{"claude-cli/2.1.334 (external, cli)"},
		"X-Claude-Code-Session-Id": []string{user7RawSID},
	}, 7)
	ctReq, _, err := gw.buildCountTokensRequest(context.Background(), cCT, acc, ctBody, "tok", "oauth", "claude-fable-5-2", false)
	require.NoError(t, err)
	require.Equal(t, u7Body1, getHeaderRaw(ctReq.Header, "X-Claude-Code-Session-Id"))
}

// ============================================================================
// P0-R3b: 账号切换时必须重新生成全新的随机 UUID v4 session_id（跨请求 / 回切 / Failover / 降级 / 并发）
// ============================================================================

func TestP0R3b_CrossRequestAccountSwitchAndReturnGeneratesFreshUUIDv4(t *testing.T) {
	for _, maskEnabled := range []bool{true, false} {
		t.Run(fmt.Sprintf("masking_%v", maskEnabled), func(t *testing.T) {
			cache := newHardeningIdentityCache()
			gw := &GatewayService{
				cfg:             &config.Config{},
				identityService: NewIdentityService(cache),
				settingService:  withGatewayForwardingSettings(t, true, false),
			}
			extra := map[string]any{"session_id_masking_enabled": maskEnabled}
			accA := newOAuthAccountWithVersion(101, strings.Repeat("a1", 32), "acc-a", "2.1.332", extra)
			accB := newOAuthAccountWithVersion(202, strings.Repeat("b2", 32), "acc-b", "2.1.332", extra)

			rawClientSID := "12345678-1234-4123-8123-123456789abc"
			send := func(acc *Account, prevMsgID string) (sid string, req *http.Request) {
				uid := FormatMetadataUserID(strings.Repeat("cc", 32), "", rawClientSID, "2.1.332")
				body := []byte(`{"model":"claude-opus-5-5","metadata":{"user_id":` + strconvQuote(uid) + `},"messages":[{"role":"user","content":"hello"}]}`)
				hdrs := http.Header{
					"User-Agent":               []string{"claude-cli/2.1.332 (external, cli)"},
					"X-Claude-Code-Session-Id": []string{rawClientSID},
				}
				if prevMsgID != "" {
					hdrs.Set("X-Claude-Code-Prev-Message-Id", prevMsgID)
				}
				c, _ := newGinContextWithAPIKey(t, "/v1/messages", hdrs, 7)
				var wireBody []byte
				var err error
				req, wireBody, err = gw.buildUpstreamRequest(context.Background(), c, acc, body, "tok", "oauth", "claude-opus-5-5", true, false)
				require.NoError(t, err)
				parsed := ParseMetadataUserID(gjson.GetBytes(wireBody, "metadata.user_id").String())
				require.NotNil(t, parsed)
				require.Equal(t, parsed.SessionID, getHeaderRaw(req.Header, "X-Claude-Code-Session-Id"))
				return parsed.SessionID, req
			}

			// Turn 1 & 2 on Account A: stable sid_A
			sidA1, _ := send(accA, "")
			sidA1Repeat, _ := send(accA, "msg_from_a")
			require.Regexp(t, uuidv4Pattern, sidA1)
			require.NotEqual(t, rawClientSID, sidA1)
			require.Equal(t, sidA1, sidA1Repeat)

			// Turn 3 switches A -> B: brand-new UUID v4 sid_B, prev-message-id stripped
			sidB1, reqB1 := send(accB, "msg_from_a")
			require.Regexp(t, uuidv4Pattern, sidB1)
			require.NotEqual(t, sidA1, sidB1)
			require.NotEqual(t, rawClientSID, sidB1)
			require.Empty(t, getHeaderRaw(reqB1.Header, "X-Claude-Code-Prev-Message-Id"))

			// Turn 4 stays on Account B: reuses sid_B
			sidB2, _ := send(accB, "msg_from_b")
			require.Equal(t, sidB1, sidB2)

			// Turn 5 switches back B -> A (A -> B -> A): brand-new UUID v4 sid_A2 != sid_B AND != sid_A1!
			sidA2, reqA2 := send(accA, "msg_from_b")
			require.Regexp(t, uuidv4Pattern, sidA2)
			require.NotEqual(t, sidB1, sidA2)
			require.NotEqual(t, sidA1, sidA2, "A->B->A 回切必须再次生成全新随机 UUID v4，不能复用 A 的旧 UUID 或静态哈希")
			require.NotEqual(t, rawClientSID, sidA2)
			require.Empty(t, getHeaderRaw(reqA2.Header, "X-Claude-Code-Prev-Message-Id"))

			// Turn 6 stays on Account A: reuses sid_A2
			sidA2Repeat, _ := send(accA, "msg_from_a2")
			require.Equal(t, sidA2, sidA2Repeat)
		})
	}
}

func TestP0R3b_SameRequestFailoverRotatesSessionIsolatesBodyAndClearsPrevMessageID(t *testing.T) {
	for _, tc := range []struct {
		name  string
		mimic bool
	}{
		{"real_claude_code_failover", false},
		{"mimicry_failover", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cache := newHardeningIdentityCache()
			upstream := &sequencedClaudeUpstream{
				responses: []*http.Response{
					{
						StatusCode: http.StatusTooManyRequests,
						Header:     http.Header{"Content-Type": []string{"application/json"}},
						Body:       io.NopCloser(strings.NewReader(`{"type":"error","error":{"type":"rate_limit_error","message":"rate limited"}}`)),
					},
					{
						StatusCode: http.StatusOK,
						Header:     http.Header{"Content-Type": []string{"application/json"}},
						Body:       io.NopCloser(strings.NewReader(`{"id":"msg_b_ok","type":"message","role":"assistant","model":"claude-opus-5-5","content":[{"type":"text","text":"ok"}],"usage":{"input_tokens":10,"output_tokens":5}}`)),
					},
				},
			}
			cfg := &config.Config{Gateway: config.GatewayConfig{MaxLineSize: defaultMaxLineSize}}
			gw := &GatewayService{
				cfg:                  cfg,
				responseHeaderFilter: compileResponseHeaderFilter(cfg),
				httpUpstream:         upstream,
				identityService:      NewIdentityService(cache),
				settingService:       withGatewayForwardingSettings(t, true, false),
				rateLimitService:     NewRateLimitService(&noopRateLimitAccountRepo{}, nil, cfg, nil, nil),
				deferredService:      &DeferredService{},
			}

			devA := strings.Repeat("aa", 32)
			devB := strings.Repeat("bb", 32)
			accA := newOAuthAccountWithVersion(11, devA, "uuid-a", "2.1.332", nil)
			accB := newOAuthAccountWithVersion(22, devB, "uuid-b", "2.1.332", nil)
			// 预登记 msg_stale_from_a 归属账号 A（模拟账号 A 上一轮真实产出），
			// 使 A 的首轮尝试能通过归属校验，切到账号 B 后因归属不匹配被严格拦截（R2-5）。
			gw.identityService.RecordOutboundMessageOwner(context.Background(), 77, "msg_stale_from_a", accA.ID)

			rawClientSID := "99999999-1111-4222-8333-444444444444"
			var rawBody []byte
			hdrs := http.Header{
				"X-Claude-Code-Prev-Message-Id": []string{"msg_stale_from_a"},
			}
			if tc.mimic {
				hdrs.Set("User-Agent", "opencode/1.0.0")
				hdrs.Set("X-Claude-Code-Prompt-Id", "11111111-1111-4111-8111-111111111111")
				rawBody = []byte(`{"model":"claude-opus-5-5","system":"user sys","messages":[{"role":"user","content":"failover mimicry test"}]}`)
			} else {
				clientUID := FormatMetadataUserID(strings.Repeat("cc", 32), "client-uuid", rawClientSID, "2.1.332")
				hdrs.Set("User-Agent", "claude-cli/2.1.332 (external, cli)")
				hdrs.Set("Anthropic-Beta", claude.BetaClaudeCode+","+claude.BetaOAuth)
				hdrs.Set("X-Claude-Code-Session-Id", rawClientSID)
				rawBody = []byte(`{"model":"claude-opus-5-5","metadata":{"user_id":` + strconvQuote(clientUID) + `},"system":[{"type":"text","text":"x-anthropic-billing-header: cc_version=2.1.332.abc; cc_entrypoint=cli;"},{"type":"text","text":"You are Claude Code, Anthropic's official CLI for Claude."}],"messages":[{"role":"user","content":"failover real cc test"}]}`)
			}

			parsed, err := ParseGatewayRequest(NewRequestBodyRef(rawBody), PlatformAnthropic)
			require.NoError(t, err)
			c, _ := newGinContextWithAPIKey(t, "/v1/messages", hdrs, 77)

			// Attempt 1 on Account A -> 429 failover error
			_, err = gw.Forward(context.Background(), c, accA, parsed)
			var failoverErr *UpstreamFailoverError
			require.ErrorAs(t, err, &failoverErr)

			// Verify parsed was restored cleanly (not polluted by Account A).
			require.Equal(t, string(rawBody), string(parsed.Body.Bytes()))

			// Attempt 2 on Account B with switchCount=1 -> succeeds with brand-new session_id & clean state
			failoverCtx := WithAccountSwitchCount(context.Background(), 1, true)
			res, err := gw.Forward(failoverCtx, c, accB, parsed)
			require.NoError(t, err)
			require.NotNil(t, res)
			require.Len(t, upstream.requests, 2)

			reqA, bodyA := upstream.requests[0], upstream.bodies[0]
			reqB, bodyB := upstream.requests[1], upstream.bodies[1]

			uidA := ParseMetadataUserID(gjson.GetBytes(bodyA, "metadata.user_id").String())
			uidB := ParseMetadataUserID(gjson.GetBytes(bodyB, "metadata.user_id").String())
			require.NotNil(t, uidA)
			require.NotNil(t, uidB)

			// Account B uses B's own device_id / account_uuid and a brand-new UUID v4 session_id.
			require.Equal(t, devA, uidA.DeviceID)
			require.Equal(t, "uuid-a", uidA.AccountUUID)
			require.Equal(t, devB, uidB.DeviceID)
			require.Equal(t, "uuid-b", uidB.AccountUUID)
			require.Regexp(t, uuidv4Pattern, uidB.SessionID)
			require.NotEqual(t, uidA.SessionID, uidB.SessionID)
			require.NotEqual(t, rawClientSID, uidB.SessionID)
			require.Equal(t, uidB.SessionID, getHeaderRaw(reqB.Header, "X-Claude-Code-Session-Id"))
			require.Empty(t, getHeaderRaw(reqB.Header, "X-Claude-Code-Prev-Message-Id"))

			if tc.mimic {
				// Account B must not inherit Account A's firstPartyState prompt_id or stale prev message id in diagnostics.
				promptA := getHeaderRaw(reqA.Header, "x-claude-code-prompt-id")
				promptB := getHeaderRaw(reqB.Header, "x-claude-code-prompt-id")
				require.NotEmpty(t, promptA)
				require.NotEmpty(t, promptB)
				require.NotEqual(t, promptA, promptB, "failover 切到账号 B 必须生成新的 cc_prompt_id")
				require.Equal(t, "msg_stale_from_a", gjson.GetBytes(bodyA, "diagnostics.previous_message_id").String())
				require.Equal(t, gjson.Null, gjson.GetBytes(bodyB, "diagnostics.previous_message_id").Type, "切号时不得把旧账号的 X-Claude-Code-Prev-Message-Id 写入 diagnostics")
			}
		})
	}
}

func TestP0R3b_HeaderOnlySessionAndMimicryOpenAICompatRotateOnAccountSwitch(t *testing.T) {
	t.Run("header_only_X_Claude_Code_Session_Id_without_metadata_user_id", func(t *testing.T) {
		cache := newHardeningIdentityCache()
		gw := &GatewayService{
			cfg:             &config.Config{},
			identityService: NewIdentityService(cache),
			settingService:  withGatewayForwardingSettings(t, true, false),
		}
		accA := newOAuthAccountWithVersion(301, strings.Repeat("31", 32), "acc-301", "2.1.332", nil)
		accB := newOAuthAccountWithVersion(302, strings.Repeat("32", 32), "acc-302", "2.1.332", nil)
		rawHeaderSID := "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"

		callCountTokens := func(acc *Account) string {
			c, _ := newGinContextWithAPIKey(t, "/v1/messages/count_tokens", http.Header{
				"User-Agent":               []string{"claude-cli/2.1.332 (external, cli)"},
				"X-Claude-Code-Session-Id": []string{rawHeaderSID},
			}, 7)
			req, _, err := gw.buildCountTokensRequest(context.Background(), c, acc, []byte(`{"model":"claude-opus-5-5","messages":[{"role":"user","content":"hi"}]}`), "tok", "oauth", "claude-opus-5-5", false)
			require.NoError(t, err)
			return getHeaderRaw(req.Header, "X-Claude-Code-Session-Id")
		}

		sidA1 := callCountTokens(accA)
		sidA2 := callCountTokens(accA)
		sidB := callCountTokens(accB)
		sidA3 := callCountTokens(accA)

		require.Regexp(t, uuidv4Pattern, sidA1)
		require.NotEqual(t, rawHeaderSID, sidA1, "不得透传原始客户端 X-Claude-Code-Session-Id")
		require.Equal(t, sidA1, sidA2)
		require.Regexp(t, uuidv4Pattern, sidB)
		require.NotEqual(t, sidA1, sidB)
		require.NotEqual(t, rawHeaderSID, sidB)
		require.Regexp(t, uuidv4Pattern, sidA3)
		require.NotEqual(t, sidB, sidA3)
		require.NotEqual(t, sidA1, sidA3)
	})

	t.Run("mimicry_applyClaudeCodeOAuthMimicryToBody_rotates_on_account_switch", func(t *testing.T) {
		cache := newHardeningIdentityCache()
		gw := &GatewayService{
			cfg:             &config.Config{},
			identityService: NewIdentityService(cache),
			settingService:  withGatewayForwardingSettings(t, true, false),
		}
		accA := newOAuthAccountWithVersion(401, strings.Repeat("41", 32), "acc-401", "2.1.332", nil)
		accB := newOAuthAccountWithVersion(402, strings.Repeat("42", 32), "acc-402", "2.1.332", nil)

		runMimic := func(acc *Account, messagesJSON string) (bodySID, hdrSID string) {
			c, _ := newGinContextWithAPIKey(t, "/v1/chat/completions", http.Header{
				"User-Agent":                    []string{"openai-python/1.50.0"},
				"X-Session-Id":                  []string{"mimic-explicit-conv-1"},
				"X-Claude-Code-Prev-Message-Id": []string{"msg_prev_old"},
			}, 88)
			inBody := []byte(`{"model":"claude-opus-5-5","system":"sys","messages":` + messagesJSON + `}`)
			mimicked := gw.applyClaudeCodeOAuthMimicryToBody(context.Background(), c, acc, inBody, "sys", "claude-opus-5-5", true)
			req, wireBody, err := gw.buildUpstreamRequest(context.Background(), c, acc, mimicked, "tok", "oauth", "claude-opus-5-5", true, true)
			require.NoError(t, err)
			parsed := ParseMetadataUserID(gjson.GetBytes(wireBody, "metadata.user_id").String())
			require.NotNil(t, parsed)
			return parsed.SessionID, getHeaderRaw(req.Header, "X-Claude-Code-Session-Id")
		}

		// Turn 1 & 2 on A: same first user message -> stable sid_A
		sidA1, hdrA1 := runMimic(accA, `[{"role":"user","content":"start conversation"}]`)
		sidA2, hdrA2 := runMimic(accA, `[{"role":"user","content":"start conversation"},{"role":"assistant","content":"reply"},{"role":"user","content":"next"}]`)
		require.Equal(t, sidA1, hdrA1)
		require.Equal(t, sidA1, sidA2)
		require.Equal(t, sidA2, hdrA2)

		// Turn 3 switches A -> B -> brand-new UUID v4 sid_B
		sidB1, hdrB1 := runMimic(accB, `[{"role":"user","content":"start conversation"},{"role":"assistant","content":"reply"},{"role":"user","content":"after switch"}]`)
		require.Equal(t, sidB1, hdrB1)
		require.Regexp(t, uuidv4Pattern, sidB1)
		require.NotEqual(t, sidA1, sidB1)

		// Turn 4 switches B -> A -> brand-new UUID v4 sid_A2 != sid_A1 && != sid_B1
		sidA3, hdrA3 := runMimic(accA, `[{"role":"user","content":"start conversation"},{"role":"assistant","content":"reply"},{"role":"user","content":"back to A"}]`)
		require.Equal(t, sidA3, hdrA3)
		require.Regexp(t, uuidv4Pattern, sidA3)
		require.NotEqual(t, sidB1, sidA3)
		require.NotEqual(t, sidA1, sidA3)
	})
}

func TestP0R3b_RedisFailureFallbackAndConcurrencyRaceSafety(t *testing.T) {
	t.Run("redis_outage_fails_closed_without_stale_reuse_or_uncommitted_drift", func(t *testing.T) {
		cache := newHardeningIdentityCache()
		cache.sessionGetErr = errors.New("redis connection refused")
		svc := NewIdentityService(cache)
		accA := newOAuthAccountWithVersion(501, strings.Repeat("51", 32), "", "2.1.332", nil)
		accB := newOAuthAccountWithVersion(502, strings.Repeat("52", 32), "", "2.1.332", nil)

		clientKey := "ak:7|sess:raw-client-sid-1234"
		_, errA := svc.ResolveOutboundSessionID(context.Background(), accA, clientKey, false)
		require.ErrorIs(t, errA, ErrOutboundSessionUnavailable)
		_, errB := svc.ResolveOutboundSessionID(context.Background(), accB, clientKey, false)
		require.ErrorIs(t, errB, ErrOutboundSessionUnavailable)
		_, errFailover := svc.ResolveOutboundSessionID(context.Background(), accB, clientKey, true)
		require.ErrorIs(t, errFailover, ErrOutboundSessionUnavailable)
	})

	t.Run("concurrent_cold_start_same_session_converges_and_distinct_sessions_isolate", func(t *testing.T) {
		cache := &hardeningIdentityNXCache{hardeningIdentityCache: newHardeningIdentityCache()}
		svc := NewIdentityService(cache)
		accA := newOAuthAccountWithVersion(601, strings.Repeat("61", 32), "", "2.1.332", nil)
		accB := newOAuthAccountWithVersion(602, strings.Repeat("62", 32), "", "2.1.332", nil)

		const workers = 16
		sameResults := make([]string, workers)
		sameErrs := make([]error, workers)
		var wg sync.WaitGroup
		wg.Add(workers)
		for i := 0; i < workers; i++ {
			go func(idx int) {
				defer wg.Done()
				res, err := svc.ResolveOutboundSessionID(context.Background(), accA, "ak:7|sess:shared-conv", false)
				sameResults[idx] = res.SessionID
				sameErrs[idx] = err
			}(i)
		}
		wg.Wait()
		for i := 0; i < workers; i++ {
			require.NoError(t, sameErrs[i])
		}
		for i := 1; i < workers; i++ {
			require.Equal(t, sameResults[0], sameResults[i], "同会话并发冷启动必须收敛为单一 UUID")
		}

		// 并发多会话在同账号上必须得到互不相同的 UUID。
		distinctResults := make([]string, workers)
		distinctErrs := make([]error, workers)
		wg.Add(workers)
		for i := 0; i < workers; i++ {
			go func(idx int) {
				defer wg.Done()
				acc := accA
				if idx%2 == 1 {
					acc = accB
				}
				res, err := svc.ResolveOutboundSessionID(context.Background(), acc, fmt.Sprintf("ak:%d|sess:conv-%d", idx+1, idx), false)
				distinctResults[idx] = res.SessionID
				distinctErrs[idx] = err
			}(i)
		}
		wg.Wait()
		seen := make(map[string]struct{}, workers)
		for i, sid := range distinctResults {
			require.NoError(t, distinctErrs[i])
			require.Regexp(t, uuidv4Pattern, sid)
			seen[sid] = struct{}{}
		}
		require.Len(t, seen, workers)
	})
}
