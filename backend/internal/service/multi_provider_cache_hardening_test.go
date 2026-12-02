package service

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/config"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func grokTestSSEResponse(respID, model, encryptedReasoning string) *http.Response {
	var sb strings.Builder
	if encryptedReasoning != "" {
		_, _ = sb.WriteString(`data: {"type":"response.output_item.done","output_index":0,"item":{"id":"rs_1","type":"reasoning","summary":[],"encrypted_content":"` + encryptedReasoning + `"}}` + "\n\n")
	}
	_, _ = sb.WriteString(`data: {"type":"response.completed","response":{"id":"` + respID + `","object":"response","model":"` + model + `","status":"completed","output":[{"type":"message","id":"msg_1","role":"assistant","status":"completed","content":[{"type":"output_text","text":"ok"}]}],"usage":{"input_tokens":10,"output_tokens":3,"total_tokens":13}}}` + "\n\n")
	_, _ = sb.WriteString("data: [DONE]\n\n")
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": []string{"text/event-stream"}, "x-request-id": []string{"req_" + respID}},
		Body:       io.NopCloser(strings.NewReader(sb.String())),
	}
}

func TestForwardAsAnthropic_GrokInvalidEncryptedContentLineagePreventsRepeat400AndKeepsNewCiphertext(t *testing.T) {
	gin.SetMode(gin.TestMode)

	upstream := &httpUpstreamRecorder{
		responses: []*http.Response{
			// Turn 1 attempt 0: upstream rejects bad compaction blob / encrypted_content with 400
			{
				StatusCode: http.StatusBadRequest,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       io.NopCloser(strings.NewReader(`{"code":"invalid-argument","err":"Could not decode the compaction blob. Ensure it is unmodified from the compact response."}`)),
			},
			// Turn 1 attempt 1 (after strip): succeeds
			grokTestSSEResponse("resp_turn1", "grok-4.5", "valid-grok-cipher-turn2"),
			// Turn 2 attempt 0 (pre-stripped old bad sig, keeps new valid sig): succeeds on first try!
			grokTestSSEResponse("resp_turn2", "grok-4.5", "valid-grok-cipher-turn3"),
		},
	}

	svc := &OpenAIGatewayService{
		cfg:               &config.Config{Security: config.SecurityConfig{URLAllowlist: config.URLAllowlistConfig{Enabled: false}}},
		httpUpstream:      upstream,
		grokTokenProvider: NewGrokTokenProvider(nil, nil),
	}
	account := &Account{
		ID:          18,
		Name:        "grok-oauth-18",
		Platform:    PlatformGrok,
		Type:        AccountTypeOAuth,
		Status:      StatusActive,
		Schedulable: true,
		Concurrency: 1,
		Credentials: map[string]any{
			"access_token":  "grok-oauth-token",
			"refresh_token": "grok-refresh-token",
			"expires_at":    time.Now().Add(2 * time.Hour).UTC().Format(time.RFC3339),
		},
	}

	metadata := `{"user_id":"{\"device_id\":\"1111111111111111111111111111111111111111111111111111111111111111\",\"account_uuid\":\"\",\"session_id\":\"11111111-1111-4111-8111-111111111111\"}"}`
	turn1Body := []byte(`{
		"model":"claude-sonnet-4-6",
		"max_tokens":64,
		"metadata":` + metadata + `,
		"stream":false,
		"messages":[
			{"role":"user","content":"turn 1"},
			{"role":"assistant","content":[{"type":"thinking","thinking":"old","signature":"poisoned-foreign-sig-1"},{"type":"text","text":"answer 1"}]},
			{"role":"user","content":"follow up 1"}
		]
	}`)

	rec1 := httptest.NewRecorder()
	c1, _ := gin.CreateTestContext(rec1)
	c1.Request = httptest.NewRequest(http.MethodPost, "/v1/messages", bytes.NewReader(turn1Body))
	c1.Request.Header.Set("Content-Type", "application/json")
	c1.Set("api_key", &APIKey{ID: 77})

	res1, err := svc.ForwardAsAnthropic(context.Background(), c1, account, turn1Body, "", "grok-4.5")
	require.NoError(t, err)
	require.NotNil(t, res1)
	require.Len(t, upstream.bodies, 2, "Turn 1 should hit 400 once then retry stripped")
	require.True(t, strings.Contains(string(upstream.bodies[0]), "poisoned-foreign-sig-1"))
	require.False(t, strings.Contains(string(upstream.bodies[1]), "poisoned-foreign-sig-1"))

	// Turn 2 carries both the poisoned old signature AND the valid new Grok signature.
	turn2Body := []byte(`{
		"model":"claude-sonnet-4-6",
		"max_tokens":64,
		"metadata":` + metadata + `,
		"stream":false,
		"messages":[
			{"role":"user","content":"turn 1"},
			{"role":"assistant","content":[{"type":"thinking","thinking":"old","signature":"poisoned-foreign-sig-1"},{"type":"text","text":"answer 1"}]},
			{"role":"user","content":"follow up 1"},
			{"role":"assistant","content":[{"type":"thinking","thinking":"new","signature":"valid-grok-cipher-turn2"},{"type":"text","text":"answer 2"}]},
			{"role":"user","content":"follow up 2"}
		]
	}`)

	rec2 := httptest.NewRecorder()
	c2, _ := gin.CreateTestContext(rec2)
	c2.Request = httptest.NewRequest(http.MethodPost, "/v1/messages", bytes.NewReader(turn2Body))
	c2.Request.Header.Set("Content-Type", "application/json")
	c2.Set("api_key", &APIKey{ID: 77})

	res2, err := svc.ForwardAsAnthropic(context.Background(), c2, account, turn2Body, "", "grok-4.5")
	require.NoError(t, err)
	require.NotNil(t, res2)
	require.Len(t, upstream.bodies, 3, "Turn 2 must succeed on first attempt without 400 retry")
	require.False(t, strings.Contains(string(upstream.bodies[2]), "poisoned-foreign-sig-1"), "poisoned signature must be proactively stripped")
	require.True(t, strings.Contains(string(upstream.bodies[2]), "valid-grok-cipher-turn2"), "new valid Grok encrypted_content must be preserved")

	// A different Grok account must not inherit account 18's poisoned lineage.
	otherAccount := &Account{
		ID:          24,
		Name:        "grok-oauth-24",
		Platform:    PlatformGrok,
		Type:        AccountTypeOAuth,
		Status:      StatusActive,
		Schedulable: true,
		Concurrency: 1,
		Credentials: map[string]any{
			"access_token":  "grok-oauth-token-24",
			"refresh_token": "grok-refresh-token-24",
			"expires_at":    time.Now().Add(2 * time.Hour).UTC().Format(time.RFC3339),
		},
	}
	upstream.responses = append(upstream.responses, grokTestSSEResponse("resp_other_acct", "grok-4.5", ""))
	rec3 := httptest.NewRecorder()
	c3, _ := gin.CreateTestContext(rec3)
	c3.Request = httptest.NewRequest(http.MethodPost, "/v1/messages", bytes.NewReader(turn1Body))
	c3.Request.Header.Set("Content-Type", "application/json")
	c3.Set("api_key", &APIKey{ID: 77})

	res3, err := svc.ForwardAsAnthropic(context.Background(), c3, otherAccount, turn1Body, "", "grok-4.5")
	require.NoError(t, err)
	require.NotNil(t, res3)
	require.Len(t, upstream.bodies, 4)
	require.True(t, strings.Contains(string(upstream.bodies[3]), "poisoned-foreign-sig-1"), "lineage must be scoped per account")
}

func TestForwardGrokResponses_InvalidEncryptedContentLineagePreventsRepeat400AndKeepsNewCiphertext(t *testing.T) {
	gin.SetMode(gin.TestMode)

	upstream := &httpUpstreamRecorder{
		responses: []*http.Response{
			{
				StatusCode: http.StatusBadRequest,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       io.NopCloser(strings.NewReader(`{"code":"invalid-argument","error":"Could not decrypt the provided encrypted_content."}`)),
			},
			{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       io.NopCloser(strings.NewReader(`{"id":"resp_1","model":"grok-4.5","status":"completed","output":[{"type":"message","role":"assistant","content":[{"type":"output_text","text":"ok"}]}],"usage":{"input_tokens":10,"output_tokens":2}}`)),
			},
			{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       io.NopCloser(strings.NewReader(`{"id":"resp_2","model":"grok-4.5","status":"completed","output":[{"type":"message","role":"assistant","content":[{"type":"output_text","text":"ok2"}]}],"usage":{"input_tokens":10,"output_tokens":2}}`)),
			},
		},
	}

	svc := &OpenAIGatewayService{
		cfg:               &config.Config{Security: config.SecurityConfig{URLAllowlist: config.URLAllowlistConfig{Enabled: false}}},
		httpUpstream:      upstream,
		grokTokenProvider: NewGrokTokenProvider(nil, nil),
	}
	account := &Account{
		ID:          25,
		Name:        "grok-oauth-25",
		Platform:    PlatformGrok,
		Type:        AccountTypeOAuth,
		Status:      StatusActive,
		Schedulable: true,
		Concurrency: 1,
		Credentials: map[string]any{
			"access_token":  "grok-oauth-token",
			"refresh_token": "grok-refresh-token",
			"expires_at":    time.Now().Add(2 * time.Hour).UTC().Format(time.RFC3339),
		},
	}

	turn1 := []byte(`{"model":"grok-4.5","stream":false,"prompt_cache_key":"sess-grok-resp-1","input":[{"type":"reasoning","encrypted_content":"bad-resp-cipher"},{"type":"message","role":"user","content":"hi"}]}`)
	rec1 := httptest.NewRecorder()
	c1, _ := gin.CreateTestContext(rec1)
	c1.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", bytes.NewReader(turn1))
	c1.Set("api_key", &APIKey{ID: 88})

	_, err := svc.forwardGrokResponses(context.Background(), c1, account, turn1, "grok-4.5", false, time.Now())
	require.NoError(t, err)
	require.Len(t, upstream.bodies, 2)

	turn2 := []byte(`{"model":"grok-4.5","stream":false,"prompt_cache_key":"sess-grok-resp-1","input":[{"type":"reasoning","encrypted_content":"bad-resp-cipher"},{"type":"reasoning","encrypted_content":"fresh-grok-cipher"},{"type":"message","role":"user","content":"hi2"}]}`)
	rec2 := httptest.NewRecorder()
	c2, _ := gin.CreateTestContext(rec2)
	c2.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", bytes.NewReader(turn2))
	c2.Set("api_key", &APIKey{ID: 88})

	_, err = svc.forwardGrokResponses(context.Background(), c2, account, turn2, "grok-4.5", false, time.Now())
	require.NoError(t, err)
	require.Len(t, upstream.bodies, 3)
	require.False(t, strings.Contains(string(upstream.bodies[2]), "bad-resp-cipher"))
	require.True(t, strings.Contains(string(upstream.bodies[2]), "fresh-grok-cipher"))
}

func TestOpenAIGatewayService_PromptCacheRetentionAndOptionsPreservation(t *testing.T) {
	gin.SetMode(gin.TestMode)

	runResponsesForward := func(t *testing.T, account *Account, body []byte) []byte {
		t.Helper()
		respBody := `{"id":"resp_1","model":"gpt-5.6","status":"completed","usage":{"input_tokens":10,"output_tokens":2}}`
		contentType := "application/json"
		if account.Type == AccountTypeOAuth {
			respBody = `data: {"type":"response.completed","response":{"id":"resp_1","model":"gpt-5.6","status":"completed","output":[],"usage":{"input_tokens":10,"output_tokens":2}}}` + "\n\n"
			contentType = "text/event-stream"
		}
		upstream := &httpUpstreamRecorder{
			resp: &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{contentType}},
				Body:       io.NopCloser(strings.NewReader(respBody)),
			},
		}
		cfg := &config.Config{}
		cfg.Security.URLAllowlist.Enabled = false
		svc := &OpenAIGatewayService{cfg: cfg, httpUpstream: upstream}
		rec := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(rec)
		c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", bytes.NewReader(body))
		SetOpenAIClientTransport(c, OpenAIClientTransportHTTP)

		res, err := svc.Forward(context.Background(), c, account, body)
		require.NoError(t, err)
		require.NotNil(t, res)
		return upstream.lastBody
	}

	reqBody := []byte(`{"model":"gpt-5.6","stream":false,"prompt_cache_retention":"24h","prompt_cache_options":{"ttl":"12h"},"safety_identifier":"sid-1","input":[{"type":"message","role":"user","content":"hi"}]}`)

	t.Run("responses official OpenAI APIKey (default base_url) preserves retention and options", func(t *testing.T) {
		account := &Account{
			ID: 1, Platform: PlatformOpenAI, Type: AccountTypeAPIKey, Concurrency: 1,
			Credentials: map[string]any{"api_key": "sk-test"},
			Extra:       map[string]any{"openai_responses_supported": true},
		}
		out := runResponsesForward(t, account, reqBody)
		require.Equal(t, "24h", gjson.GetBytes(out, "prompt_cache_retention").String())
		require.Equal(t, "12h", gjson.GetBytes(out, "prompt_cache_options.ttl").String())
		require.False(t, gjson.GetBytes(out, "safety_identifier").Exists())
	})

	t.Run("responses official OpenAI APIKey (api.openai.com) preserves retention and options", func(t *testing.T) {
		account := &Account{
			ID: 2, Platform: PlatformOpenAI, Type: AccountTypeAPIKey, Concurrency: 1,
			Credentials: map[string]any{"api_key": "sk-test", "base_url": "https://api.openai.com/v1"},
			Extra:       map[string]any{"openai_responses_supported": true},
		}
		out := runResponsesForward(t, account, reqBody)
		require.Equal(t, "24h", gjson.GetBytes(out, "prompt_cache_retention").String())
		require.Equal(t, "12h", gjson.GetBytes(out, "prompt_cache_options.ttl").String())
	})

	t.Run("responses custom proxy OpenAI APIKey strips retention and options", func(t *testing.T) {
		account := &Account{
			ID: 3, Platform: PlatformOpenAI, Type: AccountTypeAPIKey, Concurrency: 1,
			Credentials: map[string]any{"api_key": "sk-test", "base_url": "https://custom-relay.example.com/v1"},
			Extra:       map[string]any{"openai_responses_supported": true},
		}
		out := runResponsesForward(t, account, reqBody)
		require.False(t, gjson.GetBytes(out, "prompt_cache_retention").Exists())
		require.False(t, gjson.GetBytes(out, "prompt_cache_options").Exists())
	})

	t.Run("responses Codex OAuth strips retention and options", func(t *testing.T) {
		account := &Account{
			ID: 4, Platform: PlatformOpenAI, Type: AccountTypeOAuth, Concurrency: 1,
			Credentials: map[string]any{"access_token": "oauth-token", "chatgpt_account_id": "chatgpt-acc"},
		}
		out := runResponsesForward(t, account, reqBody)
		require.False(t, gjson.GetBytes(out, "prompt_cache_retention").Exists())
		require.False(t, gjson.GetBytes(out, "prompt_cache_options").Exists())
	})

	t.Run("responses Grok strips retention and options", func(t *testing.T) {
		patched, err := patchGrokResponsesBody(reqBody, "grok-4.5")
		require.NoError(t, err)
		require.False(t, gjson.GetBytes(patched, "prompt_cache_retention").Exists())
		require.False(t, gjson.GetBytes(patched, "prompt_cache_options").Exists())
	})

	t.Run("alpha search strips retention and options", func(t *testing.T) {
		sanitized, err := sanitizeOpenAIAlphaSearchBody([]byte(`{"query":"hello","prompt_cache_retention":"24h","prompt_cache_options":{"ttl":"12h"}}`))
		require.NoError(t, err)
		require.False(t, gjson.GetBytes(sanitized, "prompt_cache_retention").Exists())
		require.False(t, gjson.GetBytes(sanitized, "prompt_cache_options").Exists())
	})

	runChatCompletionsForward := func(t *testing.T, account *Account, body []byte) []byte {
		t.Helper()
		upstream := &httpUpstreamRecorder{
			resp: &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{"text/event-stream"}},
				Body:       io.NopCloser(strings.NewReader(`data: {"type":"response.completed","response":{"id":"resp_cc","model":"gpt-5.6","status":"completed","output":[{"type":"message","role":"assistant","content":[{"type":"output_text","text":"ok"}]}],"usage":{"input_tokens":10,"output_tokens":2}}}` + "\n\n")),
			},
		}
		cfg := &config.Config{}
		cfg.Security.URLAllowlist.Enabled = false
		svc := &OpenAIGatewayService{cfg: cfg, httpUpstream: upstream}
		rec := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(rec)
		c.Request = httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader(body))

		res, err := svc.ForwardAsChatCompletions(context.Background(), c, account, body, "", "")
		require.NoError(t, err)
		require.NotNil(t, res)
		return upstream.lastBody
	}

	t.Run("chat/completions responses-shape preserves retention and options for official OpenAI APIKey and strips for Codex OAuth", func(t *testing.T) {
		cursorBody := []byte(`{"model":"gpt-5.6","stream":false,"prompt_cache_retention":"24h","prompt_cache_options":{"ttl":"12h"},"safety_identifier":"sid","input":[{"role":"user","content":"hi"}]}`)
		officialAPIKey := &Account{
			ID: 5, Platform: PlatformOpenAI, Type: AccountTypeAPIKey, Concurrency: 1,
			Credentials: map[string]any{"api_key": "sk-test", "base_url": "https://api.openai.com/v1"},
			Extra:       map[string]any{"openai_responses_supported": true},
		}
		outAPIKey := runChatCompletionsForward(t, officialAPIKey, cursorBody)
		require.Equal(t, "24h", gjson.GetBytes(outAPIKey, "prompt_cache_retention").String())
		require.Equal(t, "12h", gjson.GetBytes(outAPIKey, "prompt_cache_options.ttl").String())
		require.False(t, gjson.GetBytes(outAPIKey, "safety_identifier").Exists())

		oauthAccount := &Account{
			ID: 6, Platform: PlatformOpenAI, Type: AccountTypeOAuth, Concurrency: 1,
			Credentials: map[string]any{"access_token": "oauth-token", "chatgpt_account_id": "chatgpt-acc"},
		}
		outOAuth := runChatCompletionsForward(t, oauthAccount, cursorBody)
		require.False(t, gjson.GetBytes(outOAuth, "prompt_cache_retention").Exists())
		require.False(t, gjson.GetBytes(outOAuth, "prompt_cache_options").Exists())
	})

	t.Run("chat/completions standard body preserves retention and options for official OpenAI APIKey and strips for Codex OAuth", func(t *testing.T) {
		// Chat Completions 的 prompt_cache_options.ttl 只接受 30m（12h 仅 Responses 支持）。
		ccBody := []byte(`{"model":"gpt-5.6","stream":false,"prompt_cache_retention":"24h","prompt_cache_options":{"ttl":"30m"},"messages":[{"role":"user","content":"hi"}]}`)
		officialAPIKey := &Account{
			ID: 7, Platform: PlatformOpenAI, Type: AccountTypeAPIKey, Concurrency: 1,
			Credentials: map[string]any{"api_key": "sk-test"},
			Extra:       map[string]any{"openai_responses_supported": true},
		}
		outAPIKey := runChatCompletionsForward(t, officialAPIKey, ccBody)
		require.Equal(t, "24h", gjson.GetBytes(outAPIKey, "prompt_cache_retention").String())
		require.Equal(t, "30m", gjson.GetBytes(outAPIKey, "prompt_cache_options.ttl").String())

		oauthAccount := &Account{
			ID: 8, Platform: PlatformOpenAI, Type: AccountTypeOAuth, Concurrency: 1,
			Credentials: map[string]any{"access_token": "oauth-token", "chatgpt_account_id": "chatgpt-acc"},
		}
		outOAuth := runChatCompletionsForward(t, oauthAccount, ccBody)
		require.False(t, gjson.GetBytes(outOAuth, "prompt_cache_retention").Exists())
		require.False(t, gjson.GetBytes(outOAuth, "prompt_cache_options").Exists())
	})
}

type stickyTTLRecorderCache struct {
	stubGatewayCache
	setTTLs     []time.Duration
	refreshTTLs []time.Duration
}

func (c *stickyTTLRecorderCache) SetSessionAccountID(ctx context.Context, groupID int64, sessionHash string, accountID int64, ttl time.Duration) error {
	c.setTTLs = append(c.setTTLs, ttl)
	return c.stubGatewayCache.SetSessionAccountID(ctx, groupID, sessionHash, accountID, ttl)
}

func (c *stickyTTLRecorderCache) RefreshSessionTTL(ctx context.Context, groupID int64, sessionHash string, ttl time.Duration) error {
	c.refreshTTLs = append(c.refreshTTLs, ttl)
	return nil
}

func TestResolveOpenAIStickyRetentionTTLFromBody(t *testing.T) {
	svc := &OpenAIGatewayService{}

	tests := []struct {
		name    string
		body    string
		wantTTL time.Duration
	}{
		{name: "no retention keeps default 1h", body: `{"model":"gpt-5.4","input":"hi"}`, wantTTL: openaiStickySessionTTL},
		{name: "in_memory keeps default 1h", body: `{"model":"gpt-5.4","prompt_cache_retention":"in_memory"}`, wantTTL: openaiStickySessionTTL},
		{name: "30m does not shorten default 1h", body: `{"model":"gpt-5.4","prompt_cache_options":{"ttl":"30m"}}`, wantTTL: openaiStickySessionTTL},
		{name: "12h retention extends to 12h", body: `{"model":"gpt-5.4","prompt_cache_retention":"12h"}`, wantTTL: 12 * time.Hour},
		{name: "24h retention extends to 24h", body: `{"model":"gpt-5.4","prompt_cache_retention":"24h"}`, wantTTL: 24 * time.Hour},
		{name: "prompt_cache_options 12h ttl extends to 12h", body: `{"model":"gpt-5.4","prompt_cache_options":{"ttl":"12h"}}`, wantTTL: 12 * time.Hour},
		{name: "prompt_cache_options 24h retention extends to 24h", body: `{"model":"gpt-5.4","prompt_cache_options":{"retention":"24h"}}`, wantTTL: 24 * time.Hour},
		{name: "oversized retention capped at 24h", body: `{"model":"gpt-5.4","prompt_cache_retention":"168h"}`, wantTTL: 24 * time.Hour},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			retention := resolveOpenAIStickyRetentionTTLFromBody([]byte(tc.body))
			ctx := withOpenAIStickyRetentionTTL(context.Background(), retention)
			require.Equal(t, tc.wantTTL, svc.openAIStickySessionTTLForContext(ctx))
			require.Equal(t, tc.wantTTL, svc.openAIWSSessionStickyTTLForContext(ctx))
		})
	}
}

func TestOpenAIGatewayService_BindStickySessionExtendsTTLFromRequestRetention(t *testing.T) {
	gin.SetMode(gin.TestMode)

	cache := &stickyTTLRecorderCache{}
	svc := &OpenAIGatewayService{
		cache: cache,
		cfg:   &config.Config{},
	}
	groupID := int64(7)

	runCase := func(body []byte) time.Duration {
		cache.setTTLs = nil
		rec := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(rec)
		c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", bytes.NewReader(body))
		c.Request.Header.Set("session_id", "sess-ttl-test")
		sessionHash := svc.GenerateSessionHash(c, body)
		require.NotEmpty(t, sessionHash)
		require.NoError(t, svc.BindStickySession(c.Request.Context(), &groupID, sessionHash, 42))
		require.NotEmpty(t, cache.setTTLs)
		return cache.setTTLs[0]
	}

	require.Equal(t, openaiStickySessionTTL, runCase([]byte(`{"model":"gpt-5.4","input":"hello"}`)))
	require.Equal(t, 12*time.Hour, runCase([]byte(`{"model":"gpt-5.4","prompt_cache_options":{"ttl":"12h"},"input":"hello"}`)))
	require.Equal(t, 24*time.Hour, runCase([]byte(`{"model":"gpt-5.4","prompt_cache_retention":"24h","input":"hello"}`)))
}

// WS 首帧把请求包在 response.create 的 response 里：长 retention 必须能解析出来，
// 并附到实际用于调度与绑定的 ctx（不是 c.Request.Context()）。
func TestOpenAIStickyRetentionTTL_WSFirstFrameEnvelope(t *testing.T) {
	gin.SetMode(gin.TestMode)

	frames := map[string]time.Duration{
		`{"type":"response.create","response":{"model":"gpt-5.6","prompt_cache_retention":"24h","input":"hi"}}`:       24 * time.Hour,
		`{"type":"response.create","response":{"model":"gpt-5.6","prompt_cache_options":{"ttl":"12h"},"input":"hi"}}`: 12 * time.Hour,
		`{"type":"response.create","model":"gpt-5.6","prompt_cache_retention":"24h","input":"hi"}`:                    24 * time.Hour,
		`{"type":"response.create","response":{"model":"gpt-5.6","prompt_cache_options":{"ttl":"30m"},"input":"hi"}}`: 30 * time.Minute,
		`{"type":"response.create","response":{"model":"gpt-5.6","input":"hi"}}`:                                      0,
	}
	for frame, want := range frames {
		require.Equal(t, want, resolveOpenAIStickyRetentionTTLFromBody([]byte(frame)), frame)
	}

	cache := &stickyTTLRecorderCache{}
	svc := &OpenAIGatewayService{cache: cache, cfg: &config.Config{}}
	groupID := int64(7)
	firstFrame := []byte(`{"type":"response.create","response":{"model":"gpt-5.6","prompt_cache_retention":"24h","input":"hi"}}`)

	// WS 入口的调度 ctx 独立于 gin 请求 ctx：不显式附加时拿不到长 TTL。
	schedulingCtx := context.Background()
	require.Equal(t, openaiStickySessionTTL, svc.openAIWSSessionStickyTTLForContext(schedulingCtx))

	schedulingCtx = WithOpenAIStickyRetentionTTLFromBody(schedulingCtx, firstFrame)
	require.Equal(t, 24*time.Hour, svc.openAIStickySessionTTLForContext(schedulingCtx))
	require.NoError(t, svc.BindStickySession(schedulingCtx, &groupID, "ws-session-hash", 42))
	require.Equal(t, []time.Duration{24 * time.Hour}, cache.setTTLs)

	// 未声明长 retention 的首帧不改 ctx。
	plain := context.Background()
	require.Equal(t, plain, WithOpenAIStickyRetentionTTLFromBody(plain, []byte(`{"type":"response.create","response":{"model":"gpt-5.6","input":"hi"}}`)))
}
