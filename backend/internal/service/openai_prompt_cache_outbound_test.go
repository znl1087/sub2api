//go:build unit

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

	"github.com/Wei-Shaw/sub2api/internal/pkg/openai"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

const promptCacheTestChatCompletionJSON = `{"id":"chatcmpl_1","object":"chat.completion","model":"gpt-5.6","choices":[{"index":0,"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}],"usage":{"prompt_tokens":9,"completion_tokens":4,"total_tokens":13}}`

func promptCacheTestOpenAIAPIKeyAccount(id int64, baseURL string) *Account {
	credentials := map[string]any{"api_key": "sk-test"}
	if baseURL != "" {
		credentials["base_url"] = baseURL
	}
	return &Account{
		ID: id, Name: "openai-apikey", Platform: PlatformOpenAI, Type: AccountTypeAPIKey, Concurrency: 1,
		Credentials: credentials,
		Extra:       map[string]any{"openai_responses_supported": true},
	}
}

func promptCacheTestJSONUpstream(body string) *httpUpstreamRecorder {
	return &httpUpstreamRecorder{resp: &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader(body)),
	}}
}

func requirePromptCacheFieldsStripped(t *testing.T, out []byte) {
	t.Helper()
	require.NotEmpty(t, out)
	require.False(t, gjson.GetBytes(out, "prompt_cache_retention").Exists(), "prompt_cache_retention must be stripped: %s", out)
	require.False(t, gjson.GetBytes(out, "prompt_cache_options").Exists(), "prompt_cache_options must be stripped: %s", out)
}

func TestFilterOpenAIPromptCacheFieldsForUpstream(t *testing.T) {
	official := promptCacheTestOpenAIAPIKeyAccount(1, "")
	custom := promptCacheTestOpenAIAPIKeyAccount(2, "https://custom-relay.example.com/v1")
	codexOAuth := &Account{ID: 3, Platform: PlatformOpenAI, Type: AccountTypeOAuth}
	deepseek := &Account{ID: 4, Platform: PlatformDeepseek, Type: AccountTypeAPIKey}

	body := func(ttl string) []byte {
		return []byte(`{"model":"gpt-5.6","prompt_cache_retention":"24h","prompt_cache_options":{"mode":"implicit","ttl":"` + ttl + `"},"prompt_cache_key":"k"}`)
	}

	for _, account := range []*Account{custom, codexOAuth, deepseek, nil} {
		for _, protocol := range []openAIPromptCacheOutboundProtocol{openAIPromptCacheOutboundResponses, openAIPromptCacheOutboundChatCompletions} {
			out, err := filterOpenAIPromptCacheFieldsForUpstream(body("30m"), account, protocol)
			require.NoError(t, err)
			requirePromptCacheFieldsStripped(t, out)
			require.Equal(t, "k", gjson.GetBytes(out, "prompt_cache_key").String(), "只动 retention/options 两个字段")
		}
	}

	t.Run("official responses keeps retention and both TTLs", func(t *testing.T) {
		for _, ttl := range []string{"30m", "12h"} {
			out, err := filterOpenAIPromptCacheFieldsForUpstream(body(ttl), official, openAIPromptCacheOutboundResponses)
			require.NoError(t, err)
			require.Equal(t, "24h", gjson.GetBytes(out, "prompt_cache_retention").String())
			require.Equal(t, ttl, gjson.GetBytes(out, "prompt_cache_options.ttl").String())
		}
	})

	t.Run("official chat keeps 30m", func(t *testing.T) {
		out, err := filterOpenAIPromptCacheFieldsForUpstream(body("30m"), official, openAIPromptCacheOutboundChatCompletions)
		require.NoError(t, err)
		require.Equal(t, "24h", gjson.GetBytes(out, "prompt_cache_retention").String())
		require.Equal(t, "30m", gjson.GetBytes(out, "prompt_cache_options.ttl").String())
	})

	t.Run("official chat drops the Responses-only 12h TTL but keeps other options", func(t *testing.T) {
		out, err := filterOpenAIPromptCacheFieldsForUpstream(body("12h"), official, openAIPromptCacheOutboundChatCompletions)
		require.NoError(t, err)
		require.Equal(t, "24h", gjson.GetBytes(out, "prompt_cache_retention").String())
		require.False(t, gjson.GetBytes(out, "prompt_cache_options.ttl").Exists())
		require.Equal(t, "implicit", gjson.GetBytes(out, "prompt_cache_options.mode").String())
	})

	t.Run("official chat removes options left empty", func(t *testing.T) {
		out, err := filterOpenAIPromptCacheFieldsForUpstream([]byte(`{"model":"gpt-5.6","prompt_cache_options":{"ttl":"12h"}}`), official, openAIPromptCacheOutboundChatCompletions)
		require.NoError(t, err)
		require.False(t, gjson.GetBytes(out, "prompt_cache_options").Exists())
	})
}

// 原生 Chat 直转（Grok / Kimi / GLM / DeepSeek / 自定义中转）必须剥离，否则上游 400。
func TestForwardAsRawChatCompletions_PromptCacheFieldsFollowOutboundRule(t *testing.T) {
	gin.SetMode(gin.TestMode)
	run := func(t *testing.T, account *Account, model, ttl string) []byte {
		t.Helper()
		body := []byte(`{"model":"` + model + `","stream":false,"prompt_cache_retention":"24h","prompt_cache_options":{"ttl":"` + ttl + `"},"messages":[{"role":"user","content":"hi"}]}`)
		upstream := promptCacheTestJSONUpstream(strings.Replace(promptCacheTestChatCompletionJSON, "gpt-5.6", model, 1))
		svc := &OpenAIGatewayService{cfg: rawChatCompletionsTestConfig(), httpUpstream: upstream, grokTokenProvider: NewGrokTokenProvider(nil, nil)}
		c, _ := gin.CreateTestContext(httptest.NewRecorder())
		c.Request = httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader(body))
		res, err := svc.forwardAsRawChatCompletions(context.Background(), c, account, body, "")
		require.NoError(t, err)
		require.NotNil(t, res)
		return upstream.lastBody
	}

	for _, tt := range []struct {
		name    string
		account *Account
		model   string
	}{
		{"grok", grokLineageTestAccount(41), "grok-4.5"},
		{"kimi", &Account{ID: 42, Platform: PlatformKimi, Type: AccountTypeAPIKey, Concurrency: 1, Credentials: map[string]any{"api_key": "sk-test", "base_url": "http://upstream.example"}}, "kimi-k2"},
		{"glm", &Account{ID: 43, Platform: PlatformZhipu, Type: AccountTypeAPIKey, Concurrency: 1, Credentials: map[string]any{"api_key": "sk-test", "base_url": "http://upstream.example"}}, "glm-4.6"},
		{"deepseek", &Account{ID: 44, Platform: PlatformDeepseek, Type: AccountTypeAPIKey, Concurrency: 1, Credentials: map[string]any{"api_key": "sk-test", "base_url": "http://upstream.example"}}, "deepseek-chat"},
		{"custom openai relay", rawChatCompletionsTestAccount(), "gpt-5.6"},
	} {
		t.Run(tt.name+" strips", func(t *testing.T) {
			requirePromptCacheFieldsStripped(t, run(t, tt.account, tt.model, "30m"))
		})
	}

	t.Run("official openai keeps retention and the Chat-legal TTL", func(t *testing.T) {
		out := run(t, promptCacheTestOpenAIAPIKeyAccount(45, ""), "gpt-5.6", "30m")
		require.Equal(t, "24h", gjson.GetBytes(out, "prompt_cache_retention").String())
		require.Equal(t, "30m", gjson.GetBytes(out, "prompt_cache_options.ttl").String())
	})
}

// 自定义 base_url 的 OpenAI APIKey 走 Responses 自动透传时同样要剥离；官方保留。
func TestForwardOpenAIPassthrough_PromptCacheFieldsFollowOutboundRule(t *testing.T) {
	gin.SetMode(gin.TestMode)
	body := []byte(`{"model":"gpt-5.6","stream":false,"prompt_cache_retention":"24h","prompt_cache_options":{"ttl":"12h"},"input":[{"type":"message","role":"user","content":"hi"}]}`)
	run := func(t *testing.T, account *Account) []byte {
		t.Helper()
		account.Extra["openai_passthrough"] = true
		require.True(t, account.IsOpenAIPassthroughEnabled())
		upstream := promptCacheTestJSONUpstream(`{"id":"resp_1","model":"gpt-5.6","status":"completed","usage":{"input_tokens":10,"output_tokens":2}}`)
		svc := &OpenAIGatewayService{cfg: rawChatCompletionsTestConfig(), httpUpstream: upstream}
		c, _ := gin.CreateTestContext(httptest.NewRecorder())
		c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", bytes.NewReader(body))
		SetOpenAIClientTransport(c, OpenAIClientTransportHTTP)
		res, err := svc.Forward(context.Background(), c, account, body)
		require.NoError(t, err)
		require.NotNil(t, res)
		return upstream.lastBody
	}

	t.Run("custom relay strips", func(t *testing.T) {
		requirePromptCacheFieldsStripped(t, run(t, promptCacheTestOpenAIAPIKeyAccount(51, "https://custom-relay.example.com/v1")))
	})
	t.Run("official keeps", func(t *testing.T) {
		out := run(t, promptCacheTestOpenAIAPIKeyAccount(52, "https://api.openai.com/v1"))
		require.Equal(t, "24h", gjson.GetBytes(out, "prompt_cache_retention").String())
		require.Equal(t, "12h", gjson.GetBytes(out, "prompt_cache_options.ttl").String())
	})
}

// 官方 Codex UA 的请求被路由到自定义 / CN / 非官方 Responses 上游时，不能因为
// isCodexCLI 跳过剥离。
func TestForward_CodexUserAgentDoesNotBypassPromptCacheOutboundRule(t *testing.T) {
	gin.SetMode(gin.TestMode)
	const codexUA, codexOriginator = "codex_cli_rs/0.150.0 (Windows 11; x86_64) WindowsTerminal", "codex_cli_rs"
	require.True(t, openai.IsCodexOfficialClientByHeaders(codexUA, codexOriginator))

	body := []byte(`{"model":"gpt-5.6","stream":false,"instructions":"be brief","prompt_cache_retention":"24h","prompt_cache_options":{"ttl":"12h"},"input":[{"type":"message","role":"user","content":"hi"}]}`)
	run := func(t *testing.T, account *Account) []byte {
		t.Helper()
		upstream := promptCacheTestJSONUpstream(`{"id":"resp_1","model":"gpt-5.6","status":"completed","usage":{"input_tokens":10,"output_tokens":2}}`)
		svc := &OpenAIGatewayService{cfg: rawChatCompletionsTestConfig(), httpUpstream: upstream}
		c, _ := gin.CreateTestContext(httptest.NewRecorder())
		c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", bytes.NewReader(body))
		c.Request.Header.Set("User-Agent", codexUA)
		c.Request.Header.Set("originator", codexOriginator)
		SetOpenAIClientTransport(c, OpenAIClientTransportHTTP)
		res, err := svc.Forward(context.Background(), c, account, body)
		require.NoError(t, err)
		require.NotNil(t, res)
		return upstream.lastBody
	}

	t.Run("custom relay strips", func(t *testing.T) {
		requirePromptCacheFieldsStripped(t, run(t, promptCacheTestOpenAIAPIKeyAccount(61, "https://custom-relay.example.com/v1")))
	})
	t.Run("official keeps", func(t *testing.T) {
		out := run(t, promptCacheTestOpenAIAPIKeyAccount(62, ""))
		require.Equal(t, "24h", gjson.GetBytes(out, "prompt_cache_retention").String())
		require.Equal(t, "12h", gjson.GetBytes(out, "prompt_cache_options.ttl").String())
	})
}

// Responses→Chat 回退：官方上游复制 Chat 端点支持的字段与合法 TTL，Chat 不认的
// 12h 不透传；非官方上游整体不带。
func TestForwardResponsesViaRawChatCompletions_PromptCacheFieldsFollowChatRule(t *testing.T) {
	gin.SetMode(gin.TestMode)
	run := func(t *testing.T, account *Account, ttl string) []byte {
		t.Helper()
		body := []byte(`{"model":"gpt-5.6","stream":false,"prompt_cache_retention":"24h","prompt_cache_options":{"ttl":"` + ttl + `"},"input":[{"type":"message","role":"user","content":"hi"}]}`)
		upstream := promptCacheTestJSONUpstream(promptCacheTestChatCompletionJSON)
		svc := &OpenAIGatewayService{cfg: rawChatCompletionsTestConfig(), httpUpstream: upstream}
		c, _ := gin.CreateTestContext(httptest.NewRecorder())
		c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", bytes.NewReader(body))
		res, err := svc.forwardResponsesViaRawChatCompletions(context.Background(), c, account, body, time.Now())
		require.NoError(t, err)
		require.NotNil(t, res)
		require.True(t, gjson.GetBytes(upstream.lastBody, "messages").IsArray(), "出站必须是 Chat 形态")
		return upstream.lastBody
	}

	t.Run("official keeps retention and 30m", func(t *testing.T) {
		out := run(t, promptCacheTestOpenAIAPIKeyAccount(71, ""), "30m")
		require.Equal(t, "24h", gjson.GetBytes(out, "prompt_cache_retention").String())
		require.Equal(t, "30m", gjson.GetBytes(out, "prompt_cache_options.ttl").String())
	})
	t.Run("official drops the Responses-only 12h TTL", func(t *testing.T) {
		out := run(t, promptCacheTestOpenAIAPIKeyAccount(72, "https://api.openai.com/v1"), "12h")
		require.Equal(t, "24h", gjson.GetBytes(out, "prompt_cache_retention").String())
		require.False(t, gjson.GetBytes(out, "prompt_cache_options").Exists())
	})
	t.Run("custom relay carries neither field", func(t *testing.T) {
		requirePromptCacheFieldsStripped(t, run(t, promptCacheTestOpenAIAPIKeyAccount(73, "http://upstream.example"), "30m"))
	})
}
