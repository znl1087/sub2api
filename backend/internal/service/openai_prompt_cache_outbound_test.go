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

	t.Run("official chat whitelists mode and ttl only", func(t *testing.T) {
		in := []byte(`{"model":"gpt-5.6","prompt_cache_options":{"mode":"implicit","ttl":"30m","prewarm":true,"comparison_response_id":"resp_cmp"}}`)
		out, err := filterOpenAIPromptCacheFieldsForUpstream(in, official, openAIPromptCacheOutboundChatCompletions)
		require.NoError(t, err)
		require.JSONEq(t, `{"mode":"implicit","ttl":"30m"}`, gjson.GetBytes(out, "prompt_cache_options").Raw)

		// Responses 是这组字段的原生端点，专属键原样保留。
		out, err = filterOpenAIPromptCacheFieldsForUpstream(in, official, openAIPromptCacheOutboundResponses)
		require.NoError(t, err)
		require.True(t, gjson.GetBytes(out, "prompt_cache_options.prewarm").Bool())
		require.Equal(t, "resp_cmp", gjson.GetBytes(out, "prompt_cache_options.comparison_response_id").String())
	})

	t.Run("official chat emits only the canonical 30m ttl", func(t *testing.T) {
		for raw, want := range map[string]string{`"30M"`: "30m", `" 30m "`: "30m", `"30m"`: "30m", `"12H"`: "", `"5m"`: "", `1800`: "", `null`: ""} {
			in := []byte(`{"model":"gpt-5.6","prompt_cache_options":{"mode":"implicit","ttl":` + raw + `}}`)
			out, err := filterOpenAIPromptCacheFieldsForUpstream(in, official, openAIPromptCacheOutboundChatCompletions)
			require.NoError(t, err)
			ttl := gjson.GetBytes(out, "prompt_cache_options.ttl")
			if want == "" {
				require.False(t, ttl.Exists(), "ttl %s must be dropped: %s", raw, out)
			} else {
				require.Equal(t, want, ttl.String(), "ttl %s must be normalized", raw)
			}
			require.Equal(t, "implicit", gjson.GetBytes(out, "prompt_cache_options.mode").String())
		}
	})

	t.Run("official chat removes options with nothing left or a non-object value", func(t *testing.T) {
		for _, raw := range []string{`{"prewarm":true}`, `{"ttl":"30M ","prewarm":true,"mode":7}`, `"30m"`, `[]`} {
			in := []byte(`{"model":"gpt-5.6","prompt_cache_options":` + raw + `}`)
			out, err := filterOpenAIPromptCacheFieldsForUpstream(in, official, openAIPromptCacheOutboundChatCompletions)
			require.NoError(t, err)
			if raw == `{"ttl":"30M ","prewarm":true,"mode":7}` {
				require.JSONEq(t, `{"ttl":"30m"}`, gjson.GetBytes(out, "prompt_cache_options").Raw)
				continue
			}
			require.False(t, gjson.GetBytes(out, "prompt_cache_options").Exists(), "%s: %s", raw, out)
		}
	})

	t.Run("native chat keeps the client's explicit mode untouched", func(t *testing.T) {
		in := []byte(`{"model":"gpt-5.6","prompt_cache_options":{"mode":"explicit"},"messages":[{"role":"user","content":"hi"}]}`)
		out, err := filterOpenAIPromptCacheFieldsForUpstream(in, official, openAIPromptCacheOutboundChatCompletions)
		require.NoError(t, err)
		require.Equal(t, "explicit", gjson.GetBytes(out, "prompt_cache_options.mode").String())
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

// promptCacheTestResponsesToChatFallback 让一条 /v1/responses 请求走 Responses→Chat
// 回退，返回出站 Chat 请求体。
func promptCacheTestResponsesToChatFallback(t *testing.T, account *Account, body string) []byte {
	t.Helper()
	upstream := promptCacheTestJSONUpstream(promptCacheTestChatCompletionJSON)
	svc := &OpenAIGatewayService{cfg: rawChatCompletionsTestConfig(), httpUpstream: upstream}
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", bytes.NewReader([]byte(body)))
	res, err := svc.forwardResponsesViaRawChatCompletions(context.Background(), c, account, []byte(body), time.Now())
	require.NoError(t, err)
	require.NotNil(t, res)
	require.True(t, gjson.GetBytes(upstream.lastBody, "messages").IsArray(), "出站必须是 Chat 形态")
	return upstream.lastBody
}

// Responses→Chat 回退：Responses 专属的 prompt_cache_options 键不带到 Chat，
// ttl 只输出规范的 "30m"。
func TestForwardResponsesViaRawChatCompletions_PromptCacheOptionsWhitelist(t *testing.T) {
	gin.SetMode(gin.TestMode)
	official := func(id int64) *Account { return promptCacheTestOpenAIAPIKeyAccount(id, "") }

	out := promptCacheTestResponsesToChatFallback(t, official(81),
		`{"model":"gpt-5.6","stream":false,"prompt_cache_options":{"mode":"implicit","ttl":"30M","prewarm":true,"comparison_response_id":"resp_cmp"},"input":[{"type":"message","role":"user","content":"hi"}]}`)
	require.JSONEq(t, `{"mode":"implicit","ttl":"30m"}`, gjson.GetBytes(out, "prompt_cache_options").Raw)

	out = promptCacheTestResponsesToChatFallback(t, official(82),
		`{"model":"gpt-5.6","stream":false,"prompt_cache_options":{"ttl":" 12h ","prewarm":true},"input":[{"type":"message","role":"user","content":"hi"}]}`)
	require.False(t, gjson.GetBytes(out, "prompt_cache_options").Exists(), "非法 TTL 与专属键都去掉后不得留下空对象: %s", out)
}

// Responses→Chat 回退的显式缓存模式：断点随内容块保真传到 Chat；转换后一个断点都
// 没有时不发出孤立的 mode=explicit。
func TestForwardResponsesViaRawChatCompletions_ExplicitCacheMode(t *testing.T) {
	gin.SetMode(gin.TestMode)
	withBreakpoint := `{"model":"gpt-5.6","stream":false,"prompt_cache_options":{"mode":"explicit","ttl":"30m"},"input":[
		{"type":"message","role":"developer","content":[{"type":"input_text","text":"stable prefix","prompt_cache_breakpoint":{"mode":"explicit"}}]},
		{"type":"message","role":"user","content":[{"type":"input_text","text":"doc A"},{"type":"input_text","text":"doc B","prompt_cache_breakpoint":{"mode":"explicit"}}]},
		{"type":"message","role":"user","content":[{"type":"input_text","text":"question"}]}
	]}`

	t.Run("official keeps explicit mode and carries breakpoints on content parts", func(t *testing.T) {
		out := promptCacheTestResponsesToChatFallback(t, promptCacheTestOpenAIAPIKeyAccount(83, ""), withBreakpoint)
		require.Equal(t, "explicit", gjson.GetBytes(out, "prompt_cache_options.mode").String())
		require.Equal(t, "30m", gjson.GetBytes(out, "prompt_cache_options.ttl").String())

		messages := gjson.GetBytes(out, "messages").Array()
		require.Len(t, messages, 3)
		require.True(t, messages[0].Get("content").IsArray(), "带断点的内容块不得被折叠为纯字符串: %s", out)
		require.Equal(t, "stable prefix", messages[0].Get("content.0.text").String())
		require.JSONEq(t, `{"mode":"explicit"}`, messages[0].Get("content.0.prompt_cache_breakpoint").Raw)

		require.True(t, messages[1].Get("content").IsArray())
		require.Equal(t, "doc A", messages[1].Get("content.0.text").String())
		require.False(t, messages[1].Get("content.0.prompt_cache_breakpoint").Exists(), "断点必须留在原来的内容块上")
		require.Equal(t, "doc B", messages[1].Get("content.1.text").String())
		require.JSONEq(t, `{"mode":"explicit"}`, messages[1].Get("content.1.prompt_cache_breakpoint").Raw)

		require.Equal(t, "question", messages[2].Get("content").String(), "没有断点的消息保持原有折叠形态")
	})

	t.Run("official drops orphan explicit mode when no breakpoint survives", func(t *testing.T) {
		out := promptCacheTestResponsesToChatFallback(t, promptCacheTestOpenAIAPIKeyAccount(84, ""),
			`{"model":"gpt-5.6","stream":false,"prompt_cache_options":{"mode":"explicit","ttl":"30m"},"input":[{"type":"message","role":"user","content":[{"type":"input_text","text":"hi"}]}]}`)
		require.False(t, gjson.GetBytes(out, "prompt_cache_options.mode").Exists(), "无断点时不得发出孤立的 mode=explicit: %s", out)
		require.Equal(t, "30m", gjson.GetBytes(out, "prompt_cache_options.ttl").String())

		out = promptCacheTestResponsesToChatFallback(t, promptCacheTestOpenAIAPIKeyAccount(85, ""),
			`{"model":"gpt-5.6","stream":false,"prompt_cache_options":{"mode":"explicit"},"input":"hi"}`)
		require.False(t, gjson.GetBytes(out, "prompt_cache_options").Exists(), "去掉 mode 后为空对象则整体删除: %s", out)
	})

	t.Run("custom relay carries neither options nor breakpoints", func(t *testing.T) {
		out := promptCacheTestResponsesToChatFallback(t, promptCacheTestOpenAIAPIKeyAccount(86, "http://upstream.example"), withBreakpoint)
		requirePromptCacheFieldsStripped(t, out)
		require.NotContains(t, string(out), "prompt_cache_breakpoint", "非官方 Chat 上游不认内容块断点字段")
		require.Equal(t, "stable prefix", gjson.GetBytes(out, "messages.0.content").String())
	})
}

// 官方 gpt-5.6 Responses→Chat 回退：三类在 Chat 侧可表达的断点形态都必须保留
// 原断点，并因此保留 prompt_cache_options.mode = "explicit"。
func TestForwardResponsesViaRawChatCompletions_ExplicitCacheModeKeepsExpressibleBreakpoints(t *testing.T) {
	gin.SetMode(gin.TestMode)
	request := func(input string) string {
		return `{"model":"gpt-5.6","stream":false,"prompt_cache_options":{"mode":"explicit","ttl":"30m"},"input":` + input + `}`
	}
	requireExplicitKept := func(t *testing.T, out []byte) {
		t.Helper()
		require.Equal(t, "explicit", gjson.GetBytes(out, "prompt_cache_options.mode").String(), "断点保留时不得去掉显式模式: %s", out)
		require.Equal(t, "30m", gjson.GetBytes(out, "prompt_cache_options.ttl").String())
	}

	t.Run("adjacent assistant messages", func(t *testing.T) {
		out := promptCacheTestResponsesToChatFallback(t, promptCacheTestOpenAIAPIKeyAccount(91, ""), request(`[
			{"type":"message","role":"user","content":"question"},
			{"type":"message","role":"assistant","content":[{"type":"output_text","text":"part one","prompt_cache_breakpoint":{"mode":"explicit"}}]},
			{"type":"message","role":"assistant","content":[{"type":"output_text","text":"part two"}]},
			{"type":"message","role":"user","content":"follow up"}
		]`))
		requireExplicitKept(t, out)
		messages := gjson.GetBytes(out, "messages").Array()
		require.Len(t, messages, 3, "相邻助手消息仍合并为一条")
		require.Equal(t, "assistant", messages[1].Get("role").String())
		require.JSONEq(t, `[{"type":"text","text":"part one","prompt_cache_breakpoint":{"mode":"explicit"}},{"type":"text","text":"part two"}]`,
			messages[1].Get("content").Raw)
	})

	t.Run("function tool text output array", func(t *testing.T) {
		out := promptCacheTestResponsesToChatFallback(t, promptCacheTestOpenAIAPIKeyAccount(92, ""), request(`[
			{"type":"message","role":"user","content":"question"},
			{"type":"function_call","call_id":"call_1","name":"lookup","arguments":"{}"},
			{"type":"function_call_output","call_id":"call_1","output":[{"type":"input_text","text":"tool result","prompt_cache_breakpoint":{"mode":"explicit"}}]},
			{"type":"message","role":"user","content":"follow up"}
		]`))
		requireExplicitKept(t, out)
		messages := gjson.GetBytes(out, "messages").Array()
		require.Len(t, messages, 4)
		require.Equal(t, "tool", messages[2].Get("role").String())
		require.Equal(t, "call_1", messages[2].Get("tool_call_id").String())
		require.JSONEq(t, `[{"type":"text","text":"tool result","prompt_cache_breakpoint":{"mode":"explicit"}}]`, messages[2].Get("content").Raw)
	})

	t.Run("user input_file by file_id", func(t *testing.T) {
		out := promptCacheTestResponsesToChatFallback(t, promptCacheTestOpenAIAPIKeyAccount(93, ""), request(`[
			{"type":"message","role":"user","content":[
				{"type":"input_file","file_id":"file_abc","prompt_cache_breakpoint":{"mode":"explicit"}},
				{"type":"input_text","text":"summarize"}
			]}
		]`))
		requireExplicitKept(t, out)
		require.JSONEq(t, `[{"type":"file","file":{"file_id":"file_abc"},"prompt_cache_breakpoint":{"mode":"explicit"}},{"type":"text","text":"summarize"}]`,
			gjson.GetBytes(out, "messages.0.content").Raw)
	})

	t.Run("custom relay still carries none of them", func(t *testing.T) {
		out := promptCacheTestResponsesToChatFallback(t, promptCacheTestOpenAIAPIKeyAccount(94, "http://upstream.example"), request(`[
			{"type":"message","role":"user","content":[{"type":"input_file","file_id":"file_abc","prompt_cache_breakpoint":{"mode":"explicit"}},{"type":"input_text","text":"summarize"}]},
			{"type":"message","role":"assistant","content":[{"type":"output_text","text":"part one","prompt_cache_breakpoint":{"mode":"explicit"}}]},
			{"type":"message","role":"assistant","content":"part two"},
			{"type":"function_call","call_id":"call_1","name":"lookup","arguments":"{}"},
			{"type":"function_call_output","call_id":"call_1","output":"tool result"}
		]`))
		requirePromptCacheFieldsStripped(t, out)
		require.Equal(t, "summarize", gjson.GetBytes(out, "messages.0.content").String(), "非官方上游不带 file 内容块")
		require.Equal(t, "part one\n\npart two", gjson.GetBytes(out, "messages.1.content").String())
		require.NotContains(t, gjson.GetBytes(out, "messages.0").Raw+gjson.GetBytes(out, "messages.1").Raw, "prompt_cache_breakpoint")
	})
}

func TestDropOrphanOpenAIChatExplicitCacheMode(t *testing.T) {
	withBreakpoint := []byte(`{"prompt_cache_options":{"mode":"explicit"},"messages":[{"role":"user","content":[{"type":"text","text":"a","prompt_cache_breakpoint":{"mode":"explicit"}}]}]}`)
	out, err := dropOrphanOpenAIChatExplicitCacheMode(withBreakpoint)
	require.NoError(t, err)
	require.Equal(t, string(withBreakpoint), string(out))

	implicit := []byte(`{"prompt_cache_options":{"mode":"implicit","ttl":"30m"},"messages":[{"role":"user","content":"a"}]}`)
	out, err = dropOrphanOpenAIChatExplicitCacheMode(implicit)
	require.NoError(t, err)
	require.Equal(t, string(implicit), string(out))

	out, err = dropOrphanOpenAIChatExplicitCacheMode([]byte(`{"prompt_cache_options":{"mode":"explicit","ttl":"30m"},"messages":[{"role":"user","content":[{"type":"text","text":"a","prompt_cache_breakpoint":null}]}]}`))
	require.NoError(t, err)
	require.JSONEq(t, `{"ttl":"30m"}`, gjson.GetBytes(out, "prompt_cache_options").Raw)
}
