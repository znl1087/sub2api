package service

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/config"
	coderws "github.com/coder/websocket"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

const promptCacheWSResponseCreate = `{"type":"response.create","model":"gpt-5.6","stream":false,"prompt_cache_retention":"24h","prompt_cache_options":{"ttl":"12h"},"input":[{"type":"message","role":"user","content":"hi"}]}`

// promptCacheWSUpstreamFrame 让一条 response.create 走完真实的 WS ingress 管线
// （ctx_pool 或 passthrough），返回上游实际收到的帧。
func promptCacheWSUpstreamFrame(t *testing.T, mode string, baseURL string) map[string]any {
	t.Helper()
	gin.SetMode(gin.TestMode)

	cfg := &config.Config{}
	cfg.Security.URLAllowlist.Enabled = false
	cfg.Security.URLAllowlist.AllowInsecureHTTP = true
	cfg.Gateway.OpenAIWS.Enabled = true
	cfg.Gateway.OpenAIWS.OAuthEnabled = true
	cfg.Gateway.OpenAIWS.APIKeyEnabled = true
	cfg.Gateway.OpenAIWS.ResponsesWebsocketsV2 = true
	cfg.Gateway.OpenAIWS.MaxConnsPerAccount = 1
	cfg.Gateway.OpenAIWS.MinIdlePerAccount = 0
	cfg.Gateway.OpenAIWS.MaxIdlePerAccount = 1
	cfg.Gateway.OpenAIWS.QueueLimitPerConn = 8
	cfg.Gateway.OpenAIWS.DialTimeoutSeconds = 3
	cfg.Gateway.OpenAIWS.ReadTimeoutSeconds = 3
	cfg.Gateway.OpenAIWS.WriteTimeoutSeconds = 3

	upstreamConn := &openAIWSCaptureConn{events: [][]byte{
		[]byte(`{"type":"response.completed","response":{"id":"resp_ws_cache_1","model":"gpt-5.6","usage":{"input_tokens":1,"output_tokens":1}}}`),
	}}
	captureDialer := &openAIWSCaptureDialer{conn: upstreamConn}
	svc := &OpenAIGatewayService{
		cfg:              cfg,
		httpUpstream:     &httpUpstreamRecorder{},
		cache:            &stubGatewayCache{},
		openaiWSResolver: NewOpenAIWSProtocolResolver(cfg),
		toolCorrector:    NewCodexToolCorrector(),
	}
	credentials := map[string]any{"api_key": "sk-test"}
	if baseURL != "" {
		credentials["base_url"] = baseURL
	}
	account := &Account{
		ID: 981, Name: "openai-ws-prompt-cache", Platform: PlatformOpenAI, Type: AccountTypeAPIKey,
		Status: StatusActive, Schedulable: true, Concurrency: 1,
		Credentials: credentials,
		Extra:       map[string]any{"responses_websockets_v2_enabled": true},
	}
	switch mode {
	case OpenAIWSIngressModePassthrough:
		cfg.Gateway.OpenAIWS.ModeRouterV2Enabled = true
		cfg.Gateway.OpenAIWS.IngressModeDefault = OpenAIWSIngressModeCtxPool
		account.Extra = map[string]any{"openai_apikey_responses_websockets_v2_mode": OpenAIWSIngressModePassthrough}
		svc.openaiWSPassthroughDialer = captureDialer
	default:
		pool := newOpenAIWSConnPool(cfg)
		pool.setClientDialerForTest(captureDialer)
		svc.openaiWSPool = pool
	}

	serverErrCh := make(chan error, 1)
	wsServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := coderws.Accept(w, r, &coderws.AcceptOptions{CompressionMode: coderws.CompressionContextTakeover})
		if err != nil {
			serverErrCh <- err
			return
		}
		defer func() { _ = conn.CloseNow() }()

		ginCtx, _ := gin.CreateTestContext(httptest.NewRecorder())
		req := r.Clone(r.Context())
		req.Header = req.Header.Clone()
		req.Header.Set("User-Agent", "unit-test-agent/1.0")
		ginCtx.Request = req

		readCtx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		_, firstMessage, readErr := conn.Read(readCtx)
		cancel()
		if readErr != nil {
			serverErrCh <- readErr
			return
		}
		serverErrCh <- svc.ProxyResponsesWebSocketFromClient(r.Context(), ginCtx, conn, account, "sk-test", firstMessage, nil)
	}))
	defer wsServer.Close()

	dialCtx, cancelDial := context.WithTimeout(context.Background(), 3*time.Second)
	clientConn, _, err := coderws.Dial(dialCtx, "ws"+strings.TrimPrefix(wsServer.URL, "http"), nil)
	cancelDial()
	require.NoError(t, err)
	defer func() { _ = clientConn.CloseNow() }()

	writeCtx, cancelWrite := context.WithTimeout(context.Background(), 3*time.Second)
	require.NoError(t, clientConn.Write(writeCtx, coderws.MessageText, []byte(promptCacheWSResponseCreate)))
	cancelWrite()

	readCtx, cancelRead := context.WithTimeout(context.Background(), 3*time.Second)
	_, event, readErr := clientConn.Read(readCtx)
	cancelRead()
	require.NoError(t, readErr)
	require.Equal(t, "response.completed", gjson.GetBytes(event, "type").String())
	_ = clientConn.Close(coderws.StatusNormalClosure, "done")

	select {
	case serverErr := <-serverErrCh:
		// 客户端正常关闭后，服务端可能把 close 帧当作错误返回，这属于预期。
		if serverErr != nil {
			require.Contains(t, serverErr.Error(), "StatusNormalClosure")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("等待 websocket 结束超时")
	}

	upstreamConn.mu.Lock()
	defer upstreamConn.mu.Unlock()
	require.Len(t, upstreamConn.writes, 1, "上游应只收到一条 response.create")
	require.Equal(t, "response.create", upstreamConn.writes[0]["type"])
	return upstreamConn.writes[0]
}

// 原生 WS response.create 与 HTTP 走同一条按账号的出站规则：自定义 base_url 的
// OpenAI APIKey 剥离 prompt cache 字段，官方 OpenAI APIKey 保留；ctx_pool 与
// passthrough 两条路径一致。
func TestOpenAIWSResponseCreate_PromptCacheFieldsFollowOutboundRule(t *testing.T) {
	for _, mode := range []string{OpenAIWSIngressModeCtxPool, OpenAIWSIngressModePassthrough} {
		t.Run(mode+"/custom base_url strips", func(t *testing.T) {
			frame := promptCacheWSUpstreamFrame(t, mode, "https://custom-relay.example.com/v1")
			require.NotContains(t, frame, "prompt_cache_retention")
			require.NotContains(t, frame, "prompt_cache_options")
			require.Equal(t, "gpt-5.6", frame["model"])
			require.Contains(t, frame, "input", "只剥离 prompt cache 字段")
		})
		t.Run(mode+"/official keeps", func(t *testing.T) {
			frame := promptCacheWSUpstreamFrame(t, mode, "")
			require.Equal(t, "24h", frame["prompt_cache_retention"])
			options, ok := frame["prompt_cache_options"].(map[string]any)
			require.True(t, ok, "官方上游保留 prompt_cache_options: %v", frame)
			require.Equal(t, "12h", options["ttl"])
		})
	}
}

func TestStripOpenAIWSPromptCacheFields(t *testing.T) {
	custom := &Account{ID: 1, Platform: PlatformOpenAI, Type: AccountTypeAPIKey, Credentials: map[string]any{"api_key": "sk", "base_url": "https://custom-relay.example.com/v1"}}
	official := &Account{ID: 2, Platform: PlatformOpenAI, Type: AccountTypeAPIKey, Credentials: map[string]any{"api_key": "sk"}}
	deepseek := &Account{ID: 3, Platform: PlatformDeepseek, Type: AccountTypeAPIKey, Credentials: map[string]any{"api_key": "sk"}}
	flat := []byte(promptCacheWSResponseCreate)
	envelope := []byte(`{"type":"response.create","response":{"model":"gpt-5.6","prompt_cache_retention":"24h","prompt_cache_options":{"ttl":"12h"},"input":"hi"}}`)

	for _, account := range []*Account{custom, deepseek} {
		out, changed, err := stripOpenAIWSPromptCacheFields(flat, account)
		require.NoError(t, err)
		require.True(t, changed)
		require.False(t, gjson.GetBytes(out, "prompt_cache_retention").Exists())
		require.False(t, gjson.GetBytes(out, "prompt_cache_options").Exists())
		require.Equal(t, "response.create", gjson.GetBytes(out, "type").String())

		out, changed, err = stripOpenAIWSPromptCacheFields(envelope, account)
		require.NoError(t, err)
		require.True(t, changed)
		require.False(t, gjson.GetBytes(out, "response.prompt_cache_retention").Exists())
		require.False(t, gjson.GetBytes(out, "response.prompt_cache_options").Exists())
		require.Equal(t, "gpt-5.6", gjson.GetBytes(out, "response.model").String())
	}

	out, changed, err := stripOpenAIWSPromptCacheFields(flat, official)
	require.NoError(t, err)
	require.False(t, changed)
	require.Equal(t, string(flat), string(out))

	// 两条 WS 路径共用的归一化入口对非 OpenAI 平台同样生效。
	normalized, changed, err := normalizeOpenAIResponsesWebSocketCompatibilityBodyWithConfig(nil, flat, deepseek, false)
	require.NoError(t, err)
	require.True(t, changed)
	require.False(t, gjson.GetBytes(normalized, "prompt_cache_retention").Exists())
	require.False(t, gjson.GetBytes(normalized, "prompt_cache_options").Exists())
}
