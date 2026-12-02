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
)

const grokLineageDecryptErrorBody = `{"code":"invalid-argument","error":"Could not decrypt the provided encrypted_content."}`

func grokLineageTestService(upstream *httpUpstreamRecorder) *OpenAIGatewayService {
	return &OpenAIGatewayService{
		cfg:               &config.Config{Security: config.SecurityConfig{URLAllowlist: config.URLAllowlistConfig{Enabled: false}}},
		httpUpstream:      upstream,
		grokTokenProvider: NewGrokTokenProvider(nil, nil),
	}
}

func grokLineageTestAccount(id int64) *Account {
	return &Account{
		ID:          id,
		Name:        "grok-oauth",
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
}

func grokLineageJSONResponse(status int, body string) *http.Response {
	return &http.Response{
		StatusCode: status,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader(body)),
	}
}

func grokLineageOKResponse(id string) *http.Response {
	return grokLineageJSONResponse(http.StatusOK, `{"id":"`+id+`","model":"grok-4.5","status":"completed","output":[{"type":"message","role":"assistant","content":[{"type":"output_text","text":"ok"}]}],"usage":{"input_tokens":10,"output_tokens":2}}`)
}

// grokLineageResponsesTurn 发一轮 /v1/responses（或其子路径）；apiKeyID<=0 时不挂下游 key。
func grokLineageResponsesTurn(t *testing.T, svc *OpenAIGatewayService, account *Account, path string, apiKeyID int64, body string, stream bool) error {
	t.Helper()
	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Request = httptest.NewRequest(http.MethodPost, path, bytes.NewReader([]byte(body)))
	if apiKeyID > 0 {
		c.Set("api_key", &APIKey{ID: apiKeyID})
	}
	_, err := svc.forwardGrokResponses(context.Background(), c, account, []byte(body), "grok-4.5", stream, time.Now())
	return err
}

func grokLineageHasRecords(svc *OpenAIGatewayService) bool {
	return svc.getOpenAIWSStateStore().HasAnySessionInvalidEncryptedContent()
}

// 混合历史（坏密文 + 合法密文）无法唯一归因：本轮剥离重试成功，但不得把两个
// 摘要都标为失效，否则下一轮会把合法密文也主动删掉、破坏前缀缓存。
func TestForwardGrokResponses_MixedEncryptedContentIsNotRecordedAsInvalid(t *testing.T) {
	gin.SetMode(gin.TestMode)
	upstream := &httpUpstreamRecorder{responses: []*http.Response{
		grokLineageJSONResponse(http.StatusBadRequest, grokLineageDecryptErrorBody),
		grokLineageOKResponse("resp_1"),
		grokLineageOKResponse("resp_2"),
	}}
	svc := grokLineageTestService(upstream)
	account := grokLineageTestAccount(31)
	mixed := `{"model":"grok-4.5","stream":false,"prompt_cache_key":"sess-mixed","input":[{"type":"reasoning","encrypted_content":"bad-cipher"},{"type":"reasoning","encrypted_content":"good-cipher"},{"type":"message","role":"user","content":"hi"}]}`

	require.NoError(t, grokLineageResponsesTurn(t, svc, account, "/v1/responses", 88, mixed, false))
	require.Len(t, upstream.bodies, 2, "本轮仍应剥离后重试一次")
	require.NotContains(t, string(upstream.bodies[1]), "bad-cipher")
	require.False(t, grokLineageHasRecords(svc), "多摘要无法归因时不得落 lineage")

	require.NoError(t, grokLineageResponsesTurn(t, svc, account, "/v1/responses", 88, mixed, false))
	require.Len(t, upstream.bodies, 3)
	require.Contains(t, string(upstream.bodies[2]), "good-cipher", "合法密文不得被下一轮主动剥离")
	require.Contains(t, string(upstream.bodies[2]), "bad-cipher")
}

// 同一密文重复出现仍是单摘要，可以明确归因。
func TestGrokAttributableInvalidEncryptedContentDigests(t *testing.T) {
	single := []byte(`{"input":[{"type":"reasoning","encrypted_content":"a"},{"type":"reasoning","encrypted_content":"a"}]}`)
	require.Equal(t, []string{openAIEncryptedContentDigest("a")}, grokAttributableInvalidEncryptedContentDigests(single))

	mixed := []byte(`{"input":[{"type":"reasoning","encrypted_content":"a"},{"type":"compaction","encrypted_content":"b"}]}`)
	require.Nil(t, grokAttributableInvalidEncryptedContentDigests(mixed))
	require.Nil(t, grokAttributableInvalidEncryptedContentDigests([]byte(`{"input":"hi"}`)))
}

// HTTP 200 只是状态码：流内 response.failed 说明重试并没有成功，不能留下毒化记录。
func TestForwardGrokResponses_StreamFailedAfterRetryDoesNotRecordLineage(t *testing.T) {
	gin.SetMode(gin.TestMode)
	failedSSE := `data: {"type":"response.failed","sequence_number":1,"response":{"id":"resp_failed","object":"response","model":"grok-4.5","status":"failed","error":{"code":"server_error","message":"upstream exploded"}}}` + "\n\n"
	upstream := &httpUpstreamRecorder{responses: []*http.Response{
		grokLineageJSONResponse(http.StatusBadRequest, grokLineageDecryptErrorBody),
		{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{"text/event-stream"}},
			Body:       io.NopCloser(strings.NewReader(failedSSE)),
		},
		grokLineageOKResponse("resp_2"),
	}}
	svc := grokLineageTestService(upstream)
	account := grokLineageTestAccount(32)
	turn := `{"model":"grok-4.5","stream":true,"prompt_cache_key":"sess-failed","input":[{"type":"reasoning","encrypted_content":"maybe-fine-cipher"},{"type":"message","role":"user","content":"hi"}]}`

	require.Error(t, grokLineageResponsesTurn(t, svc, account, "/v1/responses", 88, turn, true))
	require.Len(t, upstream.bodies, 2)
	require.False(t, grokLineageHasRecords(svc), "流内失败不得写入 lineage")

	nonStream := strings.Replace(turn, `"stream":true`, `"stream":false`, 1)
	require.NoError(t, grokLineageResponsesTurn(t, svc, account, "/v1/responses", 88, nonStream, false))
	require.Len(t, upstream.bodies, 3)
	require.Contains(t, string(upstream.bodies[2]), "maybe-fine-cipher", "未确认失效的密文下一轮必须原样发出")
}

// lineage 按下游 apiKeyID 隔离：同组、同账号、同会话标识的另一个 key 不得继承；
// 没有有效 apiKeyID 时 fail-closed，既不读也不写。
func TestForwardGrokResponses_LineageIsolatedPerDownstreamAPIKey(t *testing.T) {
	gin.SetMode(gin.TestMode)
	upstream := &httpUpstreamRecorder{responses: []*http.Response{
		grokLineageJSONResponse(http.StatusBadRequest, grokLineageDecryptErrorBody),
		grokLineageOKResponse("resp_1"),
		grokLineageOKResponse("resp_2"),
		grokLineageOKResponse("resp_3"),
		grokLineageOKResponse("resp_4"),
	}}
	svc := grokLineageTestService(upstream)
	account := grokLineageTestAccount(33)
	turn := `{"model":"grok-4.5","stream":false,"prompt_cache_key":"sess-shared","input":[{"type":"reasoning","encrypted_content":"bad-cipher"},{"type":"message","role":"user","content":"hi"}]}`

	require.NoError(t, grokLineageResponsesTurn(t, svc, account, "/v1/responses", 88, turn, false))
	require.Len(t, upstream.bodies, 2)
	require.True(t, grokLineageHasRecords(svc), "单摘要 + 明确解密错误 + 成功响应应落 lineage")

	require.NoError(t, grokLineageResponsesTurn(t, svc, account, "/v1/responses", 88, turn, false))
	require.NotContains(t, string(upstream.bodies[2]), "bad-cipher", "同一 key 下一轮应主动剥离")

	require.NoError(t, grokLineageResponsesTurn(t, svc, account, "/v1/responses", 99, turn, false))
	require.Contains(t, string(upstream.bodies[3]), "bad-cipher", "另一个下游 key 不得继承 lineage")

	require.NoError(t, grokLineageResponsesTurn(t, svc, account, "/v1/responses", 0, turn, false))
	require.Contains(t, string(upstream.bodies[4]), "bad-cipher", "无 apiKeyID 时不得读取任何 lineage")
}

func TestGrokInvalidEncryptedContentLineageKeyScope(t *testing.T) {
	gin.SetMode(gin.TestMode)
	svc := grokLineageTestService(&httpUpstreamRecorder{})
	account := grokLineageTestAccount(34)
	body := []byte(`{"model":"grok-4.5","prompt_cache_key":"sess-key","input":"hi"}`)
	newCtx := func(path string, apiKeyID int64) *gin.Context {
		c, _ := gin.CreateTestContext(httptest.NewRecorder())
		c.Request = httptest.NewRequest(http.MethodPost, path, bytes.NewReader(body))
		if apiKeyID > 0 {
			c.Set("api_key", &APIKey{ID: apiKeyID})
		}
		return c
	}

	require.Empty(t, svc.grokInvalidEncryptedContentLineageKey(newCtx("/v1/responses", 0), account, "identity", "", body), "无 apiKeyID 必须 fail-closed")
	require.Empty(t, svc.grokInvalidEncryptedContentLineageKey(newCtx("/v1/responses/compact", 88), account, "identity", "", body), "compact 不参与 lineage")

	byIdentity := svc.grokInvalidEncryptedContentLineageKey(newCtx("/v1/responses", 88), account, "identity", "", body)
	byPromptCacheKey := svc.grokInvalidEncryptedContentLineageKey(newCtx("/v1/responses", 88), account, "", "pck", body)
	bySessionHash := svc.grokInvalidEncryptedContentLineageKey(newCtx("/v1/responses", 88), account, "", "", body)
	for _, key := range []string{byIdentity, byPromptCacheKey, bySessionHash} {
		require.True(t, strings.HasPrefix(key, "grok:k88:a34:"), "任何回退路径都必须带 apiKeyID 与 account.ID：%s", key)
	}
	require.NotEqual(t, byIdentity, svc.grokInvalidEncryptedContentLineageKey(newCtx("/v1/responses", 99), account, "identity", "", body))
}

// /responses/compact 是合成的摘要回合：既不读取普通会话的 lineage，也不写入。
func TestForwardGrokResponses_CompactNeitherReadsNorWritesLineage(t *testing.T) {
	gin.SetMode(gin.TestMode)
	compactOK := func(id string) *http.Response {
		return grokLineageJSONResponse(http.StatusOK, `{"id":"`+id+`","model":"grok-4.5","status":"completed","output":[{"type":"reasoning","summary":[],"encrypted_content":"compact-state"},{"type":"message","role":"assistant","content":[{"type":"output_text","text":"summary"}]}],"usage":{"input_tokens":10,"output_tokens":2}}`)
	}
	turn := `{"model":"grok-4.5","stream":false,"prompt_cache_key":"sess-compact","input":[{"type":"reasoning","encrypted_content":"bad-cipher"},{"type":"message","role":"user","content":"hi"}]}`

	t.Run("compact does not write", func(t *testing.T) {
		upstream := &httpUpstreamRecorder{responses: []*http.Response{
			grokLineageJSONResponse(http.StatusBadRequest, grokLineageDecryptErrorBody),
			compactOK("resp_compact"),
		}}
		svc := grokLineageTestService(upstream)
		require.NoError(t, grokLineageResponsesTurn(t, svc, grokLineageTestAccount(35), "/v1/responses/compact", 88, turn, false))
		require.Len(t, upstream.bodies, 2, "compact 仍做本轮剥离重试")
		require.False(t, grokLineageHasRecords(svc), "compact 不得写入 lineage")
	})

	t.Run("compact does not read the chat session lineage", func(t *testing.T) {
		upstream := &httpUpstreamRecorder{responses: []*http.Response{
			grokLineageJSONResponse(http.StatusBadRequest, grokLineageDecryptErrorBody),
			grokLineageOKResponse("resp_1"),
			compactOK("resp_compact"),
		}}
		svc := grokLineageTestService(upstream)
		account := grokLineageTestAccount(36)
		require.NoError(t, grokLineageResponsesTurn(t, svc, account, "/v1/responses", 88, turn, false))
		require.True(t, grokLineageHasRecords(svc))

		require.NoError(t, grokLineageResponsesTurn(t, svc, account, "/v1/responses/compact", 88, turn, false))
		require.Len(t, upstream.bodies, 3)
		require.Contains(t, string(upstream.bodies[2]), "bad-cipher", "compact 不得复用普通会话的 lineage 做主动剥离")
	})
}

// 重放清洗若连带删除了 previous_response_id，失败原因无法归因到密文。
func TestGrokRetryOnlyTrimmedEncryptedContent(t *testing.T) {
	body := []byte(`{"model":"grok-4.5","previous_response_id":"resp_prev","input":[{"type":"reasoning","summary":[{"type":"summary_text","text":"s"}],"encrypted_content":"cipher"},{"type":"message","role":"user","content":"hi"}]}`)

	sanitized, changed, err := sanitizeGrokCompactionReplayBody(body)
	require.NoError(t, err)
	require.True(t, changed)
	require.False(t, grokRetryOnlyTrimmedEncryptedContent(body, sanitized), "同时删了 previous_response_id 不算纯密文剥离")

	trimmed, changed, err := trimGrokInvalidEncryptedContentRetryBody(body)
	require.NoError(t, err)
	require.True(t, changed)
	require.True(t, grokRetryOnlyTrimmedEncryptedContent(body, trimmed))
}

// /v1/messages 的泛 400 回退（上游没有给出明确解密错误）只做本轮剥离重试，
// 不得把签名对应的密文记为失效。
func TestForwardAsAnthropic_GrokOpaque400RetryDoesNotRecordLineage(t *testing.T) {
	gin.SetMode(gin.TestMode)
	upstream := &httpUpstreamRecorder{responses: []*http.Response{
		grokLineageJSONResponse(http.StatusBadRequest, `{"error":{"message":"Upstream error: 400"}}`),
		grokTestSSEResponse("resp_turn1", "grok-4.5", ""),
		grokTestSSEResponse("resp_turn2", "grok-4.5", ""),
	}}
	svc := grokLineageTestService(upstream)
	account := grokLineageTestAccount(37)
	metadata := `{"user_id":"{\"device_id\":\"2222222222222222222222222222222222222222222222222222222222222222\",\"account_uuid\":\"\",\"session_id\":\"22222222-2222-4222-8222-222222222222\"}"}`
	body := []byte(`{"model":"claude-sonnet-4-6","max_tokens":64,"metadata":` + metadata + `,"stream":false,"messages":[
		{"role":"user","content":"turn 1"},
		{"role":"assistant","content":[{"type":"thinking","thinking":"old","signature":"possibly-valid-sig"},{"type":"text","text":"answer 1"}]},
		{"role":"user","content":"follow up 1"}
	]}`)
	turn := func() {
		c, _ := gin.CreateTestContext(httptest.NewRecorder())
		c.Request = httptest.NewRequest(http.MethodPost, "/v1/messages", bytes.NewReader(body))
		c.Request.Header.Set("Content-Type", "application/json")
		c.Set("api_key", &APIKey{ID: 77})
		res, err := svc.ForwardAsAnthropic(context.Background(), c, account, body, "", "grok-4.5")
		require.NoError(t, err)
		require.NotNil(t, res)
	}

	turn()
	require.Len(t, upstream.bodies, 2, "泛 400 仍做一次剥离重试")
	require.False(t, grokLineageHasRecords(svc), "没有明确解密错误时不得落 lineage")

	turn()
	require.Len(t, upstream.bodies, 3)
	require.Contains(t, string(upstream.bodies[2]), "possibly-valid-sig", "未被确认失效的密文下一轮必须原样发出")
}
