package service

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/config"
	"github.com/Wei-Shaw/sub2api/internal/pkg/apicompat"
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

	// 重试会删除每一个存在的 encrypted_content：空串、空白串、null、非字符串值
	// 与一个非空密文并存时，同样无法唯一归因。
	for _, other := range []string{`""`, `"   "`, `null`, `42`, `{"blob":"x"}`, `["a"]`} {
		for _, itemType := range []string{"reasoning", "compaction", "compaction_summary"} {
			body := []byte(`{"input":[{"type":"` + itemType + `","encrypted_content":` + other + `},{"type":"reasoning","encrypted_content":"a"}]}`)
			require.Nil(t, grokAttributableInvalidEncryptedContentDigests(body), "%s encrypted_content=%s", itemType, other)
		}
	}
	require.Nil(t, grokAttributableInvalidEncryptedContentDigests([]byte(`{"input":{"type":"reasoning","encrypted_content":""}}`)))
	require.Equal(t, []string{openAIEncryptedContentDigest("a")},
		grokAttributableInvalidEncryptedContentDigests([]byte(`{"input":{"type":"reasoning","encrypted_content":"a"}}`)), "单对象 input")
	// 重试不会动的项类型不参与归因。
	require.Equal(t, []string{openAIEncryptedContentDigest("a")},
		grokAttributableInvalidEncryptedContentDigests([]byte(`{"input":[{"type":"agent_message","encrypted_content":""},{"type":"reasoning","encrypted_content":"a"}]}`)))
}

// 同一请求里一个空的 encrypted_content 与一个非空密文并存：明确解密拒绝后剥离
// 重试成功，但上游拒绝的可能是那个空值，不能把非空密文写入 lineage。
func TestForwardGrokResponses_EmptyEncryptedContentAlongsideCipherIsNotRecorded(t *testing.T) {
	gin.SetMode(gin.TestMode)
	upstream := &httpUpstreamRecorder{responses: []*http.Response{
		grokLineageJSONResponse(http.StatusBadRequest, grokLineageDecryptErrorBody),
		grokLineageOKResponse("resp_1"),
		grokLineageOKResponse("resp_2"),
	}}
	svc := grokLineageTestService(upstream)
	account := grokLineageTestAccount(47)
	first := `{"model":"grok-4.5","stream":false,"prompt_cache_key":"sess-empty-cipher","input":[{"type":"reasoning","summary":[{"type":"summary_text","text":"a"}],"encrypted_content":""},{"type":"reasoning","summary":[{"type":"summary_text","text":"b"}],"encrypted_content":"valid-cipher"},{"type":"message","role":"user","content":"hi"}]}`

	require.NoError(t, grokLineageResponsesTurn(t, svc, account, "/v1/responses", 88, first, false))
	require.Len(t, upstream.bodies, 2, "本轮仍应剥离后重试一次")
	require.NotContains(t, string(upstream.bodies[1]), "encrypted_content")
	require.False(t, grokLineageHasRecords(svc), "存在空 encrypted_content 时归因不唯一，不得写入 lineage")

	next := `{"model":"grok-4.5","stream":false,"prompt_cache_key":"sess-empty-cipher","input":[{"type":"reasoning","summary":[{"type":"summary_text","text":"b"}],"encrypted_content":"valid-cipher"},{"type":"message","role":"user","content":"hi again"}]}`
	require.NoError(t, grokLineageResponsesTurn(t, svc, account, "/v1/responses", 88, next, false))
	require.Len(t, upstream.bodies, 3, "下一轮不得再有主动剥离或重试")
	require.Contains(t, string(upstream.bodies[2]), "valid-cipher", "下一轮只带该密文时必须原样发出")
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

// lineage 候选要求重试体相对原请求只少了密文本身：连带删除 previous_response_id
// 或 content:null 的清理都可能才是请求恢复的原因，不能归因到密文。
func TestGrokLineageCandidateRequiresCipherOnlyDiff(t *testing.T) {
	trim := func(t *testing.T, body string) []byte {
		t.Helper()
		trimmed, changed, err := trimGrokInvalidEncryptedContentRetryBody([]byte(body))
		require.NoError(t, err)
		require.True(t, changed)
		return trimmed
	}
	digest := []string{openAIEncryptedContentDigest("cipher")}

	plain := `{"model":"grok-4.5","previous_response_id":"resp_prev","input":[{"type":"reasoning","summary":[{"type":"summary_text","text":"s"}],"encrypted_content":"cipher"},{"type":"message","role":"user","content":"hi"}]}`
	require.Equal(t, digest, grokLineageCandidateDigests([]byte(plain), trim(t, plain)), "只剥密文时可归因")

	sanitized, changed, err := sanitizeGrokCompactionReplayBody([]byte(plain))
	require.NoError(t, err)
	require.True(t, changed)
	require.Nil(t, grokLineageCandidateDigests([]byte(plain), sanitized), "同时删了 previous_response_id 不可归因")

	sameItemNull := `{"model":"grok-4.5","input":[{"type":"reasoning","content":null,"summary":[{"type":"summary_text","text":"s"}],"encrypted_content":"cipher"},{"type":"message","role":"user","content":"hi"}]}`
	require.Nil(t, grokLineageCandidateDigests([]byte(sameItemNull), trim(t, sameItemNull)), "同项的 content:null 被一并清理时不可归因")

	otherItemNull := `{"model":"grok-4.5","input":[{"type":"reasoning","content":null,"summary":[{"type":"summary_text","text":"other"}]},{"type":"reasoning","summary":[{"type":"summary_text","text":"s"}],"encrypted_content":"cipher"},{"type":"message","role":"user","content":"hi"}]}`
	require.Nil(t, grokLineageCandidateDigests([]byte(otherItemNull), trim(t, otherItemNull)), "其他项的 content:null 被清理时不可归因")

	skeleton := `{"model":"grok-4.5","input":[{"type":"reasoning","encrypted_content":"cipher"},{"type":"message","role":"user","content":"hi"}]}`
	require.Equal(t, digest, grokLineageCandidateDigests([]byte(skeleton), trim(t, skeleton)), "剥密文后只剩空骨架而整项删除仍属纯密文剥离")

	compaction := `{"model":"grok-4.5","input":[{"type":"compaction","encrypted_content":"cipher"},{"type":"message","role":"user","content":"hi"}]}`
	require.Equal(t, digest, grokLineageCandidateDigests([]byte(compaction), trim(t, compaction)))
}

const grokLineageBroadReplayErrorBody = `{"error":{"message":"Failed to deserialize response history: invalid summary item"}}`

// 只提到 history / summary 的宽泛重放解码错误不是对密文的明确拒绝：两条入口都
// 保留单次重试，但不写 lineage。
func TestGrokBroadReplayDecodeErrorRetriesWithoutRecordingLineage(t *testing.T) {
	gin.SetMode(gin.TestMode)
	require.True(t, isGrokCompactionReplayDecodeError(http.StatusBadRequest, []byte(grokLineageBroadReplayErrorBody)), "前提：属于宽泛重放解码错误")
	require.False(t, isGrokInvalidEncryptedContentResponse(http.StatusBadRequest, []byte(grokLineageBroadReplayErrorBody)), "前提：不是明确的密文拒绝")

	t.Run("responses", func(t *testing.T) {
		upstream := &httpUpstreamRecorder{responses: []*http.Response{
			grokLineageJSONResponse(http.StatusBadRequest, grokLineageBroadReplayErrorBody),
			grokLineageOKResponse("resp_1"),
			grokLineageOKResponse("resp_2"),
		}}
		svc := grokLineageTestService(upstream)
		account := grokLineageTestAccount(38)
		// 没有 previous_response_id / content:null，重试体与纯密文剥离完全一致：
		// 不写 lineage 只能是因为错误类别本身不够明确。
		turn := `{"model":"grok-4.5","stream":false,"prompt_cache_key":"sess-broad","input":[{"type":"reasoning","summary":[{"type":"summary_text","text":"s"}],"encrypted_content":"maybe-fine-cipher"},{"type":"message","role":"user","content":"hi"}]}`

		require.NoError(t, grokLineageResponsesTurn(t, svc, account, "/v1/responses", 88, turn, false))
		require.Len(t, upstream.bodies, 2, "宽泛重放错误仍做一次重试")
		require.NotContains(t, string(upstream.bodies[1]), "maybe-fine-cipher")
		require.False(t, grokLineageHasRecords(svc), "宽泛重放错误不得写入 lineage")

		require.NoError(t, grokLineageResponsesTurn(t, svc, account, "/v1/responses", 88, turn, false))
		require.Contains(t, string(upstream.bodies[2]), "maybe-fine-cipher", "下一轮密文必须原样发出")
	})

	t.Run("messages", func(t *testing.T) {
		upstream := &httpUpstreamRecorder{responses: []*http.Response{
			grokLineageJSONResponse(http.StatusBadRequest, grokLineageBroadReplayErrorBody),
			grokTestSSEResponse("resp_turn1", "grok-4.5", ""),
			grokTestSSEResponse("resp_turn2", "grok-4.5", ""),
		}}
		svc := grokLineageTestService(upstream)
		account := grokLineageTestAccount(39)

		require.NoError(t, grokLineageMessagesTurn(t, svc, account, "maybe-fine-sig"))
		require.Len(t, upstream.bodies, 2, "宽泛重放错误仍做一次重试")
		require.NotContains(t, string(upstream.bodies[1]), "maybe-fine-sig")
		require.False(t, grokLineageHasRecords(svc), "宽泛重放错误不得写入 lineage")

		require.NoError(t, grokLineageMessagesTurn(t, svc, account, "maybe-fine-sig"))
		require.Contains(t, string(upstream.bodies[2]), "maybe-fine-sig", "下一轮密文必须原样发出")
	})
}

// grokLineageMessagesTurn 发一轮非流式 /v1/messages（上游恒为 SSE，走 buffered 分支），
// 历史里带一个 thinking signature（转换后即 reasoning.encrypted_content）。
func grokLineageMessagesTurn(t *testing.T, svc *OpenAIGatewayService, account *Account, signature string) error {
	t.Helper()
	metadata := `{"user_id":"{\"device_id\":\"3333333333333333333333333333333333333333333333333333333333333333\",\"account_uuid\":\"\",\"session_id\":\"33333333-3333-4333-8333-333333333333\"}"}`
	body := []byte(`{"model":"claude-sonnet-4-6","max_tokens":64,"metadata":` + metadata + `,"stream":false,"messages":[
		{"role":"user","content":"turn 1"},
		{"role":"assistant","content":[{"type":"thinking","thinking":"old","signature":"` + signature + `"},{"type":"text","text":"answer 1"}]},
		{"role":"user","content":"follow up 1"}
	]}`)
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/messages", bytes.NewReader(body))
	c.Request.Header.Set("Content-Type", "application/json")
	c.Set("api_key", &APIKey{ID: 77})
	_, err := svc.ForwardAsAnthropic(context.Background(), c, account, body, "", "grok-4.5")
	return err
}

// HTTP 200 + usage 不代表成功：非流式 JSON 的顶层 status 为 failed / incomplete，
// 或带 error 时，重试并没有被确认成功，不得写入 lineage。
func TestForwardGrokResponses_NonStreamFailedJSONDoesNotRecordLineage(t *testing.T) {
	gin.SetMode(gin.TestMode)
	for name, failedJSON := range map[string]string{
		"status failed with usage": `{"id":"resp_failed","model":"grok-4.5","status":"failed","error":{"code":"server_error","message":"upstream exploded"},"output":[],"usage":{"input_tokens":10,"output_tokens":0}}`,
		"status failed null error": `{"id":"resp_failed","model":"grok-4.5","status":"failed","error":null,"output":[],"usage":{"input_tokens":10,"output_tokens":0}}`,
		"status incomplete":        `{"id":"resp_incomplete","model":"grok-4.5","status":"incomplete","incomplete_details":{"reason":"max_output_tokens"},"output":[],"usage":{"input_tokens":10,"output_tokens":2}}`,
		"completed but error set":  `{"id":"resp_err","model":"grok-4.5","status":"completed","error":{"code":"server_error","message":"boom"},"output":[],"usage":{"input_tokens":10,"output_tokens":0}}`,
	} {
		t.Run(name, func(t *testing.T) {
			upstream := &httpUpstreamRecorder{responses: []*http.Response{
				grokLineageJSONResponse(http.StatusBadRequest, grokLineageDecryptErrorBody),
				grokLineageJSONResponse(http.StatusOK, failedJSON),
				grokLineageOKResponse("resp_2"),
			}}
			svc := grokLineageTestService(upstream)
			account := grokLineageTestAccount(40)
			turn := `{"model":"grok-4.5","stream":false,"prompt_cache_key":"sess-json-failed","input":[{"type":"reasoning","encrypted_content":"maybe-fine-cipher"},{"type":"message","role":"user","content":"hi"}]}`

			_ = grokLineageResponsesTurn(t, svc, account, "/v1/responses", 88, turn, false)
			require.Len(t, upstream.bodies, 2)
			require.False(t, grokLineageHasRecords(svc), "失败的 JSON 响应不得写入 lineage")

			require.NoError(t, grokLineageResponsesTurn(t, svc, account, "/v1/responses", 88, turn, false))
			require.Contains(t, string(upstream.bodies[2]), "maybe-fine-cipher", "未确认失效的密文下一轮必须原样发出")
		})
	}
}

func TestOpenAIResponseJSONCompleted(t *testing.T) {
	require.True(t, openAIResponseJSONCompleted([]byte(`{"status":"completed","usage":{}}`)))
	require.True(t, openAIResponseJSONCompleted([]byte(`{"status":"completed","error":null}`)))
	require.False(t, openAIResponseJSONCompleted([]byte(`{"status":"failed","usage":{}}`)))
	require.False(t, openAIResponseJSONCompleted([]byte(`{"status":"incomplete","usage":{}}`)))
	require.False(t, openAIResponseJSONCompleted([]byte(`{"status":"completed","error":{"message":"x"}}`)))
	require.False(t, openAIResponseJSONCompleted([]byte(`{"usage":{}}`)), "缺 status 不算确认成功")
}

// buffered SSE 的终端事件类型才是权威：response.failed 即使嵌套 response 缺 status，
// 也不能当作成功，更不能写入 lineage。
func TestForwardAsAnthropic_BufferedResponseFailedWithoutStatusDoesNotRecordLineage(t *testing.T) {
	gin.SetMode(gin.TestMode)
	failedSSE := `data: {"type":"response.failed","response":{"id":"resp_failed","object":"response","model":"grok-4.5","output":[],"usage":{"input_tokens":10,"output_tokens":0,"total_tokens":10}}}` + "\n\n" + "data: [DONE]\n\n"
	upstream := &httpUpstreamRecorder{responses: []*http.Response{
		grokLineageJSONResponse(http.StatusBadRequest, grokLineageDecryptErrorBody),
		{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{"text/event-stream"}},
			Body:       io.NopCloser(strings.NewReader(failedSSE)),
		},
		grokTestSSEResponse("resp_turn2", "grok-4.5", ""),
	}}
	svc := grokLineageTestService(upstream)
	account := grokLineageTestAccount(46)

	require.Error(t, grokLineageMessagesTurn(t, svc, account, "maybe-fine-sig"), "缺 status 的 response.failed 必须按失败处理")
	require.Len(t, upstream.bodies, 2)
	require.False(t, grokLineageHasRecords(svc), "buffered response.failed 不得写入 lineage")

	require.NoError(t, grokLineageMessagesTurn(t, svc, account, "maybe-fine-sig"))
	require.Contains(t, string(upstream.bodies[2]), "maybe-fine-sig", "未确认失效的密文下一轮必须原样发出")
}

func TestOpenAICompatTerminalResponsePreservesFailedTerminalType(t *testing.T) {
	parse := func(t *testing.T, payload string) *apicompat.ResponsesResponse {
		t.Helper()
		var event apicompat.ResponsesStreamEvent
		require.NoError(t, json.Unmarshal([]byte(payload), &event))
		return openAICompatTerminalResponse(&event, []byte(payload))
	}

	missingStatus := parse(t, `{"type":"response.failed","response":{"id":"resp_1","output":[]}}`)
	require.NotNil(t, missingStatus)
	require.Equal(t, "failed", missingStatus.Status)
	require.NotNil(t, missingStatus.Error)
	require.Equal(t, "resp_1", missingStatus.ID)

	wrongStatus := parse(t, `{"type":"response.failed","response":{"id":"resp_2","status":"completed","output":[]}}`)
	require.Equal(t, "failed", wrongStatus.Status)

	completed := parse(t, `{"type":"response.completed","response":{"id":"resp_3","status":"completed","output":[]}}`)
	require.Equal(t, "completed", completed.Status)
	require.Nil(t, completed.Error)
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
