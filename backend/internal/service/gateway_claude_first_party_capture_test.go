package service

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/Wei-Shaw/sub2api/internal/pkg/claude/firstparty"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

// 真机现抓对拍：`testdata/firstparty_capture/golden` 是 claude-cli 2.1.332 +
// `_CLAUDE_CODE_ASSUME_FIRST_PARTY_BASE_URL=1` 直接打到假上游的原始请求
// （`fake_upstream.py` 落盘）。这里让同一份请求走本仓的改写路径，按掩码逐字节比对
// 出站形态，钉住「头/体与真机一致」这条契约。
//
// 掩码只盖每次必然不同的值：`cch`、`cc_prompt_id`、`cc_version` 指纹、请求/会话 id、
// `Content-Length`。

const firstPartyCaptureDir = "testdata/firstparty_capture/golden"

var captureMasks = []struct {
	re   *regexp.Regexp
	with string
}{
	{regexp.MustCompile(`cch=[0-9a-f]{5};`), "cch=<masked>;"},
	{regexp.MustCompile(`cc_prompt_id=[0-9a-f-]{36};`), "cc_prompt_id=<masked>;"},
	{regexp.MustCompile(`cc_version=(\d+\.\d+\.\d+)\.[0-9a-f]{3}`), "cc_version=$1.<masked>"},
	{regexp.MustCompile(`(?i)x-claude-code-prompt-id: [0-9a-f-]{36}`), "x-claude-code-prompt-id: <masked>"},
	{regexp.MustCompile(`(?i)x-client-request-id: [0-9a-f-]{36}`), "x-client-request-id: <masked>"},
	{regexp.MustCompile(`(?i)x-claude-code-session-id: [0-9a-f-]{36}`), "x-claude-code-session-id: <masked>"},
	{regexp.MustCompile(`"user_id":"[^"]*"`), `"user_id":"<masked>"`},
	{regexp.MustCompile(`(?i)content-length: \d+`), "content-length: <masked>"},
}

func maskCapture(raw []byte) string {
	text := string(raw)
	for _, mask := range captureMasks {
		text = mask.re.ReplaceAllString(text, mask.with)
	}
	return text
}

// captureRequest 读回抓包的请求头与 body。
func captureRequest(t *testing.T, name string) (http.Header, []byte) {
	t.Helper()
	headRaw, err := os.ReadFile(filepath.Join(firstPartyCaptureDir, name+".head"))
	require.NoError(t, err)
	body, err := os.ReadFile(filepath.Join(firstPartyCaptureDir, name+".body"))
	require.NoError(t, err)

	head := http.Header{}
	// 换行形态随检出平台变化（CRLF / LF 都认）。
	lines := strings.Split(strings.ReplaceAll(string(headRaw), "\r\n", "\n"), "\n")
	for _, line := range lines[1:] {
		key, value, ok := strings.Cut(line, ": ")
		if !ok {
			continue
		}
		head.Set(key, value)
	}
	return head, body
}

// captureAccount 是抓包时的账号形态：OAuth + 2.1.332 版本画像。
func captureAccount(t *testing.T) *Account {
	t.Helper()
	account := &Account{
		ID:          901,
		Name:        "firstparty-capture",
		Platform:    PlatformAnthropic,
		Type:        AccountTypeOAuth,
		Concurrency: 1,
		Credentials: map[string]any{"access_token": "sk-test-abc"},
		Status:      StatusActive,
		Schedulable: true,
	}
	return account
}

// runCapture 走一遍 body 改写，返回改写后的 body 与将要发出的第一方头。
func runCapture(t *testing.T, head http.Header, body []byte) ([]byte, http.Header) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	req := httptest.NewRequest(http.MethodPost, "/v1/messages", bytes.NewReader(body))
	for key, values := range head {
		for _, value := range values {
			req.Header.Add(key, value)
		}
	}
	c.Request = req

	svc := &GatewayService{}
	out := svc.applyClaudeFirstPartyEnvelope(context.Background(), c, captureAccount(t), body, "claude-opus-5-5", true)

	state := firstPartyStateFrom(c)
	require.NotNil(t, state, "必须留下信封状态")

	// 按 buildUpstreamRequest 的 OAuth mimic 分支构造出站头（不含指纹/账号覆写）。
	upstream, err := http.NewRequest(http.MethodPost, "http://127.0.0.1:8791/v1/messages?beta=true", nil)
	require.NoError(t, err)
	// 抓包用的是 api-key 凭据：真机发 `x-api-key`，不发 Authorization。
	upstream.Header.Set("x-api-key", "sk-test-abc")
	upstream.Header.Set("content-type", "application/json")
	upstream.Header.Set("anthropic-version", "2023-06-01")
	account := captureAccount(t)
	profile := account.ClaudeVersionProfile()
	applyClaudeCodeMimicHeaders(upstream, false, &profile, req.Header)
	applyFirstPartyHeaders(&upstream.Header, state, req.Header)
	// 会话头来自 metadata.user_id（与真机一致）。
	if uid := gjson.GetBytes(out, "metadata.user_id").String(); uid != "" {
		if parsed := ParseMetadataUserID(uid); parsed != nil {
			upstream.Header.Set("X-Claude-Code-Session-Id", parsed.SessionID)
		}
	}
	betas := strings.Join(firstparty.ShapeBetas(firstparty.EnvelopeFirstParty, firstparty.FlavorAPIKey,
		strings.Split(req.Header.Get("anthropic-beta"), ","), state.Thinking, state.OneHour, state.PermissionAuto, state.DefaultTools), ",")
	upstream.Header.Set("anthropic-beta", betas)
	// 传输层固定追加的四项。
	upstream.Header.Set("connection", "keep-alive")
	upstream.Header.Set("host", "127.0.0.1:8791")
	upstream.Header.Set("accept-encoding", "gzip, deflate, br, zstd")
	upstream.Header.Set("content-length", strconv.Itoa(len(out)))
	return out, upstream.Header
}

// headerValue 大小写不敏感地取值（setHeaderRaw 保留 wire 大小写，不走 canonical 化）。
func headerValue(h http.Header, name string) string {
	for key, values := range h {
		if strings.EqualFold(key, name) && len(values) > 0 {
			return values[0]
		}
	}
	return ""
}

func assertHeaderShape(t *testing.T, want, got http.Header) {
	t.Helper()
	wantNames := make([]string, 0, len(want))
	for _, name := range firstparty.WireOrder {
		if headerValue(want, name) != "" {
			wantNames = append(wantNames, name)
		}
	}
	gotNames := make([]string, 0, len(got))
	for _, name := range firstparty.WireOrder {
		if headerValue(got, name) != "" {
			gotNames = append(gotNames, name)
		}
	}
	require.Equal(t, wantNames, gotNames, "第一方头的集合与顺序必须与真机一致")
	for _, name := range wantNames {
		if strings.EqualFold(name, "content-length") || strings.EqualFold(name, "host") ||
			strings.EqualFold(name, "x-claude-code-prompt-id") || strings.EqualFold(name, "x-client-request-id") ||
			strings.EqualFold(name, "x-claude-code-session-id") {
			continue
		}
		require.Equal(t, headerValue(want, name), headerValue(got, name), "头 %s 取值不一致", name)
	}
}

// 真机请求原样再过一遍：system 已是四块，只补字段与重算 cch。
func TestFirstPartyCapturePassthroughStaysByteIdentical(t *testing.T) {
	head, body := captureRequest(t, "002")
	out, headers := runCapture(t, head, body)

	assertHeaderShape(t, head, headers)
	require.Equal(t, maskCapture(body), maskCapture(out), "body 必须与真机逐字节一致")
}

// 摘掉客户端自签的 billing 块：由我们重切四块，形态仍要与真机一致。
func TestFirstPartyCaptureMimicryRebuildsTheSameEnvelope(t *testing.T) {
	head, body := captureRequest(t, "002-nobilling")
	out, headers := runCapture(t, head, body)

	assertHeaderShape(t, head, headers)

	var doc struct {
		System []map[string]any `json:"system"`
	}
	require.NoError(t, json.Unmarshal(out, &doc))
	// 客户端自带完整 CC prompt 时，身份块与主 prompt 各自成块，块数会多于四块；
	// 关键是计费头在最前、身份句在第二、静态段带 scope、末块是裸断点。
	require.GreaterOrEqual(t, len(doc.System), 4, "必须重切")
	require.Contains(t, doc.System[0]["text"], "x-anthropic-billing-header:")
	static, ok := doc.System[2]["cache_control"].(map[string]any)
	require.True(t, ok, "静态段必须带断点")
	require.Equal(t, "global", static["scope"])
	last, ok := doc.System[len(doc.System)-1]["cache_control"].(map[string]any)
	require.True(t, ok, "末块必须带断点")
	require.Nil(t, last["scope"])
	require.NotContains(t, string(out), "cch=00000")
}
