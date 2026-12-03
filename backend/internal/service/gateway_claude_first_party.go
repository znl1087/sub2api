package service

import (
	"context"
	"net/http"
	"os"
	"strings"

	"github.com/Wei-Shaw/sub2api/internal/pkg/claude"
	"github.com/Wei-Shaw/sub2api/internal/pkg/claude/firstparty"
	"github.com/gin-gonic/gin"
	"github.com/tidwall/gjson"
)

// Claude Code 第一方出站信封（system 身份形态、头部形态、缓存形态、cch 重算）。
//
// 语义移植自 claude-relay-rs 的 PR #3 / #5，细节与缺口对照见
// `docs/claude-first-party-envelope.md`。开关是 `RELAY_ENVELOPE`：缺省第一方，
// `proxy` / `0` 退回旧的第三方形态（一个字节都不加，只保留 cch 重算）。

// firstPartyStateKey 是 gin.Context 里的信封结果，出站头要用同一个 prompt id。
const firstPartyStateKey = "claudeFirstPartyEnvelope"

// firstPartyState 是 body 改写交给出站头构造的字段。
type firstPartyState struct {
	PromptID       string
	Thinking       bool
	OneHour        bool
	PermissionAuto bool
	DefaultTools   bool
	Subagent       bool
}

// firstPartyEnvelopeEnabled 报告第一方姿态是否开启。
func firstPartyEnvelopeEnabled() bool {
	envelope, ok := firstparty.ParseEnvelope(os.Getenv(firstparty.EnvelopeEnv))
	if !ok {
		return true
	}
	return envelope.IsFirstParty()
}

// firstPartySubagentRequest 报告入站请求是不是子代理轮。
//
// 真机用 `x-claude-code-request-class: subagent` 标记子代理；`x-claude-1p-request-class`
// 是同一件事的第一方写法。
func firstPartySubagentRequest(h map[string][]string) bool {
	for _, name := range []string{"X-Claude-Code-Request-Class", "X-Claude-1P-Request-Class"} {
		for key, values := range h {
			if !strings.EqualFold(key, name) {
				continue
			}
			for _, value := range values {
				if strings.EqualFold(strings.TrimSpace(value), "subagent") {
					return true
				}
			}
		}
	}
	return false
}

// firstPartyPreviousMessageID 取本会话上一条 assistant 回复的 id（客户端透传头）。
func firstPartyPreviousMessageID(h map[string][]string) string {
	for key, values := range h {
		if !strings.EqualFold(key, "X-Claude-Code-Prev-Message-Id") {
			continue
		}
		if len(values) > 0 && firstparty.IsMessageID(strings.TrimSpace(values[0])) {
			return strings.TrimSpace(values[0])
		}
	}
	return ""
}

// applyClaudeFirstPartyEnvelope 把 body 改成第一方形态。
//
// 只对 OAuth 账号 + 非 Claude Code 客户端的伪装路径生效；任何一步失败都退回原 body。
// 成功后把出站头需要的字段写进 gin.Context。
func (s *GatewayService) applyClaudeFirstPartyEnvelope(
	ctx context.Context,
	c *gin.Context,
	account *Account,
	body []byte,
	modelID string,
	allowHistory bool,
) []byte {
	if account == nil || !account.IsOAuth() || len(body) == 0 || !firstPartyEnvelopeEnabled() {
		return body
	}
	profile := account.ClaudeVersionProfile()
	identity, prompt, _ := profile.PromptForModel(modelID)
	opts := firstparty.Options{
		Version:        profile.Version,
		Identity:       identity,
		Expansion:      prompt,
		Subagent:       c != nil && c.Request != nil && firstPartySubagentRequest(c.Request.Header),
		Subscriber:     account.IsOAuth(),
		AllowHistory:   allowHistory,
		DefaultTools:   len(gjson.GetBytes(body, "tools").Array()) >= 14,
		PermissionAuto: gjson.GetBytes(body, "safeguards").Exists(),
	}
	if opts.Version == "" {
		opts.Version = claude.EffectiveCLIVersion()
	}
	// Fable 5 对通用扩充段会 stop_reason=refusal，只用计费头 + 身份 + 原文。
	if isAnthropicFableModel(modelID) {
		opts.ExpansionOmitted = true
	}
	// system 注入关掉时保留客户端 system 原样，只做 cch / 缓存 / diagnostics。
	if injectionEnabled, _, _ := s.claudeOAuthSystemPromptInjectionSettings(ctx); !injectionEnabled {
		opts.Identity = ""
	}
	attemptSession := claudeOAuthAttemptSessionFrom(c)
	switched := isClaudeOAuthAccountSwitched(ctx, c, attemptSession)
	if switched {
		opts.SuppressPreviousMessageID = true
	} else {
		// 校验 body 已有 diagnostics.previous_message_id、历史 assistant 消息 id 以及入站头
		// X-Claude-Code-Prev-Message-Id 的账号归属（R2-5）：凡无法验证归属当前账号时一律抑制回填。
		hdrPrev := ""
		if c != nil && c.Request != nil {
			hdrPrev = firstPartyPreviousMessageID(c.Request.Header)
			opts.PromptID = strings.TrimSpace(c.GetHeader("X-Claude-Code-Prompt-Id"))
		}
		if existingPrev := gjson.GetBytes(body, "diagnostics.previous_message_id"); existingPrev.Exists() && existingPrev.Type != gjson.Null {
			if existingPrev.Type != gjson.String || !s.isPreviousMessageIDAllowedForAccount(ctx, c, account, attemptSession, existingPrev.String()) {
				opts.SuppressPreviousMessageID = true
			}
		} else if histPrev := firstparty.PreviousMessageID(body); histPrev != "" {
			if !s.isPreviousMessageIDAllowedForAccount(ctx, c, account, attemptSession, histPrev) {
				opts.SuppressPreviousMessageID = true
			}
		} else if hdrPrev != "" {
			if s.isPreviousMessageIDAllowedForAccount(ctx, c, account, attemptSession, hdrPrev) {
				opts.PreviousMessageID = hdrPrev
			} else {
				opts.SuppressPreviousMessageID = true
			}
		}
	}
	if account.IsBedrock() {
		opts.Bedrock = true
	}

	result, err := firstparty.Apply(body, opts)
	if err != nil {
		return body
	}
	if c != nil {
		c.Set(firstPartyStateKey, &firstPartyState{
			PromptID:       result.PromptID,
			Thinking:       result.Thinking,
			OneHour:        result.OneHour,
			PermissionAuto: result.PermissionAuto,
			DefaultTools:   result.DefaultTools,
			Subagent:       opts.Subagent,
		})
	}
	return result.Body
}

// firstPartyStateFrom 取出 body 改写留下的信封结果。
func firstPartyStateFrom(c *gin.Context) *firstPartyState {
	if c == nil {
		return nil
	}
	value, ok := c.Get(firstPartyStateKey)
	if !ok {
		return nil
	}
	state, ok := value.(*firstPartyState)
	if !ok {
		return nil
	}
	return state
}

// applyFirstPartyHeaders 补齐第一方专属头。
//
// 五个必发头与三个可选头都按真机落点写入；prompt id 与 body 里的 `cc_prompt_id`
// 同源（同一个 state）。
func applyFirstPartyHeaders(req *http.Header, state *firstPartyState, clientHeaders map[string][]string) {
	if req == nil || state == nil {
		return
	}
	setHeaderRaw(*req, "x-claude-1p-request-class", firstPartyClass(state.Subagent))
	setHeaderRaw(*req, "x-claude-code-request-class", firstPartyClass(state.Subagent))
	setHeaderRaw(*req, "x-claude-code-prompt-id", state.PromptID)
	setHeaderRaw(*req, "x-client-request-id", firstPartyRequestID(state))
	setHeaderRaw(*req, "x-claude-code-sandy-plover", "[]")
	// 超时由客户端按本轮决定（真机主循环是 600s）；客户端给了就照它的。
	if value := firstHeaderNumber(clientHeaders, "X-Stainless-Timeout"); value != "" {
		setHeaderRaw(*req, "X-Stainless-Timeout", value)
	}
	// 可选三项：客户端给了才透传（中转没有工具耗时的来源）。
	for _, name := range firstparty.FirstPartyOptionalHeaders {
		if value := firstHeaderValue(clientHeaders, name); value != "" {
			setHeaderRaw(*req, firstparty.WireCasing(name), value)
		}
	}
}

func firstPartyClass(subagent bool) string {
	if subagent {
		return "subagent"
	}
	return "main"
}

// firstPartyRequestID 返回 `x-client-request-id` 的值：与 prompt id 同源（真机每轮一个）。
func firstPartyRequestID(state *firstPartyState) string {
	return state.PromptID
}

// firstHeaderNumber 取纯数字头值（超时这类）。
func firstHeaderNumber(h map[string][]string, name string) string {
	for key, values := range h {
		if !strings.EqualFold(key, name) || len(values) == 0 {
			continue
		}
		value := strings.TrimSpace(values[0])
		if value == "" {
			continue
		}
		digits := true
		for i := 0; i < len(value); i++ {
			if value[i] < '0' || value[i] > '9' {
				digits = false
				break
			}
		}
		if digits {
			return value
		}
	}
	return ""
}

func firstHeaderValue(h map[string][]string, name string) string {
	for key, values := range h {
		if !strings.EqualFold(key, name) || len(values) == 0 {
			continue
		}
		if value := strings.TrimSpace(values[0]); firstparty.ValidClass(value) {
			return value
		}
	}
	return ""
}

// shapeFirstPartyBetas 按凭据与请求特征整形 beta 列表。
//
// 只在第一方姿态生效；`oneHour` 由调用方按最终出站字节判定（见
// extendedCacheTTLBetaWanted）。不读 state.OneHour：信封之后 compaction 还会把
// 1h 断点降回 5m，那份值到这里可能已经过时。
func shapeFirstPartyBetas(header string, state *firstPartyState, flavor firstparty.Flavor, oneHour bool) string {
	if state == nil {
		return header
	}
	betas := splitBetaList(header)
	betas = firstparty.ShapeBetas(firstparty.EnvelopeFirstParty, flavor, betas,
		state.Thinking, oneHour, state.PermissionAuto, state.DefaultTools)
	return strings.Join(betas, ",")
}

func splitBetaList(header string) []string {
	parts := strings.Split(header, ",")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}
