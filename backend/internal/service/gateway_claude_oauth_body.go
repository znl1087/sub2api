package service

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"github.com/Wei-Shaw/sub2api/internal/pkg/anthropicfp"
	"github.com/Wei-Shaw/sub2api/internal/pkg/claude"
	infraerrors "github.com/Wei-Shaw/sub2api/internal/pkg/errors"
	"github.com/Wei-Shaw/sub2api/internal/pkg/logger"
	"github.com/google/uuid"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"

	"github.com/gin-gonic/gin"
)

type anthropicCacheControlPayload struct {
	Type string `json:"type"`
	TTL  string `json:"ttl,omitempty"`
}

type anthropicSystemTextBlockPayload struct {
	Type         string                        `json:"type"`
	Text         string                        `json:"text"`
	CacheControl *anthropicCacheControlPayload `json:"cache_control,omitempty"`
}

type anthropicMetadataPayload struct {
	UserID string `json:"user_id"`
}

// replaceModelInBody 替换请求体中的model字段
// 优先使用定点修改，尽量保持客户端原始字段顺序。
func (s *GatewayService) replaceModelInBody(body []byte, newModel string) []byte {
	return ReplaceModelInBody(body, newModel)
}

type claudeOAuthNormalizeOptions struct {
	injectMetadata bool
	metadataUserID string
	// clientOS 来自客户端 X-Stainless-OS，用于让 safeguards 的 platform 与
	// 出站 X-Stainless-OS 头一致。
	clientOS string
}

// sanitizeSystemText rewrites only the fixed OpenCode identity sentence (if present).
// We intentionally avoid broad keyword replacement in system prompts to prevent
// accidentally changing user-provided instructions.
func sanitizeSystemText(text string) string {
	if text == "" {
		return text
	}
	// Some clients include a fixed OpenCode identity sentence. Anthropic may treat
	// this as a non-Claude-Code fingerprint, so rewrite it to the canonical
	// Claude Code banner before generic "OpenCode"/"opencode" replacements.
	text = strings.ReplaceAll(
		text,
		"You are OpenCode, the best coding agent on the planet.",
		strings.TrimSpace(claudeCodeSystemPrompt),
	)
	return text
}

func marshalAnthropicSystemTextBlock(text string, includeCacheControl bool) ([]byte, error) {
	block := anthropicSystemTextBlockPayload{
		Type: "text",
		Text: text,
	}
	if includeCacheControl {
		block.CacheControl = &anthropicCacheControlPayload{
			Type: "ephemeral",
			TTL:  claude.DefaultCacheControlTTL,
		}
	}
	return json.Marshal(block)
}

func marshalAnthropicSystemTextBlockWithCacheControl(text string, cacheControl any) ([]byte, error) {
	block := map[string]any{
		"type": "text",
		"text": text,
	}
	if cacheControl != nil {
		block["cache_control"] = cacheControl
	}
	return json.Marshal(block)
}

func marshalAnthropicMetadata(userID string) ([]byte, error) {
	return json.Marshal(anthropicMetadataPayload{UserID: userID})
}

func buildJSONArrayRaw(items [][]byte) []byte {
	if len(items) == 0 {
		return []byte("[]")
	}

	total := 2
	for _, item := range items {
		total += len(item)
	}
	total += len(items) - 1

	buf := make([]byte, 0, total)
	buf = append(buf, '[')
	for i, item := range items {
		if i > 0 {
			buf = append(buf, ',')
		}
		buf = append(buf, item...)
	}
	buf = append(buf, ']')
	return buf
}

func setJSONValueBytes(body []byte, path string, value any) ([]byte, bool) {
	next, err := sjson.SetBytes(body, path, value)
	if err != nil {
		return body, false
	}
	return next, true
}

func setJSONRawBytes(body []byte, path string, raw []byte) ([]byte, bool) {
	next, err := sjson.SetRawBytes(body, path, raw)
	if err != nil {
		return body, false
	}
	return next, true
}

func deleteJSONPathBytes(body []byte, path string) ([]byte, bool) {
	next, err := sjson.DeleteBytes(body, path)
	if err != nil {
		return body, false
	}
	return next, true
}

// normalizeClaudeOAuthSystemBody 只做 system 文本的规范化，**不动 cache_control**。
//
// 这里曾经按 opts 剥离客户端打在 system 上的断点。那个动作是「system 必然被整个
// 重写」时代的配套：内容都搬进 messages 了，残留断点指着空气。system 注入变成
// 可配置之后前提就没了——注入开启时留在 system 上的断点是我们自己拼的稳定锚点，
// 注入关闭时它是客户端的缓存意图，两种情形都没有删它的理由。
// 4 块上限属于上游硬约束，由 enforceCacheControlLimit 在各条出口兜底。
func normalizeClaudeOAuthSystemBody(body []byte) ([]byte, bool) {
	sys := gjson.GetBytes(body, "system")
	if !sys.Exists() {
		return body, false
	}

	out := body
	modified := false

	switch {
	case sys.Type == gjson.String:
		sanitized := sanitizeSystemText(sys.String())
		if sanitized != sys.String() {
			if next, ok := setJSONValueBytes(out, "system", sanitized); ok {
				out = next
				modified = true
			}
		}
	case sys.IsArray():
		index := 0
		sys.ForEach(func(_, item gjson.Result) bool {
			if item.Get("type").String() == "text" {
				textResult := item.Get("text")
				if textResult.Exists() && textResult.Type == gjson.String {
					text := textResult.String()
					sanitized := sanitizeSystemText(text)
					if sanitized != text {
						if next, ok := setJSONValueBytes(out, fmt.Sprintf("system.%d.text", index), sanitized); ok {
							out = next
							modified = true
						}
					}
				}
			}

			index++
			return true
		})
	}

	return out, modified
}

func ensureClaudeOAuthMetadataUserID(body []byte, userID string) ([]byte, bool) {
	if strings.TrimSpace(userID) == "" {
		return body, false
	}

	metadata := gjson.GetBytes(body, "metadata")
	if !metadata.Exists() || metadata.Type == gjson.Null {
		raw, err := marshalAnthropicMetadata(userID)
		if err != nil {
			return body, false
		}
		return setJSONRawBytes(body, "metadata", raw)
	}

	trimmedRaw := strings.TrimSpace(metadata.Raw)
	if strings.HasPrefix(trimmedRaw, "{") {
		existing := metadata.Get("user_id")
		// 仅保留符合 Claude Code 格式的 user_id（后续由阶段 B 重写 device_id/session_id）；
		// 缺失、空串、非字符串或非标准格式（如 "user-123"）一律覆写为标准格式。
		if existing.Exists() && existing.Type == gjson.String && ParseMetadataUserID(existing.String()) != nil {
			return body, false
		}
		return setJSONValueBytes(body, "metadata.user_id", userID)
	}

	raw, err := marshalAnthropicMetadata(userID)
	if err != nil {
		return body, false
	}
	return setJSONRawBytes(body, "metadata", raw)
}

func normalizeClaudeOAuthRequestBody(body []byte, modelID string, opts claudeOAuthNormalizeOptions) ([]byte, string) {
	if len(body) == 0 {
		return body, modelID
	}

	out := body
	modified := false

	if next, changed := normalizeClaudeOAuthSystemBody(out); changed {
		out = next
		modified = true
	}

	rawModel := gjson.GetBytes(out, "model")
	if rawModel.Exists() && rawModel.Type == gjson.String {
		normalized := claude.NormalizeModelID(rawModel.String())
		if normalized != rawModel.String() {
			if next, ok := setJSONValueBytes(out, "model", normalized); ok {
				out = next
				modified = true
			}
			modelID = normalized
		}
	}

	// 确保 tools 字段存在（即使为空数组）
	if !gjson.GetBytes(out, "tools").Exists() {
		if next, ok := setJSONRawBytes(out, "tools", []byte("[]")); ok {
			out = next
			modified = true
		}
	}

	if opts.injectMetadata && opts.metadataUserID != "" {
		if next, changed := ensureClaudeOAuthMetadataUserID(out, opts.metadataUserID); changed {
			out = next
			modified = true
		}
	}

	// max_tokens：真实 CLI 的默认值是 64000。缺失时补齐以对齐指纹。
	if !gjson.GetBytes(out, "max_tokens").Exists() {
		if next, ok := setJSONValueBytes(out, "max_tokens", 64000); ok {
			out = next
			modified = true
		}
	}

	// thinking / output_config：真机总会带。缺失时按模型代次补齐 ——
	// 5 代只认 adaptive，4-5 及更早只认 enabled+budget_tokens（真机 2.1.323 抓包：
	// opus-4-5/sonnet-4-5/haiku-4-5 全是 enabled+budget 31999，5 代全是 adaptive），
	// 补错类型上游直接 400。
	if !gjson.GetBytes(out, "thinking").Exists() {
		thinking := `{"budget_tokens":31999,"type":"enabled","display":"omitted"}`
		if claude.IsFiveGenModel(modelID) {
			thinking = `{"type":"adaptive","display":"omitted"}`
		}
		if next, ok := setJSONRawBytes(out, "thinking", []byte(thinking)); ok {
			out = next
			modified = true
		}
	}

	// context_management：thinking.type 为 enabled/adaptive 时，真实 CLI 会自动
	// 附带 {"edits":[{"type":"clear_thinking_20251015","keep":"all"}]}。
	// 客户端显式传了就透传；否则按 CLI 行为补齐。
	//
	// 必须在 thinking 补齐之后执行：客户端两者都没传时，thinking 是上一步
	// 才按模型默认补出来的，若先判断会导致带 thinking 的请求却缺 context_management，
	// 与真机形状不符。
	//
	// 注：本函数不按 model 名决定是否保留 context_management。“最终 beta
	// header 不含 context-management-2025-06-27 时 strip 字段”的能力维度
	// 对称约束由 sanitizeAnthropicBodyForBetaTokens 在 buildUpstreamRequest /
	// buildCountTokensRequest 层统一执行，与 Bedrock 路径的
	// sanitizeBedrockFieldsForBetaTokens 对称。
	//
	// 同理，后面的 temperature 也复用这里算出的生效 thinking 类型：判断必须基于
	// 「补齐后的结果」，不能基于「字段是否存在」，否则 thinking 一旦由本函数补出，
	// 任何基于 Exists 的温度分支都会变成死代码。
	thinkingType := gjson.GetBytes(out, "thinking.type").String()
	if !gjson.GetBytes(out, "context_management").Exists() {
		if thinkingType == "enabled" || thinkingType == "adaptive" {
			const cmDefault = `{"edits":[{"type":"clear_thinking_20251015","keep":"all"}]}`
			if next, ok := setJSONRawBytes(out, "context_management", []byte(cmDefault)); ok {
				out = next
				modified = true
			}
		}
	}
	// output_config.effort：只有确实支持 effort 的模型才补（haiku-4-5 补了就 400
	// `This model does not support the effort parameter`），取值按真机抓包：
	// 5 代 medium、opus-4-5 high；其余支持 effort 的模型上游默认就是 medium，
	// 省略即等价，不补（补了反而会改变签名历史的重放语义）。
	if !gjson.GetBytes(out, "output_config").Exists() {
		effort := ""
		switch {
		case claude.IsFiveGenModel(modelID):
			effort = "medium"
		case claude.EffortLevelsForModel(modelID) != nil && strings.HasPrefix(modelID, "claude-opus-4-5"):
			effort = "high"
		}
		if effort != "" {
			if next, ok := setJSONRawBytes(out, "output_config", []byte(`{"effort":"`+effort+`"}`)); ok {
				out = next
				modified = true
			}
		}
	}

	// temperature：真实 Claude Code CLI 在 thinking 关闭时才会发送 temperature
	// （默认 1，客户端可覆盖）；thinking 为 enabled/adaptive 时不发。
	// 策略：客户端传了什么就透传；没传且生效 thinking 为 disabled 才补默认 1。
	// 例外：采样锁定的模型（sonnet-5-5/haiku-5-5）上 temperature+top_p 共存即 400，
	// 客户端只传 top_p 时不得再补 temperature，否则网关自己制造 400（issue #7919）。
	//
	// 判据用 thinkingType 而非 thinking 字段是否存在：thinking 可能刚被本函数补齐，
	// 用 Exists 判断会让本分支恒不成立。
	samplingLocked := claude.IsSonnet55(modelID) || claude.IsHaiku55(modelID)
	if !gjson.GetBytes(out, "temperature").Exists() && thinkingType == "disabled" && !claude.IsOpus55(modelID) &&
		!claude.IsFable52(modelID) && !claude.IsMythos52(modelID) &&
		(!samplingLocked || !gjson.GetBytes(out, "top_p").Exists()) {
		if next, ok := setJSONValueBytes(out, "temperature", 1); ok {
			out = next
			modified = true
		}
	}

	// safeguards：客户端传了就透传，不主动补。
	//
	// 曾经按"真机 2.1.31x 每条都带"的推断在这里无条件注入，但 10 个版本 × 6 模型
	// 共 60 份真机抓包里一份都没有；上游 messages schema 也不认（带则
	// 400 `safeguards: Extra inputs are not permitted`），已实测对照确认。
	// 构造器仍保留在 gateway_claude_safeguards.go，等真机真的开始发再启用。

	// tool_choice：与 Parrot 对齐，不再无条件删除。
	// - 客户端传了 {"type":"tool","name":"X"} → 保留结构，name 由
	//   applyToolNameRewriteToBody 同步映射为假名
	// - 其他形态（auto/any/none）原样透传
	// 如果 body 里完全没有 tools（空数组），tool_choice 没意义时才删除
	toolsResult := gjson.GetBytes(out, "tools")
	if !toolsResult.IsArray() || !toolsResult.Get("0").Exists() {
		if !isClaude55SignedThinkingModel(modelID) && gjson.GetBytes(out, "tool_choice").Exists() {
			if next, ok := deleteJSONPathBytes(out, "tool_choice"); ok {
				out = next
				modified = true
			}
		}
	}

	if !modified {
		return body, modelID
	}

	return reorderClaudeBodyKeys(out), modelID
}

// claudeBodyKeyOrder 是真机请求体的字段顺序。上游按这个顺序做前缀缓存，
// 顺序错乱会让同样的对话算不出同样的前缀。
var claudeBodyKeyOrder = []string{
	"model", "messages", "system", "tools", "metadata", "max_tokens",
	"thinking", "context_management", "safeguards", "output_config", "stream",
}

// reorderClaudeBodyKeys 按 claudeBodyKeyOrder 重排顶层键，未知键保持原相对顺序追加在尾部。
func reorderClaudeBodyKeys(body []byte) []byte {
	var src map[string]json.RawMessage
	if err := json.Unmarshal(body, &src); err != nil {
		return body
	}
	ordered := make([]string, 0, len(src))
	for _, k := range claudeBodyKeyOrder {
		if _, ok := src[k]; ok {
			ordered = append(ordered, k)
		}
	}
	seen := make(map[string]bool, len(ordered))
	for _, k := range ordered {
		seen[k] = true
	}
	// 未知键按原 JSON 出现顺序追加
	rest := make([]string, 0)
	dec := json.NewDecoder(bytes.NewReader(body))
	if tok, err := dec.Token(); err == nil && tok == json.Delim('{') {
		for dec.More() {
			t, err := dec.Token()
			if err != nil {
				break
			}
			if k, ok := t.(string); ok && !seen[k] {
				rest = append(rest, k)
			}
			var skip json.RawMessage
			if err := dec.Decode(&skip); err != nil {
				break
			}
		}
	}
	ordered = append(ordered, rest...)

	var buf bytes.Buffer
	_ = buf.WriteByte('{')
	for i, k := range ordered {
		if i > 0 {
			_ = buf.WriteByte(',')
		}
		kb, _ := json.Marshal(k)
		_, _ = buf.Write(kb)
		_ = buf.WriteByte(':')
		_, _ = buf.Write(src[k])
	}
	_ = buf.WriteByte('}')
	return buf.Bytes()
}

func (s *GatewayService) buildOAuthMetadataUserID(parsed *ParsedRequest, account *Account, fp *Fingerprint) string {
	return s.buildOAuthMetadataUserIDWithSession(context.Background(), parsed, account, fp, "")
}

func (s *GatewayService) buildOAuthMetadataUserIDWithSession(
	ctx context.Context,
	parsed *ParsedRequest,
	account *Account,
	fp *Fingerprint,
	sessionID string,
) string {
	if parsed == nil || account == nil {
		return ""
	}
	// 仅当客户端已有可解析的标准 metadata.user_id 时跳过阶段 A 注入（交由阶段 B 重写）；
	// 缺失或非标准（如 "user-123"）均由阶段 A 归一化生成标准格式。
	if parsed.MetadataUserID != "" && ParseMetadataUserID(parsed.MetadataUserID) != nil {
		return ""
	}

	userID := resolveAccountClaudeDeviceID(account, fp)

	sessionID = strings.TrimSpace(sessionID)
	if sessionID == "" {
		var bodyBytes []byte
		if parsed.Body != nil {
			bodyBytes = parsed.Body.Bytes()
		}
		if s != nil && s.identityService != nil {
			clientKey := deriveClaudeOAuthClientSessionKey(nil, bodyBytes, parsed)
			forceRotate := false
			if prevAcc, ok := PrevAttemptedAccountIDFromContext(ctx); ok {
				forceRotate = prevAcc != 0 && prevAcc != account.ID
			} else if sw, ok := AccountSwitchCountFromContext(ctx); ok && sw > 0 {
				forceRotate = true
			}
			if res, err := s.identityService.ResolveOutboundSessionID(ctx, account, clientKey, forceRotate); err == nil {
				sessionID = res.SessionID
			} else {
				return ""
			}
		} else {
			// session_id 用"会话级稳定种子"派生（账号 + 客户端区分因子 + 首条 user 文本）：
			// 随对话在尾部追加 messages 时保持不变，贴近真实 CC 进程级稳定的 session_id。
			// 不复用 GenerateSessionHash —— 后者是粘性路由键、按设计逐轮变化（见其测试）。
			firstUserText := extractFirstUserText(bodyBytes)
			seed := buildStableSessionSeed(account.ID, sessionContextDiscriminator(parsed.SessionContext), firstUserText)
			sessionID = generateSessionUUID(seed)
		}
	}

	// 根据指纹 UA 版本选择输出格式
	var uaVersion string
	if fp != nil {
		uaVersion = ExtractCLIVersion(fp.UserAgent)
	}
	accountUUID := strings.TrimSpace(account.GetExtraString("account_uuid"))
	return FormatMetadataUserID(userID, accountUUID, sessionID, uaVersion)
}

// oauthClientMetadataUserID 保持真机字段顺序（device_id, account_uuid, session_id），
// 反序列化后再序列化不会把键顺序打乱。
type oauthClientMetadataUserID struct {
	DeviceID    string `json:"device_id"`
	AccountUUID string `json:"account_uuid"`
	SessionID   string `json:"session_id"`
}

// patchOAuthClientAttributionForAPIKeyClient 补齐"真 Claude Code 客户端 + API-key 认证
// 打 OAuth 账号"这一组合下客户端不会自己发的字段：
//
//   - metadata.user_id 里的 account_uuid：真 CLI 在订阅模式下填账号 UUID，api-key 模式
//     留空串。上游拿账号 UUID 做归属，空串等于自报"非订阅通道"。
//
// safeguards 曾经也在这里补，现已取消（上游 schema 不收，见 normalizeClaudeOAuthRequestBody
// 里的说明）。
//
// 刻意不重写 system（billing block 客户端自己发的是对的），以保留 prompt cache 前缀。
func patchOAuthClientAttributionForAPIKeyClient(body []byte, account *Account, clientOS string) []byte {
	if len(body) == 0 {
		return body
	}
	// 键序按真机排：上游靠字段顺序算前缀缓存，api-key 形状的原始顺序不同。
	body = reorderClaudeBodyKeys(body)

	raw := gjson.GetBytes(body, "metadata.user_id")
	if raw.Type != gjson.String || account == nil {
		return body
	}
	accountUUID := strings.TrimSpace(account.GetExtraString("account_uuid"))
	if accountUUID == "" {
		return body
	}
	var uid oauthClientMetadataUserID
	if err := json.Unmarshal([]byte(raw.String()), &uid); err != nil {
		return body
	}
	if uid.AccountUUID != "" {
		return body
	}
	uid.AccountUUID = accountUUID
	encoded, err := json.Marshal(uid)
	if err != nil {
		return body
	}
	if next, ok := setJSONValueBytes(body, "metadata.user_id", string(encoded)); ok {
		body = next
	}
	return body
}

// applyClaudeCodeOAuthMimicryToBody 将"非 Claude Code 客户端 + Claude OAuth 账号"
// 路径上原本只在 /v1/messages 里做的完整伪装应用到任意 body 上。
//
// 这是 /v1/messages 主路径上 rewriteSystemForNonClaudeCode +
// normalizeClaudeOAuthRequestBody 流程的通用版，供 OpenAI 协议兼容层
// (ForwardAsChatCompletions / ForwardAsResponses) 复用。
//
// 未抽离之前，OpenAI 协议兼容层仅做 injectClaudeCodePrompt（前置追加），
// 而仓内 /v1/messages 路径自己的注释明确说过"仅前置追加无法通过 Anthropic
// 第三方检测"；那条注释就是本函数存在的根因。
//
// 参数：
//   - ctx / c：用于读取指纹和 gateway settings；c 可为 nil（如 count_tokens）。
//   - account：必须是 OAuth 账号，且调用方已判断不是 Claude Code 客户端。
//   - body：已经 marshal 成 Anthropic /v1/messages 格式的请求体。
//   - systemRaw：body 中原始 system 字段（用于判断是否需要 rewrite）。
//   - model：最终会发给上游的模型 ID（用于模型规范化 + metadata 版本选择）。
//
// 返回：改写后的 body。即使中间任何一步失败，也会退化成原 body（不会 panic）。
func (s *GatewayService) applyClaudeCodeOAuthMimicryToBody(
	ctx context.Context,
	c *gin.Context,
	account *Account,
	body []byte,
	systemRaw any,
	model string,
	allowHistory bool,
) []byte {
	out, _ := s.applyClaudeCodeOAuthMimicryToBodyWithErr(ctx, c, account, body, systemRaw, model, allowHistory)
	return out
}

func (s *GatewayService) applyClaudeCodeOAuthMimicryToBodyWithErr(
	ctx context.Context,
	c *gin.Context,
	account *Account,
	body []byte,
	systemRaw any,
	model string,
	allowHistory bool,
) ([]byte, error) {
	if account == nil || !account.IsOAuth() || len(body) == 0 {
		return body, nil
	}

	body = stripBillingAttributionBlocksFromSystem(body)

	systemPromptInjectionEnabled, systemPrompt, systemPromptBlocks := s.claudeOAuthSystemPromptInjectionSettings(ctx)
	if systemPromptInjectionEnabled && !firstPartyEnvelopeEnabled() && !systemHasBillingAttributionBlock(body) {
		systemPromptBlocks = claudeOAuthSystemPromptBlocksForModel(model, systemPromptBlocks)
		body = rewriteSystemForNonClaudeCodeWithPromptBlocks(body, normalizeSystemParam(systemRaw), systemPrompt, systemPromptBlocks, account.ClaudeVersionProfile().Version)
	}

	normalizeOpts := claudeOAuthNormalizeOptions{}

	if s.identityService != nil {
		// mimicry 路径不得将第三方客户端头写入账号级指纹缓存。
		fp, fpErr := s.identityService.GetOrCreateFingerprintForAccount(ctx, account, nil)
		if fpErr != nil {
			fp = nil
		}
		mimicMPT := false
		if s.settingService != nil {
			_, mimicMPT, _ = s.settingService.GetGatewayForwardingSettings(ctx)
		}
		attemptSession, sessErr := s.resolveClaudeOAuthAttemptSession(ctx, c, account, body, nil)
		if sessErr != nil {
			return nil, sessErr
		}
		if mustRewriteClaudeOAuthSessionMetadata(mimicMPT, attemptSession) {
			sessionID := ""
			if attemptSession != nil {
				sessionID = attemptSession.OutboundSession
			}
			if uid := s.buildOAuthMetadataUserIDFromBodyWithSession(ctx, account, fp, body, sessionID); uid != "" {
				normalizeOpts.injectMetadata = true
				normalizeOpts.metadataUserID = uid
			}
		}
	}

	body, _ = normalizeClaudeOAuthRequestBody(body, model, normalizeOpts)

	// Phase D+E+F: messages cache 策略 + 工具名混淆 + tools[-1] 断点
	// 对齐 Parrot transform_request 里剩余的字段级改写。顺序有语义约束：
	//   1) messages cache：仅在配置开启时清除客户端断点并注入代理断点
	//   2) tool rewrite：最后改 tools[*].name / tool_choice.name 并在 tools[-1]
	//      上打断点；mapping 存入 gin.Context 供响应侧 bytes.Replace 还原。
	body = s.rewriteMessageCacheControlIfEnabled(ctx, body)

	if rw := buildToolNameRewriteFromBody(body); rw != nil {
		body = applyToolNameRewriteToBody(body, rw)
		if c != nil {
			c.Set(toolNameRewriteKey, rw)
		}
	} else {
		body = applyToolsLastCacheBreakpoint(body)
	}

	// 第一方信封：与 /v1/messages 主路径同源，放在最后一步。
	body = s.applyClaudeFirstPartyEnvelope(ctx, c, account, body, model, allowHistory)

	return body, nil
}

// buildOAuthMetadataUserIDFromBody 是 buildOAuthMetadataUserID 的变体，
// 适用于调用方手上没有 ParsedRequest 的场景（如 OpenAI 协议兼容层）。
//
// 与 buildOAuthMetadataUserID 的唯一区别：
//   - session hash 从 body 本体按同样规则重算，而不是读取 ParsedRequest 缓存值。
//   - 如果 body 里已经存在 metadata.user_id，则返回空（由 ensureClaudeOAuthMetadataUserID
//     自行决定是否覆盖）。
func (s *GatewayService) buildOAuthMetadataUserIDFromBody(
	ctx context.Context,
	account *Account,
	fp *Fingerprint,
	body []byte,
) string {
	return s.buildOAuthMetadataUserIDFromBodyWithSession(ctx, account, fp, body, "")
}

func (s *GatewayService) buildOAuthMetadataUserIDFromBodyWithSession(
	ctx context.Context,
	account *Account,
	fp *Fingerprint,
	body []byte,
	sessionID string,
) string {
	if account == nil {
		return ""
	}
	if existing := gjson.GetBytes(body, "metadata.user_id").String(); existing != "" && ParseMetadataUserID(existing) != nil {
		return ""
	}

	userID := resolveAccountClaudeDeviceID(account, fp)

	sessionID = strings.TrimSpace(sessionID)
	if sessionID == "" {
		if s != nil && s.identityService != nil {
			clientKey := deriveClaudeOAuthClientSessionKey(nil, body, nil)
			forceRotate := false
			if prevAcc, ok := PrevAttemptedAccountIDFromContext(ctx); ok {
				forceRotate = prevAcc != 0 && prevAcc != account.ID
			} else if sw, ok := AccountSwitchCountFromContext(ctx); ok && sw > 0 {
				forceRotate = true
			}
			if res, err := s.identityService.ResolveOutboundSessionID(ctx, account, clientKey, forceRotate); err == nil {
				sessionID = res.SessionID
			} else {
				return ""
			}
		} else {
			// 无 identityService 时退回会话级稳定种子，避免整 body 哈希导致每轮都变化。
			clientDiscriminator := userID
			seed := buildStableSessionSeed(account.ID, clientDiscriminator, extractFirstUserText(body))
			sessionID = generateSessionUUID(seed)
		}
	}

	var uaVersion string
	if fp != nil {
		uaVersion = ExtractCLIVersion(fp.UserAgent)
	}
	accountUUID := strings.TrimSpace(account.GetExtraString("account_uuid"))
	return FormatMetadataUserID(userID, accountUUID, sessionID, uaVersion)
}

// buildStableSessionSeed 为伪装路径合成的 metadata.user_id session_id 生成"会话级稳定"种子。
//
// 真实 Claude Code 的 session_id 是进程级随机 UUID，在一段会话内跨请求保持不变。无状态代理
// 无法恢复该值，这里用"会话内不变的锚点"近似：账号 ID + 客户端区分因子 + 首条 user 消息文本。
// 对话在尾部追加 messages 时这三者都不变，因此 generateSessionUUID(seed) 跨轮稳定。
//
// 注意：粘性路由键 GenerateSessionHash 按设计逐轮变化（见其测试），本函数与之独立、互不影响。
// accountID 恒存在，故 seed 永不为空 —— 输出始终是确定性 UUID，而非随机值。
func buildStableSessionSeed(accountID int64, clientDiscriminator, firstUserText string) string {
	var b strings.Builder
	_, _ = b.WriteString(strconv.FormatInt(accountID, 10))
	_, _ = b.WriteString("::")
	_, _ = b.WriteString(clientDiscriminator)
	_, _ = b.WriteString("::")
	_, _ = b.WriteString(firstUserText)
	return b.String()
}

// sessionContextDiscriminator 把请求上下文（客户端 IP / 归一化 UA / API Key ID）拼成
// 一个跨客户端的区分因子，避免不同用户的相同首条消息派生出相同 session_id。
func sessionContextDiscriminator(sc *SessionContext) string {
	if sc == nil {
		return ""
	}
	return sc.ClientIP + ":" + NormalizeSessionUserAgent(sc.UserAgent) + ":" + strconv.FormatInt(sc.APIKeyID, 10)
}

// GenerateSessionUUID creates a deterministic UUID4 from a seed string.
func GenerateSessionUUID(seed string) string {
	return generateSessionUUID(seed)
}

func generateSessionUUID(seed string) string {
	if seed == "" {
		return uuid.NewString()
	}
	hash := sha256.Sum256([]byte(seed))
	bytes := hash[:16]
	bytes[6] = (bytes[6] & 0x0f) | 0x40
	bytes[8] = (bytes[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x",
		bytes[0:4], bytes[4:6], bytes[6:8], bytes[8:10], bytes[10:16])
}

// normalizeSystemParam 将 json.RawMessage 类型的 system 参数转为标准 Go 类型（string / []any / nil），
// 避免 type switch 中 json.RawMessage（底层 []byte）无法匹配 case string / case []any / case nil 的问题。
// 这是 Go 的 typed nil 陷阱：(json.RawMessage, nil) ≠ (nil, nil)。
func normalizeSystemParam(system any) any {
	raw, ok := system.(json.RawMessage)
	if !ok {
		return system
	}
	if len(raw) == 0 {
		return nil
	}
	var parsed any
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil
	}
	return parsed
}

// systemIncludesClaudeCodePrompt 检查 system 中是否已包含 Claude Code 提示词
// 使用前缀匹配支持多种变体（标准版、Agent SDK 版等）
func systemIncludesClaudeCodePrompt(system any) bool {
	system = normalizeSystemParam(system)
	switch v := system.(type) {
	case string:
		return hasClaudeCodePrefix(v)
	case []any:
		for _, item := range v {
			if m, ok := item.(map[string]any); ok {
				if text, ok := m["text"].(string); ok && hasClaudeCodePrefix(text) {
					return true
				}
			}
		}
	}
	return false
}

// hasClaudeCodePrefix 检查文本是否以 Claude Code 提示词的特征前缀开头
func hasClaudeCodePrefix(text string) bool {
	for _, prefix := range claudeCodePromptPrefixes {
		if strings.HasPrefix(text, prefix) {
			return true
		}
	}
	return false
}

// injectClaudeCodePrompt 在 system 开头注入 Claude Code 提示词
// 处理 null、字符串、数组三种格式
func injectClaudeCodePrompt(body []byte, system any) []byte {
	system = normalizeSystemParam(system)
	claudeCodeBlock, err := marshalAnthropicSystemTextBlock(claudeCodeSystemPrompt, true)
	if err != nil {
		logger.LegacyPrintf("service.gateway", "Warning: failed to build Claude Code prompt block: %v", err)
		return body
	}
	// Opencode plugin applies an extra safeguard: it not only prepends the Claude Code
	// banner, it also prefixes the next system instruction with the same banner plus
	// a blank line. This helps when upstream concatenates system instructions.
	claudeCodePrefix := strings.TrimSpace(claudeCodeSystemPrompt)

	var items [][]byte

	switch v := system.(type) {
	case nil:
		items = [][]byte{claudeCodeBlock}
	case string:
		// Be tolerant of older/newer clients that may differ only by trailing whitespace/newlines.
		if strings.TrimSpace(v) == "" || strings.TrimSpace(v) == strings.TrimSpace(claudeCodeSystemPrompt) {
			items = [][]byte{claudeCodeBlock}
		} else {
			// Mirror opencode behavior: keep the banner as a separate system entry,
			// but also prefix the next system text with the banner.
			merged := v
			if !strings.HasPrefix(v, claudeCodePrefix) {
				merged = claudeCodePrefix + "\n\n" + v
			}
			nextBlock, buildErr := marshalAnthropicSystemTextBlock(merged, false)
			if buildErr != nil {
				logger.LegacyPrintf("service.gateway", "Warning: failed to build prefixed Claude Code system block: %v", buildErr)
				return body
			}
			items = [][]byte{claudeCodeBlock, nextBlock}
		}
	case []any:
		items = make([][]byte, 0, len(v)+1)
		items = append(items, claudeCodeBlock)
		prefixedNext := false
		systemResult := gjson.GetBytes(body, "system")
		if systemResult.IsArray() {
			systemResult.ForEach(func(_, item gjson.Result) bool {
				textResult := item.Get("text")
				if textResult.Exists() && textResult.Type == gjson.String &&
					strings.TrimSpace(textResult.String()) == strings.TrimSpace(claudeCodeSystemPrompt) {
					return true
				}

				raw := []byte(item.Raw)
				// Prefix the first subsequent text system block once.
				if !prefixedNext && item.Get("type").String() == "text" && textResult.Exists() && textResult.Type == gjson.String {
					text := textResult.String()
					if strings.TrimSpace(text) != "" && !strings.HasPrefix(text, claudeCodePrefix) {
						next, setErr := sjson.SetBytes(raw, "text", claudeCodePrefix+"\n\n"+text)
						if setErr == nil {
							raw = next
							prefixedNext = true
						}
					}
				}
				items = append(items, raw)
				return true
			})
		} else {
			for _, item := range v {
				m, ok := item.(map[string]any)
				if !ok {
					raw, marshalErr := json.Marshal(item)
					if marshalErr == nil {
						items = append(items, raw)
					}
					continue
				}
				if text, ok := m["text"].(string); ok && strings.TrimSpace(text) == strings.TrimSpace(claudeCodeSystemPrompt) {
					continue
				}
				if !prefixedNext {
					if blockType, _ := m["type"].(string); blockType == "text" {
						if text, ok := m["text"].(string); ok && strings.TrimSpace(text) != "" && !strings.HasPrefix(text, claudeCodePrefix) {
							m["text"] = claudeCodePrefix + "\n\n" + text
							prefixedNext = true
						}
					}
				}
				raw, marshalErr := json.Marshal(m)
				if marshalErr == nil {
					items = append(items, raw)
				}
			}
		}
	default:
		items = [][]byte{claudeCodeBlock}
	}

	result, ok := setJSONRawBytes(body, "system", buildJSONArrayRaw(items))
	if !ok {
		logger.LegacyPrintf("service.gateway", "Warning: failed to inject Claude Code prompt")
		return body
	}
	return result
}

// rewriteSystemForNonClaudeCode 将非 Claude Code 客户端的 system prompt 迁移至 messages，
// system 字段仅保留 Claude Code 标识提示词。
// Anthropic 基于 system 参数内容检测第三方应用，仅前置追加 Claude Code 提示词
// 无法通过检测，因为后续内容仍为非 Claude Code 格式。
// 策略：将原始 system prompt 提取并注入为 user/assistant 消息对，system 仅保留 Claude Code 标识。
func rewriteSystemForNonClaudeCode(body []byte, system any) []byte {
	return rewriteSystemForNonClaudeCodeWithPromptBlocks(body, system, "", "", "")
}

func rewriteSystemForNonClaudeCodeWithPrompt(body []byte, system any, expansionPrompt string) []byte {
	return rewriteSystemForNonClaudeCodeWithPromptBlocks(body, system, expansionPrompt, "", "")
}

type claudeOAuthSystemPromptBlockConfig struct {
	Enabled      *bool           `json:"enabled,omitempty"`
	Type         string          `json:"type,omitempty"`
	Text         string          `json:"text,omitempty"`
	CacheControl json.RawMessage `json:"cache_control,omitempty"`
}

type claudeOAuthSystemPromptBlocksEnvelope struct {
	Blocks []claudeOAuthSystemPromptBlockConfig `json:"blocks"`
}

// claudeFableOAuthSystemPromptBlocks keeps the Claude Code identity required by
// OAuth credentials without the generic CLI expansion block. Fable 5 rejects
// that expansion upstream with stop_reason=refusal and zero output tokens,
// while the native billing + identity shape is accepted. Original client
// system instructions are still migrated into the message history by
// rewriteSystemForNonClaudeCodeWithPromptBlocks.
const claudeFableOAuthSystemPromptBlocks = `[
	{"type":"text","text":"{billing_header}"},
	{"type":"text","text":"{claude_code_system_prompt}"}
]`

func claudeOAuthSystemPromptBlocksForModel(model, configured string) string {
	if isAnthropicFableModel(model) {
		return claudeFableOAuthSystemPromptBlocks
	}
	return configured
}

func defaultClaudeOAuthExpansionPrompt(expansionPrompt string) string {
	expansionPrompt = strings.TrimSpace(expansionPrompt)
	if expansionPrompt == "" {
		return claudeCodeSystemPromptExpansion
	}
	return expansionPrompt
}

func parseClaudeOAuthSystemPromptBlocksConfig(raw string) ([]claudeOAuthSystemPromptBlockConfig, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	if strings.HasPrefix(raw, "[") {
		var blocks []claudeOAuthSystemPromptBlockConfig
		if err := json.Unmarshal([]byte(raw), &blocks); err != nil {
			return nil, err
		}
		return blocks, nil
	}
	var envelope claudeOAuthSystemPromptBlocksEnvelope
	if err := json.Unmarshal([]byte(raw), &envelope); err != nil {
		return nil, err
	}
	return envelope.Blocks, nil
}

func decodeClaudeOAuthSystemPromptCacheControl(raw json.RawMessage) (any, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) || bytes.Equal(trimmed, []byte("false")) {
		return nil, nil
	}
	if bytes.Equal(trimmed, []byte("true")) {
		return map[string]string{
			"type": "ephemeral",
			"ttl":  claude.DefaultCacheControlTTL,
		}, nil
	}
	var value any
	if err := json.Unmarshal(trimmed, &value); err != nil {
		return nil, err
	}
	if _, ok := value.(map[string]any); !ok {
		return nil, fmt.Errorf("cache_control must be boolean, null, or object")
	}
	return value, nil
}

func expandClaudeOAuthSystemPromptTextTemplate(body []byte, text string, expansionPrompt string, cliVersion string) (string, error) {
	if text == "" {
		return "", nil
	}
	expansionPrompt = defaultClaudeOAuthExpansionPrompt(expansionPrompt)
	// 版本号由调用方按账号版本传入：billing attribution / 指纹 / 占位符三处共用，
	// 与出站 UA、cc_version、beta 集合同源，避免头体版本互相打脸。
	if cliVersion == "" {
		cliVersion = claude.EffectiveCLIVersion()
	}
	billingText, err := buildBillingAttributionText(body, cliVersion)
	if err != nil {
		return "", err
	}
	fp := computeClaudeCodeFingerprint(body, cliVersion)
	replacer := strings.NewReplacer(
		"{billing_header}", billingText,
		"{cc_version}", cliVersion,
		"{fp}", fp,
		"{claude_code_system_prompt}", claudeCodeSystemPrompt,
		"{claude_code_expansion_prompt}", expansionPrompt,
	)
	return replacer.Replace(text), nil
}

func defaultClaudeOAuthSystemPromptBlockConfig() []claudeOAuthSystemPromptBlockConfig {
	enabled := true
	return []claudeOAuthSystemPromptBlockConfig{
		{
			Enabled: &enabled,
			Type:    "text",
			Text:    "{billing_header}",
		},
		{
			Enabled: &enabled,
			Type:    "text",
			Text:    "{claude_code_system_prompt}",
		},
		{
			Enabled: &enabled,
			Type:    "text",
			Text:    "{claude_code_expansion_prompt}",
			CacheControl: json.RawMessage(
				fmt.Sprintf(`{"type":"ephemeral","ttl":%q}`, claude.DefaultCacheControlTTL),
			),
		},
	}
}

func buildClaudeOAuthSystemPromptBlocksJSON(body []byte, expansionPrompt string, blocksConfig string, cliVersion string) ([][]byte, error) {
	blocks, err := parseClaudeOAuthSystemPromptBlocksConfig(blocksConfig)
	if err != nil {
		return nil, err
	}
	if len(blocks) == 0 {
		blocks = defaultClaudeOAuthSystemPromptBlockConfig()
	}

	items := make([][]byte, 0, len(blocks))
	for i, block := range blocks {
		if block.Enabled != nil && !*block.Enabled {
			continue
		}
		blockType := strings.TrimSpace(block.Type)
		if blockType == "" {
			blockType = "text"
		}
		if blockType != "text" {
			return nil, fmt.Errorf("system block %d type %q is not supported", i, block.Type)
		}
		text, err := expandClaudeOAuthSystemPromptTextTemplate(body, block.Text, expansionPrompt, cliVersion)
		if err != nil {
			return nil, err
		}
		if strings.TrimSpace(text) == "" {
			continue
		}
		cacheControl, err := decodeClaudeOAuthSystemPromptCacheControl(block.CacheControl)
		if err != nil {
			return nil, fmt.Errorf("system block %d cache_control: %w", i, err)
		}
		raw, err := marshalAnthropicSystemTextBlockWithCacheControl(text, cacheControl)
		if err != nil {
			return nil, err
		}
		items = append(items, raw)
	}
	return items, nil
}

func ValidateClaudeOAuthSystemPromptBlocksConfig(raw string) error {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	blocks, err := parseClaudeOAuthSystemPromptBlocksConfig(raw)
	if err != nil {
		return infraerrors.BadRequest("INVALID_CLAUDE_OAUTH_SYSTEM_PROMPT_BLOCKS", "claude oauth system prompt blocks must be valid JSON")
	}
	for i, block := range blocks {
		blockType := strings.TrimSpace(block.Type)
		if blockType == "" {
			blockType = "text"
		}
		if blockType != "text" {
			return infraerrors.BadRequest("INVALID_CLAUDE_OAUTH_SYSTEM_PROMPT_BLOCKS", fmt.Sprintf("system block %d type must be text", i))
		}
		if _, err := decodeClaudeOAuthSystemPromptCacheControl(block.CacheControl); err != nil {
			return infraerrors.BadRequest("INVALID_CLAUDE_OAUTH_SYSTEM_PROMPT_BLOCKS", fmt.Sprintf("system block %d cache_control is invalid", i))
		}
	}
	return nil
}

func extractSystemTextAndCacheControl(system any) (string, any) {
	switch v := system.(type) {
	case string:
		return strings.TrimSpace(v), nil
	case []any:
		var parts []string
		var cacheControl any
		for _, item := range v {
			m, ok := item.(map[string]any)
			if !ok {
				continue
			}
			text, ok := m["text"].(string)
			if !ok || strings.TrimSpace(text) == "" {
				continue
			}
			parts = append(parts, text)
			// system blocks are collapsed into one messages text block below.
			// Preserve the last original breakpoint as the closest equivalent
			// boundary, including its client-selected TTL.
			if cc, exists := m["cache_control"]; exists && cc != nil {
				cacheControl = cc
			}
		}
		return strings.Join(parts, "\n\n"), cacheControl
	default:
		return "", nil
	}
}

func rewriteSystemForNonClaudeCodeWithPromptBlocks(body []byte, system any, expansionPrompt string, blocksConfig string, cliVersion string) []byte {
	system = normalizeSystemParam(system)
	expansionPrompt = defaultClaudeOAuthExpansionPrompt(expansionPrompt)

	// 1. 提取原始 system prompt 文本及其缓存断点
	originalSystemText, originalSystemCacheControl := extractSystemTextAndCacheControl(system)

	// 2. 构造 system 数组，对齐真实 Claude Code CLI 的 3-block 形态：
	//    [0] billing attribution block（cc_version={cliVer}.{fp}; cc_entrypoint=sdk-cli;）
	//    [1] "You are Claude Code..." 身份前缀 block（默认不带 cache_control）
	//    [2] 工具无关的通用提示词扩充 block（带 cache_control 作为稳定缓存断点）
	//
	//    真实 CC 的 system 在身份前缀之后还有大段提示词，仅有 2 块会在块数/体量上明显
	//    区别于真实 CLI。这里注入 claudeCodeSystemPromptExpansion（中性段落）把形态做到
	//    接近真实，同时不注入会污染被代理用户行为的工具专属指令。
	//
	//    缺失 billing block 的系统 payload 是 Anthropic 判定第三方的关键信号之一
	//    （真实 CLI 每个请求都带）。新版 CLI 已取消 cch=... 签名字段，故 block 不再注入
	//    cch（见 buildBillingAttributionText）。
	systemBlocks, blockErr := buildClaudeOAuthSystemPromptBlocksJSON(body, expansionPrompt, blocksConfig, cliVersion)
	if blockErr != nil {
		logger.LegacyPrintf("service.gateway", "Warning: failed to build configured Claude OAuth system blocks: %v", blockErr)
		systemBlocks, blockErr = buildClaudeOAuthSystemPromptBlocksJSON(body, expansionPrompt, "", cliVersion)
	}
	if blockErr != nil {
		logger.LegacyPrintf("service.gateway", "Warning: failed to build default Claude OAuth system blocks: %v", blockErr)
		return body
	}
	out, ok := setJSONRawBytes(body, "system", buildJSONArrayRaw(systemBlocks))
	if !ok {
		logger.LegacyPrintf("service.gateway", "Warning: failed to set Claude Code system prompt")
		return body
	}

	// 3. 将原始 system prompt 作为 user/assistant 消息对注入到 messages 开头
	//    模型仍通过 messages 接收完整指令，保留客户端功能
	ccPromptTrimmed := strings.TrimSpace(claudeCodeSystemPrompt)
	if originalSystemText != "" && originalSystemText != ccPromptTrimmed && !hasClaudeCodePrefix(originalSystemText) {
		instructionBlock := map[string]any{
			"type": "text",
			"text": "[System Instructions]\n" + originalSystemText,
		}
		if originalSystemCacheControl != nil {
			instructionBlock["cache_control"] = originalSystemCacheControl
		}
		instrMsg, err1 := json.Marshal(map[string]any{
			"role": "user",
			"content": []map[string]any{
				instructionBlock,
			},
		})
		ackMsg, err2 := json.Marshal(map[string]any{
			"role": "assistant",
			"content": []map[string]any{
				{"type": "text", "text": "Understood. I will follow these instructions."},
			},
		})
		if err1 != nil || err2 != nil {
			logger.LegacyPrintf("service.gateway", "Warning: failed to marshal system-to-messages injection")
			return out
		}

		// 重建 messages 数组：[instruction, ack, ...originalMessages]
		items := [][]byte{instrMsg, ackMsg}
		messagesResult := gjson.GetBytes(out, "messages")
		if messagesResult.IsArray() {
			messagesResult.ForEach(func(_, msg gjson.Result) bool {
				items = append(items, []byte(msg.Raw))
				return true
			})
		}

		if next, setOk := setJSONRawBytes(out, "messages", buildJSONArrayRaw(items)); setOk {
			out = next
		}
	}

	return out
}

type cacheControlPath struct {
	path string
	log  string
}

func collectCacheControlPaths(body []byte) (invalidThinking []cacheControlPath, messagePaths []string, toolPaths []string, systemPaths []string) {
	// Borrow only during this synchronous scan. Returned paths/logs own their
	// strings; no result may retain the request body after this function returns.
	view := openAIWSPayloadStringView(body)
	system := gjson.Get(view, "system")
	if system.IsArray() {
		sysIndex := 0
		system.ForEach(func(_, item gjson.Result) bool {
			if item.Get("cache_control").Exists() {
				path := fmt.Sprintf("system.%d.cache_control", sysIndex)
				if item.Get("type").String() == "thinking" {
					invalidThinking = append(invalidThinking, cacheControlPath{
						path: path,
						log:  "[Warning] Removed illegal cache_control from thinking block in system",
					})
				} else {
					systemPaths = append(systemPaths, path)
				}
			}
			sysIndex++
			return true
		})
	}

	messages := gjson.Get(view, "messages")
	if messages.IsArray() {
		msgIndex := 0
		messages.ForEach(func(_, msg gjson.Result) bool {
			content := msg.Get("content")
			if content.IsArray() {
				contentIndex := 0
				content.ForEach(func(_, item gjson.Result) bool {
					if item.Get("cache_control").Exists() {
						path := fmt.Sprintf("messages.%d.content.%d.cache_control", msgIndex, contentIndex)
						if item.Get("type").String() == "thinking" {
							invalidThinking = append(invalidThinking, cacheControlPath{
								path: path,
								log:  fmt.Sprintf("[Warning] Removed illegal cache_control from thinking block in messages[%d].content[%d]", msgIndex, contentIndex),
							})
						} else {
							messagePaths = append(messagePaths, path)
						}
					}
					contentIndex++
					return true
				})
			}
			msgIndex++
			return true
		})
	}

	tools := gjson.Get(view, "tools")
	if tools.IsArray() {
		toolIndex := 0
		tools.ForEach(func(_, tool gjson.Result) bool {
			if tool.Get("cache_control").Exists() {
				toolPaths = append(toolPaths, fmt.Sprintf("tools.%d.cache_control", toolIndex))
			}
			toolIndex++
			return true
		})
	}

	return invalidThinking, messagePaths, toolPaths, systemPaths
}

var (
	cacheControlKeyBytes   = []byte(`"cache_control"`)
	thinkingBlockTypeBytes = []byte(`"thinking"`)
	cacheTTL1hJSONBytes    = []byte(`"1h"`)
	jsonUnicodeEscapeBytes = []byte(`\u`)
)

// enforceCacheControlLimit 让出站 cache_control 满足上游约束：
// 先执行块数量限制，再修正 TTL 顺序。
//
// 大多数请求的 cache_control 块不超过 4 个、没有 thinking 块、也没有 1h TTL，
// 此时两步都是 no-op。用字节级预检查跳过两次 collectCacheControlPaths 遍历。
// 预检查只会多算（把请求送回原路径），不会漏判；含 \u 转义的 body 可能把
// 键名或值写成转义形式，字节匹配看不到，因此直接走原路径。
func enforceCacheControlLimit(body []byte) []byte {
	if len(body) == 0 {
		return body
	}
	if bytes.Contains(body, jsonUnicodeEscapeBytes) {
		return normalizeCacheControlTTLOrder(enforceCacheControlBlockLimit(body))
	}
	if !bytes.Contains(body, cacheControlKeyBytes) {
		return body
	}
	if bytes.Count(body, cacheControlKeyBytes) <= maxCacheControlBlocks &&
		!bytes.Contains(body, thinkingBlockTypeBytes) {
		if !bytes.Contains(body, cacheTTL1hJSONBytes) {
			return body
		}
		return normalizeCacheControlTTLOrder(body)
	}
	out := enforceCacheControlBlockLimit(body)
	// Escaped bodies returned earlier, so a missing "1h" literal here is exact:
	// the TTL walk would find no 1h breakpoint and rewrite nothing, yet it still
	// costs a full collectCacheControlPaths pass over the body. Deletions above
	// only remove cache_control keys, so they cannot introduce a 1h breakpoint.
	if !bytes.Contains(body, cacheTTL1hJSONBytes) {
		return out
	}
	return normalizeCacheControlTTLOrder(out)
}

// enforceCacheControlBlockLimit 强制执行 cache_control 块数量限制（最多 4 个）。
// 顶层 cache_control 对象计入该上限且始终保留；超限时优先移除工具断点，
// 再移除 messages 断点，最后才移除 system 断点。
func enforceCacheControlBlockLimit(body []byte) []byte {
	if len(body) == 0 {
		return body
	}

	invalidThinking, messagePaths, toolPaths, systemPaths := collectCacheControlPaths(body)
	out := body
	modified := false

	// 先清理 thinking 块中的非法 cache_control（thinking 块不支持该字段）
	for _, item := range invalidThinking {
		if !gjson.GetBytes(out, item.path).Exists() {
			continue
		}
		next, ok := deleteJSONPathBytes(out, item.path)
		if !ok {
			continue
		}
		out = next
		modified = true
		logger.LegacyPrintf("service.gateway", "%s", item.log)
	}

	topLevelCount := 0
	if gjson.GetBytes(out, "cache_control").IsObject() {
		topLevelCount = 1
	}

	count := len(messagePaths) + len(toolPaths) + len(systemPaths) + topLevelCount
	if count <= maxCacheControlBlocks {
		if modified {
			return out
		}
		return body
	}

	// 超限：优先从 tools 中移除，再从 messages 中移除，最后才从 system 中移除。
	remaining := count - maxCacheControlBlocks
	for i := len(toolPaths) - 1; i >= 0 && remaining > 0; i-- {
		path := toolPaths[i]
		if !gjson.GetBytes(out, path).Exists() {
			continue
		}
		next, ok := deleteJSONPathBytes(out, path)
		if !ok {
			continue
		}
		out = next
		modified = true
		remaining--
	}

	for _, path := range messagePaths {
		if remaining <= 0 {
			break
		}
		if !gjson.GetBytes(out, path).Exists() {
			continue
		}
		next, ok := deleteJSONPathBytes(out, path)
		if !ok {
			continue
		}
		out = next
		modified = true
		remaining--
	}

	for i := len(systemPaths) - 1; i >= 0 && remaining > 0; i-- {
		path := systemPaths[i]
		if !gjson.GetBytes(out, path).Exists() {
			continue
		}
		next, ok := deleteJSONPathBytes(out, path)
		if !ok {
			continue
		}
		out = next
		modified = true
		remaining--
	}

	if modified {
		return out
	}
	return body
}

// normalizeCacheControlTTLOrder raises earlier ephemeral breakpoints to 1h when
// a later breakpoint uses 1h. Anthropic processes tools, system, then messages,
// and rejects a ttl=1h breakpoint that follows a 5m one; an omitted ttl means 5m.
// The mimic path adds its own 5m breakpoints to tools and system, so a client
// 1h breakpoint in messages would otherwise turn a valid request into a 400.
//
// Raising keeps the client's choice. Tokens before a 1h breakpoint are already
// written at the 1h rate, so the earlier breakpoints add no cache write cost.
// Requests with a valid order are returned unchanged.
func normalizeCacheControlTTLOrder(body []byte) []byte {
	_, messagePaths, toolPaths, systemPaths := collectCacheControlPaths(body)
	paths := make([]string, 0, len(toolPaths)+len(systemPaths)+len(messagePaths)+1)
	paths = append(paths, toolPaths...)
	paths = append(paths, systemPaths...)
	paths = append(paths, messagePaths...)
	// A top-level cache_control applies to the last cacheable block.
	if gjson.GetBytes(body, "cache_control").Exists() {
		paths = append(paths, "cache_control")
	}

	last1h := -1
	for i, path := range paths {
		if gjson.GetBytes(body, path+".ttl").String() == cacheTTLTarget1h {
			last1h = i
		}
	}

	out := body
	for _, path := range paths[:last1h+1] {
		cc := gjson.GetBytes(out, path)
		if cc.Get("type").String() != "ephemeral" || cc.Get("ttl").String() == cacheTTLTarget1h {
			continue
		}
		if next, err := sjson.SetBytes(out, path+".ttl", cacheTTLTarget1h); err == nil {
			out = next
		}
	}
	return out
}

// injectAnthropicCacheControlTTL1h 将已有 ephemeral cache_control 块的 ttl 强制写为 1h。
// 仅修改已经存在的 cache_control，不新增缓存断点。
//
// Claude Code compaction requests are written at 5m instead: the conversation is
// replaced by the summary afterwards, so nothing reads the extra tokens again,
// and a 5m breakpoint still reads the prefix the main thread wrote at 1h.
func injectAnthropicCacheControlTTL1h(body []byte) []byte {
	if isClaudeCodeCompactionRequest(body) {
		return forceEphemeralCacheControlTTL(body, cacheTTLTarget5m)
	}
	return forceEphemeralCacheControlTTL(body, cacheTTLTarget1h)
}

// claudeCodeCompactPreamble opens the compact prompt of Claude Code 2.1.282 in
// its full, partial-from and partial-up-to variants, and no other prompt it sends.
const claudeCodeCompactPreamble = "CRITICAL: Respond with TEXT ONLY. Do NOT call any tools.\n\n"

// isClaudeCodeCompactionRequest reports whether the last user message is a compact
// prompt. When auto-compaction fires during a tool loop the prompt arrives as a text
// block merged into the user message that carries the tool_result.
func isClaudeCodeCompactionRequest(body []byte) bool {
	return claudeLastUserTextHasPrefix(body, claudeCodeCompactPreamble)
}

// claudeLastUserTextHasPrefix reports whether a text block (or the string content) of
// the last user message starts with any of prefixes.
func claudeLastUserTextHasPrefix(body []byte, prefixes ...string) bool {
	hasPrefix := func(s string) bool {
		for _, p := range prefixes {
			if strings.HasPrefix(s, p) {
				return true
			}
		}
		return false
	}
	var last gjson.Result
	gjson.GetBytes(body, "messages").ForEach(func(_, msg gjson.Result) bool {
		if msg.Get("role").String() == "user" {
			last = msg.Get("content")
		}
		return true
	})
	if last.Type == gjson.String {
		return hasPrefix(last.Str)
	}
	found := false
	last.ForEach(func(_, block gjson.Result) bool {
		found = block.Get("type").String() == "text" && hasPrefix(block.Get("text").String())
		return !found
	})
	return found
}

func forceEphemeralCacheControlTTL(body []byte, ttl string) []byte {
	if len(body) == 0 || ttl == "" {
		return body
	}
	out := body
	var paths []string
	addPath := func(path string, value gjson.Result) {
		cc := value.Get("cache_control")
		if !cc.Exists() || cc.Get("type").String() != "ephemeral" {
			return
		}
		if cc.Get("ttl").String() == ttl {
			return
		}
		paths = append(paths, path+".cache_control.ttl")
	}

	if topCC := gjson.GetBytes(body, "cache_control"); topCC.Exists() && topCC.Get("type").String() == "ephemeral" && topCC.Get("ttl").String() != ttl {
		paths = append(paths, "cache_control.ttl")
	}

	system := gjson.GetBytes(body, "system")
	if system.IsArray() {
		idx := -1
		system.ForEach(func(_, block gjson.Result) bool {
			idx++
			addPath(fmt.Sprintf("system.%d", idx), block)
			return true
		})
	}

	messages := gjson.GetBytes(body, "messages")
	if messages.IsArray() {
		msgIdx := -1
		messages.ForEach(func(_, msg gjson.Result) bool {
			msgIdx++
			content := msg.Get("content")
			if !content.IsArray() {
				return true
			}
			contentIdx := -1
			content.ForEach(func(_, block gjson.Result) bool {
				contentIdx++
				addPath(fmt.Sprintf("messages.%d.content.%d", msgIdx, contentIdx), block)
				return true
			})
			return true
		})
	}

	tools := gjson.GetBytes(body, "tools")
	if tools.IsArray() {
		idx := -1
		tools.ForEach(func(_, tool gjson.Result) bool {
			idx++
			addPath(fmt.Sprintf("tools.%d", idx), tool)
			return true
		})
	}

	for _, path := range paths {
		if next, err := sjson.SetBytes(out, path, ttl); err == nil {
			out = next
		}
	}
	return out
}

func (s *GatewayService) shouldInjectAnthropicCacheTTL1h(ctx context.Context, account *Account) bool {
	if account == nil || !account.IsAnthropicOAuthOrSetupToken() || s == nil || s.settingService == nil {
		return false
	}
	return s.settingService.IsAnthropicCacheTTL1hInjectionEnabled(ctx)
}

// shouldNormalizeClientDateline reports whether the request body's client
// dateline should be normalized before forwarding to Anthropic. The switch is
// scoped to Anthropic OAuth/SetupToken accounts only; API-Key accounts and
// non-Anthropic platforms bypass this step entirely.
func (s *GatewayService) shouldNormalizeClientDateline(ctx context.Context, account *Account) bool {
	if account == nil || !account.IsAnthropicOAuthOrSetupToken() || s == nil || s.settingService == nil {
		return false
	}
	return s.settingService.IsClientDatelineNormalizationEnabled(ctx)
}

// normalizeClientDatelineIfEnabled applies dateline normalization to body when
// the switch is on and the account qualifies. Returns (nextBody, true) only
// when the body actually changed; otherwise returns (nil, false) so callers
// can skip the writeback.
func (s *GatewayService) normalizeClientDatelineIfEnabled(ctx context.Context, account *Account, body []byte) ([]byte, bool) {
	if !s.shouldNormalizeClientDateline(ctx, account) {
		return nil, false
	}
	next, _, changed := anthropicfp.NormalizeDateline(body)
	if !changed {
		return nil, false
	}
	return next, true
}

func (s *GatewayService) claudeOAuthSystemPromptInjectionSettings(ctx context.Context) (bool, string, string) {
	if s == nil || s.settingService == nil {
		return true, "", ""
	}
	return s.settingService.GetClaudeOAuthSystemPromptInjectionSettings(ctx)
}

// systemHasBillingAttributionBlock 检查请求体的 system 字段中是否包含真实 Claude Code
// 客户端注入的 billing attribution block。该 block 格式稳定（见 gateway_billing_block.go），
// 仅由真实 Claude Code CLI 生成；第三方客户端（opencode 等）不会生成此 block。
//
// 用于识别被上游 API 网关代理的真实 Claude Code 流量：此类请求的 User-Agent 被网关替换
// 为 Go-http-client，但 body 保留了完整的客户端特征。如果不识别这类请求而走 mimicry
// 重写 system，会破坏 Anthropic prompt cache 的前缀一致性，导致 messages 级缓存永不命中。
func systemHasBillingAttributionBlock(body []byte) bool {
	return systemHasFirstPartyBillingAttributionBlock(body)
}
