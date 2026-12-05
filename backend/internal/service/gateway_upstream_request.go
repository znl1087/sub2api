package service

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/Wei-Shaw/sub2api/internal/domain"
	"github.com/Wei-Shaw/sub2api/internal/pkg/claude"
	"github.com/Wei-Shaw/sub2api/internal/pkg/claude/firstparty"
	"github.com/Wei-Shaw/sub2api/internal/pkg/logger"
	"github.com/Wei-Shaw/sub2api/internal/util/urlvalidator"
	"github.com/tidwall/gjson"

	"github.com/gin-gonic/gin"
)

// anthropicMessagesForeignOAuthReason 标记账号凭据与 Anthropic Messages 协议不匹配。
const anthropicMessagesForeignOAuthReason = GatewayFailureReason("anthropic_messages_foreign_oauth")

// anthropicMessagesCredentialAllowed 判断账号凭据能否经 Anthropic Messages 协议
// 出站。OAuth / setup-token 只对签发它的供应商有效（ChatGPT token 只认
// chatgpt.com），送错协议既泄露凭据，上游 401 还会被误记到账号头上；
// API Key 不受限：其上游可能同时兼容多种协议格式。
func anthropicMessagesCredentialAllowed(account *Account) bool {
	if !account.IsOAuth() {
		return true
	}
	spec, ok := domain.LookupPlatform(account.Platform)
	return ok && spec.Gateway == domain.PlatformGatewayAnthropic
}

// checkAnthropicMessagesCredential 在发出任何上游请求前拦截不匹配的凭据。返回的
// failover 错误只让 handler 换下一个账号：没有上游响应，也就不触发任何账号处罚。
func checkAnthropicMessagesCredential(account *Account) error {
	if anthropicMessagesCredentialAllowed(account) {
		return nil
	}
	return &UpstreamFailoverError{
		StatusCode: http.StatusBadGateway,
		Reason:     anthropicMessagesForeignOAuthReason,
	}
}

func (s *GatewayService) buildUpstreamRequest(ctx context.Context, c *gin.Context, account *Account, body []byte, token, tokenType, modelID string, reqStream bool, mimicClaudeCode bool) (*http.Request, []byte, error) {
	if err := checkAnthropicMessagesCredential(account); err != nil {
		return nil, nil, err
	}
	if err := s.enforceOllamaCloudRequestPricingPreflight(ctx, c, account, body, modelID); err != nil {
		return nil, nil, err
	}
	body = stripDeferredToolCacheControl(body)
	if account.Platform == PlatformAnthropic && account.Type == AccountTypeServiceAccount {
		req, err := s.buildUpstreamRequestAnthropicVertex(ctx, c, account, body, token, modelID, reqStream)
		return req, body, err
	}

	// 确定目标URL。Anthropic 上游 base 协议化（仅 APIKey 账号有自定义 base 语义）：
	// CN/多协议账号（api_protocol=anthropic/adaptive）用 GetAnthropicProtocolBaseURL
	// 拼 {base}/v1/messages，不带 ?beta=true（第三方端点不接受该参数，与 OpenAI 族
	// nativeAnthropicTargetURL 对齐）；classic anthropic 账号保持
	// GetBaseURL()+"/v1/messages?beta=true" 现状。认证 / max_tokens clamp 与本次
	// 实际选用的 base 同源（getAnthropicGatewayBaseURL）。
	targetURL := claudeAPIURL
	baseURL := ""
	if account.Type == AccountTypeAPIKey {
		baseURL = getAnthropicGatewayBaseURL(account)
		protocolTargetURL, err := s.anthropicUpstreamTargetURL(account, "/v1/messages")
		if err != nil {
			return nil, nil, err
		}
		if protocolTargetURL != "" {
			targetURL = protocolTargetURL
		} else if account.Platform != PlatformAnthropic {
			return nil, nil, fmt.Errorf("account %d (%s) has no anthropic base url and cannot default to api.anthropic.com", account.ID, account.Platform)
		}
	} else if account.IsCustomBaseURLEnabled() {
		customURL := account.GetCustomBaseURL()
		if customURL == "" {
			return nil, nil, fmt.Errorf("custom_base_url is enabled but not configured for account %d", account.ID)
		}
		validatedURL, err := s.validateUpstreamBaseURL(customURL)
		if err != nil {
			return nil, nil, err
		}
		targetURL = s.buildCustomRelayURL(validatedURL, "/v1/messages", account)
	}

	clientHeaders := http.Header{}
	if c != nil && c.Request != nil {
		clientHeaders = c.Request.Header
	}

	// OAuth账号：应用统一指纹和metadata重写（受设置开关控制）
	var (
		fingerprint    *Fingerprint
		attemptSession *claudeOAuthAttemptSessionState
	)
	enableFP, enableMPT := true, false
	if s.settingService != nil {
		enableFP, enableMPT, _ = s.settingService.GetGatewayForwardingSettings(ctx)
	}
	injectionEnabled, _, _ := s.claudeOAuthSystemPromptInjectionSettings(ctx)
	policyFilterSet := s.getBetaPolicyFilterSet(ctx, c, account, modelID)
	var fpForDeviceID *Fingerprint
	if account.IsOAuth() && s.identityService != nil {
		// 1. 获取或创建指纹（包含持久化 device_id 与清洗后的第一方 UA）。
		//    mimicry 路径（含第三方 harness t3-code / orca 等）不得把第三方客户端头写入账号级指纹缓存。
		fpHeaders := clientHeaders
		if mimicClaudeCode {
			fpHeaders = nil
		}
		if existing := claudeOAuthAttemptSessionFrom(c); existing != nil && existing.AccountID == account.ID && existing.OutboundSession != "" {
			markClaudeOAuthBlockedAfterSessionResolve(c)
		}
		fp, err := s.identityService.GetOrCreateFingerprintForAccount(ctx, account, fpHeaders)
		if err != nil {
			logger.LegacyPrintf("service.gateway", "Warning: failed to get fingerprint for account %d: %v", account.ID, err)
			// 失败时降级为透传原始headers
		} else {
			fpForDeviceID = fp
			if enableFP {
				fingerprint = fp
			}
		}

		// 2. 始终解析并跟踪当前账号尝试的出站会话绑定（即使 enable_metadata_passthrough=true 也要跟踪，
		//    确保 Redis 故障 fail-closed、以及跨号切号时强制阻断旧 SID / previous_message_id 泄漏）。
		var sessErr error
		attemptSession, sessErr = s.resolveClaudeOAuthAttemptSessionWithFingerprint(ctx, c, account, fpForDeviceID, body, nil, isCountTokensRequestContext(c))
		if sessErr != nil {
			return nil, nil, sessErr
		}
	}

	// 一致性铁律：同一次请求内建立单一版本事实来源，出站 User-Agent 头、请求体
	// x-anthropic-billing-header 的 cc_version / cc_entrypoint、anthropic-beta 集合、TLS 握手
	// 全部严格自洽，避免头/体/握手自相矛盾。
	accountProfile := account.ClaudeVersionProfile()
	effectiveProfile := accountProfile
	outboundUA := ""
	targetEntrypoint := ""
	if tokenType == "oauth" {
		effectiveProfile, outboundUA, targetEntrypoint = resolveClaudeOAuthEffectiveProfileAndUA(
			account, mimicClaudeCode, fingerprint, clientHeaders, body,
		)
	}

	// 写入/补齐 metadata.user_id（统一账号级 device_id、按客户端会话边界隔离、跨号切号自动重生随机 UUID v4）：
	//   - 默认模式（!enableMPT）且存在有效 deviceID + OutboundSession 时，无论入站是否缺失 metadata / user_id 为空或 null / 非标准格式，均统一写入；
	//   - 直通模式（enableMPT=true）在未发生切号且 gen<=1 时保留原始透传；一旦发生切号（或已在切号后代次 gen>1）强制写入轮换后的新 SID。
	if account.IsOAuth() && s.identityService != nil && mustRewriteClaudeOAuthSessionMetadata(enableMPT, attemptSession) {
		accountUUID := strings.TrimSpace(account.GetExtraString("account_uuid"))
		deviceID := resolveAccountClaudeDeviceID(account, fpForDeviceID)
		metaUA := outboundUA
		if metaUA == "" {
			if fpForDeviceID != nil && fpForDeviceID.UserAgent != "" {
				metaUA = fpForDeviceID.UserAgent
			} else {
				metaUA = effectiveProfile.UserAgent()
			}
		}
		if deviceID != "" && attemptSession != nil && attemptSession.OutboundSession != "" {
			if newBody, err := s.identityService.RewriteUserIDWithSession(body, accountUUID, deviceID, metaUA, attemptSession.OutboundSession); err == nil && len(newBody) > 0 {
				body = newBody
			}
		}
	}

	// 校验 diagnostics.previous_message_id 归属（R2-5）：
	// 仅当明确验证该 msg_id 属于当前账号时才允许转发；归属其他账号、未知/缓存丢失或切号时一律清理，
	// 防止跨请求跟随者（如切号后的 count_tokens / 并发 messages）把旧账号的 msg_... 泄漏给新账号。
	if tokenType == "oauth" {
		if prev := gjson.GetBytes(body, "diagnostics.previous_message_id"); prev.Exists() && prev.Type != gjson.Null {
			if prev.Type != gjson.String || !s.isPreviousMessageIDAllowedForAccount(ctx, c, account, attemptSession, prev.String()) {
				body = clearPreviousMessageIDInBody(body)
			}
		}
	}

	if tokenType == "oauth" {
		body = syncBillingHeaderVersionAndEntrypoint(body, outboundUA, targetEntrypoint)
	}

	// 解耦控制：
	//   - 真 Claude Code OAuth 透传（tokenType == "oauth" && !mimicClaudeCode）自带与客户端真实
	//     版本一致的 system 与 tools，严禁拿旧版 accountProfile 覆写；
	//   - OAuth mimicry（tokenType == "oauth" && mimicClaudeCode）按 accountProfile 同步 system 与缺失 tools；
	//   - 普通非直通 Anthropic API Key 转发（tokenType != "oauth"）保留基线的缺失 tools 回填行为。
	if injectionEnabled {
		if tokenType == "oauth" && mimicClaudeCode {
			body = applyClaudeVersionSystemPromptForVersion(body, accountProfile, modelID, ExtractCLIVersion(outboundUA))
			if !isAnthropicFableModel(modelID) || accountProfile.HasExplicitPromptVariant(modelID) {
				if _, tools := claudeVersionToolsFor(accountProfile, modelID); len(tools) > 0 {
					body = applyClaudeVersionTools(body, tools)
				}
			}
		} else if tokenType != "oauth" {
			body = applyClaudeVersionSystemPrompt(body, accountProfile, modelID)
			if !isAnthropicFableModel(modelID) || accountProfile.HasExplicitPromptVariant(modelID) {
				if _, tools := claudeVersionToolsFor(accountProfile, modelID); len(tools) > 0 {
					body = applyClaudeVersionTools(body, tools)
				}
			}
		}
	}

	// === 计算最终 anthropic-beta header（先于 body sanitize 与 CCH 签名）===
	//
	// 顺序约束：
	//   1) 算 finalBeta（纯函数，不依赖 req.Header；mimicry 路径仅保留明确支持的
	//      客户端兼容性 beta，其余使用固定列表）
	//   2) 按 finalBeta 做能力维度 body sanitize（如 context-management beta 缺失 →
	//      strip body.context_management，与 Bedrock 路径对称）
	//   3) CCH 签名（必须使用 strip 后的 body，否则 hash 与最终 body 不一致 →
	//      被 Anthropic 判 third-party）
	//   4) NewRequest（body 至此最终敲定）
	//   5) 透传白名单 / fingerprint / mimic header / 写入 finalBeta
	effectiveDropSet := mergeDropSets(policyFilterSet)
	finalBetaHeader, finalBetaShouldSet := s.computeFinalAnthropicBeta(
		tokenType, mimicClaudeCode, modelID, clientHeaders, body, effectiveDropSet, effectiveProfile.BetasForModel(modelID),
	)

	// 账号覆写了 anthropic-beta 时，覆写值即最终上游值（由下方 ApplyHeaderOverrides 写入）：
	// body 能力净化必须以覆写值为准，否则 header/body 不对称会被上游 400。
	if beta, ok := account.HeaderOverrideValue("anthropic-beta"); ok {
		finalBetaHeader, finalBetaShouldSet = beta, true
	}
	// 第一方姿态：beta 集合按凭据与请求特征整形（锚点定位、末尾 cache-diagnosis）。
	if tokenType == "oauth" && mimicClaudeCode {
		flavor := firstparty.FlavorOauth
		if tokenType != "oauth" {
			flavor = firstparty.FlavorAPIKey
		}
		oneHour := extendedCacheTTLBetaWanted(body, getHeaderRaw(clientHeaders, "anthropic-beta"))
		if shaped := shapeFirstPartyBetas(finalBetaHeader, firstPartyStateFrom(c), flavor, oneHour); shaped != "" {
			finalBetaHeader = shaped
		}
	}
	finalBetaHeader = filterSonnet55ToolsetBeta(finalBetaHeader, body, modelID)

	// 能力维度 body sanitize：与最终 anthropic-beta header 对称
	if sanitized, changed := sanitizeAnthropicBodyForBetaTokens(body, finalBetaHeader); changed {
		body = sanitized
	}

	// Ollama Cloud DeepSeek 出站 max_tokens clamp：判定与上方 targetURL 的
	// base 取值同源，仅实际上游为 ollama.com 且映射后出站模型
	// 为 DeepSeek 系时压到 cap，详见 helper 注释。
	body = clampOllamaCloudAnthropicMessagesMaxTokens(account, baseURL, body)

	// 在所有 body 改写（metadata/billing/tools/beta sanitize）最终敲定后重算或剥离残留 5 位 cch=，
	// 避免把按旧字节计算的失效 cch 发给上游。
	if tokenType == "oauth" {
		body = recomputeFinalBillingCCH(body)
	}

	req, err := http.NewRequestWithContext(ctx, "POST", targetURL, bytes.NewReader(body))
	if err != nil {
		return nil, nil, err
	}

	// 设置认证头（保持原始大小写）
	if tokenType == "oauth" {
		setHeaderRaw(req.Header, "authorization", "Bearer "+token)
	} else {
		// Ollama Cloud Anthropic 兼容端点按实际 base_url 强制 Bearer（同上方
		// targetURL 的 base 取值），其余保持 extra/default 行为。
		setAnthropicAPIKeyAuthHeader(req.Header, account, token, baseURL)
	}

	// 白名单透传 headers
	// OAuth mimicry 路径：跳过客户端 header 透传，与 Parrot 对齐。
	// Parrot 的 build_upstream_headers 只发 9 个精确 header，不透传任何客户端 header。
	// 透传客户端 header 会引入不一致的 x-stainless-* / anthropic-beta / user-agent /
	// x-claude-code-session-id 等值，和我们注入的伪装 header 冲突，被 Anthropic 判 third-party。
	if tokenType != "oauth" || !mimicClaudeCode {
		for key, values := range clientHeaders {
			lowerKey := strings.ToLower(key)
			if allowedHeaders[lowerKey] {
				wireKey := resolveWireCasing(key)
				for _, v := range values {
					addHeaderRaw(req.Header, wireKey, v)
				}
			}
		}
	}

	// OAuth账号：应用缓存的指纹到请求头（覆盖白名单透传的头）
	if fingerprint != nil {
		s.identityService.ApplyFingerprint(req, fingerprint)
		// 真第一方 Claude Code 透传路径：若客户端自带与其真实版本匹配的 X-Stainless-Package-Version /
		// X-Stainless-Runtime-Version，不被 Redis 中其他客户端版本留下的 SDK 头覆盖。
		if tokenType == "oauth" && !mimicClaudeCode && isFirstPartyClaudeCLIUserAgent(getHeaderRaw(clientHeaders, "User-Agent")) {
			for _, key := range []string{"X-Stainless-Package-Version", "X-Stainless-Runtime-Version"} {
				if v := strings.TrimSpace(getHeaderRaw(clientHeaders, key)); v != "" {
					setHeaderRaw(req.Header, resolveWireCasing(key), v)
				}
			}
		}
	}

	// 确保必要的headers存在（保持原始大小写）
	if getHeaderRaw(req.Header, "content-type") == "" {
		setHeaderRaw(req.Header, "content-type", "application/json")
	}
	if getHeaderRaw(req.Header, "anthropic-version") == "" {
		setHeaderRaw(req.Header, "anthropic-version", "2023-06-01")
	}
	if tokenType == "oauth" {
		applyClaudeOAuthHeaderDefaults(req)
	}

	// OAuth + mimic Claude Code：强制注入 CLI 指纹相关 header
	// （user-agent/x-stainless-*/x-app/Accept/x-stainless-helper-method/x-client-request-id）
	if tokenType == "oauth" && mimicClaudeCode {
		applyClaudeCodeMimicHeaders(req, reqStream, &accountProfile, clientHeaders)
		// 第一方信封头：与 body 里的 cc_prompt_id 同源。
		applyFirstPartyHeaders(&req.Header, firstPartyStateFrom(c), clientHeaders)
	}

	// OAuth 出站 User-Agent 强制与已同步的 billing cc_version / cc_entrypoint 保持严格一致：
	// 既防止同账号缓存里的 sdk-cli UA 覆盖真实交互式 cli 请求，也防止第三方 harness 后缀透传。
	if tokenType == "oauth" && outboundUA != "" {
		setHeaderRaw(req.Header, "User-Agent", outboundUA)
	}

	// 写入最终 anthropic-beta header
	// 注：透传分支白名单可能写入了客户端 anthropic-beta，无条件 Del 一次再按 finalBeta
	// 决定是否 set，确保 dropSet 过滤后的结果一定覆盖客户端原始值。
	deleteHeaderAllForms(req.Header, "anthropic-beta")
	if finalBetaShouldSet {
		setHeaderRaw(req.Header, "anthropic-beta", finalBetaHeader)
	}

	// X-Claude-Code-Session-Id：真实 CLI 每条请求都带，且与 metadata.user_id 的
	// session_id 相同。客户端没带时按 body 补齐，带了则用重写后的会话值覆盖；
	// 即使客户端仅带了 X-Claude-Code-Session-Id 而未带 metadata.user_id，也不得透传原始值。
	sessionHeaderSet := false
	if uid := gjson.GetBytes(body, "metadata.user_id").String(); uid != "" {
		if parsed := ParseMetadataUserID(uid); parsed != nil {
			setHeaderRaw(req.Header, "X-Claude-Code-Session-Id", parsed.SessionID)
			sessionHeaderSet = true
		}
	}
	if !sessionHeaderSet && tokenType == "oauth" && mustRewriteClaudeOAuthSessionMetadata(enableMPT, attemptSession) && attemptSession != nil && attemptSession.OutboundSession != "" {
		setHeaderRaw(req.Header, "X-Claude-Code-Session-Id", attemptSession.OutboundSession)
	}

	// 头部 X-Claude-Code-Prev-Message-Id 归属校验（R2-5 / R3-5）：从入站 clientHeaders 显式校验，
	// 仅允许经验证归属当前账号的 msg_id 在透明透传路径上以单个规范化头出站。
	if tokenType == "oauth" {
		s.applyValidatedPreviousMessageIDHeader(ctx, c, account, attemptSession, req, clientHeaders, mimicClaudeCode)
	}

	// 账号级请求头覆写（仅 anthropic/openai api_key 账号启用时生效；OAuth 路径 no-op）。
	// 放在所有 header 逻辑之后，确保配置值对同名头拥有最终决定权。
	account.ApplyHeaderOverrides(req.Context(), req.Header)
	filterSonnet55ToolsetBetaHeader(req.Header, body, modelID)

	// === DEBUG: 打印上游转发请求（headers + body 摘要），与 CLIENT_ORIGINAL 对比 ===
	// 注意：SUB2API_DEBUG_GATEWAY_BODY 为同步文件写入（可能阻塞在 FIFO/慢磁盘上）；
	// 最终发包前代次 CAS 校验（R3-1）已移至紧邻 httpUpstream.Do / DoWithTLS 之前执行，
	// 此处若确实写出调试快照则标记阻塞位，确保首次尝试在调试模式下也会在发包边界重验。
	if s.debugLogGatewaySnapshot("UPSTREAM_FORWARD", req.Header, body, map[string]string{
		"url":                 req.URL.String(),
		"token_type":          tokenType,
		"mimic_claude_code":   strconv.FormatBool(mimicClaudeCode),
		"fingerprint_applied": strconv.FormatBool(fingerprint != nil),
		"enable_fp":           strconv.FormatBool(enableFP),
		"enable_mpt":          strconv.FormatBool(enableMPT),
	}) {
		markClaudeOAuthBlockedAfterSessionResolve(c)
	}

	// Always capture a compact fingerprint line for later error diagnostics.
	// We only print it when needed (or when the explicit debug flag is enabled).
	if c != nil && tokenType == "oauth" {
		c.Set(claudeMimicDebugInfoKey, newClaudeMimicDebugLine(req, body, account, tokenType, mimicClaudeCode))
		markClaudeOAuthBlockedAfterSessionResolve(c)
	}
	if s.debugClaudeMimicEnabled() {
		logClaudeMimicDebug(req, body, account, tokenType, mimicClaudeCode)
		markClaudeOAuthBlockedAfterSessionResolve(c)
	}

	// 发送前记录本次实际出站端点与最终映射模型：Do 之后即使 404/500 等失败
	// 没有 ForwardResult，错误日志也能报告真实上游路径（含错误拼接，如
	// /v1/v1/messages），而不是按入站路径推导的值。仅记录 URL path，不含
	// query（?beta=true）/userinfo/凭证。
	SetOpsUpstreamRequestTarget(c, req, modelID)

	return req, body, nil
}

func getAnthropicGatewayBaseURL(account *Account) string {
	if account == nil {
		return ""
	}
	if baseURL := account.GetAnthropicProtocolBaseURL(); baseURL != "" {
		return baseURL
	}
	return account.GetBaseURL()
}

// vertexSupportedBetaTokens 是 Vertex AI 的 Anthropic 端点接受的 anthropic-beta
// 白名单。Vertex 对任何未知 token 直接 HTTP 400，故采用白名单（与 Bedrock 的
// bedrockSupportedBetaTokens 同思路）而非黑名单：未来 Claude Code 新增的、Vertex 尚未
// 支持的 token 天然被剥离。当 Vertex 新增支持某 beta 时在此补充。
//
// 明确排除（issue #3358 中 Vertex 报 400 的 token）：advisor-tool-2026-03-01、
// prompt-caching-scope-2026-01-05、redact-thinking-2026-02-12、
// thinking-token-count-2026-05-13；以及 claude-code-20250219 / oauth-2025-04-20 等
// 客户端身份 beta——Vertex service_account 走 Bearer 鉴权，不需要它们。
var vertexSupportedBetaTokens = map[string]bool{
	"context-1m-2025-08-07":                  true,
	"context-management-2025-06-27":          true,
	"fine-grained-tool-streaming-2025-05-14": true,
	"interleaved-thinking-2025-05-14":        true,
}

// filterVertexBetaTokens 解析 client 的 anthropic-beta header，先剔除 drop 集合中的
// token（BetaPolicy filter + 默认 drop），再只保留 Vertex 支持的 token，去重后逗号拼接。
// 返回最终 header（可能为空字符串）。
func filterVertexBetaTokens(header string, drop map[string]struct{}) string {
	tokens := parseAnthropicBetaHeader(header)
	if len(tokens) == 0 {
		return ""
	}
	out := make([]string, 0, len(tokens))
	seen := make(map[string]bool, len(tokens))
	for _, t := range tokens {
		if _, dropped := drop[t]; dropped {
			continue
		}
		if !vertexSupportedBetaTokens[t] {
			continue
		}
		if seen[t] {
			continue
		}
		seen[t] = true
		out = append(out, t)
	}
	return strings.Join(out, ",")
}

func (s *GatewayService) buildUpstreamRequestAnthropicVertex(
	ctx context.Context,
	c *gin.Context,
	account *Account,
	body []byte,
	token string,
	modelID string,
	reqStream bool,
) (*http.Request, error) {
	vertexBody, err := buildVertexAnthropicRequestBody(body)
	if err != nil {
		return nil, err
	}

	// 计算最终 outgoing anthropic-beta。Vertex AI 的 Anthropic 端点只接受一小撮
	// beta token，未知 token 会直接 HTTP 400——近期 Claude Code CLI 透传的
	// advisor-tool-2026-03-01 / prompt-caching-scope-2026-01-05 /
	// redact-thinking-2026-02-12 / thinking-token-count-2026-05-13 都不被 Vertex 接受
	// （issue #3358）。这里复用 BetaPolicy 的 block 检查（与 Bedrock 的
	// resolveBedrockBetaTokensForRequest 对称），再按 vertexSupportedBetaTokens 白名单
	// 剥离其余 token，使该路径与 Anthropic 直连 / Bedrock 路径行为一致。
	clientBeta := ""
	if c != nil && c.Request != nil {
		clientBeta = getHeaderRaw(c.Request.Header, "anthropic-beta")
	}
	policy := s.evaluateBetaPolicy(ctx, clientBeta, account, modelID)
	if policy.blockErr != nil {
		return nil, policy.blockErr
	}
	finalBeta := filterSonnet55ToolsetBeta(filterVertexBetaTokens(clientBeta, mergeDropSets(policy.filterSet)), vertexBody, modelID)

	// 能力维度 sanitize：基于最终 beta（而非原始 client 值）决定是否保留 body 中的
	// context_management，与 Anthropic 直连 / Bedrock 路径对称。
	if sanitized, changed := sanitizeAnthropicBodyForBetaTokens(vertexBody, finalBeta); changed {
		vertexBody = sanitized
	}
	fullURL, err := buildVertexAnthropicURL(account.VertexProjectID(), account.VertexLocation(modelID), modelID, reqStream)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, fullURL, bytes.NewReader(vertexBody))
	if err != nil {
		return nil, err
	}

	if c != nil && c.Request != nil {
		for key, values := range c.Request.Header {
			lowerKey := strings.ToLower(strings.TrimSpace(key))
			if !allowedHeaders[lowerKey] || lowerKey == "anthropic-version" {
				continue
			}
			wireKey := resolveWireCasing(key)
			for _, v := range values {
				addHeaderRaw(req.Header, wireKey, v)
			}
		}
	}

	req.Header.Del("authorization")
	req.Header.Del("x-api-key")
	req.Header.Del("x-goog-api-key")
	req.Header.Del("cookie")
	req.Header.Del("anthropic-version")
	setHeaderRaw(req.Header, "authorization", "Bearer "+token)
	setHeaderRaw(req.Header, "content-type", "application/json")

	// 覆盖上面白名单 loop 写入的原始 client anthropic-beta，使用过滤后的最终值。
	// finalBeta 为空（全部被剥离）时不下发该 header，与 Vertex 无 beta 请求一致。
	deleteHeaderAllForms(req.Header, "anthropic-beta")
	if finalBeta != "" {
		setHeaderRaw(req.Header, "anthropic-beta", finalBeta)
	}

	s.debugLogGatewaySnapshot("UPSTREAM_FORWARD_VERTEX_ANTHROPIC", req.Header, vertexBody, map[string]string{
		"url":        req.URL.String(),
		"token_type": "service_account",
		"model":      modelID,
		"stream":     strconv.FormatBool(reqStream),
	})

	// 与直连路径一致：发送前记录实际出站端点与最终模型，失败也保留。
	SetOpsUpstreamRequestTarget(c, req, modelID)

	return req, nil
}

// getBetaHeader 处理anthropic-beta header
// 对于OAuth账号，需要确保包含oauth-2025-04-20
func (s *GatewayService) getBetaHeader(modelID string, clientBetaHeader string) string {
	// 如果客户端传了anthropic-beta
	if clientBetaHeader != "" {
		// 已包含oauth beta则直接返回
		if strings.Contains(clientBetaHeader, claude.BetaOAuth) {
			return clientBetaHeader
		}

		// 需要添加oauth beta
		parts := strings.Split(clientBetaHeader, ",")
		for i, p := range parts {
			parts[i] = strings.TrimSpace(p)
		}

		// 在claude-code-20250219后面插入oauth beta
		claudeCodeIdx := -1
		for i, p := range parts {
			if p == claude.BetaClaudeCode {
				claudeCodeIdx = i
				break
			}
		}

		if claudeCodeIdx >= 0 {
			// 在claude-code后面插入
			newParts := make([]string, 0, len(parts)+1)
			newParts = append(newParts, parts[:claudeCodeIdx+1]...)
			newParts = append(newParts, claude.BetaOAuth)
			newParts = append(newParts, parts[claudeCodeIdx+1:]...)
			return strings.Join(newParts, ",")
		}

		// 没有claude-code，放在第一位
		return claude.BetaOAuth + "," + clientBetaHeader
	}

	// OAuth 真实客户端透传且客户端没传 beta 时，根据模型生成默认值。
	// Haiku 的透传默认值不补 claude-code beta；mimic 路径不会调用本分支。
	if strings.Contains(strings.ToLower(modelID), "haiku") {
		return claude.HaikuBetaHeader
	}

	return claude.DefaultBetaHeader
}

func requestNeedsBetaFeatures(body []byte) bool {
	tools := gjson.GetBytes(body, "tools")
	if tools.Exists() && tools.IsArray() && tools.Get("0").Exists() {
		return true
	}
	thinkingType := gjson.GetBytes(body, "thinking.type").String()
	if strings.EqualFold(thinkingType, "enabled") || strings.EqualFold(thinkingType, "adaptive") {
		return true
	}
	return false
}

func defaultAPIKeyBetaHeader(body []byte) string {
	modelID := gjson.GetBytes(body, "model").String()
	if strings.Contains(strings.ToLower(modelID), "haiku") {
		return claude.APIKeyHaikuBetaHeader
	}
	return claude.APIKeyBetaHeader
}

// The legacy streaming beta is incompatible with the stable computer and
// browser toolsets. The per-tool eager_input_streaming field remains available.
// Applies to Sonnet 5.5 and Haiku 5.5, which share the computer_toolset_20260801
// / browser_toolset_20260801 toolsets (Haiku 5.5 migration guide).
func filterSonnet55ToolsetBeta(header string, body []byte, modelID string) string {
	if at := strings.IndexByte(modelID, '@'); at >= 0 {
		modelID = modelID[:at] // Vertex's dated model ID
	}
	if !claude.IsSonnet55(modelID) && !claude.IsHaiku55(modelID) {
		return header
	}
	tools := gjson.GetBytes(body, "tools")
	if tools.IsArray() {
		matched := false
		tools.ForEach(func(_, tool gjson.Result) bool {
			switch tool.Get("type").String() {
			case "computer_toolset_20260801", "browser_toolset_20260801":
				matched = true
				return false
			}
			return true
		})
		if matched {
			if !containsBetaToken(header, claude.BetaFineGrainedToolStreaming) {
				return header
			}
			return stripBetaTokensWithSet(header, map[string]struct{}{claude.BetaFineGrainedToolStreaming: {}})
		}
	}
	return header
}

func filterSonnet55ToolsetBetaHeader(headers http.Header, body []byte, modelID string) {
	header := getHeaderRaw(headers, "anthropic-beta")
	filtered := filterSonnet55ToolsetBeta(header, body, modelID)
	if filtered == header {
		return
	}
	deleteHeaderAllForms(headers, "anthropic-beta")
	if filtered != "" {
		setHeaderRaw(headers, "anthropic-beta", filtered)
	}
}

func applyClaudeOAuthHeaderDefaults(req *http.Request) {
	if req == nil {
		return
	}
	if getHeaderRaw(req.Header, "Accept") == "" {
		setHeaderRaw(req.Header, "Accept", "application/json")
	}
	for key, value := range claude.DefaultHeaders() {
		if value == "" {
			continue
		}
		if getHeaderRaw(req.Header, key) == "" {
			setHeaderRaw(req.Header, resolveWireCasing(key), value)
		}
	}
}

func mergeAnthropicBeta(required []string, incoming string) string {
	seen := make(map[string]struct{}, len(required)+8)
	out := make([]string, 0, len(required)+8)

	add := func(v string) {
		v = strings.TrimSpace(v)
		if v == "" {
			return
		}
		if _, ok := seen[v]; ok {
			return
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}

	for _, r := range required {
		add(r)
	}
	for _, p := range strings.Split(incoming, ",") {
		add(p)
	}
	return strings.Join(out, ",")
}

func mergeAnthropicBetaDropping(required []string, incoming string, drop map[string]struct{}) string {
	merged := mergeAnthropicBeta(required, incoming)
	if merged == "" || len(drop) == 0 {
		return merged
	}
	out := make([]string, 0, 8)
	for _, p := range strings.Split(merged, ",") {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if _, ok := drop[p]; ok {
			continue
		}
		out = append(out, p)
	}
	return strings.Join(out, ",")
}

// resolveMimicBetasForModel 取 mimic beta 的基准集合：优先用调用方给的版本自带集合，
// 未给或给空时使用该模型的默认集合。当前各模型代次使用相同的默认集合。
func resolveMimicBetasForModel(modelID string, override [][]string) []string {
	if len(override) > 0 && len(override[0]) > 0 {
		return append([]string{}, override[0]...)
	}
	return claude.ClaudeCodeMimicryBetasForModel(modelID)
}

// computeFinalAnthropicBeta 计算发往上游的最终 anthropic-beta header 值。
//
// 设计动机：将原本在 buildUpstreamRequest 内联在一起、依赖 req.Header 的
// anthropic-beta 计算逻辑抽成纯函数。这样调用方可以在 NewRequest 之前
// 就提前拿到最终 beta header，进而能按它对 body 做能力维度 sanitize 后再做
// CCH 签名——一举修复了以下之前由顺序依赖导致的能力维度 sanitize
// 无法部署的问题（签名与最终 body 不一致可以被判 third-party）。
//
// 返回 (value, shouldSet)：
//   - shouldSet=false 意为“不主动设置 anthropic-beta header”，与原代码“
//     API-key 账号 + 客户端未传 anthropic-beta + InjectBetaForAPIKey 未开启或
//     requestNeedsBetaFeatures=false”的行为对齐。
//   - shouldSet=true 时 value 可能为空字符串（例如客户端透传的 beta 被 dropSet
//     全部过滤掉），这与原代码中 setHeaderRaw 的结果一致。
//
// clientHeaders 是客户端原始 HTTP header（通常为 c.Request.Header）；nil 时按“客户端
// 未传”处理。body 是已经 metadata 重写 / billing version sync 之后但未 sanitize 上游
// 不兼容字段之前的版本。
//
// mimicBetaOverride 可选：传入账号版本自带的 beta 集合，用它替换默认的完整集合。
// 不同客户端版本携带的 beta 并不相同（per-turn-control / afk-mode 等是新版本才有的），
// 版本绑定到账号后必须按版本发，否则"旧版 UA + 新版 beta"同样能被看出来。
// 不传或传空则维持完整集合（历史行为）。
func (s *GatewayService) computeFinalAnthropicBeta(
	tokenType string,
	mimicClaudeCode bool,
	modelID string,
	clientHeaders http.Header,
	body []byte,
	effectiveDropSet map[string]struct{},
	mimicBetaOverride ...[]string,
) (beta string, shouldSet bool) {
	defer func() { beta = filterSonnet55ToolsetBeta(beta, body, modelID) }()
	clientBeta := ""
	if clientHeaders != nil {
		clientBeta = getHeaderRaw(clientHeaders, "anthropic-beta")
	}
	baseBetas := resolveMimicBetasForModel(modelID, mimicBetaOverride)

	if tokenType == "oauth" {
		// 真 Claude Code 客户端 + API-key 认证（客户端自己发的 beta 里没有 oauth token）：
		// 账号是 OAuth 订阅号，上游看到的是 OAuth 令牌，但客户端在 api-key 模式下少发
		// oauth-2025-04-20 / dangerous-tool-use / afk-mode / extended-cache-ttl——四个
		// 都是订阅号请求的固定特征，缺了就是"用 api key 的假客户端"。按 canonical 顺序
		// 补齐，客户端多带的 token 追加在尾部且去重。
		if mimicClaudeCode || oauthAccountWithAPIKeyClient(clientHeaders, clientBeta) {
			// Preserve explicitly requested compatibility tokens so the forwarded
			// body and headers agree. Unknown betas remain excluded; policy drops
			// still take precedence. Missing companion tokens are not inferred.
			var incomingBetas []string
			for _, token := range []string{
				claude.BetaStructuredOutputs,
				claude.BetaMidConversationToolChanges,
				claude.BetaInlineTools,
			} {
				if containsBetaToken(clientBeta, token) {
					incomingBetas = append(incomingBetas, token)
				}
			}
			mimicBetas := baseBetas
			// 兼容旧版本的覆盖列表。关闭 thinking 时去掉仅由服务补充的
			// per-turn-control、mid-conversation-tool-changes 和 mid-conversation-output-config。
			if thinkingDisabled(body) {
				var drop []string
				for _, token := range []string{
					claude.BetaPerTurnControl,
					claude.BetaMidConversationToolChanges,
					claude.BetaMidConversationOutputConfig,
				} {
					if !containsBetaToken(clientBeta, token) {
						drop = append(drop, token)
					}
				}
				mimicBetas = dropBetaTokens(mimicBetas, drop...)
			}
			// extended-cache-ttl 跟最终出站 body 走（mimic 与 api-key 客户端同一判定），
			// 避免 5m body 带着该头、或 1h body 缺该头造成头体不一致。
			mimicBetas = reconcileExtendedCacheTTLBetaTokens(mimicBetas, extendedCacheTTLBetaWanted(body, clientBeta))
			if !mimicClaudeCode {
				// api-key 客户端路径：把客户端原有的 token 也并入，避免丢它显式要求的能力。
				incomingBetas = append(incomingBetas, splitBetaTokens(clientBeta)...)
			}
			return mergeAnthropicBetaDropping(mimicBetas, strings.Join(incomingBetas, ","), effectiveDropSet), true
		}
		// 真 Claude Code 客户端透传路径
		beta := s.getBetaHeader(modelID, clientBeta)
		if firstparty.HasLongTTL(body) {
			beta = appendBetaTokenIfMissing(beta, claude.BetaExtendedCacheTTL)
		}
		return stripBetaTokensWithSet(beta, effectiveDropSet), true
	}

	// API-key accounts
	if clientBeta != "" {
		return stripBetaTokensWithSet(clientBeta, effectiveDropSet), true
	}
	if s.cfg != nil && s.cfg.Gateway.InjectBetaForAPIKey {
		if requestNeedsBetaFeatures(body) {
			if beta := defaultAPIKeyBetaHeader(body); beta != "" {
				return beta, true
			}
		}
	}
	return "", false
}

// oauthAccountWithAPIKeyClient 判断"OAuth 账号 + 真 Claude Code 客户端用 API-key 认证"
// 这一组合：客户端 UA 是 claude-cli，但它发来的 beta 里没有 oauth token（api-key 模式
// 的特征）。此时上游必须看到 OAuth 订阅号的完整 beta 集合，否则与令牌身份自相矛盾。
func oauthAccountWithAPIKeyClient(headers http.Header, clientBeta string) bool {
	if headers == nil || clientBeta == "" {
		return false
	}
	if !strings.HasPrefix(strings.TrimSpace(headers.Get("User-Agent")), "claude-cli/") {
		return false
	}
	return !containsBetaToken(clientBeta, claude.BetaOAuth)
}

// extendedCacheTTLBetaWanted 是 extended-cache-ttl 的唯一判定：最终出站 body 带
// 1h 缓存断点，或客户端显式传了该 beta。调用点必须在最后一次缓存体改写之后，
// 不能用更早阶段留下的计划值（compaction 会把 1h 降回 5m）。
func extendedCacheTTLBetaWanted(body []byte, clientBeta string) bool {
	return firstparty.HasLongTTL(body) || containsBetaToken(clientBeta, claude.BetaExtendedCacheTTL)
}

// reconcileExtendedCacheTTLBetaTokens 按判定在 beta 列表里补齐或移除
// extended-cache-ttl，返回新切片（不改入参）。
func reconcileExtendedCacheTTLBetaTokens(betas []string, wanted bool) []string {
	out := dropBetaTokens(betas, claude.BetaExtendedCacheTTL)
	if !wanted {
		return out
	}
	if len(out) != len(betas) {
		// 原列表已含该 token：保持它的 canonical 位置。
		return append([]string{}, betas...)
	}
	return append(out, claude.BetaExtendedCacheTTL)
}

func appendBetaTokenIfMissing(header, token string) string {
	if containsBetaToken(header, token) {
		return header
	}
	if header == "" {
		return token
	}
	return header + "," + token
}

// splitBetaTokens 切分 beta header 为 token 列表。
func splitBetaTokens(header string) []string {
	if header == "" {
		return nil
	}
	out := make([]string, 0, 8)
	for _, p := range strings.Split(header, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// computeFinalCountTokensAnthropicBeta 是 count_tokens 路径上 anthropic-beta header 的
// 计算纯函数。语义与 computeFinalAnthropicBeta 对齐，但备份了 count_tokens 独有的
// 两条特殊规则：
//
//   - OAuth mimic：requiredBetas 为 FullClaudeCodeMimicryBetas + BetaTokenCounting；
//     count_tokens 另外保留客户端 beta，而 messages mimic 仅保留明确支持的兼容性 token。
//   - OAuth 透传 + 客户端未传 anthropic-beta：补齐 CountTokensBetaHeader
//   - OAuth 透传 + 客户端传了：补齐 BetaTokenCounting（如果未含）
//
// 返回语义同 computeFinalAnthropicBeta。
func (s *GatewayService) computeFinalCountTokensAnthropicBeta(
	tokenType string,
	mimicClaudeCode bool,
	modelID string,
	clientHeaders http.Header,
	body []byte,
	effectiveDropSet map[string]struct{},
	mimicBetaOverride ...[]string,
) (beta string, shouldSet bool) {
	defer func() { beta = filterSonnet55ToolsetBeta(beta, body, modelID) }()
	clientBeta := ""
	if clientHeaders != nil {
		clientBeta = getHeaderRaw(clientHeaders, "anthropic-beta")
	}
	baseBetas := resolveMimicBetasForModel(modelID, mimicBetaOverride)

	if tokenType == "oauth" {
		// 真 Claude Code 客户端 + API-key 认证（客户端自己发的 beta 里没有 oauth token）：
		// 账号是 OAuth 订阅号，上游看到的是 OAuth 令牌，但客户端在 api-key 模式下少发
		// oauth-2025-04-20 / dangerous-tool-use / afk-mode / extended-cache-ttl——四个
		// 都是订阅号请求的固定特征，缺了就是"用 api key 的假客户端"。按 canonical 顺序
		// 补齐，客户端多带的 token 追加在尾部且去重。
		if mimicClaudeCode || oauthAccountWithAPIKeyClient(clientHeaders, clientBeta) {
			// 与原代码严格等价：original buildCountTokensRequest 在 count_tokens mimic
			// 分支上**不**会跳过白名单透传（与 messages mimic 路径不同），所以
			// incomingBeta = req.Header[anthropic-beta] = 客户端透传过来的 client beta。
			// 重构后直接从 clientHeaders 拿同一个值，保持行为一致。
			requiredBetas := reconcileExtendedCacheTTLBetaTokens(baseBetas, extendedCacheTTLBetaWanted(body, clientBeta))
			requiredBetas = append(requiredBetas, claude.BetaTokenCounting)
			return mergeAnthropicBetaDropping(requiredBetas, clientBeta, effectiveDropSet), true
		}
		// 客户端未传 beta 时补齐 CountTokensBetaHeader；body 带 1h 断点同样要补
		// extended-cache-ttl，不能在这里提前返回。
		beta := claude.CountTokensBetaHeader
		if clientBeta != "" {
			beta = s.getBetaHeader(modelID, clientBeta)
		}
		if firstparty.HasLongTTL(body) {
			beta = appendBetaTokenIfMissing(beta, claude.BetaExtendedCacheTTL)
		}
		if !strings.Contains(beta, claude.BetaTokenCounting) {
			beta = beta + "," + claude.BetaTokenCounting
		}
		return stripBetaTokensWithSet(beta, effectiveDropSet), true
	}

	// API-key accounts
	if clientBeta != "" {
		return stripBetaTokensWithSet(clientBeta, effectiveDropSet), true
	}
	if s.cfg != nil && s.cfg.Gateway.InjectBetaForAPIKey {
		if requestNeedsBetaFeatures(body) {
			if beta := defaultAPIKeyBetaHeader(body); beta != "" {
				return beta, true
			}
		}
	}
	return "", false
}

// stripBetaTokens removes the given beta tokens from a comma-separated header value.
func stripBetaTokens(header string, tokens []string) string {
	if header == "" || len(tokens) == 0 {
		return header
	}
	return stripBetaTokensWithSet(header, buildBetaTokenSet(tokens))
}

func stripBetaTokensWithSet(header string, drop map[string]struct{}) string {
	if header == "" || len(drop) == 0 {
		return header
	}
	parts := strings.Split(header, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if _, ok := drop[p]; ok {
			continue
		}
		out = append(out, p)
	}
	if len(out) == len(parts) {
		return header // no change, avoid allocation
	}
	return strings.Join(out, ",")
}

// BetaBlockedError indicates a request was blocked by a beta policy rule.
type BetaBlockedError struct {
	Message string
}

func (e *BetaBlockedError) Error() string { return e.Message }

// betaPolicyResult holds the evaluated result of beta policy rules for a single request.
type betaPolicyResult struct {
	blockErr  *BetaBlockedError   // non-nil if a block rule matched
	filterSet map[string]struct{} // tokens to filter (may be nil)
}

// evaluateBetaPolicy loads settings once and evaluates all rules against the given request.
func (s *GatewayService) evaluateBetaPolicy(ctx context.Context, betaHeader string, account *Account, model string) betaPolicyResult {
	if s.settingService == nil {
		return betaPolicyResult{}
	}
	settings, err := s.settingService.GetBetaPolicySettings(ctx)
	if err != nil || settings == nil {
		return betaPolicyResult{}
	}
	isOAuth := account.IsOAuth()
	isBedrock := account.IsBedrock()
	var result betaPolicyResult
	for _, rule := range settings.Rules {
		if !betaPolicyScopeMatches(rule.Scope, isOAuth, isBedrock) {
			continue
		}
		effectiveAction, effectiveErrMsg := resolveRuleAction(rule, model)
		switch effectiveAction {
		case BetaPolicyActionBlock:
			if result.blockErr == nil && betaHeader != "" && containsBetaToken(betaHeader, rule.BetaToken) {
				msg := effectiveErrMsg
				if msg == "" {
					msg = "beta feature " + rule.BetaToken + " is not allowed"
				}
				result.blockErr = &BetaBlockedError{Message: msg}
			}
		case BetaPolicyActionFilter:
			if result.filterSet == nil {
				result.filterSet = make(map[string]struct{})
			}
			result.filterSet[rule.BetaToken] = struct{}{}
		}
	}
	return result
}

// mergeDropSets merges the static defaultDroppedBetasSet with dynamic policy filter tokens.
// Returns defaultDroppedBetasSet directly when policySet is empty (zero allocation).
func mergeDropSets(policySet map[string]struct{}, extra ...string) map[string]struct{} {
	if len(policySet) == 0 && len(extra) == 0 {
		return defaultDroppedBetasSet
	}
	m := make(map[string]struct{}, len(defaultDroppedBetasSet)+len(policySet)+len(extra))
	for t := range defaultDroppedBetasSet {
		m[t] = struct{}{}
	}
	for t := range policySet {
		m[t] = struct{}{}
	}
	for _, t := range extra {
		m[t] = struct{}{}
	}
	return m
}

// betaPolicyFilterSetKey is the gin.Context key for caching the policy filter set within a request.
const betaPolicyFilterSetKey = "betaPolicyFilterSet"

// getBetaPolicyFilterSet returns the beta policy filter set, using the gin context cache if available.
// In the /v1/messages path, Forward() evaluates the policy first and caches the result;
// buildUpstreamRequest reuses it (zero extra DB calls). In the count_tokens path, this
// evaluates on demand (one DB call).
func (s *GatewayService) getBetaPolicyFilterSet(ctx context.Context, c *gin.Context, account *Account, model string) map[string]struct{} {
	if c != nil {
		if v, ok := c.Get(betaPolicyFilterSetKey); ok {
			if fs, ok := v.(map[string]struct{}); ok {
				return fs
			}
		}
	}
	return s.evaluateBetaPolicy(ctx, "", account, model).filterSet
}

// betaPolicyScopeMatches checks whether a rule's scope matches the current account type.
func betaPolicyScopeMatches(scope string, isOAuth bool, isBedrock bool) bool {
	switch scope {
	case BetaPolicyScopeAll:
		return true
	case BetaPolicyScopeOAuth:
		return isOAuth
	case BetaPolicyScopeAPIKey:
		return !isOAuth && !isBedrock
	case BetaPolicyScopeBedrock:
		return isBedrock
	default:
		return true // unknown scope → match all (fail-open)
	}
}

// matchModelWhitelist checks if a model matches any pattern in the whitelist.
// Reuses matchModelPattern from group.go which supports exact and wildcard prefix matching.
func matchModelWhitelist(model string, whitelist []string) bool {
	for _, pattern := range whitelist {
		if matchModelPattern(pattern, model) {
			return true
		}
	}
	return false
}

// resolveRuleAction determines the effective action and error message for a rule given the request model.
// When ModelWhitelist is empty, the rule's primary Action/ErrorMessage applies unconditionally.
// When non-empty, Action applies to matching models; FallbackAction/FallbackErrorMessage applies to others.
func resolveRuleAction(rule BetaPolicyRule, model string) (action, errorMessage string) {
	if len(rule.ModelWhitelist) == 0 {
		return rule.Action, rule.ErrorMessage
	}
	if matchModelWhitelist(model, rule.ModelWhitelist) {
		return rule.Action, rule.ErrorMessage
	}
	if rule.FallbackAction != "" {
		return rule.FallbackAction, rule.FallbackErrorMessage
	}
	return BetaPolicyActionPass, "" // default fallback: pass (fail-open)
}

// droppedBetaSet returns claude.DroppedBetas as a set, with optional extra tokens.
func droppedBetaSet(extra ...string) map[string]struct{} {
	m := make(map[string]struct{}, len(defaultDroppedBetasSet)+len(extra))
	for t := range defaultDroppedBetasSet {
		m[t] = struct{}{}
	}
	for _, t := range extra {
		m[t] = struct{}{}
	}
	return m
}

// containsBetaToken checks if a comma-separated header value contains the given token.
func containsBetaToken(header, token string) bool {
	if header == "" || token == "" {
		return false
	}
	for _, p := range strings.Split(header, ",") {
		if strings.TrimSpace(p) == token {
			return true
		}
	}
	return false
}

func filterBetaTokens(tokens []string, filterSet map[string]struct{}) []string {
	if len(tokens) == 0 || len(filterSet) == 0 {
		return tokens
	}
	kept := make([]string, 0, len(tokens))
	for _, token := range tokens {
		if _, filtered := filterSet[token]; !filtered {
			kept = append(kept, token)
		}
	}
	return kept
}

func (s *GatewayService) resolveBedrockBetaTokensForRequest(
	ctx context.Context,
	account *Account,
	betaHeader string,
	body []byte,
	modelID string,
) ([]string, error) {
	// 1. 对原始 header 中的 beta token 做 block 检查（快速失败）
	policy := s.evaluateBetaPolicy(ctx, betaHeader, account, modelID)
	if policy.blockErr != nil {
		return nil, policy.blockErr
	}

	// 2. 解析 header + body 自动注入 + Bedrock 转换/过滤
	betaTokens := ResolveBedrockBetaTokens(betaHeader, body, modelID)

	// 3. 对最终 token 列表再做 block 检查，捕获通过 body 自动注入绕过 header block 的情况。
	//    例如：管理员 block 了 interleaved-thinking，客户端不在 header 中带该 token，
	//    但请求体中包含 thinking 字段 → autoInjectBedrockBetaTokens 会自动补齐 →
	//    如果不做此检查，block 规则会被绕过。
	if blockErr := s.checkBetaPolicyBlockForTokens(ctx, betaTokens, account, modelID); blockErr != nil {
		return nil, blockErr
	}

	return filterBetaTokens(betaTokens, policy.filterSet), nil
}

// checkBetaPolicyBlockForTokens 检查 token 列表中是否有被管理员 block 规则命中的 token。
// 用于补充 evaluateBetaPolicy 对 header 的检查，覆盖 body 自动注入的 token。
func (s *GatewayService) checkBetaPolicyBlockForTokens(ctx context.Context, tokens []string, account *Account, model string) *BetaBlockedError {
	if s.settingService == nil || len(tokens) == 0 {
		return nil
	}
	settings, err := s.settingService.GetBetaPolicySettings(ctx)
	if err != nil || settings == nil {
		return nil
	}
	isOAuth := account.IsOAuth()
	isBedrock := account.IsBedrock()
	tokenSet := buildBetaTokenSet(tokens)
	for _, rule := range settings.Rules {
		effectiveAction, effectiveErrMsg := resolveRuleAction(rule, model)
		if effectiveAction != BetaPolicyActionBlock {
			continue
		}
		if !betaPolicyScopeMatches(rule.Scope, isOAuth, isBedrock) {
			continue
		}
		if _, present := tokenSet[rule.BetaToken]; present {
			msg := effectiveErrMsg
			if msg == "" {
				msg = "beta feature " + rule.BetaToken + " is not allowed"
			}
			return &BetaBlockedError{Message: msg}
		}
	}
	return nil
}

func buildBetaTokenSet(tokens []string) map[string]struct{} {
	m := make(map[string]struct{}, len(tokens))
	for _, t := range tokens {
		if t == "" {
			continue
		}
		m[t] = struct{}{}
	}
	return m
}

var defaultDroppedBetasSet = buildBetaTokenSet(claude.DroppedBetas)

// applyClaudeCodeMimicHeaders forces "Claude Code-like" request headers.
// This mirrors opencode-anthropic-auth behavior: do not trust downstream
// headers when using Claude Code-scoped OAuth credentials.
// profile 由调用方在同一请求内取一次传入：出站 User-Agent、X-Stainless-* 与
// 请求体 billing attribution 的 cc_version 全部取自它，保证版本严格一致。
// 传 nil 时退回全局默认头（仅版本自洽性丢失，不会少头）。
func applyClaudeCodeMimicHeaders(req *http.Request, isStream bool, profile *claude.VersionProfile, clientHeaders http.Header) {
	if req == nil {
		return
	}
	// Start with the standard defaults (fill missing).
	applyClaudeOAuthHeaderDefaults(req)
	// Then force key headers to match Claude Code fingerprint regardless of what the client sent.
	// 使用 resolveWireCasing 确保 key 与真实 wire format 一致（如 "x-app" 而非 "X-App"）
	// 固定头取自 profile：stainless 各字段必须与 UA 里的版本同代，
	// 否则会出现"新版 UA + 旧版 SDK"这种真机不存在的组合。
	for key, value := range mimicHeaderValues(profile) {
		if value == "" {
			continue
		}
		setHeaderRaw(req.Header, resolveWireCasing(key), value)
	}
	// Real Claude CLI uses Accept: application/json (even for streaming).
	setHeaderRaw(req.Header, "Accept", "application/json")
	// 2.1.311 的 CLI 不发 x-stainless-helper-method，也不发 x-client-request-id，
	// 多出来反而与真机不一致，因此不再注入。
	// 平台相关字段跟随当前客户端，否则 Linux 网关会把 Windows 客户端说成 Linux，
	// 与 X-Stainless-OS 自相矛盾。
	applyClientPlatformHeaders(req.Header, clientHeaders)
}

// mimicHeaderValues 返回要强制写入的 mimic 头。有 profile 时全部取自它，
// 否则退回全局默认（老路径 / 特征库损坏）。
func mimicHeaderValues(profile *claude.VersionProfile) map[string]string {
	if profile != nil {
		out := make(map[string]string, 16)
		for _, kv := range profile.Headers() {
			out[kv[0]] = kv[1]
		}
		return out
	}
	out := claude.DefaultHeaders()
	out["User-Agent"] = claude.DefaultUserAgent()
	return out
}

// applyClientPlatformHeaders 用当前客户端的 X-Stainless-OS/Arch 覆盖默认值。
// 只有客户端确实带了这两个头才覆盖（真机 CLI 一定带），否则保留默认值。
func applyClientPlatformHeaders(dst, clientHeaders http.Header) {
	if clientHeaders == nil {
		return
	}
	for _, key := range []string{"X-Stainless-OS", "X-Stainless-Arch"} {
		if v := strings.TrimSpace(clientHeaders.Get(key)); v != "" {
			setHeaderRaw(dst, resolveWireCasing(key), v)
		}
	}
}

func truncateForLog(b []byte, maxBytes int) string {
	if maxBytes <= 0 {
		maxBytes = 2048
	}
	if len(b) > maxBytes {
		b = b[:maxBytes]
	}
	s := string(b)
	// 保持一行，避免污染日志格式
	s = strings.ReplaceAll(s, "\n", "\\n")
	s = strings.ReplaceAll(s, "\r", "\\r")
	return s
}

// buildCustomRelayURL 构建自定义中继转发 URL
// 在 path 后附加 beta=true 和可选的 proxy 查询参数
func (s *GatewayService) buildCustomRelayURL(baseURL, path string, account *Account) string {
	u := strings.TrimRight(baseURL, "/") + path + "?beta=true"
	if account.ProxyID != nil && account.Proxy != nil {
		proxyURL := account.Proxy.URL()
		if proxyURL != "" {
			u += "&proxy=" + url.QueryEscape(proxyURL)
		}
	}
	return u
}

func (s *GatewayService) validateUpstreamBaseURL(raw string) (string, error) {
	if s.cfg != nil && !s.cfg.Security.URLAllowlist.Enabled {
		normalized, err := urlvalidator.ValidateURLFormat(raw, s.cfg.Security.URLAllowlist.AllowInsecureHTTP)
		if err != nil {
			return "", fmt.Errorf("invalid base_url: %w", err)
		}
		return normalized, nil
	}
	normalized, err := urlvalidator.ValidateHTTPSURL(raw, urlvalidator.ValidationOptions{
		AllowedHosts:     s.cfg.Security.URLAllowlist.UpstreamHosts,
		RequireAllowlist: true,
		AllowPrivate:     s.cfg.Security.URLAllowlist.AllowPrivateHosts,
	})
	if err != nil {
		return "", fmt.Errorf("invalid base_url: %w", err)
	}
	return normalized, nil
}

// thinkingDisabled 报告 body 是否显式关闭了 thinking。
func thinkingDisabled(body []byte) bool {
	t := gjson.GetBytes(body, "thinking.type").String()
	return t == "disabled"
}

// dropBetaTokens 从 beta 列表里去掉指定 token。
func dropBetaTokens(betas []string, drop ...string) []string {
	out := make([]string, 0, len(betas))
	for _, b := range betas {
		keep := true
		for _, d := range drop {
			if b == d {
				keep = false
				break
			}
		}
		if keep {
			out = append(out, b)
		}
	}
	return out
}

// anthropicUpstreamTargetURL 组装 Anthropic 上游端点（path 以 "/" 开头，如
// "/v1/messages"、"/v1/messages/count_tokens"）。CN/多协议账号（
// GetAnthropicProtocolBaseURL 非空）经 anthropicProtocolEndpointURL 拼接（与 OpenAI 族
// nativeAnthropicTargetURL 同一规则，ollama / 按模型分流平台版本感知）、不附加
// ?beta=true（第三方端点不接受该参数）；
// classic anthropic 账号的 messages 端点经 buildAnthropicMessagesURL 拼接：Cloudflare
// 账号 REST 端点（api.cloudflare.com/client/v4/accounts/<id>/ai）拒绝 ?beta=true 时
// 自动省略，其余 classic 端点保持 {base}{path}?beta=true 现状。返回空串表示无自定义
// base（走官方默认 claudeAPIURL / claudeAPICountTokensURL），由调用方保持默认。
func (s *GatewayService) anthropicUpstreamTargetURL(account *Account, path string) (string, error) {
	protocolBase := strings.TrimSpace(account.GetAnthropicProtocolBaseURL())
	if protocolBase != "" {
		validatedURL, err := s.validateUpstreamBaseURL(protocolBase)
		if err != nil {
			return "", err
		}
		return anthropicProtocolEndpointURL(account, validatedURL, path), nil
	}
	if account != nil && account.Platform != PlatformAnthropic && strings.TrimSpace(account.GetCredential("base_url")) == "" {
		return "", fmt.Errorf("account %d (%s) has no anthropic base url and cannot default to api.anthropic.com", account.ID, account.Platform)
	}
	baseURL := account.GetBaseURL()
	if baseURL == "" {
		return "", nil
	}
	validatedURL, err := s.validateUpstreamBaseURL(baseURL)
	if err != nil {
		return "", err
	}
	if path == "/v1/messages" {
		return buildAnthropicMessagesURL(validatedURL), nil
	}
	return validatedURL + path + "?beta=true", nil
}
