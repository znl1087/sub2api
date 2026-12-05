package service

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/Wei-Shaw/sub2api/internal/pkg/claude"
	"github.com/Wei-Shaw/sub2api/internal/pkg/logger"
	"github.com/tidwall/gjson"

	"github.com/gin-gonic/gin"
)

// ForwardCountTokens 转发 count_tokens 请求到上游 API
// 特点：不记录使用量、仅支持非流式响应；遇到可 failover 的上游错误时在写响应前返回
// UpstreamFailoverError 交由 handler 受限换号重试，同时恢复调用方的 parsed.Body / parsed.Model。
func (s *GatewayService) ForwardCountTokens(ctx context.Context, c *gin.Context, account *Account, parsed *ParsedRequest) (err error) {
	resetClaudeOAuthAttemptState(c)
	if parsed == nil {
		s.countTokensError(c, http.StatusBadRequest, "invalid_request_error", "Request body is empty")
		return fmt.Errorf("parse request: empty request")
	}
	origParsedBody := append([]byte(nil), parsed.Body.Bytes()...)
	origParsedModel := parsed.Model
	defer func() {
		var failoverErr *UpstreamFailoverError
		if err != nil && errors.As(err, &failoverErr) {
			_ = parsed.ReplaceBody(origParsedBody)
			parsed.Model = origParsedModel
		}
	}()
	// 在任何 body 改写之前冻结原始会话标识与 SessionContext（复用同一可信 IP 策略），
	// 确保与 /v1/messages 算出字节级一致的键。
	s.freezeRawOAuthSessionIdentityWithService(ctx, c, origParsedBody, parsed, false)
	// Antigravity 账户不支持 count_tokens，返回 404 让客户端 fallback 到本地估算。
	// 返回 nil 避免 handler 层记录为错误，也不设置 ops 上游错误上下文。
	// 凭据只能走其他协议的 OAuth 账号同理，且必须在取 token、建请求之前拦下。
	if account != nil && (account.Platform == PlatformAntigravity || !anthropicMessagesCredentialAllowed(account)) {
		s.countTokensError(c, http.StatusNotFound, "not_found_error", "count_tokens endpoint is not supported for this platform")
		return nil
	}

	validationModel := parsed.Model
	if account != nil {
		if account.IsBedrock() {
			if resolved, ok := ResolveBedrockModelID(account, validationModel); ok {
				validationModel = resolved
			}
		} else if account.Type == AccountTypeAPIKey {
			validationModel = account.GetMappedModel(validationModel)
		}
	}
	if account != nil && account.Platform == PlatformAnthropic {
		if err := validateClaude55Request(parsed.Body.Bytes(), validationModel); err != nil {
			s.countTokensError(c, http.StatusBadRequest, "invalid_request_error", err.Error())
			return err
		}
	}

	if account != nil && account.IsAnthropicAPIKeyPassthroughEnabled() {
		passthroughBody := parsed.Body.Bytes()
		passthroughModel := parsed.Model
		if reqModel := parsed.Model; reqModel != "" {
			if mappedModel := account.GetMappedModel(reqModel); mappedModel != reqModel {
				passthroughBody = s.replaceModelInBody(passthroughBody, mappedModel)
				passthroughModel = mappedModel
				logger.LegacyPrintf("service.gateway", "CountTokens passthrough model mapping: %s -> %s (account: %s)", reqModel, mappedModel, account.Name)
			}
		}
		return s.forwardCountTokensAnthropicAPIKeyPassthrough(ctx, c, account, passthroughBody, passthroughModel)
	}

	// Bedrock 不支持 count_tokens 端点
	if account != nil && account.IsBedrock() {
		s.countTokensError(c, http.StatusNotFound, "not_found_error", "count_tokens endpoint is not supported for Bedrock")
		return nil
	}

	body := parsed.Body.Bytes()
	replaceBody := func(next []byte) error {
		if err := parsed.ReplaceBody(next); err != nil {
			return fmt.Errorf("rewrite count_tokens body: %w", err)
		}
		body = parsed.Body.Bytes()
		return nil
	}
	reqModel := parsed.Model

	// Pre-filter: strip empty text blocks to prevent upstream 400.
	if err := replaceBody(StripEmptyTextBlocks(body)); err != nil {
		return err
	}

	clientUA := ""
	if c != nil {
		clientUA = c.GetHeader("User-Agent")
	}
	isClaudeCodeCT := isVerifiedFirstPartyClaudeCodeRequest(ctx, clientUA, parsed.MetadataUserID, body)
	shouldMimicClaudeCode := account.IsOAuth() && !isClaudeCodeCT

	if shouldMimicClaudeCode {
		if err := replaceBody(stripBillingAttributionBlocksFromSystem(body)); err != nil {
			return err
		}
		var normalizedBody []byte
		clientOS := ""
		if c != nil && c.Request != nil {
			clientOS = c.Request.Header.Get("X-Stainless-OS")
		}
		normalizedBody, reqModel = normalizeClaudeOAuthRequestBody(body, reqModel, claudeOAuthNormalizeOptions{clientOS: clientOS})
		if err := replaceBody(normalizedBody); err != nil {
			return err
		}

		if err := replaceBody(s.rewriteMessageCacheControlIfEnabled(ctx, body)); err != nil {
			return err
		}
		if rw := buildToolNameRewriteFromBody(body); rw != nil {
			if err := replaceBody(applyToolNameRewriteToBody(body, rw)); err != nil {
				return err
			}
		} else {
			if err := replaceBody(applyToolsLastCacheBreakpoint(body)); err != nil {
				return err
			}
		}

		// 4 块上限的兜底：其余四条出口都在自己的转发路径上调过一次，只有这里没有。
		// 不再剥离客户端 system 断点之后，「客户端 system + 客户端 messages +
		// 上面刚注入的 tools[-1]」可以直接顶到 5 块，而上游对超限是 400。
		if err := replaceBody(enforceCacheControlLimit(body)); err != nil {
			return err
		}
	}

	// Antigravity 账户不支持 count_tokens，返回 404 让客户端 fallback 到本地估算。
	// Gemini 账户同理，且本链按 Anthropic 上游拼地址，绝不能携带其凭据发出请求。
	// 返回 nil 避免 handler 层记录为错误，也不设置 ops 上游错误上下文。
	if account.Platform == PlatformAntigravity || account.Platform == PlatformGemini {
		s.countTokensError(c, http.StatusNotFound, "not_found_error", "count_tokens endpoint is not supported for this platform")
		return nil
	}

	// 多协议 API Key 供应商（国产厂商、聚合平台、Ollama Cloud）的 Anthropic 兼容层均未
	// 提供 /v1/messages/count_tokens：与 OpenAI 族链 ForwardCountTokensAsAnthropic 同口径
	// 本地估算，不发上游（跨族账号池会把这类账号交给本链，转发只会常态 404）。
	if account.IsMultiProtocolAPIKey() {
		estimated, err := estimateAnthropicCountTokensLocally(body)
		if err != nil {
			s.countTokensError(c, http.StatusBadRequest, "invalid_request_error", "Failed to parse request body")
			return fmt.Errorf("count_tokens: estimate input tokens locally: %w", err)
		}
		c.JSON(http.StatusOK, gin.H{"input_tokens": estimated})
		return nil
	}

	// 应用模型映射：
	// - APIKey 账号：使用账号级别的显式映射（如果配置），否则透传原始模型名
	// - OAuth/SetupToken 账号：使用 Anthropic 标准映射（短ID → 长ID）
	if reqModel != "" {
		mappedModel := reqModel
		mappingSource := ""
		if account.Type == AccountTypeAPIKey {
			mappedModel = account.GetMappedModel(reqModel)
			if mappedModel != reqModel {
				mappingSource = "account"
			}
		}
		if mappingSource == "" && account.Platform == PlatformAnthropic && account.Type != AccountTypeAPIKey {
			normalized := claude.NormalizeModelID(reqModel)
			if normalized != reqModel {
				mappedModel = normalized
				mappingSource = "prefix"
			}
		}
		if mappedModel != reqModel {
			originalReqModel := reqModel
			if err := replaceBody(s.replaceModelInBody(body, mappedModel)); err != nil {
				return err
			}
			reqModel = mappedModel
			parsed.Model = mappedModel
			logger.LegacyPrintf("service.gateway", "CountTokens model mapping applied: %s -> %s (account: %s, source=%s)", originalReqModel, mappedModel, account.Name, mappingSource)
		}
	}

	// 与 Forward 同序：模型映射后按全局开关注入 1h TTL，计数口径与实际 messages
	// 请求的出站 body 一致。
	if s.shouldInjectAnthropicCacheTTL1h(ctx, account) {
		if err := replaceBody(injectAnthropicCacheControlTTL1h(body)); err != nil {
			return err
		}
	}

	// 获取凭证
	token, tokenType, err := s.GetAccessToken(ctx, account)
	if err != nil {
		s.countTokensError(c, http.StatusBadGateway, "upstream_error", "Failed to get access token")
		return err
	}

	// 获取代理URL（自定义 base URL 模式下，proxy 通过 buildCustomRelayURL 作为查询参数传递）
	// 与 TLS 指纹 profile 一并在会话 CAS 与构建请求之前解析，确保最终 CAS 与 DoWithTLS 之间零锁等待（R3-1）。
	proxyURL := ""
	if account.ProxyID != nil && account.Proxy != nil {
		if !account.IsCustomBaseURLEnabled() || account.GetCustomBaseURL() == "" {
			proxyURL = account.Proxy.URL()
		}
	}

	passthroughClientVer := ""
	if account.IsOAuth() && !shouldMimicClaudeCode && c != nil && c.Request != nil {
		passthroughClientVer = resolveClaudeOAuthPassthroughClientVersion(c.Request.Header, body)
	}
	tlsProfile := s.tlsFPProfileService.ResolveTLSProfileForVersion(account, passthroughClientVer)

	// 构建上游请求
	upstreamReq, wireBody, err := s.buildCountTokensRequest(ctx, c, account, body, token, tokenType, reqModel, shouldMimicClaudeCode)
	if err != nil {
		if IsOutboundSessionRetryableError(err) {
			msg := "Session binding store unavailable, please retry"
			if errors.Is(err, ErrOutboundSessionConflict) {
				msg = "Session binding state changed concurrently, please retry"
			}
			s.countTokensError(c, http.StatusServiceUnavailable, "service_unavailable", msg)
			return err
		}
		s.countTokensError(c, http.StatusInternalServerError, "api_error", "Failed to build request")
		return err
	}
	// 先记录首发 wire body；如果后面进入 400 retry，retry 会基于未签名的逻辑 body 重新构建。
	acceptedWireBody := wireBody

	// 紧邻上游发包前执行最终代次 CAS 重验（R3-1）：此时 TLS profile、归属查询与调试输出均已完成。
	if revalErr := s.revalidateClaudeOAuthAttemptSessionBeforeDispatch(upstreamReq.Context(), c, account); revalErr != nil {
		if IsOutboundSessionRetryableError(revalErr) {
			msg := "Session binding store unavailable, please retry"
			if errors.Is(revalErr, ErrOutboundSessionConflict) {
				msg = "Session binding state changed concurrently, please retry"
			}
			s.countTokensError(c, http.StatusServiceUnavailable, "service_unavailable", msg)
			return revalErr
		}
		s.countTokensError(c, http.StatusInternalServerError, "api_error", "Failed to build request")
		return revalErr
	}

	// 发送请求
	resp, err := s.httpUpstream.DoWithTLS(upstreamReq, proxyURL, account.ID, account.Concurrency, tlsProfile)
	if err != nil {
		setOpsUpstreamError(c, 0, sanitizeUpstreamErrorMessage(err.Error()), "")
		s.countTokensError(c, http.StatusBadGateway, "upstream_error", "Request failed")
		return fmt.Errorf("upstream request failed: %w", err)
	}

	// 读取响应体
	countTokensTooLarge := func(c *gin.Context) {
		s.countTokensError(c, http.StatusBadGateway, "upstream_error", "Upstream response too large")
	}
	respBody, err := ReadUpstreamResponseBody(resp.Body, s.cfg, c, countTokensTooLarge)
	_ = resp.Body.Close()
	if err != nil {
		if !errors.Is(err, ErrUpstreamResponseBodyTooLarge) {
			s.countTokensError(c, http.StatusBadGateway, "upstream_error", "Failed to read response")
		}
		return err
	}

	// 检测 thinking block 签名错误（400）并重试一次（过滤 thinking blocks）
	if resp.StatusCode == 400 && s.shouldRectifySignatureError(ctx, account, respBody, reqModel) {
		logger.LegacyPrintf("service.gateway", "Account %d: detected thinking block signature error on count_tokens, retrying with filtered thinking blocks", account.ID)

		filteredBody := FilterThinkingBlocksForRetry(body, reqModel)
		invalidateClaudeOAuthAttemptSessionForRetry(c)
		retryReq, retryWireBody, buildErr := s.buildCountTokensRequest(ctx, c, account, filteredBody, token, tokenType, reqModel, shouldMimicClaudeCode)
		if IsOutboundSessionRetryableError(buildErr) {
			msg := "Session binding store unavailable, please retry"
			if errors.Is(buildErr, ErrOutboundSessionConflict) {
				msg = "Session binding state changed concurrently, please retry"
			}
			s.countTokensError(c, http.StatusServiceUnavailable, "service_unavailable", msg)
			return buildErr
		}
		if buildErr == nil {
			if revalErr := s.revalidateClaudeOAuthAttemptSessionBeforeDispatch(retryReq.Context(), c, account); revalErr != nil {
				if IsOutboundSessionRetryableError(revalErr) {
					msg := "Session binding store unavailable, please retry"
					if errors.Is(revalErr, ErrOutboundSessionConflict) {
						msg = "Session binding state changed concurrently, please retry"
					}
					s.countTokensError(c, http.StatusServiceUnavailable, "service_unavailable", msg)
					return revalErr
				}
				s.countTokensError(c, http.StatusInternalServerError, "api_error", "Failed to build request")
				return revalErr
			}
			retryResp, retryErr := s.httpUpstream.DoWithTLS(retryReq, proxyURL, account.ID, account.Concurrency, tlsProfile)
			if retryErr == nil {
				if retryResp.StatusCode < 400 {
					// count_tokens 签名重试成功后记录最终 wire body，错误响应仍保留原 body 便于后续处理。
					acceptedWireBody = retryWireBody
				}
				resp = retryResp
				respBody, err = ReadUpstreamResponseBody(resp.Body, s.cfg, c, countTokensTooLarge)
				_ = resp.Body.Close()
				if err != nil {
					if !errors.Is(err, ErrUpstreamResponseBodyTooLarge) {
						s.countTokensError(c, http.StatusBadGateway, "upstream_error", "Failed to read response")
					}
					return err
				}
			}
		}
	}

	if resp.StatusCode < 400 && !bytes.Equal(acceptedWireBody, body) {
		// count_tokens 成功后再同步最终 wire body，避免 retry 从已签名 body 派生。
		if err := replaceBody(acceptedWireBody); err != nil {
			return err
		}
	}

	// 处理错误响应
	if resp.StatusCode >= 400 {
		// 标记账号状态（429/529等）；传入实际发往上游的模型，临时不可调度规则才能按模型隔离
		shouldDisable := false
		if s.rateLimitService != nil {
			shouldDisable = s.rateLimitService.HandleUpstreamError(ctx, account, resp.StatusCode, resp.Header, respBody, reqModel)
		}

		upstreamMsg := strings.TrimSpace(extractUpstreamErrorMessage(respBody))
		upstreamMsg = sanitizeUpstreamErrorMessage(upstreamMsg)
		upstreamDetail := ""
		if s.cfg != nil && s.cfg.Gateway.LogUpstreamErrorBody {
			maxBytes := s.cfg.Gateway.LogUpstreamErrorBodyMaxBytes
			if maxBytes <= 0 {
				maxBytes = 2048
			}
			upstreamDetail = truncateString(string(respBody), maxBytes)
		}
		setOpsUpstreamError(c, resp.StatusCode, upstreamMsg, upstreamDetail)

		// 记录上游错误摘要便于排障（不回显请求内容）
		if s.cfg != nil && s.cfg.Gateway.LogUpstreamErrorBody {
			logger.LegacyPrintf("service.gateway",
				"count_tokens upstream error %d (account=%d platform=%s type=%s): %s",
				resp.StatusCode,
				account.ID,
				account.Platform,
				account.Type,
				truncateForLog(respBody, s.cfg.Gateway.LogUpstreamErrorBodyMaxBytes),
			)
		}

		// 可 failover 错误在向客户端写错误响应前返回 UpstreamFailoverError，由 handler 受限换号重试。
		if shouldDisable || s.shouldFailoverUpstreamError(resp.StatusCode) {
			appendOpsUpstreamError(c, OpsUpstreamErrorEvent{
				ProxyID:            opsUpstreamProxyID(account),
				ProxyName:          opsUpstreamProxyName(account),
				Platform:           account.Platform,
				AccountID:          account.ID,
				AccountName:        account.Name,
				UpstreamStatusCode: resp.StatusCode,
				UpstreamRequestID:  resp.Header.Get("x-request-id"),
				UpstreamURL:        safeUpstreamURL(upstreamReq.URL.String()),
				Kind:               "failover",
				Message:            upstreamMsg,
				Detail:             upstreamDetail,
			})
			return decorateProviderForbiddenFailover(c, account, &UpstreamFailoverError{
				StatusCode:             resp.StatusCode,
				ResponseBody:           respBody,
				ResponseHeaders:        resp.Header.Clone(),
				RetryableOnSameAccount: !shouldDisable && account.IsPoolMode() && account.IsPoolModeRetryableStatus(resp.StatusCode),
			})
		}

		// 返回简化的错误响应
		errMsg := "Upstream request failed"
		switch resp.StatusCode {
		case 429:
			errMsg = "Rate limit exceeded"
		case 529:
			errMsg = "Service overloaded"
		}
		s.countTokensError(c, resp.StatusCode, "upstream_error", errMsg)
		if upstreamMsg == "" {
			return fmt.Errorf("upstream error: %d", resp.StatusCode)
		}
		return fmt.Errorf("upstream error: %d message=%s", resp.StatusCode, upstreamMsg)
	}

	// 透传成功响应
	c.Data(resp.StatusCode, "application/json", respBody)
	return nil
}

// forwardCountTokensAnthropicAPIKeyPassthrough 透传 count_tokens 请求；upstreamModel 是 body 中实际发往上游的模型，
// 仅用于上游错误处理按模型隔离。
func (s *GatewayService) forwardCountTokensAnthropicAPIKeyPassthrough(ctx context.Context, c *gin.Context, account *Account, body []byte, upstreamModel string) error {
	token, tokenType, err := s.GetAccessToken(ctx, account)
	if err != nil {
		s.countTokensError(c, http.StatusBadGateway, "upstream_error", "Failed to get access token")
		return err
	}
	if tokenType != "apikey" {
		s.countTokensError(c, http.StatusBadGateway, "upstream_error", "Invalid account token type")
		return fmt.Errorf("anthropic api key passthrough requires apikey token, got: %s", tokenType)
	}

	upstreamReq, err := s.buildCountTokensRequestAnthropicAPIKeyPassthrough(ctx, c, account, body, token)
	if err != nil {
		s.countTokensError(c, http.StatusInternalServerError, "api_error", "Failed to build request")
		return err
	}

	proxyURL := ""
	if account.ProxyID != nil && account.Proxy != nil {
		proxyURL = account.Proxy.URL()
	}

	resp, err := s.httpUpstream.DoWithTLS(upstreamReq, proxyURL, account.ID, account.Concurrency, s.tlsFPProfileService.ResolveTLSProfile(account))
	if err != nil {
		setOpsUpstreamError(c, 0, sanitizeUpstreamErrorMessage(err.Error()), "")
		appendOpsUpstreamError(c, OpsUpstreamErrorEvent{
			ProxyID:            opsUpstreamProxyID(account),
			ProxyName:          opsUpstreamProxyName(account),
			Platform:           account.Platform,
			AccountID:          account.ID,
			AccountName:        account.Name,
			UpstreamStatusCode: 0,
			UpstreamURL:        safeUpstreamURL(upstreamReq.URL.String()),
			Passthrough:        true,
			Kind:               "request_error",
			Message:            sanitizeUpstreamErrorMessage(err.Error()),
		})
		s.countTokensError(c, http.StatusBadGateway, "upstream_error", "Request failed")
		return fmt.Errorf("upstream request failed: %w", err)
	}

	countTokensTooLarge := func(c *gin.Context) {
		s.countTokensError(c, http.StatusBadGateway, "upstream_error", "Upstream response too large")
	}
	respBody, err := ReadUpstreamResponseBody(resp.Body, s.cfg, c, countTokensTooLarge)
	_ = resp.Body.Close()
	if err != nil {
		if !errors.Is(err, ErrUpstreamResponseBodyTooLarge) {
			s.countTokensError(c, http.StatusBadGateway, "upstream_error", "Failed to read response")
		}
		return err
	}

	if resp.StatusCode >= 400 {
		if s.rateLimitService != nil {
			s.rateLimitService.HandleUpstreamError(ctx, account, resp.StatusCode, resp.Header, respBody, upstreamModel)
		}

		upstreamMsg := strings.TrimSpace(extractUpstreamErrorMessage(respBody))
		upstreamMsg = sanitizeUpstreamErrorMessage(upstreamMsg)

		// 中转站不支持 count_tokens 端点时（404），返回 404 让客户端 fallback 到本地估算。
		// 仅在错误消息明确指向 count_tokens endpoint 不存在时生效，避免误吞其他 404（如错误 base_url）。
		// 返回 nil 避免 handler 层记录为错误，也不设置 ops 上游错误上下文。
		if isCountTokensUnsupported404(resp.StatusCode, respBody) {
			logger.LegacyPrintf("service.gateway",
				"[count_tokens] Upstream does not support count_tokens (404), returning 404: account=%d name=%s msg=%s",
				account.ID, account.Name, truncateString(upstreamMsg, 512))
			s.countTokensError(c, http.StatusNotFound, "not_found_error", "count_tokens endpoint is not supported by upstream")
			return nil
		}

		upstreamDetail := ""
		if s.cfg != nil && s.cfg.Gateway.LogUpstreamErrorBody {
			maxBytes := s.cfg.Gateway.LogUpstreamErrorBodyMaxBytes
			if maxBytes <= 0 {
				maxBytes = 2048
			}
			upstreamDetail = truncateString(string(respBody), maxBytes)
		}
		setOpsUpstreamError(c, resp.StatusCode, upstreamMsg, upstreamDetail)
		appendOpsUpstreamError(c, OpsUpstreamErrorEvent{
			ProxyID:            opsUpstreamProxyID(account),
			ProxyName:          opsUpstreamProxyName(account),
			Platform:           account.Platform,
			AccountID:          account.ID,
			AccountName:        account.Name,
			UpstreamStatusCode: resp.StatusCode,
			UpstreamRequestID:  resp.Header.Get("x-request-id"),
			UpstreamURL:        safeUpstreamURL(upstreamReq.URL.String()),
			Passthrough:        true,
			Kind:               "http_error",
			Message:            upstreamMsg,
			Detail:             upstreamDetail,
		})

		errMsg := "Upstream request failed"
		switch resp.StatusCode {
		case 429:
			errMsg = "Rate limit exceeded"
		case 529:
			errMsg = "Service overloaded"
		}
		s.countTokensError(c, resp.StatusCode, "upstream_error", errMsg)
		if upstreamMsg == "" {
			return fmt.Errorf("upstream error: %d", resp.StatusCode)
		}
		return fmt.Errorf("upstream error: %d message=%s", resp.StatusCode, upstreamMsg)
	}

	writeAnthropicPassthroughResponseHeaders(c.Writer.Header(), resp.Header, s.responseHeaderFilter)
	contentType := strings.TrimSpace(resp.Header.Get("Content-Type"))
	if contentType == "" {
		contentType = "application/json"
	}
	c.Data(resp.StatusCode, contentType, respBody)
	return nil
}

func (s *GatewayService) buildCountTokensRequestAnthropicAPIKeyPassthrough(
	ctx context.Context,
	c *gin.Context,
	account *Account,
	body []byte,
	token string,
) (*http.Request, error) {
	body = stripDeferredToolCacheControl(body)
	// 与 buildUpstreamRequestAnthropicAPIKeyPassthrough 同源的 base 协议化：
	// CN/多协议账号按协议 base 拼 /v1/messages/count_tokens（无 ?beta=true）；
	// classic anthropic 保持 GetBaseURL()+"/v1/messages/count_tokens?beta=true"。
	targetURL := claudeAPICountTokensURL
	baseURL := getAnthropicGatewayBaseURL(account)
	if account.Type == AccountTypeAPIKey {
		protocolTargetURL, err := s.anthropicUpstreamTargetURL(account, "/v1/messages/count_tokens")
		if err != nil {
			return nil, err
		}
		if protocolTargetURL != "" {
			targetURL = protocolTargetURL
		}
	}
	body = sanitizeCountTokensRequestBody(body)

	// 同 buildUpstreamRequestAnthropicAPIKeyPassthrough：能力维度 sanitize。
	clientBeta := ""
	if c != nil && c.Request != nil {
		clientBeta = getHeaderRaw(c.Request.Header, "anthropic-beta")
	}
	// 账号覆写了 anthropic-beta 时，覆写值即最终上游值：净化以覆写值为准
	if beta, ok := account.HeaderOverrideValue("anthropic-beta"); ok {
		clientBeta = beta
	}
	if sanitized, changed := sanitizeAnthropicBodyForBetaTokens(body, clientBeta); changed {
		body = sanitized
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}

	if c != nil && c.Request != nil {
		for key, values := range c.Request.Header {
			lowerKey := strings.ToLower(strings.TrimSpace(key))
			if !allowedHeaders[lowerKey] {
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
	// Ollama Cloud Anthropic 兼容端点按实际 base_url 强制 Bearer（同上方
	// targetURL 的 base 取值），其余保持 extra/default 行为。
	setAnthropicAPIKeyAuthHeader(req.Header, account, token, baseURL)

	if getHeaderRaw(req.Header, "content-type") == "" {
		setHeaderRaw(req.Header, "content-type", "application/json")
	}
	if getHeaderRaw(req.Header, "anthropic-version") == "" {
		setHeaderRaw(req.Header, "anthropic-version", "2023-06-01")
	}

	// 账号级请求头覆写（最终生效，覆盖上面所有来源的同名头）
	account.ApplyHeaderOverrides(req.Context(), req.Header)
	filterSonnet55ToolsetBetaHeader(req.Header, body, gjson.GetBytes(body, "model").String())

	return req, nil
}

// buildCountTokensRequest 构建 count_tokens 上游请求
func (s *GatewayService) buildCountTokensRequest(ctx context.Context, c *gin.Context, account *Account, body []byte, token, tokenType, modelID string, mimicClaudeCode bool) (*http.Request, []byte, error) {
	body = stripDeferredToolCacheControl(body)
	// 确定目标 URL。base 协议化与 buildUpstreamRequest 同源：CN/多协议账号
	//（api_protocol=anthropic/adaptive）按 {base}/v1/messages/count_tokens 拼、
	// 不带 ?beta=true；classic anthropic 保持 GetBaseURL()+...?beta=true。认证与
	// 本次实际选用的 base 同源（getAnthropicGatewayBaseURL）。
	targetURL := claudeAPICountTokensURL
	baseURL := ""
	if account.Type == AccountTypeAPIKey {
		baseURL = getAnthropicGatewayBaseURL(account)
		protocolTargetURL, err := s.anthropicUpstreamTargetURL(account, "/v1/messages/count_tokens")
		if err != nil {
			return nil, nil, err
		}
		if protocolTargetURL != "" {
			targetURL = protocolTargetURL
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
		targetURL = s.buildCustomRelayURL(validatedURL, "/v1/messages/count_tokens", account)
	}

	clientHeaders := http.Header{}
	if c != nil && c.Request != nil {
		clientHeaders = c.Request.Header
	}

	// OAuth 账号：应用统一指纹和重写 userID（受设置开关控制）
	// 按客户端会话边界隔离出站 session_id，跨号切号自动重生全新随机 UUID v4。
	ctEnableFP, ctEnableMPT := true, false
	if s.settingService != nil {
		ctEnableFP, ctEnableMPT, _ = s.settingService.GetGatewayForwardingSettings(ctx)
	}
	ctPolicyFilterSet := s.getBetaPolicyFilterSet(ctx, c, account, modelID)
	var (
		ctFingerprint    *Fingerprint
		ctAttemptSession *claudeOAuthAttemptSessionState
	)
	if account.IsOAuth() && s.identityService != nil {
		fpHeaders := clientHeaders
		if mimicClaudeCode {
			fpHeaders = nil
		}
		if existing := claudeOAuthAttemptSessionFrom(c); existing != nil && existing.AccountID == account.ID && existing.OutboundSession != "" {
			markClaudeOAuthBlockedAfterSessionResolve(c)
		}
		fp, err := s.identityService.GetOrCreateFingerprintForAccount(ctx, account, fpHeaders)
		if err == nil {
			ctFingerprint = fp
		}
		var sessErr error
		ctAttemptSession, sessErr = s.resolveClaudeOAuthAttemptSessionWithFingerprint(ctx, c, account, ctFingerprint, body, nil, true)
		if sessErr != nil {
			return nil, nil, sessErr
		}
	}

	// Disabled fingerprint unification does not disable forced mimicry headers.
	var billingFingerprint *Fingerprint
	if ctEnableFP {
		billingFingerprint = ctFingerprint
	}
	// 一致性铁律：同一次请求内建立单一版本事实来源，billing cc_version / cc_entrypoint、
	// 出站 User-Agent、anthropic-beta 集合共用这一份决策（同 buildUpstreamRequest）。
	ctAccountProfile := account.ClaudeVersionProfile()
	ctEffectiveProfile := ctAccountProfile
	ctOutboundUA := ""
	ctTargetEntrypoint := ""
	if tokenType == "oauth" {
		ctEffectiveProfile, ctOutboundUA, ctTargetEntrypoint = resolveClaudeOAuthEffectiveProfileAndUA(
			account, mimicClaudeCode, billingFingerprint, clientHeaders, body,
		)
	}

	if account.IsOAuth() && s.identityService != nil && mustRewriteClaudeOAuthSessionMetadata(ctEnableMPT, ctAttemptSession) {
		accountUUID := strings.TrimSpace(account.GetExtraString("account_uuid"))
		deviceID := resolveAccountClaudeDeviceID(account, ctFingerprint)
		metaUA := ctOutboundUA
		if metaUA == "" {
			if ctFingerprint != nil && ctFingerprint.UserAgent != "" {
				metaUA = ctFingerprint.UserAgent
			} else {
				metaUA = ctEffectiveProfile.UserAgent()
			}
		}
		if deviceID != "" && ctAttemptSession != nil && ctAttemptSession.OutboundSession != "" {
			if newBody, err := s.identityService.RewriteUserIDWithSession(body, accountUUID, deviceID, metaUA, ctAttemptSession.OutboundSession); err == nil && len(newBody) > 0 {
				body = newBody
			}
		}
	}

	// 校验 diagnostics.previous_message_id 归属（R2-5）：
	// 仅当明确验证该 msg_id 属于当前账号时才允许转发，否则一律清理，防止跨请求跟随者泄漏上一账号诊断 ID。
	if tokenType == "oauth" {
		if prev := gjson.GetBytes(body, "diagnostics.previous_message_id"); prev.Exists() && prev.Type != gjson.Null {
			if prev.Type != gjson.String || !s.isPreviousMessageIDAllowedForAccount(ctx, c, account, ctAttemptSession, prev.String()) {
				body = clearPreviousMessageIDInBody(body)
			}
		}
	}

	if tokenType == "oauth" {
		body = syncBillingHeaderVersionAndEntrypoint(body, ctOutboundUA, ctTargetEntrypoint)
	}

	// === 计算最终 anthropic-beta header（先于 body sanitize 与 CCH 签名）===
	// 顺序约束同 buildUpstreamRequest。
	ctEffectiveDropSet := mergeDropSets(ctPolicyFilterSet)
	finalBetaHeader, finalBetaShouldSet := s.computeFinalCountTokensAnthropicBeta(
		tokenType, mimicClaudeCode, modelID, clientHeaders, body, ctEffectiveDropSet, ctEffectiveProfile.BetasForModel(modelID),
	)

	// 账号覆写了 anthropic-beta 时，覆写值即最终上游值：净化以覆写值为准
	if beta, ok := account.HeaderOverrideValue("anthropic-beta"); ok {
		finalBetaHeader, finalBetaShouldSet = beta, true
	}
	finalBetaHeader = filterSonnet55ToolsetBeta(finalBetaHeader, body, modelID)

	// 能力维度 body sanitize：与最终 anthropic-beta header 对称
	if sanitized, changed := sanitizeAnthropicBodyForBetaTokens(body, finalBetaHeader); changed {
		body = sanitized
	}

	body = sanitizeCountTokensRequestBody(body)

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

	// 白名单透传 headers（恢复真实 wire casing）；
	// OAuth mimicry 路径跳过客户端原始头透传（与 messages mimicry 保持一致，避免第三方头混入）。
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

	// OAuth 账号：应用指纹到请求头（受设置开关控制）
	if ctEnableFP && ctFingerprint != nil {
		s.identityService.ApplyFingerprint(req, ctFingerprint)
		if tokenType == "oauth" && !mimicClaudeCode && isFirstPartyClaudeCLIUserAgent(getHeaderRaw(clientHeaders, "User-Agent")) {
			for _, key := range []string{"X-Stainless-Package-Version", "X-Stainless-Runtime-Version"} {
				if v := strings.TrimSpace(getHeaderRaw(clientHeaders, key)); v != "" {
					setHeaderRaw(req.Header, resolveWireCasing(key), v)
				}
			}
		}
	}

	// 确保必要的 headers 存在（保持原始大小写）
	if getHeaderRaw(req.Header, "content-type") == "" {
		setHeaderRaw(req.Header, "content-type", "application/json")
	}
	if getHeaderRaw(req.Header, "anthropic-version") == "" {
		setHeaderRaw(req.Header, "anthropic-version", "2023-06-01")
	}
	if tokenType == "oauth" {
		applyClaudeOAuthHeaderDefaults(req)
	}

	// OAuth + mimic Claude Code：强制注入 CLI 指纹 header
	if tokenType == "oauth" && mimicClaudeCode {
		applyClaudeCodeMimicHeaders(req, false, &ctAccountProfile, clientHeaders)
	}

	// OAuth 出站 User-Agent 强制与已同步的 billing cc_version / cc_entrypoint 保持严格一致。
	if tokenType == "oauth" && ctOutboundUA != "" {
		setHeaderRaw(req.Header, "User-Agent", ctOutboundUA)
	}

	// 写入最终 anthropic-beta header（Del 一次避免白名单透传值残留）
	deleteHeaderAllForms(req.Header, "anthropic-beta")
	if finalBetaShouldSet {
		setHeaderRaw(req.Header, "anthropic-beta", finalBetaHeader)
	}

	// X-Claude-Code-Session-Id：真实 CLI 每条请求都带，且与 metadata.user_id 的
	// session_id 相同。客户端没带时按 body 补齐，带了则用重写后的会话值覆盖；
	// 即使客户端仅带了 X-Claude-Code-Session-Id 而未带 metadata.user_id，也不得透传原始值。
	ctSessionHeaderSet := false
	if uid := gjson.GetBytes(body, "metadata.user_id").String(); uid != "" {
		if parsed := ParseMetadataUserID(uid); parsed != nil {
			setHeaderRaw(req.Header, "X-Claude-Code-Session-Id", parsed.SessionID)
			ctSessionHeaderSet = true
		}
	}
	if !ctSessionHeaderSet && tokenType == "oauth" && mustRewriteClaudeOAuthSessionMetadata(ctEnableMPT, ctAttemptSession) && ctAttemptSession != nil && ctAttemptSession.OutboundSession != "" {
		setHeaderRaw(req.Header, "X-Claude-Code-Session-Id", ctAttemptSession.OutboundSession)
	}

	// 头部 previous_message_id 归属校验（R2-5 / R3-5）：从入站 clientHeaders 显式校验，
	// 归属当前账号且非 mimicry 时透传单个规范化头，归属不匹配/未知/切号时清除。
	if tokenType == "oauth" {
		s.applyValidatedPreviousMessageIDHeader(ctx, c, account, ctAttemptSession, req, clientHeaders, mimicClaudeCode)
	}

	// 账号级请求头覆写（仅 anthropic/openai api_key 账号启用时生效；OAuth 路径 no-op）
	account.ApplyHeaderOverrides(req.Context(), req.Header)
	filterSonnet55ToolsetBetaHeader(req.Header, body, modelID)

	if c != nil && tokenType == "oauth" {
		c.Set(claudeMimicDebugInfoKey, newClaudeMimicDebugLine(req, body, account, tokenType, mimicClaudeCode))
		markClaudeOAuthBlockedAfterSessionResolve(c)
	}
	if s.debugClaudeMimicEnabled() {
		logClaudeMimicDebug(req, body, account, tokenType, mimicClaudeCode)
		markClaudeOAuthBlockedAfterSessionResolve(c)
	}

	return req, body, nil
}

func sanitizeCountTokensRequestBody(body []byte) []byte {
	out := body
	for _, path := range []string{
		"temperature",
		"top_p",
		"top_k",
		"stream",
		"stop_sequences",
		"stop",
		// Anthropic's /v1/messages/count_tokens accepts request-input fields only.
		// max_tokens is a generation parameter; OAuth mimicry may inject it to
		// resemble Claude Code messages requests, so it must never reach this endpoint.
		"max_tokens",
	} {
		if gjson.GetBytes(out, path).Exists() {
			if next, ok := deleteJSONPathBytes(out, path); ok {
				out = next
			}
		}
	}
	return out
}

// countTokensError 返回 count_tokens 错误响应
func (s *GatewayService) countTokensError(c *gin.Context, status int, errType, message string) {
	c.JSON(status, gin.H{
		"type": "error",
		"error": gin.H{
			"type":    errType,
			"message": message,
		},
	})
}
