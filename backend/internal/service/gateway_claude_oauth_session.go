package service

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/tidwall/gjson"
)

// claudeOAuthAttemptSessionStateKey 保存单次账号尝试内已解析的出站会话状态，
// 让 Stage A（mimicry metadata 注入）、第一方信封（X-Claude-Code-Prev-Message-Id 清理）
// 与 Stage B（buildUpstreamRequest / buildCountTokensRequest / 同账号 400 重试）
// 共用同一份结果，避免同一次尝试内重复轮换或错失切号状态。
const claudeOAuthAttemptSessionStateKey = "claudeOAuthAttemptSessionState"

type claudeOAuthAttemptSessionState struct {
	AccountID        int64
	ClientSessionKey string
	OutboundSession  string
	AccountSwitched  bool
}

// resetClaudeOAuthAttemptState 在每次账号转发尝试入口清理 gin.Context 上可能由上一次
// failover 失败账号遗留的请求态（第一方信封状态、工具名改写表、会话解析态）。
func resetClaudeOAuthAttemptState(c *gin.Context) {
	if c == nil {
		return
	}
	c.Set(firstPartyStateKey, (*firstPartyState)(nil))
	c.Set(toolNameRewriteKey, (*ToolNameRewrite)(nil))
	c.Set(claudeOAuthAttemptSessionStateKey, (*claudeOAuthAttemptSessionState)(nil))
}

func claudeOAuthAttemptSessionFrom(c *gin.Context) *claudeOAuthAttemptSessionState {
	if c == nil {
		return nil
	}
	v, ok := c.Get(claudeOAuthAttemptSessionStateKey)
	if !ok {
		return nil
	}
	state, ok := v.(*claudeOAuthAttemptSessionState)
	if !ok {
		return nil
	}
	return state
}

// isClaudeOAuthAccountSwitched 判断当前请求是否发生了跨号切换（跨请求换号或同请求 failover）。
func isClaudeOAuthAccountSwitched(ctx context.Context, c *gin.Context, attemptSession *claudeOAuthAttemptSessionState) bool {
	if attemptSession != nil && attemptSession.AccountSwitched {
		return true
	}
	if state := claudeOAuthAttemptSessionFrom(c); state != nil && state.AccountSwitched {
		return true
	}
	if sw, ok := AccountSwitchCountFromContext(ctx); ok && sw > 0 {
		return true
	}
	return false
}

// deriveClaudeOAuthClientSessionKey 从原始入站请求派生与上游账号无关、带租户隔离的客户端会话键。
//
// 优先级：
//  1. 入站 body.metadata.user_id 解析出的 SessionID（或原始非标准 user_id）；
//  2. 入站 HTTP 头 X-Claude-Code-Session-Id（与优先级 1 共用 "sess:" 命名空间，使同一会话的
//     /v1/messages 与 /v1/messages/count_tokens 共享同一个出站 session_id 并联动切号重生）；
//  3. 其余显式客户端会话头（如 session_id / x-session-id / conversation_id）；
//  4. mimicry 场景的会话级稳定锚点（客户端上下文区分因子 + 首条 user 消息文本，不含 accountID）。
func deriveClaudeOAuthClientSessionKey(c *gin.Context, body []byte, parsed *ParsedRequest) string {
	apiKeyID := getAPIKeyIDFromContext(c)
	if apiKeyID == 0 && parsed != nil && parsed.SessionContext != nil {
		apiKeyID = parsed.SessionContext.APIKeyID
	}
	scope := "ak:" + strconv.FormatInt(apiKeyID, 10) + "|"

	// 1. 优先从入站 body.metadata.user_id（或 parsed.MetadataUserID）提取原始会话标识。
	rawUserID := ""
	if len(body) > 0 {
		if uid := gjson.GetBytes(body, "metadata.user_id"); uid.Exists() && uid.Type != gjson.Null {
			if uid.Type == gjson.String {
				rawUserID = strings.TrimSpace(uid.String())
			} else {
				rawUserID = strings.TrimSpace(uid.Raw)
			}
		}
	}
	if rawUserID == "" && parsed != nil {
		rawUserID = strings.TrimSpace(parsed.MetadataUserID)
	}
	if rawUserID != "" {
		if parsedUID := ParseMetadataUserID(rawUserID); parsedUID != nil && strings.TrimSpace(parsedUID.SessionID) != "" {
			return scope + "sess:" + strings.TrimSpace(parsedUID.SessionID)
		}
		return scope + "uid_raw:" + rawUserID
	}

	// 2. 其次使用入站 X-Claude-Code-Session-Id（与 metadata.user_id.session_id 同命名空间）。
	if ccHeaderSID := ClaudeCodeSessionIDFromHeader(c); ccHeaderSID != "" {
		return scope + "sess:" + ccHeaderSID
	}

	// 3. 其次使用其他显式客户端会话头（OpenAI 兼容入口等）。
	if headerSID := ExtractClientSessionID(c); headerSID != "" {
		return scope + "sess:" + headerSID
	}

	// 4. mimicry 场景：使用与账号无关的会话级稳定锚点（客户端区分因子 + 首条 user 文本）。
	disc := ""
	if parsed != nil && parsed.SessionContext != nil {
		disc = sessionContextDiscriminator(parsed.SessionContext)
	} else if c != nil && c.Request != nil {
		disc = c.ClientIP() + ":" + NormalizeSessionUserAgent(c.GetHeader("User-Agent")) + ":" + strconv.FormatInt(apiKeyID, 10)
	}
	firstUser := extractFirstUserText(body)
	if disc != "" || firstUser != "" {
		return scope + "mimic:" + disc + "::" + firstUser
	}
	if len(body) > 0 {
		sum := sha256.Sum256(body)
		return scope + "body:" + hex.EncodeToString(sum[:16])
	}
	return ""
}

// resolveClaudeOAuthAttemptSession 为当前账号尝试解析（或复用）出站 session_id 与切号状态。
func (s *GatewayService) resolveClaudeOAuthAttemptSession(
	ctx context.Context,
	c *gin.Context,
	account *Account,
	body []byte,
	parsed *ParsedRequest,
) *claudeOAuthAttemptSessionState {
	if account == nil || !account.IsOAuth() {
		return nil
	}
	if existing := claudeOAuthAttemptSessionFrom(c); existing != nil && existing.AccountID == account.ID && existing.OutboundSession != "" {
		return existing
	}

	clientSessionKey := deriveClaudeOAuthClientSessionKey(c, body, parsed)
	forceRotate := false
	if sw, ok := AccountSwitchCountFromContext(ctx); ok && sw > 0 {
		forceRotate = true
	}

	var res OutboundSessionResolution
	if s != nil && s.identityService != nil {
		res = s.identityService.ResolveOutboundSessionID(ctx, account, clientSessionKey, forceRotate)
	} else if forceRotate {
		res = OutboundSessionResolution{
			SessionID:       generateRandomUUID(),
			AccountSwitched: true,
		}
	}

	state := &claudeOAuthAttemptSessionState{
		AccountID:        account.ID,
		ClientSessionKey: clientSessionKey,
		OutboundSession:  res.SessionID,
		AccountSwitched:  res.AccountSwitched,
	}
	if c != nil {
		c.Set(claudeOAuthAttemptSessionStateKey, state)
	}
	return state
}
