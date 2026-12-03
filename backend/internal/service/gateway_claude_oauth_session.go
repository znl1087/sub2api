package service

import (
	"context"
	"strconv"
	"strings"

	"github.com/Wei-Shaw/sub2api/internal/pkg/ip"
	"github.com/gin-gonic/gin"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

// claudeOAuthAttemptSessionStateKey 保存单次账号尝试内已解析的出站会话状态，
// 让 Stage A（mimicry metadata 注入）、第一方信封（previous_message_id 清理）
// 与 Stage B（buildUpstreamRequest / buildCountTokensRequest / 同账号 400 重试）
// 共用同一份结果，避免同一次尝试内重复轮换或错失切号状态。
const (
	claudeOAuthAttemptSessionStateKey   = "claudeOAuthAttemptSessionState"
	claudeOAuthRawSessionIdentityKey    = "claudeOAuthRawSessionIdentity"
	claudeOAuthRequestSessionTrackerKey = "claudeOAuthRequestSessionTracker"
)

// claudeOAuthRawSessionIdentity 是在任何协议转换（apicompat）或 body 改写（如关信封时 system 前移）
// 之前从原始入站请求冻结提取出的会话标识与上下文，供 messages / count_tokens / chat_completions /
// responses 四入口与同请求 failover 重试统一复用。
type claudeOAuthRawSessionIdentity struct {
	ClientSessionKey string
	ClientIP         string
	UserAgent        string
	APIKeyID         int64
	HasExplicitKey   bool
}

// claudeOAuthRequestSessionTracker 跨同一次 HTTP 请求内的多次 failover 尝试持久保存，
// 不被 resetClaudeOAuthAttemptState 清空，用于精确区分「真实换号（A->B）」与「同号重试（B->B）」。
type claudeOAuthRequestSessionTracker struct {
	LastAttemptedAccountID int64
	LastResolvedAccountID  int64
	LastResolvedSessionID  string
	LastResolvedGen        int64
	LastResolvedSwitched   bool
	EverSwitchedInRequest  bool
}

type claudeOAuthAttemptSessionState struct {
	AccountID        int64
	ClientSessionKey string
	OutboundSession  string
	Gen              int64
	AccountSwitched  bool
}

// resetClaudeOAuthAttemptState 在每次账号转发尝试入口清理 gin.Context 上可能由上一次
// failover 失败账号遗留的单次尝试态（第一方信封状态、工具名改写表、本次尝试会话态）。
// 注意：不清理请求级冻结的原始会话标识（claudeOAuthRawSessionIdentityKey）与请求级
// 换号跟踪器（claudeOAuthRequestSessionTrackerKey），供同请求 failover 精确识别 A->B 与 B->B。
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

func claudeOAuthRawSessionIdentityFrom(c *gin.Context) *claudeOAuthRawSessionIdentity {
	if c == nil {
		return nil
	}
	v, ok := c.Get(claudeOAuthRawSessionIdentityKey)
	if !ok {
		return nil
	}
	ident, ok := v.(*claudeOAuthRawSessionIdentity)
	if !ok {
		return nil
	}
	return ident
}

func claudeOAuthRequestSessionTrackerFrom(c *gin.Context) *claudeOAuthRequestSessionTracker {
	if c == nil {
		return nil
	}
	v, ok := c.Get(claudeOAuthRequestSessionTrackerKey)
	if !ok {
		return nil
	}
	tracker, ok := v.(*claudeOAuthRequestSessionTracker)
	if !ok {
		return nil
	}
	return tracker
}

func getOrCreateClaudeOAuthRequestSessionTracker(c *gin.Context) *claudeOAuthRequestSessionTracker {
	if c == nil {
		return nil
	}
	if tracker := claudeOAuthRequestSessionTrackerFrom(c); tracker != nil {
		return tracker
	}
	tracker := &claudeOAuthRequestSessionTracker{}
	c.Set(claudeOAuthRequestSessionTrackerKey, tracker)
	return tracker
}

func accountSwitchCountPositive(ctx context.Context) bool {
	if sw, ok := AccountSwitchCountFromContext(ctx); ok && sw > 0 {
		return true
	}
	return false
}

// isClaudeOAuthAccountSwitched 判断当前尝试是否处于跨号切换态（跨请求换号或同请求真实换号）。
// 当 attemptSession / tracker 已建立时以其真实判定为准，不再把历史 SwitchCount 误判为同号重试换号。
func isClaudeOAuthAccountSwitched(ctx context.Context, c *gin.Context, attemptSession *claudeOAuthAttemptSessionState) bool {
	if attemptSession != nil {
		return attemptSession.AccountSwitched
	}
	if state := claudeOAuthAttemptSessionFrom(c); state != nil {
		return state.AccountSwitched
	}
	if tracker := claudeOAuthRequestSessionTrackerFrom(c); tracker != nil && tracker.LastAttemptedAccountID != 0 {
		return tracker.EverSwitchedInRequest || tracker.LastResolvedSwitched
	}
	return accountSwitchCountPositive(ctx)
}

// mustRewriteClaudeOAuthSessionMetadata 判断本次出站尝试是否必须写入（或轮换）
// metadata.user_id 与 X-Claude-Code-Session-Id：
//   - 默认模式（!enableMPT）：恒为 true；
//   - 直通模式（enableMPT=true）：首次/同账号未发生过切号（gen<=1 且 !AccountSwitched）时保留原始透传，
//     一旦发生账号切换（AccountSwitched）或会话已在切号后进入更高代次（Gen>1），强制使用轮换后的新 SID，
//     严禁把旧账号的原始 SID 带到新账号。
func mustRewriteClaudeOAuthSessionMetadata(enableMPT bool, attemptSession *claudeOAuthAttemptSessionState) bool {
	if !enableMPT {
		return true
	}
	if attemptSession == nil {
		return false
	}
	return attemptSession.AccountSwitched || attemptSession.Gen > 1
}

// clearPreviousMessageIDInBody 清理请求体中残留的 diagnostics.previous_message_id，
// 防止跨号切换/failover 时将旧账号返回的 msg_... 泄露给新账号。
func clearPreviousMessageIDInBody(body []byte) []byte {
	if len(body) == 0 {
		return body
	}
	prev := gjson.GetBytes(body, "diagnostics.previous_message_id")
	if !prev.Exists() || prev.Type == gjson.Null {
		return body
	}
	if updated, err := sjson.SetBytes(body, "diagnostics.previous_message_id", nil); err == nil {
		return updated
	}
	return body
}

// ExtractRawOAuthSessionIdentity 从原始未改写、未协议转换的入站请求统一提取会话标识与上下文。
//
// 严格优先级（所有显式键均带 `ak:<api_key_id>|` 租户隔离前缀）：
//  1. 标准 body.metadata.user_id 解析出的合法 SessionID（ParseMetadataUserID 成功且 SessionID 非空）；
//  2. 显式入站 HTTP 头 X-Claude-Code-Session-Id（与优先级 1 共用 "sess:" 命名空间，
//     保证同一会话的 /v1/messages 与 /v1/messages/count_tokens 算出字节级一致的键）；
//  3. OpenAI / Responses 显式会话锚点：显式会话头（session_id / x-session-id / conversation_id）
//     或 body 中的 prompt_cache_key / conversation(.id) / previous_response_id；
//  4. 非标准 metadata.user_id（普通字符串用户 ID，如 "user-fixed"）—— 显式 header SID 优先于此；
//  5. ①~④ 均不存在时返回空键（按请求隔离，每次分配独立一次性随机 UUID v4，
//     严禁靠 IP + UA + 首条文本("hello") 或纯图片空文本合并不同独立对话）。
func ExtractRawOAuthSessionIdentity(c *gin.Context, rawBody []byte, parsed *ParsedRequest) *claudeOAuthRawSessionIdentity {
	apiKeyID := getAPIKeyIDFromContext(c)
	if apiKeyID == 0 && parsed != nil && parsed.SessionContext != nil {
		apiKeyID = parsed.SessionContext.APIKeyID
	}

	clientIP := ""
	if parsed != nil && parsed.SessionContext != nil && parsed.SessionContext.ClientIP != "" {
		clientIP = parsed.SessionContext.ClientIP
	} else if c != nil && c.Request != nil {
		clientIP = ip.GetClientIP(c)
	}

	userAgent := ""
	if parsed != nil && parsed.SessionContext != nil && parsed.SessionContext.UserAgent != "" {
		userAgent = parsed.SessionContext.UserAgent
	} else if c != nil && c.Request != nil {
		userAgent = c.GetHeader("User-Agent")
	}

	ident := &claudeOAuthRawSessionIdentity{
		ClientIP:  clientIP,
		UserAgent: userAgent,
		APIKeyID:  apiKeyID,
	}

	scope := "ak:" + strconv.FormatInt(apiKeyID, 10) + "|"

	// 提取原始 metadata.user_id（不急于返回非标准值，让 ②③ 显式会话标识先于 ④ 非标准 user_id）。
	rawUserID := ""
	if len(rawBody) > 0 {
		if uid := gjson.GetBytes(rawBody, "metadata.user_id"); uid.Exists() && uid.Type != gjson.Null {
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

	// ① 标准 metadata.user_id 解析出的合法 SessionID
	if rawUserID != "" {
		if parsedUID := ParseMetadataUserID(rawUserID); parsedUID != nil && strings.TrimSpace(parsedUID.SessionID) != "" {
			ident.ClientSessionKey = scope + "sess:" + strings.TrimSpace(parsedUID.SessionID)
			ident.HasExplicitKey = true
			return ident
		}
	}

	// ② 显式入站 HTTP 头 X-Claude-Code-Session-Id（与 ① 同属 "sess:" 命名空间，且优先于非标准 metadata.user_id）
	if ccHeaderSID := ClaudeCodeSessionIDFromHeader(c); ccHeaderSID != "" {
		ident.ClientSessionKey = scope + "sess:" + ccHeaderSID
		ident.HasExplicitKey = true
		return ident
	}

	// ③ OpenAI / Responses 显式会话锚点（显式会话头 / prompt_cache_key / conversation / previous_response_id）
	if headerSID := ExtractClientSessionID(c); headerSID != "" {
		ident.ClientSessionKey = scope + "sess:" + headerSID
		ident.HasExplicitKey = true
		return ident
	}
	if len(rawBody) > 0 {
		if pck := sanitizeSessionID(gjson.GetBytes(rawBody, "prompt_cache_key").String()); pck != "" {
			ident.ClientSessionKey = scope + "anchor:pck:" + pck
			ident.HasExplicitKey = true
			return ident
		}
		if conv := gjson.GetBytes(rawBody, "conversation"); conv.Exists() && conv.Type != gjson.Null {
			var convID string
			if conv.Type == gjson.String {
				convID = sanitizeSessionID(conv.String())
			} else if conv.IsObject() {
				convID = sanitizeSessionID(conv.Get("id").String())
			}
			if convID != "" {
				ident.ClientSessionKey = scope + "anchor:conv:" + convID
				ident.HasExplicitKey = true
				return ident
			}
		}
		if prevResp := sanitizeSessionID(gjson.GetBytes(rawBody, "previous_response_id").String()); prevResp != "" {
			ident.ClientSessionKey = scope + "anchor:prev_resp:" + prevResp
			ident.HasExplicitKey = true
			return ident
		}
	}

	// ④ 非标准 metadata.user_id（普通字符串用户 ID）
	if rawUserID != "" {
		ident.ClientSessionKey = scope + "uid_raw:" + rawUserID
		ident.HasExplicitKey = true
		return ident
	}

	// ⑤ 无任何显式会话标识：返回空键，按请求隔离（每次独立随机 UUID v4，禁止用 IP+UA+首条文本合流）。
	return ident
}

// freezeRawOAuthSessionIdentity 在入口首次提取原始会话标识并冻结存入 gin.Context，
// 后续经过 apicompat 转换、system 重写或同请求 failover 时均复用该原始标识。
func freezeRawOAuthSessionIdentity(c *gin.Context, rawBody []byte, parsed *ParsedRequest) *claudeOAuthRawSessionIdentity {
	if c != nil {
		if frozen := claudeOAuthRawSessionIdentityFrom(c); frozen != nil {
			return frozen
		}
	}
	ident := ExtractRawOAuthSessionIdentity(c, rawBody, parsed)
	if c != nil {
		c.Set(claudeOAuthRawSessionIdentityKey, ident)
	}
	return ident
}

// deriveClaudeOAuthClientSessionKey 返回当前请求的原始客户端会话键（若已冻结则直接复用）。
func deriveClaudeOAuthClientSessionKey(c *gin.Context, body []byte, parsed *ParsedRequest) string {
	return freezeRawOAuthSessionIdentity(c, body, parsed).ClientSessionKey
}

// resolveClaudeOAuthAttemptSession 为当前账号尝试原子解析（或同号复用）出站 session_id、代次与切号状态。
// 当共享绑定存储（Redis）不可用时返回 ErrOutboundSessionUnavailable（fail-closed）。
func (s *GatewayService) resolveClaudeOAuthAttemptSession(
	ctx context.Context,
	c *gin.Context,
	account *Account,
	body []byte,
	parsed *ParsedRequest,
) (*claudeOAuthAttemptSessionState, error) {
	if account == nil || !account.IsOAuth() {
		return nil, nil
	}
	if existing := claudeOAuthAttemptSessionFrom(c); existing != nil && existing.AccountID == account.ID && existing.OutboundSession != "" {
		return existing, nil
	}

	rawIdent := freezeRawOAuthSessionIdentity(c, body, parsed)
	clientSessionKey := rawIdent.ClientSessionKey
	tracker := getOrCreateClaudeOAuthRequestSessionTracker(c)

	prevAccountID, hasPrevFromCtx := PrevAttemptedAccountIDFromContext(ctx)
	if !hasPrevFromCtx && tracker != nil && tracker.LastAttemptedAccountID != 0 {
		prevAccountID = tracker.LastAttemptedAccountID
	}

	// 同号重试检测（如 A->B->B 同号重试、503 退避重选同账号、或同尝试 400 签名重试）：
	// 严禁把历史 SwitchCount 误当成当前换号；直接沿用本次请求在当前账号已解析的出站 UUID，
	// 并保留已切号语义（若此前发生过 A->B，则 B 的重试仍继续清理 previous_message_id）。
	isSameAccountRetry := (hasPrevFromCtx && prevAccountID == account.ID) ||
		(tracker != nil && tracker.LastResolvedAccountID == account.ID && (prevAccountID == 0 || prevAccountID == account.ID))
	if isSameAccountRetry && tracker != nil && tracker.LastResolvedAccountID == account.ID && tracker.LastResolvedSessionID != "" {
		state := &claudeOAuthAttemptSessionState{
			AccountID:        account.ID,
			ClientSessionKey: clientSessionKey,
			OutboundSession:  tracker.LastResolvedSessionID,
			Gen:              tracker.LastResolvedGen,
			AccountSwitched:  tracker.LastResolvedSwitched || tracker.EverSwitchedInRequest,
		}
		if c != nil {
			c.Set(claudeOAuthAttemptSessionStateKey, state)
		}
		return state, nil
	}

	realAccountSwitch := prevAccountID != 0 && prevAccountID != account.ID
	legacySwitch := !hasPrevFromCtx && !isSameAccountRetry && (tracker == nil || tracker.LastAttemptedAccountID == 0) && accountSwitchCountPositive(ctx)
	sameRequestSwitched := realAccountSwitch || legacySwitch

	// 决定是否向原子存储传 forceRotate：
	//   - 同号重试（isSameAccountRetry）：绝对 false；
	//   - 真实换号且无显式键（匿名请求）：true（分配全新随机 UUID v4）；
	//   - 真实换号且前一个账号已由本请求写入绑定（tracker.LastResolvedAccountID == prevAccountID）：
	//     传 false 让 Redis Lua 按 stored.account_id != currentAccountID 原子完成 A->B 切换，
	//     同时使并发同时 A->B 的两条请求收敛为同一个 sid_B（gen 仅增 1）；
	//   - 真实换号但前一个账号未绑定 OAuth（如非 OAuth/Bedrock 切入 OAuth）或兼容旧调用方仅传 SwitchCount：
	//     传 true 强制轮换。
	forceRotate := false
	if !isSameAccountRetry && sameRequestSwitched {
		if clientSessionKey == "" {
			forceRotate = true
		} else if tracker == nil || tracker.LastResolvedAccountID == 0 || tracker.LastResolvedAccountID != prevAccountID {
			forceRotate = true
		}
	}

	var res OutboundSessionResolution
	if s != nil && s.identityService != nil {
		var err error
		res, err = s.identityService.ResolveOutboundSessionID(ctx, account, clientSessionKey, forceRotate)
		if err != nil {
			return nil, err
		}
	} else {
		res = OutboundSessionResolution{
			SessionID:       generateRandomUUID(),
			Gen:             1,
			AccountSwitched: sameRequestSwitched,
		}
	}

	// 匿名请求同请求 failover 防碰撞兜底。
	if clientSessionKey == "" && sameRequestSwitched && tracker != nil && tracker.LastResolvedSessionID != "" && res.SessionID == tracker.LastResolvedSessionID {
		res.SessionID = generateRandomUUID()
	}

	switched := res.AccountSwitched || sameRequestSwitched
	if tracker != nil && tracker.EverSwitchedInRequest {
		switched = true
	}

	state := &claudeOAuthAttemptSessionState{
		AccountID:        account.ID,
		ClientSessionKey: clientSessionKey,
		OutboundSession:  res.SessionID,
		Gen:              res.Gen,
		AccountSwitched:  switched,
	}
	if tracker != nil {
		tracker.LastAttemptedAccountID = account.ID
		tracker.LastResolvedAccountID = account.ID
		tracker.LastResolvedSessionID = res.SessionID
		tracker.LastResolvedGen = res.Gen
		tracker.LastResolvedSwitched = switched
		if switched {
			tracker.EverSwitchedInRequest = true
		}
	}
	if c != nil {
		c.Set(claudeOAuthAttemptSessionStateKey, state)
	}
	return state, nil
}
