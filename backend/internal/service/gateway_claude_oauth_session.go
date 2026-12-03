package service

import (
	"context"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/Wei-Shaw/sub2api/internal/pkg/claude/firstparty"
	"github.com/Wei-Shaw/sub2api/internal/pkg/ip"
	"github.com/gin-gonic/gin"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

// claudeOAuthAttemptSessionStateKey 保存单次发包内已解析的出站会话状态，
// 让同一次发包的 Stage A（mimicry metadata 注入）、第一方信封（previous_message_id 清理）
// 与 Stage B（buildUpstreamRequest / buildCountTokensRequest）共用同一份结果；
// 在单次 Forward / ForwardCountTokens 内部触发重试发包（如 400 签名/budget 重试、401 刷新重试、5xx 重试）前，
// 必须调用 invalidateClaudeOAuthAttemptSessionForRetry 清除单次发包缓存并重新走共享 CAS 校验（R3-1）。
const (
	claudeOAuthAttemptSessionStateKey        = "claudeOAuthAttemptSessionState"
	claudeOAuthInAttemptRetryKey             = "claudeOAuthInAttemptRetry"
	claudeOAuthBlockedAfterSessionResolveKey = "claudeOAuthBlockedAfterSessionResolve"
	claudeOAuthRawSessionIdentityKey         = "claudeOAuthRawSessionIdentity"
	claudeOAuthRequestSessionTrackerKey      = "claudeOAuthRequestSessionTracker"
)

// claudeOAuthRawSessionIdentity 是在任何协议转换（apicompat）或 body 改写（如关信封时 system 前移）
// 之前从原始入站请求冻结提取出的会话标识与上下文，供 messages / count_tokens / chat_completions /
// responses 四入口与同请求 failover 重试统一复用。
type claudeOAuthRawSessionIdentity struct {
	ClientSessionKey           string
	ClientIP                   string
	UserAgent                  string
	APIKeyID                   int64
	HasExplicitKey             bool
	HasStandardMetadataUserID  bool
	HasMalformedClaudeMetadata bool
	HasClaudeCodeSessionHeader bool
	HasInboundRawSessionID     bool
	PreviousResponseID         string
	ResolvedFromPrevResp       bool
	AnchorLookupErr            error
	HasMultiTurnOrHistory      bool
	HasInboundPrevMsgID        bool
	InboundAccountUUID         string
	InboundDeviceID            string
}

// claudeOAuthRequestSessionTracker 跨同一次 HTTP 请求内的多次 failover 与内部重试持久保存，
// 不被 resetClaudeOAuthAttemptState 清空，用于：
//   - 保存选路/开局阶段观察到的共享绑定快照（显式空观察 ObservedAbsent 或 ObservedAccountID/ObservedGen/ObservedVersionToken），供代次 CAS 校验（R3-2）；
//   - 精确区分「真实换号（A->B）」与「同号重试（B->B）」并记录本请求已提交的代次与 version_token。
type claudeOAuthRequestSessionTracker struct {
	HasObserved              bool
	ObservedAbsent           bool
	ObservedAccountID        int64
	ObservedGen              int64
	ObservedVersionToken     string
	LastAttemptedAccountID   int64
	LastResolvedAccountID    int64
	LastResolvedSessionID    string
	LastResolvedGen          int64
	LastResolvedVersionToken string
	LastResolvedSwitched     bool
	EverSwitchedInRequest    bool
}

type claudeOAuthAttemptSessionState struct {
	AccountID        int64
	ClientSessionKey string
	OutboundSession  string
	Gen              int64
	VersionToken     string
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
	c.Set(claudeOAuthInAttemptRetryKey, false)
	c.Set(claudeOAuthBlockedAfterSessionResolveKey, false)
}

// invalidateClaudeOAuthAttemptSessionForRetry 在单次 Forward / ForwardCountTokens 内部触发下一次
// 重试发包（如 400 签名/budget 重试、401 刷新重试、5xx 重试）重建请求前，清除单次发包缓存，
// 并标记本次为同账号内部重试，迫使在全部阻塞式请求构造完成后、紧邻上游发包前携带上次提交的
// (account, gen, version_token) 快照重新走共享 CAS 校验（R3-1）。
func invalidateClaudeOAuthAttemptSessionForRetry(c *gin.Context) {
	if c == nil {
		return
	}
	c.Set(claudeOAuthAttemptSessionStateKey, (*claudeOAuthAttemptSessionState)(nil))
	c.Set(claudeOAuthInAttemptRetryKey, true)
	c.Set(claudeOAuthBlockedAfterSessionResolveKey, false)
}

func isClaudeOAuthInAttemptRetry(c *gin.Context) bool {
	if c == nil {
		return false
	}
	v, ok := c.Get(claudeOAuthInAttemptRetryKey)
	if !ok {
		return false
	}
	retry, ok := v.(bool)
	return ok && retry
}

func isClaudeOAuthBlockedAfterSessionResolve(c *gin.Context) bool {
	if c == nil {
		return false
	}
	v, ok := c.Get(claudeOAuthBlockedAfterSessionResolveKey)
	if !ok {
		return false
	}
	blocked, ok := v.(bool)
	return ok && blocked
}

func markClaudeOAuthBlockedAfterSessionResolve(c *gin.Context) {
	if c == nil {
		return
	}
	c.Set(claudeOAuthBlockedAfterSessionResolveKey, true)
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
//     一旦发生账号切换（AccountSwitched）或会话已在切号后/未知归属续聊进入更高代次（Gen>1），
//     强制使用轮换后的新 SID，严禁把旧账号的原始 SID 带到新账号。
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
// 防止跨号切换/failover 或归属未知时将旧账号返回的 msg_... 泄露给新账号。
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

func isResponsesRequestContext(c *gin.Context) bool {
	if c == nil {
		return false
	}
	p := strings.TrimRight(c.FullPath(), "/")
	if p == "" && c.Request != nil && c.Request.URL != nil {
		p = strings.TrimRight(c.Request.URL.Path, "/")
	}
	if p == "" {
		return false
	}
	return strings.HasSuffix(p, "/responses") || strings.Contains(p, "/responses/")
}

// detectRawInboundHistoryAndDiag 从原始未改写请求体与请求头中识别是否存在多轮历史、
// assistant 轮次、previous_response_id 或入站 previous_message_id（供 R2-5 直通模式绑定丢失保护使用）。
func detectRawInboundHistoryAndDiag(c *gin.Context, rawBody []byte) (hasMultiTurnOrHistory bool, hasInboundPrevMsgID bool) {
	if c != nil && c.Request != nil {
		if strings.TrimSpace(getHeaderRaw(c.Request.Header, "X-Claude-Code-Prev-Message-Id")) != "" {
			hasInboundPrevMsgID = true
		}
	}
	if len(rawBody) == 0 {
		return hasMultiTurnOrHistory, hasInboundPrevMsgID
	}
	if prev := gjson.GetBytes(rawBody, "diagnostics.previous_message_id"); prev.Exists() && prev.Type != gjson.Null {
		if prev.Type != gjson.String || strings.TrimSpace(prev.String()) != "" {
			hasInboundPrevMsgID = true
		}
	}
	if strings.TrimSpace(gjson.GetBytes(rawBody, "previous_response_id").String()) != "" {
		hasMultiTurnOrHistory = true
	}
	if msgs := gjson.GetBytes(rawBody, "messages"); msgs.Exists() && msgs.IsArray() {
		arr := msgs.Array()
		if len(arr) > 1 {
			hasMultiTurnOrHistory = true
		}
		for _, m := range arr {
			if strings.EqualFold(strings.TrimSpace(m.Get("role").String()), "assistant") {
				hasMultiTurnOrHistory = true
				break
			}
		}
	}
	if input := gjson.GetBytes(rawBody, "input"); input.Exists() && input.IsArray() {
		arr := input.Array()
		if len(arr) > 1 {
			hasMultiTurnOrHistory = true
		}
		for _, item := range arr {
			if strings.EqualFold(strings.TrimSpace(item.Get("role").String()), "assistant") {
				hasMultiTurnOrHistory = true
				break
			}
		}
	}
	return hasMultiTurnOrHistory, hasInboundPrevMsgID
}

func isCountTokensRequestContext(c *gin.Context) bool {
	if c == nil {
		return false
	}
	p := strings.TrimRight(c.FullPath(), "/")
	if p == "" && c.Request != nil && c.Request.URL != nil {
		p = strings.TrimRight(c.Request.URL.Path, "/")
	}
	if p == "" {
		return false
	}
	return strings.HasSuffix(p, "/count_tokens")
}

// isEligibleForColdStartPassthrough 判断直通模式（enable_metadata_passthrough=true）在共享缓存未命中时
// 是否允许建立新的 gen=1 已验证直通绑定（R2-5 / R3-4）：
//   - CountTokens 永远不得在缓存未命中时建立 gen=1 原始直通绑定（避免短 CountTokens 替后续多轮 Messages 恢复旧元数据）；
//   - 含多轮历史、previous_response_id 或入站 previous_message_id 时一律禁止冷直通；
//   - 当入站请求通过任何会话路由携带原始会话标识（标准 metadata.user_id、携带 session_id 的半结构化
//     metadata.user_id、X-Claude-Code-Session-Id 头、或任何归入 sess: 命名空间的通用会话头如 session_id /
//     x-session-id / conversation_id）时，必须同时具备完整标准 metadata.user_id 与目标 OAuth 账号的正向归属关联
//     （两个空 account_uuid 不构成归属关联）：
//     1) 缺少完整标准 metadata.user_id（如纯头部或缺失有效 device_id 的半结构化 metadata）一律拒绝冷直通并强制从 gen=2 轮换；
//     2) 若目标账号或入站任一方带有非空 account_uuid，则必须双方均非空且精确相等；
//     3) 若双方 account_uuid 均为空，则必须入站标准 metadata.user_id 携带的非空 device_id 与目标账号
//     持久化/已配置 device_id（account.GetPersistedClaudeDeviceID / 指纹 ClientID）忽略大小写精确相等；
//   - 真正不透明的普通字符串 user_id（无会话头且非携带 session_id 的结构化 Claude metadata）保持在 uid_raw: 独立区分。
func isEligibleForColdStartPassthrough(rawIdent *claudeOAuthRawSessionIdentity, account *Account, fp *Fingerprint, isCountTokens bool) bool {
	if isCountTokens || rawIdent == nil {
		return false
	}
	if rawIdent.HasMultiTurnOrHistory || rawIdent.HasInboundPrevMsgID || rawIdent.HasMalformedClaudeMetadata {
		return false
	}
	if !rawIdent.HasInboundRawSessionID && !rawIdent.HasStandardMetadataUserID && !rawIdent.HasClaudeCodeSessionHeader {
		return true
	}
	if !rawIdent.HasStandardMetadataUserID {
		return false
	}
	inboundDeviceID, hasValidDeviceID := CanonicalClaudeDeviceID(rawIdent.InboundDeviceID)
	if !hasValidDeviceID {
		return false
	}

	accountUUID := ""
	if account != nil {
		accountUUID = strings.TrimSpace(account.GetExtraString("account_uuid"))
	}
	inboundUUID := strings.TrimSpace(rawIdent.InboundAccountUUID)

	// 1. 任一方带有非空 account_uuid：必须双方非空且精确匹配（且上方已验证入站 device_id 为合法 64 位十六进制）
	if accountUUID != "" || inboundUUID != "" {
		return accountUUID != "" && inboundUUID == accountUUID
	}

	// 2. 双方 account_uuid 均为空：仅在入站标准 metadata.user_id 的合法 64 位十六进制 device_id
	//    与目标账号持久化 device_id 精确匹配（忽略大小写）时才构成正向归属关联；
	//    目标账号无有效持久化 device_id 一律拒绝冷直通。
	targetDeviceID := ""
	if account != nil {
		targetDeviceID = strings.TrimSpace(account.GetPersistedClaudeDeviceID())
	}
	if targetDeviceID == "" && fp != nil {
		targetDeviceID = strings.TrimSpace(fp.ClientID)
	}
	canonicalTargetDeviceID, hasValidTargetDeviceID := CanonicalClaudeDeviceID(targetDeviceID)
	if !hasValidTargetDeviceID {
		return false
	}
	return inboundDeviceID == canonicalTargetDeviceID
}

// ExtractRawOAuthSessionIdentity 从原始未改写、未协议转换的入站请求统一提取会话标识与上下文。
//
// 严格优先级（所有显式键均带 `ak:<api_key_id>|` 租户隔离前缀）：
//  1. 标准 body.metadata.user_id 解析出的合法 SessionID（ParseMetadataUserID 成功且 SessionID 非空）；
//  2. 显式入站 HTTP 头 X-Claude-Code-Session-Id（与优先级 1 共用 "sess:" 命名空间，
//     保证同一会话的 /v1/messages 与 /v1/messages/count_tokens 算出字节级一致的键）；
//  3. OpenAI / Responses 显式对话锚点：显式会话头（session_id / x-session-id / conversation_id）
//     或 body 中的显式 conversation(.id)；
//     注意：共享前缀提示 prompt_cache_key 不作为唯一对话会话键（避免合并不同对话，R2-6）；
//     仅提供 previous_response_id 时记录 PreviousResponseID 交由共享缓存按 apiKeyScope 反查 rootSessionKey；
//  4. 非标准 metadata.user_id（普通字符串用户 ID，如 "user-fixed"）—— 显式 header/conversation 优先于此；
//  5. ①~④ 均不存在时返回空键（按请求隔离，每次分配独立一次性随机 UUID v4，
//     严禁靠 IP + UA + 首条文本("hello")、纯图片空文本或共享 prompt_cache_key 合并不同独立对话）。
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

	hasMultiTurn, hasPrevMsg := detectRawInboundHistoryAndDiag(c, rawBody)
	ident := &claudeOAuthRawSessionIdentity{
		ClientIP:              clientIP,
		UserAgent:             userAgent,
		APIKeyID:              apiKeyID,
		HasMultiTurnOrHistory: hasMultiTurn,
		HasInboundPrevMsgID:   hasPrevMsg,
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

	ccHeaderSID := ClaudeCodeSessionIDFromHeader(c)
	if ccHeaderSID != "" {
		ident.HasClaudeCodeSessionHeader = true
		ident.HasInboundRawSessionID = true
	}
	genericHeaderSID := ExtractClientSessionID(c)
	if genericHeaderSID != "" {
		ident.HasInboundRawSessionID = true
	}

	// ① 标准 metadata.user_id 解析出的合法 SessionID；
	//    同时校验 device_id 必须为合法 64 位十六进制且 JSON 键名规范无歧义（无效 device_id、
	//    重复键或非规范大小写键均不满足正向冷直通证明），并检测缺失/无效 device_id 或截断/畸形 JSON
	//    中携带 Claude 元数据字段的半结构化 metadata.user_id（R3-4），
	//    确保其不被当成普通不透明 uid_raw: 绕过冷启动正向归属校验与元数据重写。
	var structuredUID *ParsedUserID
	if rawUserID != "" {
		if parsedUID := ParseMetadataUserID(rawUserID); parsedUID != nil {
			sid := sanitizeSessionID(parsedUID.SessionID)
			canonicalDeviceID, validDeviceID := CanonicalClaudeDeviceID(parsedUID.DeviceID)
			standard := validDeviceID && parsedUID.IsCanonical && sid != ""
			ident.HasStandardMetadataUserID = standard
			ident.InboundAccountUUID = strings.TrimSpace(parsedUID.AccountUUID)
			if standard {
				ident.InboundDeviceID = canonicalDeviceID
			}
			if sid != "" {
				ident.HasInboundRawSessionID = true
				ident.ClientSessionKey = scope + "sess:" + sid
				ident.HasExplicitKey = true
				return ident
			}
			ident.HasMalformedClaudeMetadata = true
		} else if partialUID := ParseStructuredMetadataSession(rawUserID); partialUID != nil {
			structuredUID = partialUID
			ident.HasInboundRawSessionID = true
			ident.InboundAccountUUID = strings.TrimSpace(partialUID.AccountUUID)
			if canonicalDeviceID, ok := CanonicalClaudeDeviceID(partialUID.DeviceID); ok {
				ident.InboundDeviceID = canonicalDeviceID
			}
		} else if hasStructuredClaudeMetadataJSON(rawUserID) {
			ident.HasMalformedClaudeMetadata = true
		}
	}

	// ② 显式入站 HTTP 头 X-Claude-Code-Session-Id（与 ① 同属 "sess:" 命名空间，且优先于非标准 metadata.user_id）
	if ccHeaderSID != "" {
		ident.ClientSessionKey = scope + "sess:" + ccHeaderSID
		ident.HasExplicitKey = true
		return ident
	}

	// ③ OpenAI / Responses 显式对话锚点：显式通用会话头（归入 "sess:" 并标记 HasInboundRawSessionID）
	//    > 携带 session_id 的半结构化 metadata.user_id > 显式 conversation(.id) > previous_response_id 链
	// 严格禁止用共享 prompt_cache_key 覆盖显式 conversation 或合并不同独立对话（R2-6）。
	if genericHeaderSID != "" {
		ident.ClientSessionKey = scope + "sess:" + genericHeaderSID
		ident.HasExplicitKey = true
		return ident
	}
	if structuredUID != nil && structuredUID.SessionID != "" {
		ident.ClientSessionKey = scope + "sess:" + structuredUID.SessionID
		ident.HasExplicitKey = true
		return ident
	}
	if len(rawBody) > 0 {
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
			// 仅记录 previous_response_id，由 freezeRawOAuthSessionIdentityWithService 按 apiKeyScope 反查 rootSessionKey。
			ident.PreviousResponseID = prevResp
			return ident
		}
	}

	// ④ 非标准 metadata.user_id（普通字符串用户 ID）
	if rawUserID != "" {
		ident.ClientSessionKey = scope + "uid_raw:" + rawUserID
		ident.HasExplicitKey = true
		return ident
	}

	// ⑤ 无任何显式会话标识：返回空键，按请求隔离（每次独立随机 UUID v4，禁止用 IP+UA+首条文本或共享 prompt_cache_key 合流）。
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

// freezeRawOAuthSessionIdentityWithService 在提取并冻结原始会话标识的同时解析 Responses
// previous_response_id -> rootSessionKey 映射（强校验 API Key 范围），并为无显式对话 ID 的
// Responses 首轮分配独立随机 rootSessionKey，以便后续轮次通过 previous_response_id 续链（R2-6）。
func (s *GatewayService) freezeRawOAuthSessionIdentityWithService(
	ctx context.Context,
	c *gin.Context,
	rawBody []byte,
	parsed *ParsedRequest,
	isResponses bool,
) *claudeOAuthRawSessionIdentity {
	if c != nil {
		if frozen := claudeOAuthRawSessionIdentityFrom(c); frozen != nil {
			return frozen
		}
	}
	ident := ExtractRawOAuthSessionIdentity(c, rawBody, parsed)
	scope := "ak:" + strconv.FormatInt(ident.APIKeyID, 10) + "|"

	if ident.ClientSessionKey == "" && ident.PreviousResponseID != "" {
		if s != nil && s.identityService != nil {
			rootKey, ok, err := s.identityService.LookupResponsesSessionAnchor(ctx, ident.APIKeyID, ident.PreviousResponseID)
			if err != nil {
				// 共享缓存查询真实失败：严禁当成缺失静默裂开新根会话！记录错误供 OAuth 转发路径 fail-closed 返回 503（R3-6）。
				ident.AnchorLookupErr = err
				if c != nil {
					c.Set(claudeOAuthRawSessionIdentityKey, ident)
				}
				return ident
			}
			if ok && rootKey != "" {
				// 强校验 API Key 范围前缀，防止跨 API Key 串链
				if strings.HasPrefix(rootKey, scope) {
					ident.ClientSessionKey = rootKey
					ident.HasExplicitKey = true
					ident.ResolvedFromPrevResp = true
				}
			}
		}
		// 真正缺失（redis.Nil）或跨 Key：按孤立新根会话处理（分配独立随机根键，本轮输出 response_id 将挂到该根键供后续续聊）。
		if ident.ClientSessionKey == "" {
			ident.ClientSessionKey = scope + "anchor:resp_chain:" + generateRandomUUID()
		}
	} else if ident.ClientSessionKey == "" && (isResponses || isResponsesRequestContext(c)) {
		// Responses 无显式会话 ID 的首轮：分配独立随机根键（每条独立请求互不合并），
		// 使本轮产出的 response_id 可被下一轮 previous_response_id 无缝映射回同一会话与同一 UUID。
		ident.ClientSessionKey = scope + "anchor:resp_chain:" + generateRandomUUID()
	}

	if c != nil {
		c.Set(claudeOAuthRawSessionIdentityKey, ident)
	}
	return ident
}

// ObserveClaudeOAuthSessionBinding 在 handler 选路/开局阶段冻结原始会话标识并观察当前共享绑定快照
// （显式空观察 ObservedAbsent 或 ObservedAccountID / ObservedGen / ObservedVersionToken），
// 供后续原子 ResolveAndBindOutboundSession 执行代次 CAS（R2-3 / R3-2）。
func (s *GatewayService) ObserveClaudeOAuthSessionBinding(
	ctx context.Context,
	c *gin.Context,
	rawBody []byte,
	parsed *ParsedRequest,
) {
	if s == nil || c == nil {
		return
	}
	ident := s.freezeRawOAuthSessionIdentityWithService(ctx, c, rawBody, parsed, isResponsesRequestContext(c))
	if ident == nil || ident.AnchorLookupErr != nil || ident.ClientSessionKey == "" || s.identityService == nil {
		return
	}
	tracker := getOrCreateClaudeOAuthRequestSessionTracker(c)
	if tracker == nil || tracker.LastResolvedGen > 0 {
		// 已进入同请求 failover 重试阶段：沿用本请求上次实际解析提交的代次，不再覆盖观察值。
		return
	}
	binding, err := s.identityService.ObserveOutboundSession(ctx, ident.ClientSessionKey)
	if err != nil {
		// Redis 真实故障时不阻塞选路、也不标为 ObservedAbsent（将在 OAuth 转发阶段严格 fail-closed 返回 503）。
		return
	}
	if binding == nil {
		// 显式记录本次观测到共享键缺失（ExpectedAbsent=true），与未做观察严格区分（R3-2）。
		tracker.HasObserved = true
		tracker.ObservedAbsent = true
		tracker.ObservedAccountID = 0
		tracker.ObservedGen = 0
		tracker.ObservedVersionToken = ""
		return
	}
	tracker.HasObserved = true
	tracker.ObservedAbsent = false
	tracker.ObservedAccountID = binding.AccountID
	tracker.ObservedGen = binding.Gen
	tracker.ObservedVersionToken = binding.VersionToken
}

// recordClaudeOAuthAssistantMessageOwner 记录 Anthropic OAuth 上游响应产出的 assistant msg_... 归属账号（R2-5）。
func (s *GatewayService) recordClaudeOAuthAssistantMessageOwner(ctx context.Context, c *gin.Context, account *Account, msgID string) {
	if s == nil || s.identityService == nil || account == nil || !account.IsOAuth() || account.ID <= 0 {
		return
	}
	msgID = strings.TrimSpace(msgID)
	if !firstparty.IsMessageID(msgID) {
		return
	}
	apiKeyID := getAPIKeyIDFromContext(c)
	if apiKeyID == 0 {
		if ident := claudeOAuthRawSessionIdentityFrom(c); ident != nil {
			apiKeyID = ident.APIKeyID
		}
	}
	s.identityService.RecordOutboundMessageOwner(ctx, apiKeyID, msgID, account.ID)
}

// isPreviousMessageIDAllowedForAccount 校验入站或历史中的 previous_message_id 是否明确归属当前 OAuth 账号（R2-5）。
// 绝不依赖单次 AccountSwitched 布尔值：只要发生过切号、或归属记录属于其他账号、或归属未知/缓存丢失，
// 一律返回 false，由调用方从头/体清理并设置 SuppressPreviousMessageID=true。
func (s *GatewayService) isPreviousMessageIDAllowedForAccount(
	ctx context.Context,
	c *gin.Context,
	account *Account,
	attemptSession *claudeOAuthAttemptSessionState,
	msgID string,
) bool {
	if account == nil || !account.IsOAuth() {
		return true
	}
	msgID = strings.TrimSpace(msgID)
	if !firstparty.IsMessageID(msgID) {
		return false
	}
	if isClaudeOAuthAccountSwitched(ctx, c, attemptSession) {
		return false
	}
	if s == nil || s.identityService == nil {
		return true
	}
	apiKeyID := getAPIKeyIDFromContext(c)
	if apiKeyID == 0 {
		if ident := claudeOAuthRawSessionIdentityFrom(c); ident != nil {
			apiKeyID = ident.APIKeyID
		}
	}
	if c != nil {
		c.Set(claudeOAuthBlockedAfterSessionResolveKey, true)
	}
	ownerAccountID, found, err := s.identityService.GetOutboundMessageOwner(ctx, apiKeyID, msgID)
	if err != nil || !found {
		return false
	}
	return ownerAccountID == account.ID
}

// recordClaudeOAuthAssistantMessageOwnerFromContext 从当前尝试态提取 OAuth 账号 ID 并记录 assistant msg_... 归属（R2-5）。
func (s *GatewayService) recordClaudeOAuthAssistantMessageOwnerFromContext(c *gin.Context, msgID string) {
	if s == nil || s.identityService == nil || c == nil {
		return
	}
	state := claudeOAuthAttemptSessionFrom(c)
	if state == nil || state.AccountID <= 0 {
		return
	}
	msgID = strings.TrimSpace(msgID)
	if !firstparty.IsMessageID(msgID) {
		return
	}
	ctx := context.Background()
	if c.Request != nil {
		ctx = c.Request.Context()
	}
	apiKeyID := getAPIKeyIDFromContext(c)
	if apiKeyID == 0 {
		if ident := claudeOAuthRawSessionIdentityFrom(c); ident != nil {
			apiKeyID = ident.APIKeyID
		}
	}
	s.identityService.RecordOutboundMessageOwner(ctx, apiKeyID, msgID, state.AccountID)
}

// applyValidatedPreviousMessageIDHeader 从原始入站 clientHeaders 显式读取 X-Claude-Code-Prev-Message-Id，
// 避免该头在到达归属校验前被 allowedHeaders 白名单提前丢弃（R3-5）：
//   - 先清除 req.Header 中任何大小写形式的旧值；
//   - 在 OAuth 透明透传路径（!mimicClaudeCode）上，仅当入站单个值明确通过当前账号归属校验且未被切号抑制时，
//     写入单个规范化头 X-Claude-Code-Prev-Message-Id；
//   - 存在多个不同冲突值、归属其他账号、归属未知、切号抑制或 mimicry 路径时一律不发出该头。
func (s *GatewayService) applyValidatedPreviousMessageIDHeader(
	ctx context.Context,
	c *gin.Context,
	account *Account,
	attemptSession *claudeOAuthAttemptSessionState,
	req *http.Request,
	clientHeaders http.Header,
	mimicClaudeCode bool,
) {
	if req == nil {
		return
	}
	deleteHeaderAllForms(req.Header, "X-Claude-Code-Prev-Message-Id")
	if account == nil || !account.IsOAuth() || mimicClaudeCode {
		return
	}
	var candidate string
	for key, values := range clientHeaders {
		if !strings.EqualFold(key, "X-Claude-Code-Prev-Message-Id") {
			continue
		}
		for _, v := range values {
			trimmed := strings.TrimSpace(v)
			if trimmed == "" {
				continue
			}
			if candidate == "" {
				candidate = trimmed
			} else if candidate != trimmed {
				// 多个互相冲突的入站值一律拒绝透传
				return
			}
		}
	}
	if candidate == "" {
		return
	}
	if s.isPreviousMessageIDAllowedForAccount(ctx, c, account, attemptSession, candidate) {
		setHeaderRaw(req.Header, "X-Claude-Code-Prev-Message-Id", candidate)
	}
}

// recordClaudeOAuthResponsesAnchorFromContext 从当前尝试态记录 Responses 响应 ID 到根会话键的映射（R2-6 / R3-6）。
// 共享存储写入失败时返回包裹 ErrOutboundSessionUnavailable 的错误，供调用方在暴露 response.id 前 fail-closed。
func (s *GatewayService) recordClaudeOAuthResponsesAnchorFromContext(c *gin.Context, responseID string) error {
	if s == nil || s.identityService == nil || c == nil {
		return nil
	}
	state := claudeOAuthAttemptSessionFrom(c)
	if state == nil || state.AccountID <= 0 {
		return nil
	}
	responseID = sanitizeSessionID(responseID)
	if responseID == "" {
		return nil
	}
	ident := claudeOAuthRawSessionIdentityFrom(c)
	if ident == nil || ident.ClientSessionKey == "" {
		return nil
	}
	ctx := context.Background()
	if c.Request != nil {
		ctx = c.Request.Context()
	}
	return s.identityService.RecordResponsesSessionAnchor(ctx, ident.APIKeyID, responseID, ident.ClientSessionKey)
}

// recordClaudeOAuthResponsesAnchor 在 Responses 转发产出 response_id 后将其映射到本轮根会话键，
// 供下一轮携带 previous_response_id 时按同一 API Key 范围无缝续链（R2-6 / R3-6）。
func (s *GatewayService) recordClaudeOAuthResponsesAnchor(ctx context.Context, c *gin.Context, account *Account, responseID string) error {
	if s == nil || s.identityService == nil || account == nil || !account.IsOAuth() {
		return nil
	}
	responseID = sanitizeSessionID(responseID)
	if responseID == "" {
		return nil
	}
	ident := claudeOAuthRawSessionIdentityFrom(c)
	if ident == nil || ident.ClientSessionKey == "" {
		return nil
	}
	return s.identityService.RecordResponsesSessionAnchor(ctx, ident.APIKeyID, responseID, ident.ClientSessionKey)
}

// deriveClaudeOAuthClientSessionKey 返回当前请求的原始客户端会话键（若已冻结则直接复用）。
func deriveClaudeOAuthClientSessionKey(c *gin.Context, body []byte, parsed *ParsedRequest) string {
	return freezeRawOAuthSessionIdentity(c, body, parsed).ClientSessionKey
}

// resolveClaudeOAuthAttemptSession 为当前账号尝试原子解析出站 session_id、代次、版本令牌与切号状态。
//   - 所有带共享键的尝试（含 B->B 同号重试与单次 Forward/CountTokens 内部 400/401/5xx 重试）均必须经过共享存储的原子代次 CAS 校验；
//   - 迟到请求试图覆盖已生效的新账号绑定、或同号重试期望的代次/version_token 已被外部推进或过期重建时返回 ErrOutboundSessionConflict；
//   - 共享绑定存储（Redis）或 Responses 锚点查询不可用时返回 ErrOutboundSessionUnavailable（fail-closed）；
//   - 直通模式（enable_metadata_passthrough=true）下 CountTokens 或冷未验证请求遭遇缓存未命中时传入 InitialGen=2，
//     强制生成全新随机 UUID v4 并进入已轮换非直通态，绝不恢复旧元数据/旧 SID（R2-5 / R3-4）。
func (s *GatewayService) resolveClaudeOAuthAttemptSession(
	ctx context.Context,
	c *gin.Context,
	account *Account,
	body []byte,
	parsed *ParsedRequest,
) (*claudeOAuthAttemptSessionState, error) {
	return s.resolveClaudeOAuthAttemptSessionWithFingerprint(ctx, c, account, nil, body, parsed, isCountTokensRequestContext(c))
}

func (s *GatewayService) resolveClaudeOAuthAttemptSessionWithKind(
	ctx context.Context,
	c *gin.Context,
	account *Account,
	body []byte,
	parsed *ParsedRequest,
	isCountTokens bool,
) (*claudeOAuthAttemptSessionState, error) {
	return s.resolveClaudeOAuthAttemptSessionWithFingerprint(ctx, c, account, nil, body, parsed, isCountTokens)
}

func (s *GatewayService) resolveClaudeOAuthAttemptSessionWithFingerprint(
	ctx context.Context,
	c *gin.Context,
	account *Account,
	fp *Fingerprint,
	body []byte,
	parsed *ParsedRequest,
	isCountTokens bool,
) (*claudeOAuthAttemptSessionState, error) {
	if account == nil || !account.IsOAuth() {
		return nil, nil
	}
	if existing := claudeOAuthAttemptSessionFrom(c); existing != nil && existing.AccountID == account.ID && existing.OutboundSession != "" {
		return existing, nil
	}

	rawIdent := s.freezeRawOAuthSessionIdentityWithService(ctx, c, body, parsed, isResponsesRequestContext(c))
	if rawIdent != nil && rawIdent.AnchorLookupErr != nil {
		return nil, fmt.Errorf("%w: responses session anchor lookup failed: %w", ErrOutboundSessionUnavailable, rawIdent.AnchorLookupErr)
	}
	clientSessionKey := rawIdent.ClientSessionKey
	tracker := getOrCreateClaudeOAuthRequestSessionTracker(c)
	inAttemptRetry := isClaudeOAuthInAttemptRetry(c)

	prevAccountID, hasPrevFromCtx := PrevAttemptedAccountIDFromContext(ctx)
	if !hasPrevFromCtx && tracker != nil && tracker.LastAttemptedAccountID != 0 {
		prevAccountID = tracker.LastAttemptedAccountID
	}

	// 单次 Forward / ForwardCountTokens 内部重试（如 400 签名重试）：即使外层 ctx 仍带着此前
	// handler failover 的 PrevAttemptedAccountID（如 A），本次内部重试仍是同一账号 B 的同代重验（forceRotate=false）。
	isInAttemptSameAccountRetry := inAttemptRetry && tracker != nil &&
		tracker.LastResolvedAccountID == account.ID && tracker.LastResolvedGen > 0

	// 同账号内部重试且已记录本尝试的 (AccountID, SessionID, Gen, VersionToken) 时：
	// 先使用已记录的会话状态完成全部阻塞式请求构造（含 GetOutboundMessageAccount 归属查询、
	// SUB2API_DEBUG_GATEWAY_BODY 同步快照写出等），严禁在此处提前消耗 CAS；
	// 由紧邻上游 httpUpstream.Do / DoWithTLS 发包前的 revalidateClaudeOAuthAttemptSessionBeforeDispatch
	// 统一在发包边界执行最终共享代次 CAS（R3-1）。
	if isInAttemptSameAccountRetry && tracker.LastResolvedSessionID != "" {
		state := &claudeOAuthAttemptSessionState{
			AccountID:        account.ID,
			ClientSessionKey: clientSessionKey,
			OutboundSession:  tracker.LastResolvedSessionID,
			Gen:              tracker.LastResolvedGen,
			VersionToken:     tracker.LastResolvedVersionToken,
			AccountSwitched:  tracker.LastResolvedSwitched || tracker.EverSwitchedInRequest,
		}
		if c != nil {
			c.Set(claudeOAuthAttemptSessionStateKey, state)
		}
		return state, nil
	}

	isSameAccountRetry := isInAttemptSameAccountRetry ||
		(hasPrevFromCtx && prevAccountID == account.ID) ||
		(tracker != nil && tracker.LastResolvedAccountID == account.ID && (prevAccountID == 0 || prevAccountID == account.ID))

	// 仅对无共享绑定键的匿名请求保留本地同号复用；凡存在共享键的 B->B 重试与内部重试一律必须走共享存储代次 CAS 校验（R2-3 / R3-1）。
	if clientSessionKey == "" && isSameAccountRetry && tracker != nil && tracker.LastResolvedAccountID == account.ID && tracker.LastResolvedSessionID != "" {
		state := &claudeOAuthAttemptSessionState{
			AccountID:        account.ID,
			ClientSessionKey: clientSessionKey,
			OutboundSession:  tracker.LastResolvedSessionID,
			Gen:              tracker.LastResolvedGen,
			VersionToken:     tracker.LastResolvedVersionToken,
			AccountSwitched:  tracker.LastResolvedSwitched || tracker.EverSwitchedInRequest,
		}
		if c != nil {
			c.Set(claudeOAuthAttemptSessionStateKey, state)
			c.Set(claudeOAuthInAttemptRetryKey, false)
		}
		return state, nil
	}

	realAccountSwitch := !isInAttemptSameAccountRetry && prevAccountID != 0 && prevAccountID != account.ID
	legacySwitch := !isInAttemptSameAccountRetry && !hasPrevFromCtx && !isSameAccountRetry && (tracker == nil || tracker.LastAttemptedAccountID == 0) && accountSwitchCountPositive(ctx)
	sameRequestSwitched := realAccountSwitch || legacySwitch

	// 决定是否向原子存储传 forceRotate：
	//   - 同号重试 / 内部重试（isSameAccountRetry）：绝对 false；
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

	// 计算代次 CAS 期望快照（R2-3 / R3-1 / R3-2）：
	//   - 同请求内已提交过解析（含 B->B 重试、内部 400 重试与 A->B / A->B->A failover）：携带本请求上次提交的 (account, gen, version_token)；
	//   - 首次进入解析且选路/开局阶段做过观察：
	//     * 观察到缺失 → ExpectedAbsent=true（阻止双冷启动迟到 A 覆盖已落库的 B/gen1）；
	//     * 观察到现存绑定 → ExpectedAccountID / ExpectedGen / ExpectedVersionToken（阻止迟到或过期前请求覆盖新绑定）。
	var (
		expectedAbsent       bool
		expectedAccID        int64
		expectedGen          int64
		expectedVersionToken string
	)
	if tracker != nil {
		if tracker.LastResolvedGen > 0 {
			expectedAccID = tracker.LastResolvedAccountID
			expectedGen = tracker.LastResolvedGen
			expectedVersionToken = tracker.LastResolvedVersionToken
		} else if tracker.HasObserved {
			if tracker.ObservedAbsent {
				expectedAbsent = true
			} else if tracker.ObservedGen > 0 {
				expectedAccID = tracker.ObservedAccountID
				expectedGen = tracker.ObservedGen
				expectedVersionToken = tracker.ObservedVersionToken
			}
		}
	}

	// 直通模式绑定失效/冷启动保护（R2-5 / R3-4）：
	// 若 enable_metadata_passthrough=true 且为 CountTokens 或冷未验证请求，则冷启动时使用 InitialGen=2，
	// 强制生成新随机 UUID v4 并进入已轮换非直通状态，绝不在绑定过期后盲目恢复旧元数据/旧 SID。
	enableMPT := false
	if s != nil && s.settingService != nil {
		_, enableMPT, _ = s.settingService.GetGatewayForwardingSettings(ctx)
	}
	var initialGen int64 = 1
	if enableMPT && !isEligibleForColdStartPassthrough(rawIdent, account, fp, isCountTokens) {
		initialGen = 2
	}

	var res OutboundSessionResolution
	if s != nil && s.identityService != nil {
		var err error
		res, err = s.identityService.ResolveOutboundSessionIDWithOptions(ctx, account, clientSessionKey, OutboundSessionResolveOptions{
			ForceRotate:          forceRotate,
			ExpectedAbsent:       expectedAbsent,
			ExpectedAccountID:    expectedAccID,
			ExpectedGen:          expectedGen,
			ExpectedVersionToken: expectedVersionToken,
			InitialGen:           initialGen,
		})
		if err != nil {
			return nil, err
		}
	} else {
		res = OutboundSessionResolution{
			SessionID:       generateRandomUUID(),
			Gen:             initialGen,
			VersionToken:    generateRandomUUID(),
			AccountSwitched: sameRequestSwitched || initialGen > 1,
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
		VersionToken:     res.VersionToken,
		AccountSwitched:  switched,
	}
	if tracker != nil {
		tracker.LastAttemptedAccountID = account.ID
		tracker.LastResolvedAccountID = account.ID
		tracker.LastResolvedSessionID = res.SessionID
		tracker.LastResolvedGen = res.Gen
		tracker.LastResolvedVersionToken = res.VersionToken
		tracker.LastResolvedSwitched = switched
		if switched {
			tracker.EverSwitchedInRequest = true
		}
	}
	if c != nil {
		c.Set(claudeOAuthAttemptSessionStateKey, state)
		c.Set(claudeOAuthInAttemptRetryKey, false)
		c.Set(claudeOAuthBlockedAfterSessionResolveKey, false)
	}
	return state, nil
}

// revalidateClaudeOAuthAttemptSessionBeforeDispatch 紧邻上游 httpUpstream.Do / DoWithTLS
// 发包边界调用（在全部阻塞式请求构造、GetOrCreateFingerprintForAccount、GetOutboundMessageAccount、
// SUB2API_DEBUG_GATEWAY_BODY 同步快照写入、TLS 指纹 profile 解析与所有 gin.Context 状态写入均已完成之后）：
//   - 所有同账号内部重试（400 签名/budget 重试、401 token 刷新重试、5xx 重试）与初始 CAS 之后
//     经历过任何阻塞 I/O 或 gin.Context 锁写入的首次尝试均执行最终共享代次 CAS；
//   - 所有 gin.Context 状态读写均在最终 Redis CAS 之前完成，校验与 httpUpstream.DoWithTLS 之间
//     零锁等待、零阻塞调用，彻底消除发包窗口内发送过时 SID 的竞态（R3-1）。
func (s *GatewayService) revalidateClaudeOAuthAttemptSessionBeforeDispatch(
	ctx context.Context,
	c *gin.Context,
	account *Account,
) error {
	inRetry := isClaudeOAuthInAttemptRetry(c)
	blockedAfterResolve := isClaudeOAuthBlockedAfterSessionResolve(c)
	if !inRetry && !blockedAfterResolve {
		return nil
	}
	if account == nil || !account.IsOAuth() || s == nil || s.identityService == nil {
		if c != nil {
			c.Set(claudeOAuthInAttemptRetryKey, false)
			c.Set(claudeOAuthBlockedAfterSessionResolveKey, false)
		}
		return nil
	}
	attemptSession := claudeOAuthAttemptSessionFrom(c)
	if attemptSession == nil {
		if tracker := claudeOAuthRequestSessionTrackerFrom(c); tracker != nil &&
			tracker.LastResolvedAccountID == account.ID && tracker.LastResolvedGen > 0 && tracker.LastResolvedSessionID != "" {
			clientKey := ""
			if ident := claudeOAuthRawSessionIdentityFrom(c); ident != nil {
				clientKey = ident.ClientSessionKey
			}
			attemptSession = &claudeOAuthAttemptSessionState{
				AccountID:        account.ID,
				ClientSessionKey: clientKey,
				OutboundSession:  tracker.LastResolvedSessionID,
				Gen:              tracker.LastResolvedGen,
				VersionToken:     tracker.LastResolvedVersionToken,
				AccountSwitched:  tracker.LastResolvedSwitched || tracker.EverSwitchedInRequest,
			}
		}
	}
	return s.revalidateClaudeOAuthAttemptSessionForDispatch(ctx, c, account, attemptSession)
}

// revalidateClaudeOAuthAttemptSessionForDispatch 在全部阻塞式请求构造（包括 GetOrCreateFingerprintForAccount、
// GetOutboundMessageAccount 等共享缓存查表、调试快照写入与 gin.Context 状态更新）完成后、紧邻上游 HTTP 发包前，
// 执行最终共享代次 CAS 校验（R3-1）；CAS 成功后零 c.Get / c.Set、零锁等待、零 I/O 直接进入 DoWithTLS。
func (s *GatewayService) revalidateClaudeOAuthAttemptSessionForDispatch(
	ctx context.Context,
	c *gin.Context,
	account *Account,
	attemptSession *claudeOAuthAttemptSessionState,
) error {
	inRetry := isClaudeOAuthInAttemptRetry(c)
	blockedAfterResolve := isClaudeOAuthBlockedAfterSessionResolve(c)
	if !inRetry && !blockedAfterResolve {
		return nil
	}
	if account == nil || !account.IsOAuth() || s == nil || s.identityService == nil || attemptSession == nil {
		if c != nil {
			c.Set(claudeOAuthInAttemptRetryKey, false)
			c.Set(claudeOAuthBlockedAfterSessionResolveKey, false)
		}
		return nil
	}
	// 所有 gin.Context 状态写入必须在最终 Redis CAS 之前完成（R3-1），
	// 严禁在 Redis 接受代次之后再获取 Gin keys sync.RWMutex。
	if c != nil {
		c.Set(claudeOAuthAttemptSessionStateKey, attemptSession)
		c.Set(claudeOAuthInAttemptRetryKey, false)
		c.Set(claudeOAuthBlockedAfterSessionResolveKey, false)
	}
	if attemptSession.ClientSessionKey == "" {
		return nil
	}

	res, err := s.identityService.ResolveOutboundSessionIDWithOptions(ctx, account, attemptSession.ClientSessionKey, OutboundSessionResolveOptions{
		ForceRotate:          false,
		ExpectedAccountID:    attemptSession.AccountID,
		ExpectedGen:          attemptSession.Gen,
		ExpectedVersionToken: attemptSession.VersionToken,
	})
	if err != nil {
		return err
	}
	if res.SessionID != attemptSession.OutboundSession ||
		res.Gen != attemptSession.Gen ||
		res.VersionToken != attemptSession.VersionToken {
		return fmt.Errorf("%w: dispatch session binding state diverged", ErrOutboundSessionConflict)
	}
	return nil
}
