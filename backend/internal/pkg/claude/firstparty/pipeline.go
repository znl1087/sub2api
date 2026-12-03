package firstparty

import (
	"crypto/rand"
	"fmt"
	"strings"

	"github.com/tidwall/gjson"
)

// 第一方信封改写管线。
//
// 只做 sub2api 现在缺的部分，顺序照真机：
//
//  1. 轮次与 prompt id 先定下来（prompt id 头体同源）
//  2. 客户端自己签过 billing 块时保留 system，只补字段；否则重切 system
//  3. 缓存断点按真机算法放（尾部 → 系统块）
//  4. 计费字段定形（子代理/主线程），`cch` 归一成占位符
//  5. 版本同步 + 指纹按最终 body 重算
//  6. `diagnostics`
//  7. 键序重排，最后对最终字节重算 `cch`

// Options 是改写所需的上下文。
type Options struct {
	// Version 是 UA 里的客户端版本，用于 billing 块。
	Version string
	// Identity 是身份句，取自版本 profile。
	Identity string
	// Expansion 是通用扩充段，空则用内置。
	Expansion string
	// ExpansionOmitted 表示不要扩充段（Fable 5 会拒），此时 Expansion 被忽略。
	ExpansionOmitted bool
	// PromptID 是本轮的 `cc_prompt_id`；空则现生一个。
	PromptID string
	// PreviousMessageID 是本会话上一条回复的 id，写进 `diagnostics`。
	PreviousMessageID string
	// SuppressPreviousMessageID 为 true（账号切换场景）时，强制将 diagnostics.previous_message_id
	// 置为 null，禁止沿用入站已有 diagnostics 或从历史 assistant 消息/header 回填上一账号的 msg_id。
	SuppressPreviousMessageID bool
	// Subagent 表示子代理轮。
	Subagent bool
	// TurnIndex 强制指定 `cc_turn_index`；空则按 body 自己数。
	TurnIndex string
	// DefaultTools 表示客户端发的是默认工具集（决定 `advanced-tool-use` beta）。
	DefaultTools bool
	// PermissionAuto 表示 auto 权限模式（决定 `dangerous-tool-use`/`afk-mode` beta）。
	PermissionAuto bool
	// Subscriber 表示账号是订阅者（OAuth / setup-token），参与 TTL 兜底。
	Subscriber bool
	// Bedrock 表示上游是 Bedrock。
	Bedrock bool
	// Overage 表示账号在用 overage 额度。
	Overage bool
	// ScopeRefused 表示上游拒过 `scope`，降级为不带。
	ScopeRefused bool
	// AllowHistory 是 cache_history 开关，只挡消息侧断点。
	AllowHistory bool
	// Env 是环境变量读取函数，nil 时读进程环境。
	Env Env
}

// Result 是改写结果。
type Result struct {
	// Body 是出站字节。
	Body []byte
	// PromptID 是本轮 `cc_prompt_id`，出站头要用同一个值。
	PromptID string
	// Thinking 表示最终 body 里 thinking 是否开着。
	Thinking bool
	// OneHour 表示出站 body 里是否带了 1h 缓存断点。
	OneHour bool
	// PermissionAuto 表示客户端是不是 auto 权限模式。
	PermissionAuto bool
	// DefaultTools 表示客户端发的是不是默认工具集。
	DefaultTools bool
	// SystemRewritten 表示 system 是本次切出来的（可以按固定下标盖章）。
	SystemRewritten bool
}

// NewPromptID 生成一个 UUIDv4 形态的 prompt id。
func NewPromptID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "00000000-0000-4000-8000-000000000000"
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// ThinkingEnabled 报告 body 里 thinking 是否开着（真机 `Co.type !== "disabled"`）。
func ThinkingEnabled(body []byte) bool {
	kind := gjson.GetBytes(body, "thinking.type").String()
	return kind != "" && kind != "disabled"
}

// Apply 按第一方形态改写 body。入参不是 JSON 对象时原样返回。
func Apply(body []byte, opts Options) (Result, error) {
	result := Result{Body: body}
	if !gjson.ParseBytes(body).IsObject() {
		return result, nil
	}
	env := opts.Env
	if env == nil {
		env = Getenv
	}
	promptID := strings.TrimSpace(opts.PromptID)
	if promptID == "" {
		promptID = NewPromptID()
	}
	turnIndex := strings.TrimSpace(opts.TurnIndex)
	if turnIndex == "" {
		turnIndex = TurnIndex(body)
	}
	result.PromptID = promptID

	expansion := opts.Expansion
	if strings.TrimSpace(expansion) == "" && !opts.ExpansionOmitted {
		expansion = ExpansionPrompt
	}

	out := body
	// 体里已带真机签的 billing 块 = 客户端本身就是 CLI：保留原 system，只由后面的
	// 刷新重算指纹（全量伪装会破坏它的 prompt cache 前缀）。
	rewritten := !HasAttributionMarker(out) && strings.TrimSpace(opts.Identity) != ""
	if rewritten {
		out = RewriteSystem(out, SystemRewriteOptions{
			Version:      opts.Version,
			Identity:     opts.Identity,
			Expansion:    expansion,
			PromptID:     promptID,
			Subagent:     opts.Subagent,
			TurnIndex:    turnIndex,
			FirstParty:   true,
			ScopeRefused: opts.ScopeRefused,
			OmitStatic:   opts.ExpansionOmitted,
		})
	}
	result.SystemRewritten = rewritten

	// 归一化之后才有真值。
	result.Thinking = ThinkingEnabled(out)
	result.PermissionAuto = opts.PermissionAuto || gjson.GetBytes(out, "safeguards").Exists()
	result.DefaultTools = opts.DefaultTools || len(gjson.GetBytes(out, "tools").Array()) >= 14

	plan := CachePlan{
		SystemTTL:          TTLShort5m,
		MarkerTTL:          TTLShort5m,
		Scope:              Scope(opts.ScopeRefused),
		TopLevel:           opts.Subagent,
		Subagent:           opts.Subagent,
		CachingOff:         CachingOff(gjson.GetBytes(out, "model").String(), env),
		SuppressSharedHead: false,
	}
	if !plan.CachingOff {
		ttlPlan := ResolveTTL(env, TTLInputs{
			Subagent:    opts.Subagent,
			InboundLong: WantsOneHour(out),
			Subscriber:  opts.Subscriber,
			Bedrock:     opts.Bedrock,
			Overage:     opts.Overage,
		})
		plan.SystemTTL = ttlPlan.System
		plan.MarkerTTL = ttlPlan.Marker
	}
	out = PlaceFirstParty(out, &plan, rewritten, opts.AllowHistory)

	// 客户端自签的块里缺第一方字段就补齐，并把旧 `cch` 归零等后面重算。
	out = StampFirstParty(out, promptID, opts.Subagent, turnIndex)
	// 先把计费版本与出站 UA 同步，再按最终 body 重算指纹。
	out = SyncVersion(out, opts.Version)
	out = RefreshAttribution(out)
	out = ApplyDiagnosticsWithOptions(out, opts.PreviousMessageID, opts.SuppressPreviousMessageID)

	result.OneHour = HasLongTTL(out)
	out = Reorder(out)
	// 最后一步：对最终出站字节重算 `cch`（占位符在就写）。
	// 避免原地改写调用方传入的原始 body 切片（防止 failover 复用原始 body 时被污染）。
	if len(out) > 0 && len(body) > 0 && &out[0] == &body[0] {
		out = append([]byte(nil), out...)
	}
	ApplyCCH(out)
	result.Body = out
	return result, nil
}

// ShapeBetas 按姿态与凭据整形 beta 列表。
//
// 代理姿态一个字节不动。第一方姿态按锚点与凭据类型补项，`thinking` 为假时跳过
// thinking 专属那一个。
func ShapeBetas(envelope Envelope, flavor Flavor, betas []string, thinking, oneHour, permissionAuto, defaultTools bool) []string {
	if !envelope.IsFirstParty() {
		return betas
	}
	out := append([]string(nil), betas...)
	// `advanced-tool-use` 只在客户端发默认那套 14 个工具时出现。
	if !defaultTools {
		out = dropBeta(out, "advanced-tool-use-2025-11-20")
	}
	// api-key 真机不发 `oauth-2025-04-20`。`extended-cache-ttl` 由 TTL 决定而不是凭据。
	if flavor == FlavorAPIKey {
		out = dropBeta(out, "oauth-2025-04-20")
	}
	// `extended-cache-ttl` 只在出站真的带 1h 断点时发。
	if !oneHour {
		out = dropBeta(out, "extended-cache-ttl-2025-04-11")
	}
	// 这两项跟着 `safeguards` 走：客户端在 auto 权限模式下才发。
	if !permissionAuto {
		out = dropBeta(out, "dangerous-tool-use-2026-09-03")
		out = dropBeta(out, "afk-mode-2026-01-31")
	}
	for _, anchor := range betaAnchors {
		beta, after := anchor[0], anchor[1]
		if !thinking && strings.HasPrefix(beta, "thinking-") {
			continue
		}
		// bypass 场景没有 `dangerous-tool-use` 锚点，真机把它排在 TTL 之前。
		if !containsBeta(out, after) && strings.HasPrefix(beta, "thinking-") {
			out = insertBetaBefore(out, "extended-cache-ttl-2025-04-11", beta)
			continue
		}
		out = insertBetaAfter(out, after, beta)
	}
	if flavor == FlavorOauth {
		// tool-provenance 跟在 `claude-code`、版本 beta、scope 三者中位置最靠后的那项后面。
		anchor := betaAnchors[0][0]
		best := -1
		for _, candidate := range toolProvenanceAnchors {
			if at := indexBeta(out, candidate); at > best {
				best = at
				anchor = candidate
			}
		}
		out = insertBetaAfter(out, anchor, OauthOnlyBeta)
	}
	// 末尾那项与锚点无关：真机就是最后 push。
	if !containsBeta(out, LastBeta) {
		out = append(out, LastBeta)
	}
	return out
}

// Flavor 是凭据类型。真机的第一方 beta 集合与位次按它分叉。
type Flavor int

const (
	// FlavorOauth 是 OAuth / setup-token。
	FlavorOauth Flavor = iota
	// FlavorAPIKey 是 api-key。
	FlavorAPIKey
)

// OauthOnlyBeta 是 OAuth 专属 beta。
const OauthOnlyBeta = "tool-provenance-2026-10-26"

// LastBeta 是恒在末尾的 beta。
const LastBeta = "cache-diagnosis-2026-04-07"

// betaAnchors 是「beta → 插在谁之后」的锚点表（不是绝对下标：锚点后的位置会随
// 凭据类型整体后移）。
var betaAnchors = [][2]string{
	{"prompt-caching-scope-2026-01-05", "context-management-2025-06-27"},
	{"thinking-binding-controls-2026-08-01", "dangerous-tool-use-2026-09-03"},
}

// toolProvenanceAnchors 是 `tool-provenance` 可以跟的锚点，实际取最靠后的那一个。
var toolProvenanceAnchors = []string{
	"claude-code-20250219",
	"per-turn-control-2026-07-01",
	"mid-conversation-tool-changes-2026-07-01",
	"prompt-caching-scope-2026-01-05",
}

func containsBeta(betas []string, beta string) bool {
	return indexBeta(betas, beta) >= 0
}

func indexBeta(betas []string, beta string) int {
	for i, have := range betas {
		if have == beta {
			return i
		}
	}
	return -1
}

func dropBeta(betas []string, beta string) []string {
	out := betas[:0]
	for _, have := range betas {
		if have != beta {
			out = append(out, have)
		}
	}
	return out
}

// insertBetaAfter 把 beta 插到 after 之后；after 不在列表里时退到末尾。
func insertBetaAfter(betas []string, after, beta string) []string {
	if containsBeta(betas, beta) {
		return betas
	}
	at := indexBeta(betas, after)
	if at < 0 {
		return append(betas, beta)
	}
	out := make([]string, 0, len(betas)+1)
	out = append(out, betas[:at+1]...)
	out = append(out, beta)
	return append(out, betas[at+1:]...)
}

// insertBetaBefore 把 beta 插到 before 之前；before 不在列表里时退到末尾。
func insertBetaBefore(betas []string, before, beta string) []string {
	if containsBeta(betas, beta) {
		return betas
	}
	at := indexBeta(betas, before)
	if at < 0 {
		return append(betas, beta)
	}
	out := make([]string, 0, len(betas)+1)
	out = append(out, betas[:at]...)
	out = append(out, beta)
	return append(out, betas[at:]...)
}
