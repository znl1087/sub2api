// Package firstparty 实现 Claude Code 的第一方出站信封与缓存形态。
//
// 语义逐条移植自 claude-relay-rs 的 `src/wire/mod.rs`、`src/rewrite/{cch,system,cache,order,billing,diagnostics}.rs`
// （分支 `znl1087/cch-integration` = PR #3、`znl1087/cache-shape` = PR #5）。
// 金标准是真机抓包 `sandbox332/ev/cap_fp/01.json`（claude-cli 2.1.332 +
// `_CLAUDE_CODE_ASSUME_FIRST_PARTY_BASE_URL=1`）。
//
// 两档姿态整组互斥：第一方姿态发 5 个检测头 + 3 个 beta + 全部计费字段 +
// 顶层 `diagnostics`，代理姿态一个字节都不加（与旧行为逐字节相同）。
package firstparty

import "strings"

// Envelope 是出站信封姿态。
type Envelope int

const (
	// EnvelopeFirstParty 是真机第一方形态。
	EnvelopeFirstParty Envelope = iota
	// EnvelopeProxy 是第三方（代理）形态，等价于本仓旧行为。
	EnvelopeProxy
)

// EnvelopeEnv 是配置取值用的环境变量名。
const EnvelopeEnv = "RELAY_ENVELOPE"

// ParseEnvelope 解析配置值。空 / first_party / 1 / true / on 取第一方，
// proxy / third_party / 0 / false / off 取代理；认不出的取值 ok=false，调用方按缺省走。
func ParseEnvelope(value string) (Envelope, bool) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "", "first_party", "firstparty", "1", "true", "on":
		return EnvelopeFirstParty, true
	case "proxy", "third_party", "thirdparty", "0", "false", "off":
		return EnvelopeProxy, true
	default:
		return EnvelopeFirstParty, false
	}
}

// IsFirstParty 报告是否为第一方姿态。
func (e Envelope) IsFirstParty() bool { return e == EnvelopeFirstParty }

// FirstPartyHeaders 是只有第一方形态才发的 5 个检测头，大小写即线上真实形态。
//
// 落点全部在 `x-app` 之后、`Connection` 之前（真机抓包 ev/cap_fp/01.json）。
var FirstPartyHeaders = [5]string{
	"x-claude-1p-request-class",
	"x-claude-code-prompt-id",
	"x-claude-code-request-class",
	"x-claude-code-sandy-plover",
	"x-client-request-id",
}

// FirstPartyOptionalHeaders 是第一方专属但不属于必发清单的三项（子代理轮 / 上一轮工具耗时）。
//
// 中转没有工具耗时来源，客户端给了才透传。位次依次落在 `x-claude-1p-request-class`
// 之后、`x-claude-code-prompt-id` 之前。
var FirstPartyOptionalHeaders = [3]string{
	"x-claude-code-agent-id",
	"x-claude-code-agent-type",
	"x-claude-code-prev-tool-durations",
}

// WireOrder 是真机 wire 顺序，共 30 项，大小写即线上真实形态。
//
// 前 26 项是 undici `Headers` 的 ASCII 排序结果，尾部 4 项由 Node 的 http 传输层固定追加。
// `Authorization` 与 `x-api-key` 二选一：前者给 OAuth，后者给 api-key。
var WireOrder = [30]string{
	"Accept",
	"Authorization",
	"Content-Type",
	"User-Agent",
	"X-Claude-Code-Session-Id",
	"X-Stainless-Arch",
	"X-Stainless-Lang",
	"X-Stainless-OS",
	"X-Stainless-Package-Version",
	"X-Stainless-Retry-Count",
	"X-Stainless-Runtime",
	"X-Stainless-Runtime-Version",
	"X-Stainless-Timeout",
	"anthropic-beta",
	"anthropic-dangerous-direct-browser-access",
	"anthropic-version",
	"x-api-key",
	"x-app",
	"x-claude-1p-request-class",
	"x-claude-code-agent-id",
	"x-claude-code-agent-type",
	"x-claude-code-prev-tool-durations",
	"x-claude-code-prompt-id",
	"x-claude-code-request-class",
	"x-claude-code-sandy-plover",
	"x-client-request-id",
	"Connection",
	"Host",
	"Accept-Encoding",
	"Content-Length",
}

// Passthrough 是客户端可透传的头白名单（小写），共 21 项。
var Passthrough = [21]string{
	"accept",
	"accept-language",
	"authorization",
	"content-type",
	"user-agent",
	"x-app",
	"x-claude-code-session-id",
	"x-client-request-id",
	"x-stainless-arch",
	"x-stainless-helper-method",
	"x-stainless-lang",
	"x-stainless-os",
	"x-stainless-package-version",
	"x-stainless-retry-count",
	"x-stainless-runtime",
	"x-stainless-runtime-version",
	"x-stainless-timeout",
	"anthropic-beta",
	"anthropic-dangerous-direct-browser-access",
	"anthropic-version",
	"sec-fetch-mode",
}

// OrderFor 返回该姿态下允许出现在 wire 上的头名，顺序即写出顺序。
//
// 代理姿态把第一方专属的 8 项剔掉，其余顺序与第一方姿态完全一致——两姿态之间
// 只有「多/少这 8 项」一个差别，不会出现位置漂移。
func OrderFor(envelope Envelope) []string {
	out := make([]string, 0, len(WireOrder))
	for _, name := range WireOrder {
		if !envelope.IsFirstParty() && IsFirstPartyHeader(name) {
			continue
		}
		out = append(out, name)
	}
	return out
}

// IsFirstPartyHeader 报告该头是否属于第一方专属（必发 5 项与子代理可选 3 项都算）。
func IsFirstPartyHeader(name string) bool {
	for _, want := range FirstPartyHeaders {
		if strings.EqualFold(want, name) {
			return true
		}
	}
	for _, want := range FirstPartyOptionalHeaders {
		if strings.EqualFold(want, name) {
			return true
		}
	}
	return false
}

// IsPassthrough 报告该头是否允许从客户端透传。
func IsPassthrough(name string) bool {
	for _, allowed := range Passthrough {
		if strings.EqualFold(allowed, name) {
			return true
		}
	}
	return false
}

// WireCasing 把任意形态的头名映射到 wire 大小写；不在表内则原样返回。
func WireCasing(name string) string {
	for _, want := range WireOrder {
		if strings.EqualFold(want, name) {
			return want
		}
	}
	return name
}

// ValidClass 报告客户端自报的类别值能不能直接上 wire。
//
// 真机取值不是纯标识符（`extension:example`、`blocking-subagent` 都有），所以放行
// 全部可见 ASCII，只挡会破坏头语法与 JSON 的空格、双引号、反斜杠。
func ValidClass(value string) bool {
	if value == "" || len(value) > 64 {
		return false
	}
	for i := 0; i < len(value); i++ {
		b := value[i]
		if b <= 0x20 || b >= 0x7f || b == '"' || b == '\\' {
			return false
		}
	}
	return true
}
