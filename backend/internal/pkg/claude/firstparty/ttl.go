package firstparty

import (
	"strings"
)

// 缓存 TTL 决策链。
//
// 照真机 `XVn` / `tWe` / `khe` 的原文实现，顺序不能改：
//
//  1. `FORCE_PROMPT_CACHING_5M` → 5m
//  2. `CLAUDE_CODE_PROMPT_CACHE_TTL`（主循环）或 `CLAUDE_CODE_SUBAGENT_PROMPT_CACHE_TTL`（其它）
//  3. settings `promptCacheTtl` / `subagentPromptCacheTtl`（中转侧等价物 `RELAY_*`）
//  4. agent frontmatter `cacheTtl`（非 overage 时的 `1h`；等价物 = 入站自带的 1h 断点）
//  5. `ENABLE_PROMPT_CACHING_1H`（Bedrock 另有 `ENABLE_PROMPT_CACHING_1H_BEDROCK`）
//  6. 兜底：非订阅者 `5m`；订阅者且主循环 → `1h`
//
// `khe()` 的 `CLAUDE_CODE_MESSAGES_PROMPT_CACHE_TTL==="5m"` 只压消息侧断点，系统块不受影响。

// TTL 档位。`5m` 在线上**不写** `ttl` 字段（真机 `Mce({ttl:undefined})` 就是这个形态）。
// 档位序：Short5m < Long1h，所以 max 是更长的档、min 是更短的档。
type TTL int

const (
	// TTLShort5m 是缺省档，线上不写 `ttl` 字段。
	TTLShort5m TTL = iota
	// TTLLong1h 是 1h 档，线上写 `"ttl":"1h"`。
	TTLLong1h
)

// Wire 返回线上 `ttl` 取值；`5m` 是缺省档，不写字段。
func (t TTL) Wire() (string, bool) {
	if t == TTLLong1h {
		return OneHourTTL, true
	}
	return "", false
}

// IsLong 报告是否为 1h 档。
func (t TTL) IsLong() bool { return t == TTLLong1h }

func parseTTL(value string) (TTL, bool) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "5m":
		return TTLShort5m, true
	case "1h":
		return TTLLong1h, true
	default:
		return TTLShort5m, false
	}
}

// TTLInputs 是决策输入。
type TTLInputs struct {
	// Subagent 表示子代理轮。原文按 querySource 是否在主循环白名单里分叉，子代理不在。
	Subagent bool
	// InboundLong 表示入站请求自己带了 1h 断点（= 客户端 frontmatter / settings 的等价物）。
	InboundLong bool
	// Subscriber 表示账号是订阅者（OAuth / setup-token）。
	Subscriber bool
	// Bedrock 表示上游是 Bedrock：第 5 档的 `ENABLE_PROMPT_CACHING_1H_BEDROCK` 只在这一档生效。
	Bedrock bool
	// Overage 表示账号在用 overage 额度：第 4 档的 frontmatter `1h` 不被吸收。
	Overage bool
}

// Env 是环境变量读取函数。
type Env func(string) string

func truthy(value string) bool {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "", "0", "false", "off":
		return false
	default:
		return true
	}
}

// TTLPlan 是系统块与消息块各自的 TTL。
type TTLPlan struct {
	// System 是系统块用的 TTL（`ny`）。
	System TTL
	// Marker 是消息块用的 TTL（`fu`，再被 `khe()` 压一次）。
	Marker TTL
}

// ResolveTTL 按决策链定 TTL。第 1–6 步依次求值，先命中先返回。
func ResolveTTL(env Env, inputs TTLInputs) TTLPlan {
	ttl := ttlChain(env, inputs)
	// `khe()`：只压消息侧，系统块照旧。
	marker := ttl
	if strings.EqualFold(strings.TrimSpace(env("CLAUDE_CODE_MESSAGES_PROMPT_CACHE_TTL")), "5m") {
		marker = TTLShort5m
	}
	return TTLPlan{System: ttl, Marker: marker}
}

func ttlChain(env Env, inputs TTLInputs) TTL {
	// 1
	if truthy(env("FORCE_PROMPT_CACHING_5M")) {
		return TTLShort5m
	}
	// 2
	name := "CLAUDE_CODE_PROMPT_CACHE_TTL"
	if inputs.Subagent {
		name = "CLAUDE_CODE_SUBAGENT_PROMPT_CACHE_TTL"
	}
	if ttl, ok := parseTTL(env(name)); ok {
		return ttl
	}
	// 3
	setting := "RELAY_PROMPT_CACHE_TTL"
	if inputs.Subagent {
		setting = "RELAY_SUBAGENT_PROMPT_CACHE_TTL"
	}
	if ttl, ok := parseTTL(env(setting)); ok {
		return ttl
	}
	// 4：agent frontmatter（`1h` 且非 overage 才吸收）。入站的 1h 断点是它的等价物。
	if inputs.InboundLong && !inputs.Overage {
		return TTLLong1h
	}
	// 5：Bedrock 专用开关只在 Bedrock 档生效。
	if truthy(env("ENABLE_PROMPT_CACHING_1H")) ||
		(inputs.Bedrock && truthy(env("ENABLE_PROMPT_CACHING_1H_BEDROCK"))) {
		return TTLLong1h
	}
	// `tWe`：overage 账号不落到订阅者兜底，直接 5m。
	if inputs.Overage {
		return TTLShort5m
	}
	// 6：订阅者的主循环白名单才给 1h；子代理不在白名单里。
	if inputs.Subscriber && !inputs.Subagent {
		return TTLLong1h
	}
	return TTLShort5m
}
