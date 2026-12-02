package service

import (
	"fmt"
	"strings"

	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

// prompt_cache_retention / prompt_cache_options 的出站规则。
//
// 只有官方 OpenAI Platform（APIKey + 官方 base_url）认这两个字段；Codex OAuth、
// Grok、国产兼容供应商与自定义中转收到会直接 400。是否保留只取决于出站账号与
// 出站协议，与客户端 UA、入站协议无关，所有出口共用这里的判定。

type openAIPromptCacheOutboundProtocol int

const (
	openAIPromptCacheOutboundResponses openAIPromptCacheOutboundProtocol = iota
	openAIPromptCacheOutboundChatCompletions
)

var openAIPromptCacheRequestFields = []string{"prompt_cache_retention", "prompt_cache_options"}

// openAIPromptCacheOptionsTTLSupported 判断 prompt_cache_options.ttl 在目标端点
// 是否合法。Responses 是这组字段的原生端点，取值交给官方上游校验；Chat
// Completions 只接受 30m（12h 仅 Responses 支持），其余值不透传。
func openAIPromptCacheOptionsTTLSupported(protocol openAIPromptCacheOutboundProtocol, ttl gjson.Result) bool {
	if protocol == openAIPromptCacheOutboundResponses {
		return true
	}
	return ttl.Type == gjson.String && strings.EqualFold(strings.TrimSpace(ttl.String()), "30m")
}

// filterOpenAIPromptCacheFieldsForUpstream 按出站账号与出站协议收敛请求体里的
// prompt cache 字段：非官方上游整体剥离；官方上游保留 prompt_cache_retention，
// 并去掉目标端点不认的 prompt_cache_options.ttl（其余选项原样保留）。
func filterOpenAIPromptCacheFieldsForUpstream(body []byte, account *Account, protocol openAIPromptCacheOutboundProtocol) ([]byte, error) {
	if len(body) == 0 {
		return body, nil
	}
	if !shouldPreserveOpenAIPromptCacheRetention(account) {
		for _, field := range openAIPromptCacheRequestFields {
			if !gjson.GetBytes(body, field).Exists() {
				continue
			}
			stripped, err := sjson.DeleteBytes(body, field)
			if err != nil {
				return nil, fmt.Errorf("strip %s: %w", field, err)
			}
			body = stripped
		}
		return body, nil
	}

	ttl := gjson.GetBytes(body, "prompt_cache_options.ttl")
	if !ttl.Exists() || openAIPromptCacheOptionsTTLSupported(protocol, ttl) {
		return body, nil
	}
	stripped, err := sjson.DeleteBytes(body, "prompt_cache_options.ttl")
	if err != nil {
		return nil, fmt.Errorf("strip prompt_cache_options.ttl: %w", err)
	}
	if options := gjson.GetBytes(stripped, "prompt_cache_options"); options.IsObject() && len(options.Map()) == 0 {
		if stripped, err = sjson.DeleteBytes(stripped, "prompt_cache_options"); err != nil {
			return nil, fmt.Errorf("strip prompt_cache_options: %w", err)
		}
	}
	return stripped, nil
}
