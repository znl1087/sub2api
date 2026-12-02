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

// openAIChatPromptCacheOptionsTTL 是 Chat Completions 唯一接受的
// prompt_cache_options.ttl（12h 仅 Responses 支持）。
const openAIChatPromptCacheOptionsTTL = "30m"

// filterOpenAIPromptCacheFieldsForUpstream 按出站账号与出站协议收敛请求体里的
// prompt cache 字段：非官方上游整体剥离；官方上游保留 prompt_cache_retention，
// Responses 是这组字段的原生端点、原样交给上游校验，Chat Completions 再按白名单
// 收敛 prompt_cache_options。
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
	if protocol != openAIPromptCacheOutboundChatCompletions {
		return body, nil
	}
	return filterOpenAIChatPromptCacheOptions(body)
}

// filterOpenAIChatPromptCacheOptions 把 prompt_cache_options 收敛为官方 Chat
// Completions 接受的形态：
//   - 只保留 mode 与 ttl，Responses 专属键（prewarm、comparison_response_id 等）去掉；
//   - ttl 只输出规范小写的 "30m"，其余值移除；
//   - 收敛后为空对象则整个字段删除。
func filterOpenAIChatPromptCacheOptions(body []byte) ([]byte, error) {
	options := gjson.GetBytes(body, "prompt_cache_options")
	if !options.Exists() {
		return body, nil
	}
	kept := map[string]any{}
	if options.IsObject() {
		if mode := options.Get("mode"); mode.Type == gjson.String {
			kept["mode"] = mode.String()
		}
		if ttl := options.Get("ttl"); ttl.Type == gjson.String &&
			strings.EqualFold(strings.TrimSpace(ttl.String()), openAIChatPromptCacheOptionsTTL) {
			kept["ttl"] = openAIChatPromptCacheOptionsTTL
		}
	}
	return setOpenAIPromptCacheOptions(body, kept)
}

func setOpenAIPromptCacheOptions(body []byte, options map[string]any) ([]byte, error) {
	if len(options) == 0 {
		stripped, err := sjson.DeleteBytes(body, "prompt_cache_options")
		if err != nil {
			return nil, fmt.Errorf("strip prompt_cache_options: %w", err)
		}
		return stripped, nil
	}
	filtered, err := sjson.SetBytes(body, "prompt_cache_options", options)
	if err != nil {
		return nil, fmt.Errorf("filter prompt_cache_options: %w", err)
	}
	return filtered, nil
}

// dropOrphanOpenAIChatExplicitCacheMode 用于协议转换后的 Chat 请求体：显式模式
// 关闭了隐式断点，转换若没能把任何 prompt_cache_breakpoint 带到消息内容块上，
// 留下的 mode=explicit 就是一个没有断点、既不读也不写缓存的请求，此时去掉 mode
// 退回隐式缓存。原生 Chat 直转不走这里，客户端自己的显式模式原样保留。
func dropOrphanOpenAIChatExplicitCacheMode(body []byte) ([]byte, error) {
	options := gjson.GetBytes(body, "prompt_cache_options")
	if !options.IsObject() ||
		!strings.EqualFold(strings.TrimSpace(options.Get("mode").String()), "explicit") ||
		openAIChatBodyHasPromptCacheBreakpoint(body) {
		return body, nil
	}
	kept := map[string]any{}
	options.ForEach(func(key, value gjson.Result) bool {
		if key.String() != "mode" {
			kept[key.String()] = value.Value()
		}
		return true
	})
	return setOpenAIPromptCacheOptions(body, kept)
}

// openAIChatBodyHasPromptCacheBreakpoint 判断 Chat 请求体的消息内容块里是否带有
// prompt_cache_breakpoint。
func openAIChatBodyHasPromptCacheBreakpoint(body []byte) bool {
	found := false
	gjson.GetBytes(body, "messages").ForEach(func(_, message gjson.Result) bool {
		content := message.Get("content")
		if !content.IsArray() {
			return true
		}
		content.ForEach(func(_, part gjson.Result) bool {
			marker := part.Get("prompt_cache_breakpoint")
			found = marker.Exists() && marker.Type != gjson.Null
			return !found
		})
		return !found
	})
	return found
}

// stripOpenAIWSPromptCacheFields 对原生 WS response.create 帧应用同一条出站规则：
// 非官方上游剥离 prompt cache 字段，官方上游原样保留。帧通常是扁平的；也兼容把
// 请求包在 response 里的信封形态。
func stripOpenAIWSPromptCacheFields(payload []byte, account *Account) ([]byte, bool, error) {
	if len(payload) == 0 || shouldPreserveOpenAIPromptCacheRetention(account) {
		return payload, false, nil
	}
	changed := false
	for _, prefix := range []string{"", "response."} {
		for _, field := range openAIPromptCacheRequestFields {
			path := prefix + field
			if !gjson.GetBytes(payload, path).Exists() {
				continue
			}
			stripped, err := sjson.DeleteBytes(payload, path)
			if err != nil {
				return nil, false, fmt.Errorf("strip websocket %s: %w", path, err)
			}
			payload = stripped
			changed = true
		}
	}
	return payload, changed, nil
}
