package firstparty

import (
	"fmt"
	"strings"
)

// 请求体顶层键序。
//
// 上游按字段顺序算前缀缓存，同样的对话顺序不同就算不出同一前缀，缓存全废。
// 真机 CLI 的键序是固定的（见 KeyOrder），改写后必须按它重排。
//
// 重排走原始字节切片，不重新序列化值——`1.0` 不能变成 `1`，`64000` 不能变成
// `64000.0`，否则字节级比对立刻露馅。

// KeyOrder 是真机请求体的顶层键序。未知键保持原相对顺序追加在尾部。
//
// `diagnostics` 只有第一方姿态才发，所以它的位置只在 KeyOrderFor 的第一方结果里
// 生效——代理姿态把它当未知键追加在尾部，与引入这个字段之前逐字节相同。
var KeyOrder = []string{
	"model",
	"messages",
	"system",
	"tools",
	"metadata",
	"max_tokens",
	"thinking",
	"context_management",
	"safeguards",
	"output_config",
	// 真机只有 Haiku + thinking disabled 会带 `temperature`，位置在 `thinking`
	// 与 `diagnostics` 之间。
	"temperature",
	"diagnostics",
	"stream",
}

// KeyOrderFor 返回该姿态下的键序。代理姿态把 `diagnostics` 摘掉（旧行为：它是
// 未知键，落到尾部）。
func KeyOrderFor(envelope Envelope) []string {
	out := make([]string, 0, len(KeyOrder))
	for _, key := range KeyOrder {
		if !envelope.IsFirstParty() && key == "diagnostics" {
			continue
		}
		out = append(out, key)
	}
	return out
}

// Reorder 按 KeyOrder 重排顶层键。非对象或解析失败时原样返回。
func Reorder(body []byte) []byte {
	pairs, ok := splitTopLevel(body)
	if !ok {
		return body
	}
	ordered := make([][2][]byte, 0, len(pairs))
	for _, key := range KeyOrder {
		for _, pair := range pairs {
			if string(pair[0]) == key {
				ordered = append(ordered, pair)
				break
			}
		}
	}
	for _, pair := range pairs {
		dup := false
		for _, have := range ordered {
			if string(have[0]) == string(pair[0]) {
				dup = true
				break
			}
		}
		if !dup {
			ordered = append(ordered, pair)
		}
	}

	out := make([]byte, 0, len(body)+8)
	out = append(out, '{')
	for i, pair := range ordered {
		if i > 0 {
			out = append(out, ',')
		}
		out = pushJSONString(out, string(pair[0]))
		out = append(out, ':')
		out = append(out, pair[1]...)
	}
	out = append(out, '}')
	return out
}

// splitTopLevel 把顶层对象切成 (键, 原始值字节)。不是对象时 ok=false。
//
// 只认顶层：嵌套的 `{`/`[` 靠深度计数跳过，字符串内的括号和转义靠状态机跳过。
func splitTopLevel(body []byte) ([][2][]byte, bool) {
	i := skipWS(body, 0)
	if i >= len(body) || body[i] != '{' {
		return nil, false
	}
	i = skipWS(body, i+1)

	pairs := make([][2][]byte, 0, 8)
	if i < len(body) && body[i] == '}' {
		return pairs, true
	}
	for {
		key, next, ok := readJSONString(body, i)
		if !ok {
			return nil, false
		}
		i = skipWS(body, next)
		if i >= len(body) || body[i] != ':' {
			return nil, false
		}
		i = skipWS(body, i+1)

		start := i
		depth := 0
		for {
			if i >= len(body) {
				return nil, false
			}
			switch body[i] {
			case '"':
				_, next, ok := readJSONString(body, i)
				if !ok {
					return nil, false
				}
				i = next
			case '{', '[':
				depth++
				i++
			case '}', ']':
				if depth == 0 {
					goto end
				}
				depth--
				i++
			case ',':
				if depth == 0 {
					goto end
				}
				i++
			default:
				i++
			}
		}
	end:
		pairs = append(pairs, [2][]byte{key, body[start:i]})
		if i >= len(body) {
			return nil, false
		}
		switch body[i] {
		case ',':
			i = skipWS(body, i+1)
		case '}':
			return pairs, true
		default:
			return nil, false
		}
	}
}

func skipWS(body []byte, i int) int {
	for i < len(body) {
		switch body[i] {
		case ' ', '\t', '\n', '\r':
			i++
		default:
			return i
		}
	}
	return i
}

// readJSONString 读一个 JSON 字符串字面量，返回 (解码后的内容, 结束位置)。
func readJSONString(body []byte, start int) ([]byte, int, bool) {
	if start >= len(body) || body[start] != '"' {
		return nil, 0, false
	}
	out := make([]byte, 0, 16)
	for i := start + 1; i < len(body); i++ {
		switch body[i] {
		case '"':
			return out, i + 1, true
		case '\\':
			if i+1 >= len(body) {
				return nil, 0, false
			}
			esc := body[i+1]
			i++
			switch esc {
			case '"':
				out = append(out, '"')
			case '\\':
				out = append(out, '\\')
			case '/':
				out = append(out, '/')
			case 'b':
				out = append(out, 0x08)
			case 'f':
				out = append(out, 0x0c)
			case 'n':
				out = append(out, '\n')
			case 'r':
				out = append(out, '\r')
			case 't':
				out = append(out, '\t')
			case 'u':
				if i+5 > len(body) {
					return nil, 0, false
				}
				var code uint32
				if _, err := fmt.Sscanf(string(body[i+1:i+5]), "%04x", &code); err != nil {
					return nil, 0, false
				}
				i += 4
				// 代理对：紧跟的低位代理合成一个字符。
				if code >= 0xD800 && code < 0xDC00 && i+1 < len(body) && body[i+1] == '\\' && i+7 <= len(body) {
					var low uint32
					if _, err := fmt.Sscanf(string(body[i+3:i+7]), "%04x", &low); err == nil && low >= 0xDC00 && low < 0xE000 {
						code = 0x10000 + (code-0xD800)<<10 + (low - 0xDC00)
						i += 6
					}
				}
				out = append(out, string(rune(code))...)
			default:
				out = append(out, esc)
			}
		default:
			out = append(out, body[i])
		}
	}
	return nil, 0, false
}

// pushJSONString 写一个转义后的 JSON 字符串。只转义必须转义的字符。
func pushJSONString(out []byte, s string) []byte {
	out = append(out, '"')
	for i := 0; i < len(s); i++ {
		switch b := s[i]; b {
		case '"':
			out = append(out, '\\', '"')
		case '\\':
			out = append(out, '\\', '\\')
		case '\n':
			out = append(out, '\\', 'n')
		case '\r':
			out = append(out, '\\', 'r')
		case '\t':
			out = append(out, '\\', 't')
		default:
			if b <= 0x1f {
				out = append(out, fmt.Sprintf("\\u%04x", b)...)
				continue
			}
			out = append(out, b)
		}
	}
	return append(out, '"')
}

// HasKey 报告顶层是否有该键（粗判，用于门控）。
func HasKey(body []byte, key string) bool {
	return strings.Contains(string(body), `"`+key+`":`)
}
