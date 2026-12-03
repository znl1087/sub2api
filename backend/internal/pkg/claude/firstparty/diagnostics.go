package firstparty

import (
	"encoding/json"
	"strings"

	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

// body 顶层 `diagnostics` 字段。
//
// 真机只在第一方 host 上发（`jL()` = 缓存诊断门），键序落在 `output_config` 之后、
// `stream` 之前，值形如 `{"previous_message_id":<msg_id|null>}`。中转每次请求都满足
// 门控（姿态开着即恒真），所以姿态开着一律发。

// maxMessageIDLen 是假 assistant 消息的 id 长度上限：真机正则是 `msg_` + 1..=64 个
// `[A-Za-z0-9_]`。
const maxMessageIDLen = 68

// IsMessageID 报告是否真机认的 `msg_` id。
func IsMessageID(id string) bool {
	rest, ok := strings.CutPrefix(id, "msg_")
	if !ok || rest == "" || len(id) > maxMessageIDLen {
		return false
	}
	for i := 0; i < len(rest); i++ {
		c := rest[i]
		lower := c >= 'a' && c <= 'z'
		upper := c >= 'A' && c <= 'Z'
		digit := c >= '0' && c <= '9'
		if !lower && !upper && !digit && c != '_' {
			return false
		}
	}
	return true
}

// PreviousMessageID 返回历史里最后一条可当 `previous_message_id` 的 assistant 消息 id。
//
// 从尾部往前找，取第一条合格的：role 是 assistant、不是 API 错误消息、不是虚拟消息、
// id 形如 `msg_...`。
func PreviousMessageID(body []byte) string {
	messages := gjson.GetBytes(body, "messages")
	if !messages.IsArray() {
		return ""
	}
	arr := messages.Array()
	for i := len(arr) - 1; i >= 0; i-- {
		msg := arr[i]
		if msg.Get("role").String() != "assistant" {
			continue
		}
		if msg.Get("isApiErrorMessage").Bool() || msg.Get("isVirtual").Bool() {
			continue
		}
		if id := msg.Get("id").String(); IsMessageID(id) {
			return id
		}
	}
	return ""
}

// ApplyDiagnostics 按真机键序写入 `diagnostics`。已有该键时不覆盖。
//
// `fallback` 是本会话上一条回复的 id，body 里没有可用 id 时用它。
func ApplyDiagnostics(body []byte, fallback string) []byte {
	return ApplyDiagnosticsWithOptions(body, fallback, false)
}

// ApplyDiagnosticsWithOptions 在 ApplyDiagnostics 基础上支持 suppressPrevious：
// 当 suppressPrevious=true（如跨号切换/failover）时，强制清空/置空 diagnostics.previous_message_id，
// 绝不沿用入站 body 已有 diagnostics 或从历史 assistant 消息/fallback header 回填旧账号 msg_id。
func ApplyDiagnosticsWithOptions(body []byte, fallback string, suppressPrevious bool) []byte {
	existing := gjson.GetBytes(body, "diagnostics")
	if suppressPrevious {
		if existing.Exists() {
			if existing.IsObject() {
				if prev := existing.Get("previous_message_id"); !prev.Exists() || prev.Type != gjson.Null {
					if out, err := sjson.SetBytes(body, "diagnostics.previous_message_id", nil); err == nil {
						return out
					}
				}
				return body
			}
		}
		raw, err := json.Marshal(map[string]any{"previous_message_id": nil})
		if err != nil {
			return body
		}
		out, err := setRaw(body, "diagnostics", raw)
		if err != nil {
			return body
		}
		return out
	}

	if existing.Exists() {
		return body
	}
	previous := PreviousMessageID(body)
	if previous == "" && IsMessageID(fallback) {
		previous = fallback
	}
	payload := map[string]any{"previous_message_id": nil}
	if previous != "" {
		payload["previous_message_id"] = previous
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return body
	}
	out, err := setRaw(body, "diagnostics", raw)
	if err != nil {
		return body
	}
	return out
}
