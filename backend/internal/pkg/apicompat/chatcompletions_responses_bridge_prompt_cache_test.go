package apicompat

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
)

func promptCacheBridgeMessages(t *testing.T, input string, opts *ResponsesToChatOptions) []ChatMessage {
	t.Helper()
	req := &ResponsesRequest{Model: "gpt-5.6", Input: json.RawMessage(input)}
	out, err := ResponsesToChatCompletionsRequestWithOptions(req, opts)
	require.NoError(t, err)
	return out.Messages
}

// 带 prompt_cache_breakpoint 的内容块在开启保真时必须保持数组形态并把断点留在
// 原来的块上；默认（非官方 Chat 上游）仍丢弃断点并折叠为字符串。
func TestResponsesToChatPreservesPromptCacheBreakpoints(t *testing.T) {
	input := `[
		{"type":"message","role":"developer","content":[{"type":"input_text","text":"prefix","prompt_cache_breakpoint":{"mode":"explicit"}}]},
		{"type":"message","role":"user","content":[{"type":"input_text","text":"a"},{"type":"input_text","text":"b","prompt_cache_breakpoint":{"mode":"explicit"}}]},
		{"type":"message","role":"user","content":[{"type":"input_text","text":"plain"}]},
		{"type":"message","role":"user","content":{"type":"input_text","text":"single","prompt_cache_breakpoint":{"mode":"explicit"}}}
	]`

	t.Run("preserve", func(t *testing.T) {
		messages := promptCacheBridgeMessages(t, input, &ResponsesToChatOptions{PreservePromptCacheBreakpoints: true})
		require.Len(t, messages, 4)
		require.JSONEq(t, `[{"type":"text","text":"prefix","prompt_cache_breakpoint":{"mode":"explicit"}}]`, string(messages[0].Content))
		require.JSONEq(t, `[{"type":"text","text":"a"},{"type":"text","text":"b","prompt_cache_breakpoint":{"mode":"explicit"}}]`, string(messages[1].Content))
		require.JSONEq(t, `"plain"`, string(messages[2].Content), "没有断点的消息保持折叠形态")
		require.JSONEq(t, `[{"type":"text","text":"single","prompt_cache_breakpoint":{"mode":"explicit"}}]`, string(messages[3].Content))
	})

	t.Run("default drops", func(t *testing.T) {
		for _, opts := range []*ResponsesToChatOptions{nil, {}} {
			messages := promptCacheBridgeMessages(t, input, opts)
			require.Len(t, messages, 4)
			require.JSONEq(t, `"prefix"`, string(messages[0].Content))
			require.JSONEq(t, `"a\n\nb"`, string(messages[1].Content))
			require.JSONEq(t, `"single"`, string(messages[3].Content))
			for _, message := range messages {
				require.NotContains(t, string(message.Content), "prompt_cache_breakpoint")
			}
		}
	})

	t.Run("non-user roles keep text parts only", func(t *testing.T) {
		messages := promptCacheBridgeMessages(t, `[{"type":"message","role":"developer","content":[
			{"type":"input_image","image_url":"https://example.com/a.png","prompt_cache_breakpoint":{"mode":"explicit"}},
			{"type":"input_text","text":"prefix","prompt_cache_breakpoint":{"mode":"explicit"}}
		]}]`, &ResponsesToChatOptions{PreservePromptCacheBreakpoints: true})
		require.Len(t, messages, 1)
		require.JSONEq(t, `[{"type":"text","text":"prefix","prompt_cache_breakpoint":{"mode":"explicit"}}]`, string(messages[0].Content))
	})

	t.Run("null marker is not a breakpoint", func(t *testing.T) {
		messages := promptCacheBridgeMessages(t, `[{"type":"message","role":"user","content":[{"type":"input_text","text":"a","prompt_cache_breakpoint":null}]}]`,
			&ResponsesToChatOptions{PreservePromptCacheBreakpoints: true})
		require.JSONEq(t, `"a"`, string(messages[0].Content))
	})
}

// 相邻 assistant 消息合并时，任一侧带断点就保留内容块数组与原顺序，不拼回字符串。
func TestResponsesToChatMergesAdjacentAssistantMessagesKeepingBreakpoints(t *testing.T) {
	preserve := &ResponsesToChatOptions{PreservePromptCacheBreakpoints: true}

	markerFirst := promptCacheBridgeMessages(t, `[
		{"type":"message","role":"user","content":"q"},
		{"type":"message","role":"assistant","content":[{"type":"output_text","text":"one","prompt_cache_breakpoint":{"mode":"explicit"}}]},
		{"type":"message","role":"assistant","content":[{"type":"output_text","text":"two"}]},
		{"type":"message","role":"user","content":"next"}
	]`, preserve)
	require.Len(t, markerFirst, 3)
	require.Equal(t, "assistant", markerFirst[1].Role)
	require.JSONEq(t, `[{"type":"text","text":"one","prompt_cache_breakpoint":{"mode":"explicit"}},{"type":"text","text":"two"}]`, string(markerFirst[1].Content))

	markerSecond := promptCacheBridgeMessages(t, `[
		{"type":"message","role":"user","content":"q"},
		{"type":"message","role":"assistant","content":"one"},
		{"type":"message","role":"assistant","content":[{"type":"output_text","text":"two"},{"type":"output_text","text":"three","prompt_cache_breakpoint":{"mode":"explicit"}}]},
		{"type":"message","role":"user","content":"next"}
	]`, preserve)
	require.Len(t, markerSecond, 3)
	require.JSONEq(t, `[{"type":"text","text":"one"},{"type":"text","text":"two"},{"type":"text","text":"three","prompt_cache_breakpoint":{"mode":"explicit"}}]`, string(markerSecond[1].Content))

	// 两侧都没有断点时保持原有的字符串拼接。
	plain := promptCacheBridgeMessages(t, `[
		{"type":"message","role":"user","content":"q"},
		{"type":"message","role":"assistant","content":"one"},
		{"type":"message","role":"assistant","content":[{"type":"output_text","text":"two"}]}
	]`, preserve)
	require.JSONEq(t, `"one\n\ntwo"`, string(plain[1].Content))

	// 未开启保真时断点在转换阶段就已丢弃，合并结果仍是字符串。
	dropped := promptCacheBridgeMessages(t, `[
		{"type":"message","role":"user","content":"q"},
		{"type":"message","role":"assistant","content":[{"type":"output_text","text":"one","prompt_cache_breakpoint":{"mode":"explicit"}}]},
		{"type":"message","role":"assistant","content":"two"}
	]`, nil)
	require.JSONEq(t, `"one\n\ntwo"`, string(dropped[1].Content))
}

// 函数工具输出是带断点的文本内容数组时，保真模式下翻译为 tool 消息的文本内容块
// 数组；其余形态保持原有的字节保真字符串化。
func TestResponsesToChatKeepsToolOutputTextBreakpoints(t *testing.T) {
	history := func(output string) string {
		return `[
			{"type":"message","role":"user","content":"q"},
			{"type":"function_call","call_id":"call_1","name":"lookup","arguments":"{}"},
			{"type":"function_call_output","call_id":"call_1","output":` + output + `}
		]`
	}
	toolMessage := func(t *testing.T, output string, opts *ResponsesToChatOptions) ChatMessage {
		t.Helper()
		messages := promptCacheBridgeMessages(t, history(output), opts)
		require.Len(t, messages, 3)
		require.Equal(t, "tool", messages[2].Role)
		require.Equal(t, "call_1", messages[2].ToolCallID)
		return messages[2]
	}
	preserve := &ResponsesToChatOptions{PreservePromptCacheBreakpoints: true}
	withMarker := `[{"type":"input_text","text":"row 1"},{"type":"output_text","text":"row 2","prompt_cache_breakpoint":{"mode":"explicit"}}]`

	require.JSONEq(t, `[{"type":"text","text":"row 1"},{"type":"text","text":"row 2","prompt_cache_breakpoint":{"mode":"explicit"}}]`,
		string(toolMessage(t, withMarker, preserve).Content))

	var stringified string
	require.NoError(t, json.Unmarshal(toolMessage(t, withMarker, nil).Content, &stringified), "默认仍整体字符串化")
	require.Equal(t, withMarker, stringified)

	noMarker := `[{"type":"input_text","text":"row 1"}]`
	require.NoError(t, json.Unmarshal(toolMessage(t, noMarker, preserve).Content, &stringified), "没有断点时不改变既有形态")
	require.Equal(t, noMarker, stringified)

	mixed := `[{"type":"input_text","text":"row 1","prompt_cache_breakpoint":{"mode":"explicit"}},{"type":"other","value":1}]`
	require.NoError(t, json.Unmarshal(toolMessage(t, mixed, preserve).Content, &stringified), "含非文本块的数组无法表达为文本内容块")
	require.Equal(t, mixed, stringified)

	require.JSONEq(t, `"plain result"`, string(toolMessage(t, `"plain result"`, preserve).Content))
}

// 用户 input_file 附件在保真模式下映射为 Chat file 内容块并带上原断点。
func TestResponsesToChatMapsUserInputFile(t *testing.T) {
	preserve := &ResponsesToChatOptions{PreservePromptCacheBreakpoints: true}
	input := `[{"type":"message","role":"user","content":[
		{"type":"input_file","file_id":"file_abc","prompt_cache_breakpoint":{"mode":"explicit"}},
		{"type":"input_file","filename":"spec.pdf","file_data":"data:application/pdf;base64,AAAA"},
		{"type":"input_file","file_url":"https://example.com/a.pdf"},
		{"type":"input_text","text":"summarize"}
	]}]`

	messages := promptCacheBridgeMessages(t, input, preserve)
	require.Len(t, messages, 1)
	require.JSONEq(t, `[
		{"type":"file","file":{"file_id":"file_abc"},"prompt_cache_breakpoint":{"mode":"explicit"}},
		{"type":"file","file":{"filename":"spec.pdf","file_data":"data:application/pdf;base64,AAAA"}},
		{"type":"text","text":"summarize"}
	]`, string(messages[0].Content), "file_url 在 Chat 侧没有对应形态")

	single := promptCacheBridgeMessages(t, `[{"type":"message","role":"user","content":{"type":"input_file","file_id":"file_abc"}}]`, preserve)
	require.JSONEq(t, `[{"type":"file","file":{"file_id":"file_abc"}}]`, string(single[0].Content))

	// 非 user 角色不接受 file 内容块；默认（非官方上游）保持丢弃。
	developer := promptCacheBridgeMessages(t, `[{"type":"message","role":"developer","content":[
		{"type":"input_file","file_id":"file_abc","prompt_cache_breakpoint":{"mode":"explicit"}},
		{"type":"input_text","text":"prefix"}
	]}]`, preserve)
	require.JSONEq(t, `"prefix"`, string(developer[0].Content))

	dropped := promptCacheBridgeMessages(t, input, nil)
	require.JSONEq(t, `"summarize"`, string(dropped[0].Content))
}
