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
