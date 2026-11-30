package firstparty

import (
	"strings"
	"testing"
)

// 真机抓包 ev/cap_fp/01.json（api-key）：scope 紧跟 context-management（第 4 位），
// thinking-binding 紧跟 dangerous-tool-use，cache-diagnosis 末位；没有 tool-provenance，
// 也没有 oauth / extended-cache-ttl 两项。
func TestAPIKeyBetasMatchTheAPIKeyCapture(t *testing.T) {
	base := []string{
		"claude-code-20250219",
		"interleaved-thinking-2025-05-14",
		"context-management-2025-06-27",
		"advanced-tool-use-2025-11-20",
		"effort-2025-11-24",
		"dangerous-tool-use-2026-09-03",
		"afk-mode-2026-01-31",
		"extended-cache-ttl-2025-04-11",
	}
	got := ShapeBetas(EnvelopeFirstParty, FlavorAPIKey, base, true, true, true, true)
	joined := strings.Join(got, ",")
	if got[3] != "prompt-caching-scope-2026-01-05" || got[2] != "context-management-2025-06-27" {
		t.Fatalf("scope 落点错误：%v", got)
	}
	if after(got, "dangerous-tool-use-2026-09-03") != "thinking-binding-controls-2026-08-01" {
		t.Fatalf("thinking-binding 落点错误：%v", got)
	}
	if got[len(got)-1] != LastBeta {
		t.Fatalf("cache-diagnosis 必须在末位：%v", got)
	}
	if strings.Contains(joined, "tool-provenance") || strings.Contains(joined, "oauth-2025-04-20") {
		t.Fatalf("api-key 不该带这两项：%v", got)
	}
	if !strings.Contains(joined, "extended-cache-ttl-2025-04-11") {
		t.Fatalf("extended-cache-ttl 由 TTL 决定，必须保留：%v", got)
	}
}

// OAuth 真机复现：oauth 凭据项在第 2 位，scope 因此落在第 5 位；版本 beta 之后才是
// tool-provenance，extended-cache-ttl 保留，cache-diagnosis 末位。
func TestOauthBetasMatchTheOauthCapture(t *testing.T) {
	base := []string{
		"claude-code-20250219",
		"oauth-2025-04-20",
		"interleaved-thinking-2025-05-14",
		"context-management-2025-06-27",
		"per-turn-control-2026-07-01",
		"mid-conversation-tool-changes-2026-07-01",
		"thinking-token-count-2026-05-13",
		"advanced-tool-use-2025-11-20",
		"effort-2025-11-24",
		"dangerous-tool-use-2026-09-03",
		"afk-mode-2026-01-31",
		"extended-cache-ttl-2025-04-11",
	}
	got := ShapeBetas(EnvelopeFirstParty, FlavorOauth, base, true, true, true, true)
	joined := strings.Join(got, ",")
	if got[1] != "oauth-2025-04-20" || got[4] != "prompt-caching-scope-2026-01-05" {
		t.Fatalf("落点错误：%v", got)
	}
	if got[7] != OauthOnlyBeta {
		t.Fatalf("tool-provenance 必须跟在最靠后的锚点之后：%v", got)
	}
	if after(got, "dangerous-tool-use-2026-09-03") != "thinking-binding-controls-2026-08-01" {
		t.Fatalf("thinking-binding 落点错误：%v", got)
	}
	if !strings.Contains(joined, "extended-cache-ttl-2025-04-11") || got[len(got)-1] != LastBeta {
		t.Fatalf("尾部形态错误：%v", got)
	}
}

func TestTheThinkingBetaNeedsThinking(t *testing.T) {
	got := ShapeBetas(EnvelopeFirstParty, FlavorOauth, []string{"claude-code-20250219", "dangerous-tool-use-2026-09-03"}, false, true, true, true)
	joined := strings.Join(got, ",")
	if strings.Contains(joined, "thinking-binding-controls-2026-08-01") {
		t.Fatalf("thinking 关时不该带 thinking-binding：%v", got)
	}
	if !strings.Contains(joined, "prompt-caching-scope-2026-01-05") || !strings.Contains(joined, LastBeta) {
		t.Fatalf("另外两项与 thinking 无关，照发：%v", got)
	}
}

func TestBetasDropByInputs(t *testing.T) {
	base := []string{
		"claude-code-20250219",
		"oauth-2025-04-20",
		"context-management-2025-06-27",
		"advanced-tool-use-2025-11-20",
		"dangerous-tool-use-2026-09-03",
		"afk-mode-2026-01-31",
		"extended-cache-ttl-2025-04-11",
	}
	got := strings.Join(ShapeBetas(EnvelopeFirstParty, FlavorAPIKey, base, false, false, false, false), ",")
	for _, dropped := range []string{"oauth-2025-04-20", "advanced-tool-use-2025-11-20", "dangerous-tool-use-2026-09-03", "afk-mode-2026-01-31", "extended-cache-ttl-2025-04-11"} {
		if strings.Contains(got, dropped) {
			t.Fatalf("%s 应被剔除：%s", dropped, got)
		}
	}
}

func TestProxyBetasAreUntouched(t *testing.T) {
	base := []string{"claude-code-20250219", "advanced-tool-use-2025-11-20"}
	got := ShapeBetas(EnvelopeProxy, FlavorOauth, base, true, false, false, false)
	if len(got) != 2 || got[0] != base[0] || got[1] != base[1] {
		t.Fatalf("代理姿态必须一个字节不动：%v", got)
	}
}

func TestShapeBetasDoesNotMutateInput(t *testing.T) {
	base := []string{"claude-code-20250219", "context-management-2025-06-27"}
	ShapeBetas(EnvelopeFirstParty, FlavorOauth, base, true, true, true, true)
	if len(base) != 2 {
		t.Fatalf("入参不该被改写：%v", base)
	}
}

func after(list []string, name string) string {
	for i, have := range list {
		if have == name && i+1 < len(list) {
			return list[i+1]
		}
	}
	return ""
}
