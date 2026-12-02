package service

import (
	"net/http"
	"strings"
	"testing"

	"github.com/Wei-Shaw/sub2api/internal/pkg/claude"
)

// 真 Claude Code 客户端用 API-key 认证打 OAuth 账号时，上游必须看到订阅号的完整
// beta 集合（客户端在 api-key 模式下会少发 oauth / dangerous-tool-use / afk-mode），
// 但 extended-cache-ttl 必须与出站 body 的 1h 缓存断点保持一致：5m/无 1h body 且
// 客户端未显式传 extended-cache-ttl 时不得主动塞入该 beta。
func TestComputeFinalAnthropicBetaAPIKeyClientOnOAuthAccount(t *testing.T) {
	s := &GatewayService{}
	h := http.Header{}
	h.Set("User-Agent", "claude-cli/2.1.311 (external, sdk-cli)")
	h.Set("anthropic-beta", "claude-code-20250219,interleaved-thinking-2025-05-14,context-management-2025-06-27,thinking-token-count-2026-05-13,advanced-tool-use-2025-11-20,effort-2025-11-24")

	body := []byte(`{"model":"claude-sonnet-5","thinking":{"type":"disabled"}}`)
	beta, shouldSet := s.computeFinalAnthropicBeta("oauth", false, "claude-sonnet-5", h, body, nil)
	if !shouldSet {
		t.Fatal("beta should be set")
	}
	// 无 1h 断点时 extended-cache-ttl 不得额外注入，其余与真机顺序一致。
	want := "claude-code-20250219,oauth-2025-04-20,interleaved-thinking-2025-05-14,context-management-2025-06-27,thinking-token-count-2026-05-13,advanced-tool-use-2025-11-20,effort-2025-11-24,dangerous-tool-use-2026-09-03,afk-mode-2026-01-31"
	if beta != want {
		t.Fatalf("beta mismatch\n got=%s\nwant=%s", beta, want)
	}
	for _, tok := range []string{claude.BetaOAuth, claude.BetaDangerousToolUse, claude.BetaAfkMode} {
		if !containsBetaToken(beta, tok) {
			t.Fatalf("missing %s", tok)
		}
	}
	if containsBetaToken(beta, claude.BetaExtendedCacheTTL) {
		t.Fatalf("unexpected %s when body has no 1h cache breakpoint", claude.BetaExtendedCacheTTL)
	}
	// thinking disabled 时 per-turn-control / mid-conversation 必须缺席
	for _, tok := range []string{claude.BetaPerTurnControl, claude.BetaMidConversationToolChanges} {
		if containsBetaToken(beta, tok) {
			t.Fatalf("unexpected %s while thinking disabled", tok)
		}
	}
}

// thinking 打开的 api-key 客户端，两个 thinking 相关 token 必须保留且位置在 canonical 处；
// 无 1h 断点时 extended-cache-ttl 缺席。
func TestComputeFinalAnthropicBetaAPIKeyClientThinkingOn(t *testing.T) {
	s := &GatewayService{}
	h := http.Header{}
	h.Set("User-Agent", "claude-cli/2.1.311 (external, sdk-cli)")
	h.Set("anthropic-beta", "claude-code-20250219,per-turn-control-2026-07-01,mid-conversation-tool-changes-2026-07-01")

	body := []byte(`{"model":"claude-sonnet-5","thinking":{"type":"adaptive"}}`)
	beta, _ := s.computeFinalAnthropicBeta("oauth", false, "claude-sonnet-5", h, body, nil)
	// 2.1.330 的 mimic 列表已不含 per-turn-control，客户端自带的那份仍要并进来。
	wantBetas := dropBetaTokens(claude.FullClaudeCodeMimicryBetas(), claude.BetaExtendedCacheTTL)
	want := strings.Join(append(wantBetas, claude.BetaPerTurnControl), ",")
	if beta != want {
		t.Fatalf("beta mismatch:\n got=%s\nwant=%s", beta, want)
	}
}

// 头体一致性：5m body 不发 extended-cache-ttl，1h body 必发 extended-cache-ttl（messages + count_tokens）。
func TestComputeFinalAnthropicBetaExtendedCacheTTLConsistency(t *testing.T) {
	s := &GatewayService{}
	h := http.Header{}
	h.Set("User-Agent", "claude-cli/2.1.311 (external, sdk-cli)")
	h.Set("anthropic-beta", "claude-code-20250219,effort-2025-11-24")

	body5m := []byte(`{"model":"claude-sonnet-5","system":[{"type":"text","text":"sys","cache_control":{"type":"ephemeral","ttl":"5m"}}],"messages":[{"role":"user","content":"hi"}]}`)
	body1h := []byte(`{"model":"claude-sonnet-5","system":[{"type":"text","text":"sys","cache_control":{"type":"ephemeral","ttl":"1h"}}],"messages":[{"role":"user","content":"hi"}]}`)

	t.Run("messages 5m body omits extended-cache-ttl", func(t *testing.T) {
		beta, shouldSet := s.computeFinalAnthropicBeta("oauth", false, "claude-sonnet-5", h, body5m, nil)
		if !shouldSet {
			t.Fatal("beta should be set")
		}
		if containsBetaToken(beta, claude.BetaExtendedCacheTTL) {
			t.Fatalf("unexpected %s for 5m body: %s", claude.BetaExtendedCacheTTL, beta)
		}
	})

	t.Run("messages 1h body includes extended-cache-ttl", func(t *testing.T) {
		beta, shouldSet := s.computeFinalAnthropicBeta("oauth", false, "claude-sonnet-5", h, body1h, nil)
		if !shouldSet {
			t.Fatal("beta should be set")
		}
		if !containsBetaToken(beta, claude.BetaExtendedCacheTTL) {
			t.Fatalf("expected %s for 1h body, got: %s", claude.BetaExtendedCacheTTL, beta)
		}
	})

	t.Run("messages 1h body restores extended-cache-ttl even when profile override omits it", func(t *testing.T) {
		overrideWithoutExtended := dropBetaTokens(claude.FullClaudeCodeMimicryBetas(), claude.BetaExtendedCacheTTL)
		beta, shouldSet := s.computeFinalAnthropicBeta("oauth", false, "claude-sonnet-5", h, body1h, nil, overrideWithoutExtended)
		if !shouldSet {
			t.Fatal("beta should be set")
		}
		if !containsBetaToken(beta, claude.BetaExtendedCacheTTL) {
			t.Fatalf("expected %s for 1h body with override, got: %s", claude.BetaExtendedCacheTTL, beta)
		}
	})

	t.Run("count_tokens 5m body omits and 1h body includes extended-cache-ttl", func(t *testing.T) {
		beta5m, shouldSet5m := s.computeFinalCountTokensAnthropicBeta("oauth", false, "claude-sonnet-5", h, body5m, nil)
		if !shouldSet5m {
			t.Fatal("beta should be set")
		}
		if containsBetaToken(beta5m, claude.BetaExtendedCacheTTL) {
			t.Fatalf("unexpected %s for count_tokens 5m body: %s", claude.BetaExtendedCacheTTL, beta5m)
		}

		beta1h, shouldSet1h := s.computeFinalCountTokensAnthropicBeta("oauth", false, "claude-sonnet-5", h, body1h, nil)
		if !shouldSet1h {
			t.Fatal("beta should be set")
		}
		if !containsBetaToken(beta1h, claude.BetaExtendedCacheTTL) {
			t.Fatalf("expected %s for count_tokens 1h body, got: %s", claude.BetaExtendedCacheTTL, beta1h)
		}
	})

	t.Run("client explicit extended-cache-ttl is preserved even on 5m body", func(t *testing.T) {
		hExplicit := h.Clone()
		hExplicit.Set("anthropic-beta", "claude-code-20250219,extended-cache-ttl-2025-04-11")
		beta, shouldSet := s.computeFinalAnthropicBeta("oauth", false, "claude-sonnet-5", hExplicit, body5m, nil)
		if !shouldSet {
			t.Fatal("beta should be set")
		}
		if !containsBetaToken(beta, claude.BetaExtendedCacheTTL) {
			t.Fatalf("expected client-requested %s to be preserved, got: %s", claude.BetaExtendedCacheTTL, beta)
		}
	})
}

// 客户端本来就走 OAuth（beta 里已有 oauth token）时必须原样透传，不被改写；
// 若 body 被注入了 1h 断点则补齐 extended-cache-ttl。
func TestComputeFinalAnthropicBetaOAuthClientPassthrough(t *testing.T) {
	s := &GatewayService{}
	h := http.Header{}
	h.Set("User-Agent", "claude-cli/2.1.311 (external, sdk-cli)")
	client := "claude-code-20250219,oauth-2025-04-20,effort-2025-11-24"
	h.Set("anthropic-beta", client)

	body := []byte(`{"model":"claude-sonnet-5","thinking":{"type":"disabled"}}`)
	beta, _ := s.computeFinalAnthropicBeta("oauth", false, "claude-sonnet-5", h, body, nil)
	if beta != client {
		t.Fatalf("passthrough broken: %s", beta)
	}

	body1h := []byte(`{"model":"claude-sonnet-5","system":[{"type":"text","text":"sys","cache_control":{"type":"ephemeral","ttl":"1h"}}]}`)
	beta1h, _ := s.computeFinalAnthropicBeta("oauth", false, "claude-sonnet-5", h, body1h, nil)
	if !containsBetaToken(beta1h, claude.BetaExtendedCacheTTL) {
		t.Fatalf("expected %s when 1h cache breakpoint present, got: %s", claude.BetaExtendedCacheTTL, beta1h)
	}
}
