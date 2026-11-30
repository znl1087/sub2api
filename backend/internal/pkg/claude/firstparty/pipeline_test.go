package firstparty

import (
	"encoding/json"
	"strings"
	"testing"
)

const testIdentity = "You are Claude Code, Anthropic's official CLI for Claude."

func testEnv(pairs map[string]string) Env {
	return func(name string) string { return pairs[name] }
}

func testOpts(env Env) Options {
	return Options{
		Version:      "2.1.332",
		Identity:     testIdentity,
		PromptID:     "0d08e122-fb8f-48a3-8285-3ddc5740d29b",
		AllowHistory: true,
		Env:          env,
	}
}

func inputBody() []byte {
	return []byte(`{"model":"claude-opus-5-5","messages":[{"role":"user","content":"hi"}],"system":"be terse","max_tokens":64000,"stream":true}`)
}

func run(t *testing.T, body []byte, opts Options) Result {
	t.Helper()
	result, err := Apply(body, opts)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	return result
}

func systemBlocks(t *testing.T, body []byte) []map[string]any {
	t.Helper()
	var doc struct {
		System []map[string]any `json:"system"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		t.Fatalf("system 解析失败: %v", err)
	}
	return doc.System
}

func TestFirstPartyEmitsFourBlocksAndKeepsTheOriginal(t *testing.T) {
	out := run(t, inputBody(), testOpts(testEnv(nil)))
	sys := systemBlocks(t, out.Body)
	if len(sys) != 4 {
		t.Fatalf("必须是四块，实际 %d：%s", len(sys), out.Body)
	}
	billing, _ := sys[0]["text"].(string)
	if !strings.HasPrefix(billing, BillingPrefix) {
		t.Fatalf("首块必须是计费头：%q", billing)
	}
	if !strings.Contains(billing, " cc_prompt_id=0d08e122-fb8f-48a3-8285-3ddc5740d29b;") {
		t.Fatalf("计费块必须带 prompt id：%q", billing)
	}
	if !strings.Contains(billing, " cc_turn_origin=sdk; cc_prompt_index=0; cc_turn_index=1;") {
		t.Fatalf("计费块必须带轮次字段：%q", billing)
	}
	if sys[1]["text"] != testIdentity {
		t.Fatalf("第二块必须是身份句：%q", sys[1]["text"])
	}
	if text, _ := sys[3]["text"].(string); !strings.Contains(text, "be terse") {
		t.Fatalf("原文必须留在第四块：%q", text)
	}
	// 原文不搬进 messages。
	var doc struct {
		Messages []map[string]any `json:"messages"`
	}
	if err := json.Unmarshal(out.Body, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Messages) != 1 {
		t.Fatalf("messages 不该被改写，实际 %d 条", len(doc.Messages))
	}
}

func TestFirstPartyStampsStaticAndRestBlocks(t *testing.T) {
	out := run(t, inputBody(), testOpts(testEnv(nil)))
	sys := systemBlocks(t, out.Body)
	// 5m 档：只有 type，没有 ttl；静态段带 scope，其余段不带 scope。
	static, _ := sys[2]["cache_control"].(map[string]any)
	if static == nil {
		t.Fatalf("静态段必须有断点：%v", sys[2])
	}
	if static["type"] != "ephemeral" || static["scope"] != GlobalScope {
		t.Fatalf("静态段断点形态错误：%v", static)
	}
	if _, has := static["ttl"]; has {
		t.Fatalf("5m 档不该写 ttl：%v", static)
	}
	rest, _ := sys[3]["cache_control"].(map[string]any)
	if rest == nil || rest["scope"] != nil {
		t.Fatalf("其余段必须是裸断点：%v", sys[3])
	}
	if sys[0]["cache_control"] != nil || sys[1]["cache_control"] != nil {
		t.Fatal("计费块与身份块都不该有断点")
	}
}

func TestFirstPartyWritesTailBreakpointAndDiagnostics(t *testing.T) {
	out := run(t, inputBody(), testOpts(testEnv(nil)))
	var doc struct {
		Messages []struct {
			Content []map[string]any `json:"content"`
		} `json:"messages"`
		Diagnostics map[string]any `json:"diagnostics"`
	}
	if err := json.Unmarshal(out.Body, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Messages[0].Content[0]["cache_control"] == nil {
		t.Fatalf("尾部断点必须落在最后一条消息上：%s", out.Body)
	}
	if _, ok := doc.Diagnostics["previous_message_id"]; !ok {
		t.Fatalf("diagnostics 必须写：%s", out.Body)
	}
}

func TestFirstPartyKeyOrderAndCCH(t *testing.T) {
	out := run(t, inputBody(), testOpts(testEnv(nil)))
	text := string(out.Body)
	want := `{"model":"claude-opus-5-5","messages":`
	if !strings.HasPrefix(text, want) {
		t.Fatalf("键序必须是 model, messages 打头：%s", text)
	}
	if !strings.HasSuffix(text, `"diagnostics":{"previous_message_id":null},"stream":true}`) {
		t.Fatalf("diagnostics 必须在 stream 之前收尾：%s", text)
	}
	if strings.Contains(text, "cch=00000") {
		t.Fatalf("占位符必须被写掉：%s", text)
	}
	if out.PromptID != "0d08e122-fb8f-48a3-8285-3ddc5740d29b" {
		t.Fatalf("prompt id 必须回传：%q", out.PromptID)
	}
}

func TestOneHourBreakpointWhenClientAsks(t *testing.T) {
	body := []byte(`{"model":"claude-opus-5-5","messages":[{"role":"user","content":[{"type":"text","text":"hi","cache_control":{"type":"ephemeral","ttl":"1h"}}]}],"system":"be terse","max_tokens":8}`)
	out := run(t, body, testOpts(testEnv(nil)))
	if !out.OneHour {
		t.Fatalf("必须报告 1h：%s", out.Body)
	}
	if !strings.Contains(string(out.Body), `"ttl":"1h"`) {
		t.Fatalf("出站必须带 1h：%s", out.Body)
	}
	// 系统断点跟着客户端要的档位走。
	sys := systemBlocks(t, out.Body)
	control, ok := sys[2]["cache_control"].(map[string]any)
	if !ok || control["ttl"] != "1h" {
		t.Fatalf("系统断点必须是 1h：%v", sys[2])
	}
}

func TestClientSignedBlockKeepsSystemAndGetsFields(t *testing.T) {
	body := []byte(`{"model":"claude-opus-5-5","messages":[{"role":"user","content":"hi"}],"system":[{"type":"text","text":"x-anthropic-billing-header: cc_version=2.1.330.9cf; cc_entrypoint=cli; cch=00000;"}],"max_tokens":8}`)
	out := run(t, body, testOpts(testEnv(nil)))
	text := string(out.Body)
	if out.SystemRewritten {
		t.Fatal("客户端签过的块不该重切 system")
	}
	if !strings.Contains(text, "cc_entrypoint=cli;") {
		t.Fatalf("客户端 entrypoint 必须保留：%s", text)
	}
	if !strings.Contains(text, " cc_prompt_id=0d08e122-fb8f-48a3-8285-3ddc5740d29b;") {
		t.Fatalf("缺的第一方字段必须补齐：%s", text)
	}
	if !strings.Contains(text, "cc_version=2.1.332.") {
		t.Fatalf("版本必须与 UA 同步：%s", text)
	}
	if strings.Contains(text, "cch=00000") {
		t.Fatalf("旧 cch 必须重算：%s", text)
	}
}

func TestSubagentShape(t *testing.T) {
	opts := testOpts(testEnv(nil))
	opts.Subagent = true
	out := run(t, inputBody(), opts)
	sys := systemBlocks(t, out.Body)
	if len(sys) != 3 {
		t.Fatalf("子代理必须三块：%s", out.Body)
	}
	for _, index := range []int{1, 2} {
		control, _ := sys[index]["cache_control"].(map[string]any)
		if control == nil || control["scope"] != nil {
			t.Fatalf("子代理块 %d 必须是裸断点：%v", index, sys[index])
		}
	}
	text := string(out.Body)
	if !strings.Contains(text, " cc_is_subagent=true;") {
		t.Fatalf("必须带子代理标记：%s", text)
	}
	if strings.Contains(text, "cc_turn_origin") {
		t.Fatalf("子代理不发主线程三项：%s", text)
	}
	if !strings.Contains(text, `"cache_control":{"type":"ephemeral","evict_on_complete":true}`) {
		t.Fatalf("必须带顶层 cache_control：%s", text)
	}
	// 顶层控制排在 thinking 之后、output_config 之前（本 body 无这两个键，落在最后）。
	if !strings.HasSuffix(strings.TrimSuffix(text, "}"), `"cache_control":{"type":"ephemeral","evict_on_complete":true}`) &&
		!strings.Contains(text, `"cache_control":{"type":"ephemeral","evict_on_complete":true},"stream"`) {
		t.Fatalf("顶层控制位次错误：%s", text)
	}
}

func TestCachingOffStripsEveryControl(t *testing.T) {
	body := []byte(`{"model":"claude-opus-5-5","messages":[{"role":"user","content":[{"type":"text","text":"hi","cache_control":{"type":"ephemeral","ttl":"1h"}}]}],"system":[{"type":"text","text":"x","cache_control":{"type":"ephemeral","scope":"global"}}],"max_tokens":8}`)
	out := run(t, body, testOpts(testEnv(map[string]string{"DISABLE_PROMPT_CACHING": "1"})))
	if strings.Contains(string(out.Body), "cache_control") {
		t.Fatalf("命中关闭开关时必须零断点：%s", out.Body)
	}
}

func TestScopeRefusedDropsScope(t *testing.T) {
	opts := testOpts(testEnv(nil))
	opts.ScopeRefused = true
	out := run(t, inputBody(), opts)
	if strings.Contains(string(out.Body), `"scope"`) {
		t.Fatalf("scopeRefused 时必须不带 scope：%s", out.Body)
	}
}

func TestEmptyIdentityLeavesSystemAlone(t *testing.T) {
	opts := testOpts(testEnv(nil))
	opts.Identity = ""
	out := run(t, inputBody(), opts)
	if out.SystemRewritten {
		t.Fatal("没有身份句时不该重切 system")
	}
}

func TestTurnIndexCountsUserPromptsOnly(t *testing.T) {
	body := []byte(`{"messages":[{"role":"user","content":"a"},{"role":"assistant","content":"b"},{"role":"user","content":[{"type":"tool_result","content":"x"}]},{"role":"user","content":"c"}]}`)
	if got := TurnIndex(body); got != "2" {
		t.Fatalf("轮次应为 2，实际 %s", got)
	}
	if got := TurnIndex([]byte(`{"messages":[]}`)); got != DefaultTurnIndex {
		t.Fatalf("空会话应回落到缺省值，实际 %s", got)
	}
}
