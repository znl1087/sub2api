package firstparty

import (
	"strings"
	"testing"

	"github.com/tidwall/gjson"
)

func TestDiagnosticsFirstTurnGetsNull(t *testing.T) {
	out := ApplyDiagnostics([]byte(`{"messages":[{"role":"user","content":"hi"}]}`), "")
	if got := gjson.GetBytes(out, "diagnostics.previous_message_id"); got.Type != gjson.Null {
		t.Fatalf("首轮必须是 null：%s", out)
	}
}

func TestDiagnosticsLastAssistantIDWins(t *testing.T) {
	body := []byte(`{"messages":[
		{"role":"user","content":"a"},
		{"role":"assistant","id":"msg_first","content":"b"},
		{"role":"user","content":"c"},
		{"role":"assistant","id":"msg_second","content":"d"},
		{"role":"user","content":"e"}]}`)
	out := ApplyDiagnostics(body, "")
	if got := gjson.GetBytes(out, "diagnostics.previous_message_id").String(); got != "msg_second" {
		t.Fatalf("必须取最后一条：%q", got)
	}
}

func TestDiagnosticsSkipsErrorAndVirtualMessages(t *testing.T) {
	body := []byte(`{"messages":[
		{"role":"assistant","id":"msg_real","content":"ok"},
		{"role":"assistant","id":"msg_err","isApiErrorMessage":true,"content":"e"},
		{"role":"assistant","id":"msg_virt","isVirtual":true,"content":"v"}]}`)
	out := ApplyDiagnostics(body, "")
	if got := gjson.GetBytes(out, "diagnostics.previous_message_id").String(); got != "msg_real" {
		t.Fatalf("必须跳过假消息：%q", got)
	}
}

func TestDiagnosticsOnlyAcceptsMsgIDs(t *testing.T) {
	body := []byte(`{"messages":[
		{"role":"assistant","id":"local_1","content":"a"},
		{"role":"assistant","id":"msg_bad-char","content":"b"}]}`)
	out := ApplyDiagnostics(body, "")
	if gjson.GetBytes(out, "diagnostics.previous_message_id").Type != gjson.Null {
		t.Fatalf("非 msg_ id 不算：%s", out)
	}
	if !IsMessageID("msg_x") || IsMessageID("msg_") || IsMessageID("msg_"+strings.Repeat("a", 65)) {
		t.Fatal("id 判据错误")
	}
}

func TestDiagnosticsKeepsExistingAndUsesFallback(t *testing.T) {
	kept := ApplyDiagnostics([]byte(`{"messages":[],"diagnostics":{"previous_message_id":"msg_keep"}}`), "")
	if got := gjson.GetBytes(kept, "diagnostics.previous_message_id").String(); got != "msg_keep" {
		t.Fatalf("已有字段不覆盖：%q", got)
	}
	fallback := ApplyDiagnostics([]byte(`{"messages":[]}`), "msg_prev")
	if got := gjson.GetBytes(fallback, "diagnostics.previous_message_id").String(); got != "msg_prev" {
		t.Fatalf("回落值必须生效：%q", got)
	}
	bad := ApplyDiagnostics([]byte(`{"messages":[]}`), "local_1")
	if gjson.GetBytes(bad, "diagnostics.previous_message_id").Type != gjson.Null {
		t.Fatalf("畸形回落值必须是 null：%s", bad)
	}
}

func TestAttributionTextFieldOrder(t *testing.T) {
	body := []byte(`{"messages":[{"role":"user","content":"hi"}]}`)
	text := BuildAttributionText(body, "2.1.332", "cli", "pid-1", false, "3")
	want := "x-anthropic-billing-header: cc_version=2.1.332."
	if !strings.HasPrefix(text, want) {
		t.Fatalf("头字段错误：%q", text)
	}
	if !strings.Contains(text, "; cc_entrypoint=cli; cch=00000;") {
		t.Fatalf("cch 必须是占位符：%q", text)
	}
	if !strings.Contains(text, " cc_prompt_id=pid-1; cc_turn_origin=sdk; cc_prompt_index=0; cc_turn_index=3;") {
		t.Fatalf("第一方字段序错误：%q", text)
	}
	sub := BuildAttributionText(body, "2.1.332", "cli", "pid-1", true, "3")
	if !strings.Contains(sub, " cch=00000; cc_is_subagent=true; cc_prompt_id=pid-1;") {
		t.Fatalf("子代理字段序错误：%q", sub)
	}
	if strings.Contains(sub, "cc_turn_origin") {
		t.Fatalf("子代理不发主线程三项：%q", sub)
	}
}

func TestAttributionDefaultsAndFingerprint(t *testing.T) {
	body := []byte(`{"messages":[{"role":"user","content":"hello world"}]}`)
	text := BuildAttributionText(body, "2.1.332", "", "", false, "")
	if !strings.Contains(text, "cc_entrypoint=sdk-cli;") {
		t.Fatalf("空 entrypoint 必须回落 sdk-cli：%q", text)
	}
	fp := ComputeFingerprint(body, "2.1.332")
	if len(fp) != 3 || !isHex(fp) {
		t.Fatalf("指纹形态错误：%q", fp)
	}
	// isMeta 消息必须跳过采样。
	meta := []byte(`{"messages":[{"role":"user","isMeta":true,"content":"zzzzzzzzzz"},{"role":"user","content":"hello world"}]}`)
	if ComputeFingerprint(meta, "2.1.332") != fp {
		t.Fatal("isMeta 消息必须跳过")
	}
}

func TestStampFirstPartyRebuildsFields(t *testing.T) {
	body := []byte(`{"system":[{"type":"text","text":"x-anthropic-billing-header: cc_version=2.1.330.9cf;  cc_entrypoint = cli ; cch=abcde; cc_prompt_id=old; cc_turn_index=9; cc_extra=1;"}]}`)
	out := StampFirstParty(body, "new", false, "2")
	text := gjson.GetBytes(out, "system.0.text").String()
	if !strings.Contains(text, "cc_version=2.1.330.9cf; cc_entrypoint=cli;") {
		t.Fatalf("等号两侧空白必须吃掉：%q", text)
	}
	if !strings.Contains(text, "cch=00000;") {
		t.Fatalf("cch 必须归零：%q", text)
	}
	if !strings.Contains(text, "cc_prompt_id=new;") {
		t.Fatalf("prompt id 必须按入参：%q", text)
	}
	// 客户端自带的值优先，缺项才用回落值。
	if !strings.Contains(text, "cc_turn_index=9;") {
		t.Fatalf("客户端轮次必须保留：%q", text)
	}
	bare := StampFirstParty([]byte(`{"system":[{"type":"text","text":"x-anthropic-billing-header: cc_version=2.1.330.9cf; cc_entrypoint=cli;"}]}`), "new", false, "4")
	if !strings.Contains(gjson.GetBytes(bare, "system.0.text").String(), "cc_turn_index=4;") {
		t.Fatalf("缺项必须用回落值：%s", bare)
	}
	if !strings.Contains(text, " cc_extra=1;") {
		t.Fatalf("未知键必须留在尾部：%q", text)
	}
}

func TestSyncVersionAndRefreshAttribution(t *testing.T) {
	body := []byte(`{"messages":[{"role":"user","content":"hello"}],"system":[{"type":"text","text":"x-anthropic-billing-header: cc_version=2.1.330.9cf; cc_entrypoint=cli;"}]}`)
	synced := SyncVersion(body, "2.1.332")
	text := gjson.GetBytes(synced, "system.0.text").String()
	if !strings.Contains(text, "cc_version=2.1.332.9cf;") {
		t.Fatalf("版本段必须同步：%q", text)
	}
	refreshed := RefreshAttribution(synced)
	refText := gjson.GetBytes(refreshed, "system.0.text").String()
	if refText == text {
		t.Fatal("指纹必须按最终 body 重算")
	}
	version, _, ok := ParseAttribution(refText)
	if !ok || version != "2.1.332" {
		t.Fatalf("版本必须保留：%q", refText)
	}
}

func TestHasAttributionMarkerNeedsEntrypoint(t *testing.T) {
	if HasAttributionMarker([]byte(`{"system":[{"type":"text","text":"x-anthropic-billing-header: cc_version=2.1.1.abc;"}]}`)) {
		t.Fatal("缺 cc_entrypoint 不算真机块")
	}
	if !HasAttributionMarker([]byte(`{"system":[{"type":"text","text":"x-anthropic-billing-header: cc_version=2.1.1.abc; cc_entrypoint=cli;"}]}`)) {
		t.Fatal("带标记必须认出")
	}
	if DetectEntrypoint([]byte(`{"system":[{"type":"text","text":"x-anthropic-billing-header: cc_version=1; cc_entrypoint=tui;"}]}`)) != "" {
		t.Fatal("只认 cli / sdk-cli")
	}
}
