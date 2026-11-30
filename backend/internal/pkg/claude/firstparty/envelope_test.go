package firstparty

import (
	"sort"
	"testing"
)

func TestWireOrderMatchesRealCapture(t *testing.T) {
	// 前 26 项必须是 ASCII 排序，尾部四项由传输层固定追加。
	head := append([]string(nil), WireOrder[:26]...)
	sorted := append([]string(nil), head...)
	sort.Strings(sorted)
	for i := range head {
		if head[i] != sorted[i] {
			t.Fatalf("前 26 项必须 ASCII 排序：位置 %d 是 %q，应为 %q", i, head[i], sorted[i])
		}
	}
	want := []string{"Connection", "Host", "Accept-Encoding", "Content-Length"}
	for i, name := range want {
		if WireOrder[26+i] != name {
			t.Fatalf("尾部第 %d 项应为 %q，实际 %q", i, name, WireOrder[26+i])
		}
	}
}

func TestFirstPartyHeadersSitAfterXApp(t *testing.T) {
	names := OrderFor(EnvelopeFirstParty)
	at := indexOf(names, "x-app")
	if at < 0 {
		t.Fatal("x-app 必须在表内")
	}
	for _, name := range FirstPartyHeaders {
		if indexOf(names[at+1:], name) < 0 {
			t.Fatalf("%s 必须落在 x-app 之后", name)
		}
	}
	last := indexOf(names, "x-client-request-id")
	if last < 0 || names[last+1] != "Connection" {
		t.Fatalf("x-client-request-id 后面必须紧跟 Connection，实际 %v", names[last:])
	}
}

func TestAgentHeadersSitBetweenRequestClassAndPromptID(t *testing.T) {
	names := OrderFor(EnvelopeFirstParty)
	at := indexOf(names, "x-claude-1p-request-class")
	if at < 0 {
		t.Fatal("锚点缺失")
	}
	for i, name := range FirstPartyOptionalHeaders {
		if names[at+1+i] != name {
			t.Fatalf("可选头第 %d 项应为 %q，实际 %q", i, name, names[at+1+i])
		}
	}
	if names[at+4] != "x-claude-code-prompt-id" {
		t.Fatalf("可选头之后必须紧跟 prompt-id，实际 %q", names[at+4])
	}
}

func TestAPIKeySitsBetweenAnthropicVersionAndXApp(t *testing.T) {
	names := OrderFor(EnvelopeFirstParty)
	at := indexOf(names, "anthropic-version")
	if at < 0 || names[at+1] != "x-api-key" || names[at+2] != "x-app" {
		t.Fatalf("x-api-key 落点错误：%v", names[at:])
	}
}

func TestProxyOrderDropsExactlyTheFirstPartyHeaders(t *testing.T) {
	names := OrderFor(EnvelopeProxy)
	if len(names) != len(WireOrder)-len(FirstPartyHeaders)-len(FirstPartyOptionalHeaders) {
		t.Fatalf("代理姿态应剔掉 8 项，实际剩 %d 项", len(names))
	}
	for _, name := range names {
		if IsFirstPartyHeader(name) {
			t.Fatalf("代理姿态不应出现 %q", name)
		}
	}
	firstParty := make([]string, 0, len(names))
	for _, name := range OrderFor(EnvelopeFirstParty) {
		if !IsFirstPartyHeader(name) {
			firstParty = append(firstParty, name)
		}
	}
	for i := range names {
		if names[i] != firstParty[i] {
			t.Fatalf("代理姿态顺序必须与第一方剔项后一致：位置 %d", i)
		}
	}
}

func TestParseEnvelope(t *testing.T) {
	for _, value := range []string{"", "first_party", " FirstParty ", "1", "true", "on"} {
		if got, ok := ParseEnvelope(value); !ok || got != EnvelopeFirstParty {
			t.Fatalf("%q 应解析为第一方", value)
		}
	}
	for _, value := range []string{"proxy", "third_party", "0", "false", "off"} {
		if got, ok := ParseEnvelope(value); !ok || got != EnvelopeProxy {
			t.Fatalf("%q 应解析为代理", value)
		}
	}
	if _, ok := ParseEnvelope("nonsense"); ok {
		t.Fatal("认不出的取值应 ok=false")
	}
}

func TestWireCasingAndPassthrough(t *testing.T) {
	if got := WireCasing("x-API-KEY"); got != "x-api-key" {
		t.Fatalf("大小写映射错误：%q", got)
	}
	if got := WireCasing("x-unknown"); got != "x-unknown" {
		t.Fatalf("表外头应原样返回：%q", got)
	}
	if !IsPassthrough("X-Stainless-OS") || IsPassthrough("x-claude-code-prompt-id") {
		t.Fatal("透传白名单错误")
	}
}

func TestValidClass(t *testing.T) {
	for _, value := range []string{"main", "extension:example", "blocking-subagent"} {
		if !ValidClass(value) {
			t.Fatalf("%q 应放行", value)
		}
	}
	for _, value := range []string{"", "a b", `a"b`, `a\b`} {
		if ValidClass(value) {
			t.Fatalf("%q 应拦下", value)
		}
	}
	if ValidClass(string(make([]byte, 65))) {
		t.Fatal("超过 64 字节应拦下")
	}
}

func indexOf(list []string, want string) int {
	for i, name := range list {
		if name == want {
			return i
		}
	}
	return -1
}
