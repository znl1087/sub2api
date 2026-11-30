package firstparty

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// 向量来自真机抓包归一化（`sandbox332/ev/cch_vectors`，19 条）。期望值 `00000`
// 表示门控不成立、占位符原样保留。
func TestReferenceVectorsAllMatch(t *testing.T) {
	entries, err := filepath.Glob(filepath.Join("testdata", "cch_vectors", "*.body"))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 19 {
		t.Fatalf("向量必须是 19 条，实际 %d", len(entries))
	}
	for _, bodyPath := range entries {
		body, err := os.ReadFile(bodyPath)
		if err != nil {
			t.Fatal(err)
		}
		wantRaw, err := os.ReadFile(strings.TrimSuffix(bodyPath, ".body") + ".cch")
		if err != nil {
			t.Fatal(err)
		}
		want := strings.TrimSpace(string(wantRaw))

		got, ok := CCH(body)
		if !ok {
			got = "00000"
		}
		if got != want {
			t.Fatalf("%s: 期望 %s，实际 %s", bodyPath, want, got)
		}

		// 落点：写掉的必须正是那个命中位置，其余字节一个不动。
		out := append([]byte(nil), body...)
		value, applied := ApplyCCH(out)
		if want == "00000" {
			if applied {
				t.Fatalf("%s: 门控拒绝时必须返回 false", bodyPath)
			}
			if string(out) != string(body) {
				t.Fatalf("%s: 门控拒绝时不许动字节", bodyPath)
			}
			continue
		}
		if !applied || value != want {
			t.Fatalf("%s: 期望写入 %s，实际 %q", bodyPath, want, value)
		}
		anchor := indexBytes(body, []byte(systemOpenLiteral), 0)
		at := anchor + indexBytes(body[anchor:], []byte(placeholderLiteral), 0)
		expect := append([]byte(nil), body...)
		copy(expect[at+4:at+9], want)
		if string(out) != string(expect) {
			t.Fatalf("%s: 写入落点不对", bodyPath)
		}
	}
}

func TestGateBoundaryIs291BytesFromTheAnchor(t *testing.T) {
	build := func(pad int) []byte {
		b := []byte(`{"system":[`)
		b = append(b, []byte(strings.Repeat("P", pad))...)
		return append(b, []byte(` cch=00000;"}]}`)...)
	}
	// 锚点占偏移 1..11，占位符起点是 pad + 12，偏移差即 pad + 11。
	delta := func(pad int) int {
		b := build(pad)
		i := indexBytes(b, []byte(systemOpenLiteral), 0)
		j := indexBytes(b, []byte(placeholderLiteral), 0)
		return j - i
	}
	if delta(280) != 291 || delta(281) != 292 {
		t.Fatalf("偏移构造错误：%d / %d", delta(280), delta(281))
	}
	if _, ok := CCH(build(280)); !ok {
		t.Fatal("291 应当放行")
	}
	if _, ok := CCH(build(281)); ok {
		t.Fatal("292 应当关门")
	}
}

func TestNoSystemFieldMeansNoValue(t *testing.T) {
	for _, body := range []string{
		`{"model":"m","messages":[]}`,
		`{"system":"cch=00000;"}`,
		`{"system": [{"text":" cch=00000;"}]}`,
	} {
		if _, ok := CCH([]byte(body)); ok {
			t.Fatalf("%s 不应有值", body)
		}
	}
}

func TestNoPlaceholderMeansNoValue(t *testing.T) {
	for _, body := range []string{
		`{"system":[{"text":"hi"}]}`,
		`{"system":[{"text":" cch=09532;"}]}`,
	} {
		if _, ok := CCH([]byte(body)); ok {
			t.Fatalf("%s 不应有值", body)
		}
	}
}

func TestCutDropsModelValueAndMaxTokensRun(t *testing.T) {
	if got := string(CCHCut([]byte(`{"model":"claude-x","max_tokens":7,"z":"A"}`))); got != `{"model":"","z":"A"}` {
		t.Fatalf("剪裁结果错误：%s", got)
	}
	if got := string(CCHCut([]byte(`{"a":"b","max_tokens":7}`))); got != `{"a":"b"}` {
		t.Fatalf("末尾 max_tokens 应剪到末尾：%s", got)
	}
}

// 11 条全部来自真机实测（ev 回放 claude.exe）。前 7 条钉住「结束引号是 memchr、
// 不看反斜杠」，后 4 条钉住截断收尾。
func TestRealMachineValuesAreReproduced(t *testing.T) {
	cases := []struct {
		pad  int
		tail string
		want string
	}{
		{1, `"model":"a\","z":1}`, "a89d3"},
		{2, `"model":"a\\","z":1}`, "9059c"},
		{3, `"model":"a\\\","z":1}`, "f5a8f"},
		{4, `"model":"a\\\\","z":1}`, "c2b2e"},
		{5, `"model":"a\","max_tokens":7}`, "96da8"},
		{20, `"model":"a\""max_tokens":7}`, "4c12e"},
		{7, `"model":"a\"bcd","z":1}`, "3ced9"},
		{8, `"a":"b","max_tokens":7}`, "d1b50"},
		{30, `"a":"b","max_tokens":7]`, "b9bfd"},
		{40, `"a":"b","max_tokens":7`, "f819c"},
		{50, `"model":"x`, "76ed9"},
	}
	for _, tc := range cases {
		body := paddedBody(tc.pad, tc.tail)
		got, ok := CCH(body)
		if !ok || got != tc.want {
			t.Fatalf("%s: 期望 %s，实际 %q(%v)", body, tc.want, got, ok)
		}
	}
}

// paddedBody 造一条带 billing 块、用 pad 个填充字节撑开长度的真机对拍 body。
func paddedBody(pad int, tail string) []byte {
	return []byte(fmt.Sprintf(
		`{"system":[{"text":"x-anthropic-billing-header: cc_version=2.1.332.9cf; cc_entrypoint=cli; cch=00000;%s"}],%s`,
		strings.Repeat("P", pad), tail,
	))
}

func assertWritesFirst(t *testing.T, body, want string) {
	t.Helper()
	at := indexBytes([]byte(body), []byte(placeholderLiteral), 0)
	if at < 0 {
		t.Fatal("夹具必须含占位符")
	}
	buf := []byte(body)
	got, ok := ApplyCCH(buf)
	if !ok || got != want {
		t.Fatalf("期望写入 %s，实际 %q(%v)：%s", want, got, ok, body)
	}
	expect := []byte(body)
	copy(expect[at+4:at+9], want)
	if string(buf) != string(expect) {
		t.Fatalf("写入落点或其余字节不对：%s", buf)
	}
}

func assertUntouched(t *testing.T, body string) {
	t.Helper()
	buf := []byte(body)
	if got, ok := ApplyCCH(buf); ok {
		t.Fatalf("门控应关门，实际写入 %q：%s", got, body)
	}
	if string(buf) != body {
		t.Fatalf("门控关门时不许动字节：%s", buf)
	}
}

const testHDR = "x-anthropic-billing-header: cc_version=2.1.332.9cf; cc_entrypoint=cli; cch=00000;"

// 真机就是 memmem `cch=00000`：不认前缀、不认 `text` 键、不认字符串起点，
// 也不在数组结束处收工。
func TestRealMachineWritesTheFirstPlaceholderWhereverItIs(t *testing.T) {
	assertWritesFirst(t, `{"system":[{"type":"text","description":"d cch=00000; e","text":"plainPPPPP"}],"model":"m"}`, "1c493")
	assertWritesFirst(t, fmt.Sprintf(`{"system":[{"type":"text","description":"%sP","text":"plain"}],"model":"m"}`, testHDR), "81724")
	assertWritesFirst(t, fmt.Sprintf(`{"system":[{"type":"text","description":"plain","text":"%sPP"}],"model":"m"}`, testHDR), "2aff8")
	assertWritesFirst(t, fmt.Sprintf(`{"system":[{"type":"text","description":"%sPPP","text":"%s%s"}],"model":"m"}`, testHDR, testHDR, strings.Repeat("P", 30)), "28ba0")
	assertWritesFirst(t, fmt.Sprintf(`{"system":[{"type":"text","text":"%sPPPP","description":"%s%s"}],"model":"m"}`, testHDR, testHDR, strings.Repeat("P", 40)), "88ad9")
	assertWritesFirst(t, `{"system":[{"text":"note cch=00000X herePPPP"}],"model":"m"}`, "070af")
	assertWritesFirst(t, `{"system":[{"text":"plain"}],"z":"cch=00000; tail"}`, "adcf8")
	assertWritesFirst(t, `{"system":[{"text":"plain"}],"tools":[{"name":"B","description":"cch=00000;"}]}`, "d9e88")
}

func TestTheFirstLiteralWinsEvenIfARealBlockComesLater(t *testing.T) {
	body := fmt.Sprintf(`{"system":[{"text":"bare cch=00000;"},{"text":"%s%s"}],"model":"m"}`, testHDR, strings.Repeat("P", 300))
	assertWritesFirst(t, body, "70ecc")
}

func TestAnEscapedLiteralIsNotAnAnchor(t *testing.T) {
	assertUntouched(t, `{"messages":[{"role":"user","content":"see \"system\":[{\"text\":\"h: cch=00000;\"}]"}],"system":[{"text":"plainP"}],"model":"m"}`)
	// `system` 是字符串而不是数组时也不写。
	assertUntouched(t, `{"system":"cch=00000; here","model":"m"}`)
	// 空数组也照样在数组之后找。
	assertWritesFirst(t, `{"system":[],"model":"m","x":"cch=00000;"}`, "0f9e6")
}

func TestCutSurvivesACursorThatLandsOnTheNeedle(t *testing.T) {
	body := []byte(`{"system":[{"text":"h: cch=00000;"}],"z":{"model":"a"max_tokens":7`)
	if got := string(CCHCut(body)); got != `{"system":[{"text":"h: cch=00000;"}],"z":{"model":"` {
		t.Fatalf("剪裁结果错误：%s", got)
	}
	if got, ok := CCH(body); !ok || got != "5fd5c" {
		t.Fatalf("期望 5fd5c，实际 %q(%v)", got, ok)
	}
}

func TestRealMachineAnchorsOnTheFirstExactByteLiteral(t *testing.T) {
	// 带空格的形式不写。
	assertUntouched(t, `{"system": [{"text":"h: cch=00000;P"}],"model":"m"}`)
	// 畸形未转义的假锚点照写。
	assertWritesFirst(t, `{"messages":[{"role":"user","content":"see "system":[{"text":"h: cch=00000;"}]"}],"system":[{"text":"plainPPP"}],"model":"m"}`, "36873")
	// 有效嵌套键在前。
	assertWritesFirst(t, `{"model":"m","tools":[{"input":{"system":[{"text":"h: cch=00000;PPPP"}]}}],"system":[{"text":"plain"}]}`, "37a57")
	// 只有嵌套键。
	assertWritesFirst(t, `{"model":"m","tools":[{"input":{"system":[{"text":"h: cch=00000;PPPPP"}]}}]}`, "6ccb1")
	// 锚点缺失 / 非对象。
	assertUntouched(t, `{"model":"m","messages":[]}`)
	assertUntouched(t, `[1,2]`)
}

func TestAValueThatIsNotThePlaceholderIsLeftAlone(t *testing.T) {
	assertUntouched(t, `{"system":[{"text":"prefix x-anthropic-billing-header: used; see  cch=11111; ok"}],"model":"m"}`)
}

func TestApplyIsIdempotentForFilledBodies(t *testing.T) {
	body := []byte(`{"system":[{"text":" cch=00000;"}],"model":"m"}`)
	first, ok := ApplyCCH(body)
	if !ok {
		t.Fatal("门控应放行")
	}
	// 已经是真值时门控不开（占位符契约），字节保持不变。
	if _, ok := ApplyCCH(body); ok {
		t.Fatal("已填值后门控应关门")
	}
	if !strings.Contains(string(body), " cch="+first+";") {
		t.Fatalf("值未写入：%s", body)
	}
}

func TestFillCCHKeepsBodyWhenGated(t *testing.T) {
	raw := `{"system":"cch=00000;"}`
	if FillCCH(raw) != raw {
		t.Fatal("门控关门时应原样返回")
	}
}
