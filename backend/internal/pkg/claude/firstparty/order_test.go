package firstparty

import "testing"

func TestReorderPutsKnownKeysInCanonicalOrder(t *testing.T) {
	body := []byte(`{"stream":true,"max_tokens":64000,"model":"m","messages":[],"tools":[]}`)
	got := string(Reorder(body))
	want := `{"model":"m","messages":[],"tools":[],"max_tokens":64000,"stream":true}`
	if got != want {
		t.Fatalf("键序错误：%s", got)
	}
}

func TestReorderAppendsUnknownKeysInOriginalOrder(t *testing.T) {
	got := string(Reorder([]byte(`{"zzz":1,"model":"m","aaa":2}`)))
	if want := `{"model":"m","zzz":1,"aaa":2}`; got != want {
		t.Fatalf("未知键必须保持原相对顺序：%s", got)
	}
}

func TestReorderKeepsValuesByteIdentical(t *testing.T) {
	got := string(Reorder([]byte(`{"stream":1.0,"model":"m","metadata":{"a":  [1,  2]}}`)))
	if want := `{"model":"m","metadata":{"a":  [1,  2]},"stream":1.0}`; got != want {
		t.Fatalf("值必须逐字节保留：%s", got)
	}
}

func TestReorderSurvivesBracesAndEscapesInStrings(t *testing.T) {
	body := []byte(`{"stream":true,"system":"a{b,c}","model":"m","messages":[{"text":"say \"hi\", ok"}]}`)
	got := string(Reorder(body))
	want := `{"model":"m","messages":[{"text":"say \"hi\", ok"}],"system":"a{b,c}","stream":true}`
	if got != want {
		t.Fatalf("字符串里的括号与转义必须正确跳过：%s", got)
	}
}

func TestReorderLeavesNonObjectsAlone(t *testing.T) {
	for _, body := range []string{`[1,2]`, `"x"`, `{}`, `{"model":"m"`} {
		got := string(Reorder([]byte(body)))
		if body == `{}` {
			if got != "{}" {
				t.Fatalf("空对象应保持：%s", got)
			}
			continue
		}
		if got != body {
			t.Fatalf("非对象必须原样返回：%s", got)
		}
	}
}

func TestKeyOrderDiagnosticsOnlyInFirstParty(t *testing.T) {
	first := KeyOrderFor(EnvelopeFirstParty)
	proxy := KeyOrderFor(EnvelopeProxy)
	if indexOf(first, "diagnostics") < 0 {
		t.Fatal("第一方姿态必须认 diagnostics 的位置")
	}
	if indexOf(proxy, "diagnostics") >= 0 {
		t.Fatal("代理姿态把它当未知键")
	}
	if indexOf(first, "temperature") < 0 {
		t.Fatal("temperature 位次必须在表内")
	}
	if indexOf(first, "diagnostics") != indexOf(first, "temperature")+1 {
		t.Fatal("diagnostics 必须紧跟 temperature")
	}
}
