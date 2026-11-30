package firstparty

import "testing"

// 用例取自 claude-relay-rs 的 `tools/refutations/dedup-*`（真机形态的 splice 反证）。
func TestSpliceMergesIntoTheCoveredSentence(t *testing.T) {
	template := "Before scanning, double. Sign the packing slip."
	got, ok := splice(template, []string{"Before scanning, double-check the current label!"})
	if !ok {
		t.Fatal("必须命中")
	}
	want := "Before scanning, double-check the current label!\n\nSign the packing slip."
	if got != want {
		t.Fatalf("覆盖结果错误：%q", got)
	}
}

func TestSpliceKeepsInboundOrderAndEachInstructionOnce(t *testing.T) {
	template := "Opening note.\n\nStart packing.\n\nRecord the master output. Then archive."
	parts := []string{
		"Once the weekly audit is complete, record the trainee output.\n\nStart packing.",
		"Once the weekly audit is complete, review the signed output.",
		"Once the weekly audit is complete, distribute the stamped output.",
	}
	got, ok := splice(template, parts)
	if !ok {
		t.Fatal("必须命中")
	}
	want := "Opening note.\n\nOnce the weekly audit is complete, record the trainee output.\n\nStart packing.\n\nRecord the master output. Then archive.\n\nOnce the weekly audit is complete, review the signed output.\n\nOnce the weekly audit is complete, distribute the stamped output."
	if got != want {
		t.Fatalf("拼接结果错误：\n got=%q\nwant=%q", got, want)
	}
}

func TestSpliceAppendsWhenNothingMatches(t *testing.T) {
	got, ok := splice("Opening note.", []string{"完全不相干的一句。"})
	if !ok {
		t.Fatal("必须命中")
	}
	if got != "Opening note.\n\n完全不相干的一句。" {
		t.Fatalf("未命中的块必须补在末尾：%q", got)
	}
}

func TestSpliceIsIdentityForEmptyParts(t *testing.T) {
	template := "Opening note."
	got, ok := splice(template, []string{"", "\n\n"})
	if ok || got != template {
		t.Fatalf("空块不该改动：%q %v", got, ok)
	}
}

func TestSpliceKeepsCRLF(t *testing.T) {
	// 块与模板首句完全相同时结果等于模板，splice 返回 false。
	if got, ok := splice("Opening note.\r\n\r\nTail.", []string{"Opening note."}); ok || got != "Opening note.\r\n\r\nTail." {
		t.Fatalf("完全相同的块不该改动：%q %v", got, ok)
	}
	got, ok := splice("Opening note.\r\n\r\nTail.", []string{"Opening note now."})
	if !ok {
		t.Fatal("必须命中")
	}
	if want := "Opening note now.\r\n\r\nTail."; got != want {
		t.Fatalf("CRLF 模板必须保持 CRLF：%q", got)
	}
}

func TestSpliceKeepsCodeIndent(t *testing.T) {
	template := "Run this.\n\n    go test ./..."
	got, ok := splice(template, []string{"Run this now."})
	if !ok {
		t.Fatal("必须命中")
	}
	if want := "Run this now.\n\n    go test ./..."; got != want {
		t.Fatalf("代码缩进必须保留：%q", got)
	}
}

func TestSpliceDeduplicatesIdenticalBlocks(t *testing.T) {
	got, ok := splice("Opening note.", []string{"Same text.", "Same text."})
	if !ok {
		t.Fatal("必须命中")
	}
	if want := "Opening note.\n\nSame text."; got != want {
		t.Fatalf("重复块只补一次：%q", got)
	}
}

func TestSpliceListMarkerGoesWithTheSentence(t *testing.T) {
	template := "Steps:\n\n1. 核对蓝色名单。\n2. 归档。"
	got, ok := splice(template, []string{"1. 核对蓝色名单并签字。"})
	if !ok {
		t.Fatal("必须命中")
	}
	if want := "Steps:\n\n1. 核对蓝色名单并签字。\n2. 归档。"; got != want {
		t.Fatalf("列表标记必须跟着整条走：%q", got)
	}
}
