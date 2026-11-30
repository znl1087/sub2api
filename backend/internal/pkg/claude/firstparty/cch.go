package firstparty

import "fmt"

// 本文件是 claude-relay-rs `src/rewrite/cch.rs` 的逐行移植：billing 块里
// `cch=00000` 占位符的重算。
//
// 真机 CLI 在 billing 块第三位留字面量 ` cch=00000;`，出站前用 xxHash64 把它换成
// 5 位小写十六进制。哈希输入是**出站 body 的原始字节**（占位符仍是 00000），所以
// 必须等全部改写与序列化做完再算；占位符 5 个字符，替换后长度不变，可以原地改写。
//
// 门控先判：拒绝时一个字节都不动（旧值不清零）。门控 = body 里必须有精确 10 字节
// `"system":[`，且其后第一个 `cch=00000` 起点距它不超过 291 字节（窗口 300 字节，
// 9 字节 needle 必须放得下）。定位是纯字节 memmem，不做任何结构化判定。

// CCHSeed 是与真机一致的 xxHash64 种子，改动即失效。
const CCHSeed uint64 = 0x4d65_9218_e32a_3268

const (
	p1 uint64 = 0x9E37_79B1_85EB_CA87
	p2 uint64 = 0xC2B2_AE3D_27D4_EB4F
	p3 uint64 = 0x1656_67B1_9E37_79F9
	p4 uint64 = 0x85EB_CA77_C2B2_AE63
	p5 uint64 = 0x27D4_EB2F_1656_67C5
)

// gateWindow 是门控窗口：从 `"system":[` 起的字节数。
const gateWindow = 300

// CCHPlaceholder 是占位符字面量（含前导空格，与真机一致）。
const CCHPlaceholder = " cch=00000;"

const (
	placeholderLiteral = "cch=00000"
	systemOpenLiteral  = `"system":[`
	modelLiteral       = `"model":"`
	maxTokensLiteral   = `"max_tokens":`
)

func rotl(x uint64, r uint) uint64 { return x<<r | x>>(64-r) }

func rd64(b []byte, i int) uint64 {
	return uint64(b[i]) | uint64(b[i+1])<<8 | uint64(b[i+2])<<16 | uint64(b[i+3])<<24 |
		uint64(b[i+4])<<32 | uint64(b[i+5])<<40 | uint64(b[i+6])<<48 | uint64(b[i+7])<<56
}

func rd32(b []byte, i int) uint32 {
	return uint32(b[i]) | uint32(b[i+1])<<8 | uint32(b[i+2])<<16 | uint32(b[i+3])<<24
}

func xxRound(acc, w uint64) uint64 {
	return rotl(acc+w*p2, 31) * p1
}

func xxMerge(acc, v uint64) uint64 {
	return (acc^xxRound(0, v))*p1 + p4
}

// XXH64 是标准 xxHash64，种子由调用方给。
func XXH64(seed uint64, b []byte) uint64 {
	n := len(b)
	var i int
	var h uint64
	if n >= 32 {
		v1 := seed + p1 + p2
		v2 := seed + p2
		v3 := seed
		v4 := seed - p1
		for i <= n-32 {
			v1 = xxRound(v1, rd64(b, i))
			v2 = xxRound(v2, rd64(b, i+8))
			v3 = xxRound(v3, rd64(b, i+16))
			v4 = xxRound(v4, rd64(b, i+24))
			i += 32
		}
		h = rotl(v1, 1) + rotl(v2, 7) + rotl(v3, 12) + rotl(v4, 18)
		for _, v := range [4]uint64{v1, v2, v3, v4} {
			h = xxMerge(h, v)
		}
	} else {
		h = seed + p5
	}
	h += uint64(n)
	for i+8 <= n {
		h ^= xxRound(0, rd64(b, i))
		h = rotl(h, 27)*p1 + p4
		i += 8
	}
	if i+4 <= n {
		h ^= uint64(rd32(b, i)) * p1
		h = rotl(h, 23)*p2 + p3
		i += 4
	}
	for i < n {
		h ^= uint64(b[i]) * p5
		h = rotl(h, 11) * p1
		i++
	}
	h ^= h >> 33
	h *= p2
	h ^= h >> 29
	h *= p3
	h ^= h >> 32
	return h
}

// indexBytes 返回 needle 在 b[from:] 的首个下标（绝对下标），没有则 -1。
func indexBytes(b, needle []byte, from int) int {
	if from >= len(b) {
		return -1
	}
	for i := from; i+len(needle) <= len(b); i++ {
		match := true
		for j := range needle {
			if b[i+j] != needle[j] {
				match = false
				break
			}
		}
		if match {
			return i
		}
	}
	return -1
}

// nextQuote 返回下一个 `"` 的位置，即值在哪里结束。
//
// 真机用 memchr(0x22)，完全不看反斜杠：值是 `a\"`（JSON 转义引号）时也停在那个引号上。
func nextQuote(b []byte, i int) int {
	if i >= len(b) {
		return -1
	}
	return indexBytes(b, []byte{'"'}, i)
}

// findClose 返回下一个 `}` 或 `]` 的位置。
func findClose(b []byte, from int) int {
	if from >= len(b) {
		return -1
	}
	for i := from; i < len(b); i++ {
		if b[i] == '}' || b[i] == ']' {
			return i
		}
	}
	return -1
}

// CCHCut 按算法剪掉 `"model":"<值>` 的值与 `"max_tokens":<n>,` 整段，返回待哈希字节。
func CCHCut(body []byte) []byte {
	model := []byte(modelLiteral)
	maxTokens := []byte(maxTokensLiteral)
	out := make([]byte, 0, len(body))
	pos := 0
	i := 0
	for i < len(body) {
		isModel := len(body)-i >= len(model) && string(body[i:i+len(model)]) == modelLiteral
		isMaxTokens := len(body)-i >= len(maxTokens) && string(body[i:i+len(maxTokens)]) == maxTokensLiteral
		if !isModel && !isMaxTokens {
			i++
			continue
		}
		after := i + len(maxTokens)
		if isModel {
			after = i + len(model)
		}
		q := nextQuote(body, after)
		if q >= 0 {
			// model 只剪值（键与开引号保留），max_tokens 连键带逗号整段剪。
			if isModel {
				out = append(out, body[pos:after]...)
			} else {
				out = append(out, body[pos:i]...)
			}
			pos = q
			i = q
			continue
		}
		// 后面没有引号了（截断的 body）。真机实测的收尾规则：
		// model 剪值但留末字节；max_tokens 剪到下一个结构分隔符，没有就剪到末尾。
		stop := i - 1
		if stop < pos {
			stop = pos
		}
		var tail int
		if isModel {
			tail = len(body) - 1
		} else if close := findClose(body, after); close >= 0 {
			tail = close
		} else {
			tail = len(body)
		}
		if isModel {
			out = append(out, body[pos:after]...)
		} else {
			out = append(out, body[pos:stop]...)
		}
		out = append(out, body[tail:]...)
		return out
	}
	return append(out, body[pos:]...)
}

// cchValue 不看门控，直接按算法求值。
func cchValue(body []byte) string {
	return fmt.Sprintf("%05x", XXH64(CCHSeed, CCHCut(body))&0xF_FFFF)
}

// placeholderSpan 定位要被写掉的占位符，返回值那 5 个字节的区间。
//
// 锚点 = 全包第一个精确 10 字节 `"system":[`（带空格的 `"system": [` 不认）；
// 锚点之后裸找第一个 `cch=00000`，不看前缀、不看字段名、不在数组结束处收工。
// 锚点缺失、窗口内没有命中、或命中点距锚点超过 291 字节时 ok=false。
func placeholderSpan(body []byte) (start, end int, ok bool) {
	anchor := indexBytes(body, []byte(systemOpenLiteral), 0)
	if anchor < 0 {
		return 0, 0, false
	}
	at := indexBytes(body, []byte(placeholderLiteral), anchor)
	if at < 0 {
		return 0, 0, false
	}
	if at-anchor > gateWindow-len(placeholderLiteral) {
		return 0, 0, false
	}
	return at + 4, at + 9, true
}

// CCH 求 5 位 hex；门控不满足时 ok=false。
func CCH(body []byte) (string, bool) {
	if _, _, ok := placeholderSpan(body); !ok {
		return "", false
	}
	return cchValue(body), true
}

// ApplyCCH 对最终出站字节重算并原地替换 `cch=` 的值，返回写入的值。
//
// 命中就写那 5 个字节；门控拒绝时一个字节都不动。不要求命中在 billing 块里——
// 普通正文、数组之后的键、`tools` 里的占位符真机都照写。
func ApplyCCH(body []byte) (string, bool) {
	start, end, ok := placeholderSpan(body)
	if !ok {
		return "", false
	}
	// 占位符本身参与哈希，先归零；替换后长度不变。
	copy(body[start:end], placeholderLiteral[4:])
	value := cchValue(body)
	copy(body[start:end], value)
	return value, true
}

// FillCCH 是文本形态的便捷入口。
func FillCCH(body string) string {
	out := []byte(body)
	if _, ok := ApplyCCH(out); !ok {
		return body
	}
	return string(out)
}
