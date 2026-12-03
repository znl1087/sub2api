package firstparty

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
	"unicode/utf16"
)

// 本文件移植 claude-relay-rs `src/rewrite/billing.rs` 的第一方部分：
// 计费块字段序、`cc_version` 指纹、`cc_prompt_id` 与轮次字段、子代理标记。
//
// 指纹算法与真实 CLI 一致：取首条非 isMeta 的 user 文本，按 JS UTF-16 码元取
// 零基下标 4/7/20（不足补 '0'），对 SALT + sample + version 取 SHA256 前 3 位 hex。
// 任何偏差都会让 `cc_version=X.Y.Z.{fp}` 与真机不同。

// FingerprintSalt 是与 CLI 一致的盐值，改动即指纹失真。
const FingerprintSalt = "59cf53e54c78"

var fingerprintIndices = [3]int{4, 7, 20}

// BillingPrefix 是 billing 块在 system 数组里的识别前缀。
const BillingPrefix = "x-anthropic-billing-header:"

// CCHPlaceholderField 是 `cch=` 的占位符（真机先留占位符，出站前才换成真值）。
const CCHPlaceholderField = "cch=00000;"

// FirstPartyFields 是第一方姿态独有的计费字段，键名与出现顺序都照真机 `Kaa`。
//
// 真机每个字段都额外挂在 `R==="firstParty" && ha()` 上；网关姿态下整组不发。
// `cc_prompt_index`/`cc_turn_index` 缺省为 `0`/`1`：中转每次请求都是一个新提示的
// 第一轮，没有真机的多轮计数器。
var FirstPartyFields = [3]string{
	"cc_turn_origin=sdk;",
	"cc_prompt_index=0;",
	"cc_turn_index=1;",
}

// DefaultTurnIndex 是 `cc_turn_index` 的缺省值（空会话）。
const DefaultTurnIndex = "1"

// SubagentField 是子代理轮的块字段（紧跟 `cch`、在 `cc_prompt_id` 之前），
// 主线程那三项不再发。
const SubagentField = "cc_is_subagent=true;"

// DefaultEntrypoint 是缺省 entrypoint。
//
// 网关转发等价于 SDK 用法；真机 TUI 才发 `cli`。取值写错会被上游按第三方降级
// （400 `Third-party apps now draw from your extra usage`）。
const DefaultEntrypoint = "sdk-cli"

const (
	headField       = "x-anthropic-billing-header: cc_version"
	entrypointField = "cc_entrypoint"
	entrypointMark  = "cc_entrypoint="
)

// TurnIndex 返回这是会话里第几个用户提示（1 起）。
//
// 同一个提示内的所有请求（工具回包后重发）都是同一个值，换一个提示才 +1；
// `cc_prompt_index` 恒为 `0`。工具回包不算一轮，所以只数内容里不全是
// `tool_result` 的 user 消息。要在归一化把系统提示挪进 messages **之前**算。
func TurnIndex(body []byte) string {
	messages := gjson.GetBytes(body, "messages")
	if !messages.IsArray() {
		return DefaultTurnIndex
	}
	turns := 0
	messages.ForEach(func(_, msg gjson.Result) bool {
		if msg.Get("role").String() != "user" {
			return true
		}
		content := msg.Get("content")
		switch {
		case content.IsArray():
			allToolResults := true
			content.ForEach(func(_, part gjson.Result) bool {
				if part.Get("type").String() != "tool_result" {
					allToolResults = false
					return false
				}
				return true
			})
			if !allToolResults {
				turns++
			}
		case content.Type == gjson.String:
			if content.String() != "" {
				turns++
			}
		}
		return true
	})
	if turns < 1 {
		return DefaultTurnIndex
	}
	return fmt.Sprint(turns)
}

// FirstUserText 提取首条 user 消息的首个 text 块；isMeta 消息必须跳过。
func FirstUserText(body []byte) string {
	messages := gjson.GetBytes(body, "messages")
	if !messages.IsArray() {
		return ""
	}
	out := ""
	messages.ForEach(func(_, msg gjson.Result) bool {
		if msg.Get("role").String() != "user" || msg.Get("isMeta").Bool() {
			return true
		}
		content := msg.Get("content")
		if content.Type == gjson.String {
			out = content.String()
			return false
		}
		if content.IsArray() {
			content.ForEach(func(_, block gjson.Result) bool {
				if block.Get("type").String() == "text" {
					out = block.Get("text").String()
					return false
				}
				return true
			})
			return false
		}
		return false
	})
	return out
}

// ComputeFingerprint 计算 cc_version 的指纹后缀。
func ComputeFingerprint(body []byte, version string) string {
	units := utf16.Encode([]rune(FirstUserText(body)))
	chars := make([]uint16, len(fingerprintIndices))
	for i, index := range fingerprintIndices {
		if index < len(units) {
			chars[i] = units[index]
		} else {
			chars[i] = '0'
		}
	}
	// 采样出的孤立代理项按 JS 的 UTF-8 语义编码为 U+FFFD。
	sample := string(utf16.Decode(chars))
	sum := sha256.Sum256([]byte(FingerprintSalt + sample + version))
	return hex.EncodeToString(sum[:])[:3]
}

// BuildAttributionText 构造 billing attribution 文本。
//
// `cch=` 恒以占位符出场：真机也是先留占位符、出站前才按最终字节换成真值。
// `promptID` 非空时按真机字段序在 `cch` 之后追加第一方字段：先是 `cc_prompt_id`，
// 再是 FirstPartyFields（子代理换成 SubagentField）。
func BuildAttributionText(body []byte, version, entrypoint, promptID string, subagent bool, turnIndex string) string {
	if entrypoint == "" {
		entrypoint = DefaultEntrypoint
	}
	if turnIndex == "" {
		turnIndex = DefaultTurnIndex
	}
	fp := ComputeFingerprint(body, version)
	var b strings.Builder
	fmt.Fprintf(&b, "%s cc_version=%s.%s; cc_entrypoint=%s; %s", BillingPrefix, version, fp, entrypoint, CCHPlaceholderField)
	if promptID == "" {
		return b.String()
	}
	if subagent {
		_, _ = b.WriteString(" ")
		_, _ = b.WriteString(SubagentField)
	}
	fmt.Fprintf(&b, " cc_prompt_id=%s;", promptID)
	if !subagent {
		for _, field := range FirstPartyFields {
			_, _ = b.WriteString(" ")
			if key, _, _ := strings.Cut(field, "="); key == "cc_turn_index" {
				fmt.Fprintf(&b, "cc_turn_index=%s;", turnIndex)
				continue
			}
			_, _ = b.WriteString(field)
		}
	}
	return b.String()
}

// parseFields 把块切成 (键, 值) 列表。
//
// 按 `;` 切，每段再按第一个 `=` 切成键值并去掉两侧空白；空键丢掉。
// 重复键以最后一次为准，位置也挪到后面。
func parseFields(text string) [][2]string {
	fields := make([][2]string, 0, 8)
	for _, segment := range strings.Split(text, ";") {
		segment = strings.TrimSpace(segment)
		key, value, _ := strings.Cut(segment, "=")
		key = strings.TrimSpace(key)
		if key == "" {
			continue
		}
		fields = removeField(fields, key)
		fields = append(fields, [2]string{key, strings.TrimSpace(value)})
	}
	return fields
}

// removeField 删掉所有同名键并返回最后一个值。
func removeField(fields [][2]string, key string) [][2]string {
	out := fields[:0]
	for _, field := range fields {
		if field[0] != key {
			out = append(out, field)
		}
	}
	return out
}

// takeField 删掉所有同名键，返回最后一个值。
func takeField(fields *[][2]string, key string) (string, bool) {
	value, ok := "", false
	for _, field := range *fields {
		if field[0] == key {
			value, ok = field[1], true
		}
	}
	*fields = removeField(*fields, key)
	return value, ok
}

// VersionSpans 找出所有 `cc_version` 取值的区间（容忍等号两侧空白）。
//
// 按**字段**定位，不按子串找：字段按 `;` 切开、键要整串等于 `cc_version` 或
// 头字段，所以未知键 `cc_version_min=…` 冒充不了。
func VersionSpans(text string) [][2]int {
	spans := make([][2]int, 0, 2)
	start := 0
	for _, segment := range strings.Split(text, ";") {
		end := start + len(segment)
		key, _, _ := strings.Cut(segment, "=")
		key = strings.TrimSpace(key)
		if (key == "cc_version" || key == headField) && strings.Contains(segment, "=") {
			eq := strings.Index(segment, "=")
			raw := start + eq + 1
			rest := text[raw:end]
			begin := raw + (len(rest) - len(strings.TrimLeft(rest, " \t")))
			valueEnd := begin + len(strings.TrimRight(text[begin:end], " \t"))
			spans = append(spans, [2]int{begin, valueEnd})
		}
		start = end + 1
	}
	return spans
}

// ParseAttribution 从 attribution 文本里取出 (版本, 指纹)。
func ParseAttribution(text string) (version, fp string, ok bool) {
	spans := VersionSpans(text)
	if len(spans) == 0 {
		return "", "", false
	}
	token := strings.TrimSpace(text[spans[0][0]:spans[0][1]])
	at := strings.LastIndex(token, ".")
	if at < 0 {
		return "", "", false
	}
	version, fp = token[:at], token[at+1:]
	if version == "" || len(fp) != 3 || !isHex(fp) {
		return "", "", false
	}
	return version, fp, true
}

func isHex(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		digit := c >= '0' && c <= '9'
		lower := c >= 'a' && c <= 'f'
		upper := c >= 'A' && c <= 'F'
		if !digit && !lower && !upper {
			return false
		}
	}
	return true
}

// RewriteVersions 把每个 `cc_version` 取值里的 `<version>.<fp>` 换成 replacement。
//
// 只在已知键的取值区间里换：未知字段里出现同样的文本也不动。倒着改，偏移不失效。
func RewriteVersions(text, version, fp, replacement string) string {
	needle := version + "." + fp
	spans := VersionSpans(text)
	for i := len(spans) - 1; i >= 0; i-- {
		if strings.TrimSpace(text[spans[i][0]:spans[i][1]]) != needle {
			continue
		}
		text = text[:spans[i][0]] + replacement + text[spans[i][1]:]
	}
	return text
}

// billingBlock 是 system 里的一处 billing 块。
type billingBlock struct {
	index int
	text  string
}

// billingBlocks 返回 system 里所有 billing 块的下标与文本。
func billingBlocks(body []byte) []billingBlock {
	system := gjson.GetBytes(body, "system")
	if !system.IsArray() {
		return nil
	}
	out := make([]billingBlock, 0, 1)
	index := -1
	system.ForEach(func(_, item gjson.Result) bool {
		index++
		text := item.Get("text").String()
		if strings.HasPrefix(text, BillingPrefix) {
			out = append(out, billingBlock{index: index, text: text})
		}
		return true
	})
	return out
}

// RefreshAttribution 按最终 body 重算指纹并覆写 billing 块。
//
// 真 CLI 的指纹是按归一化前的文本算的，归一化插入 reminder 后 body 会与指纹对不上；
// 上游能重算，所以让指纹恒等于自身 body。版本号沿用块内已有值，避免与 UA 打架。
// 已经是正确值时不动。块不止一个时逐个重算。
func RefreshAttribution(body []byte) []byte {
	out := body
	for _, block := range billingBlocks(body) {
		index, text := block.index, block.text
		version, current, ok := ParseAttribution(text)
		if !ok {
			continue
		}
		want := ComputeFingerprint(out, version)
		if want == current {
			continue
		}
		next := RewriteVersions(text, version, current, version+"."+want)
		if patched, err := sjson.SetBytes(out, fmt.Sprintf("system.%d.text", index), next); err == nil {
			out = patched
		}
	}
	return out
}

// SyncVersion 按最终 UA 里的版本重写块内 cc_version 的版本段。块不止一个时逐个改。
func SyncVersion(body []byte, version string) []byte {
	out := body
	for _, block := range billingBlocks(body) {
		index, text := block.index, block.text
		old, fp, ok := ParseAttribution(text)
		if !ok || old == version {
			continue
		}
		next := RewriteVersions(text, old, fp, version+"."+fp)
		if patched, err := sjson.SetBytes(out, fmt.Sprintf("system.%d.text", index), next); err == nil {
			out = patched
		}
	}
	return out
}

// HasAttributionMarker 报告 body 里是否带真机签的 billing 块。
//
// 带块 = 一定是 CLI 自己签的，可以按真客户端放行（system 原样保留、只重算指纹）。
// 判定要求块内有 `cc_entrypoint=` 标记，免得把伪造的空块也算进去。
func HasAttributionMarker(body []byte) bool {
	system := gjson.GetBytes(body, "system")
	if !system.IsArray() {
		return false
	}
	found := false
	system.ForEach(func(_, item gjson.Result) bool {
		text := item.Get("text").String()
		if strings.HasPrefix(text, BillingPrefix) && strings.Contains(text, entrypointMark) {
			found = true
			return false
		}
		return true
	})
	return found
}

// DetectEntrypoint 取客户端自带的 entrypoint，只认 `cli` 与 `sdk-cli`。
func DetectEntrypoint(body []byte) string {
	system := gjson.GetBytes(body, "system")
	if !system.IsArray() {
		return ""
	}
	out := ""
	system.ForEach(func(_, item gjson.Result) bool {
		text := item.Get("text").String()
		if !strings.HasPrefix(text, BillingPrefix) {
			return true
		}
		_, rest, found := strings.Cut(text, entrypointMark)
		if !found {
			return true
		}
		value, _, _ := strings.Cut(rest, ";")
		switch strings.TrimSpace(value) {
		case "cli", "sdk-cli":
			out = strings.TrimSpace(value)
			return false
		}
		return true
	})
	return out
}

// StampFirstParty 把第一方字段补进块里，并按线程种类定形。
//
// 只用于「客户端自己签了 billing 块」的分支（system 原样保留）。定形规则：
//   - 主线程：`cc_turn_origin=sdk; cc_prompt_index=0; cc_turn_index=N;` 三项，
//     **不带** `cc_is_subagent`；
//   - 子代理：`cch` → `cc_is_subagent=true;` → `cc_prompt_id`，主线程那三项不发。
//
// 一律整块重建：六个已知键各自唯一、位次固定，等号两侧空白吃掉，重复键以最后一次
// 为准；未知键按原相对顺序留在尾部。`cc_prompt_id` 一律改成传入值（与出站头同源）。
// `cch` 一律归一成占位符：body 被改写后旧值一定对不上。
func StampFirstParty(body []byte, promptID string, subagent bool, fallbackTurn string) []byte {
	blocks := billingBlocks(body)
	if len(blocks) == 0 {
		return body
	}
	index, text := blocks[0].index, blocks[0].text
	fields := parseFields(text)
	// 裸 `cc_version` 与首段那个是同义键：一起收掉，以最后出现的为准。
	headVersion, _ := takeField(&fields, headField)
	bareVersion, hasBare := takeField(&fields, "cc_version")
	version := headVersion
	if hasBare {
		version = bareVersion
	}
	entrypoint, hasEntrypoint := takeField(&fields, entrypointField)
	if !hasEntrypoint || (entrypoint != "cli" && entrypoint != DefaultEntrypoint) {
		entrypoint = DefaultEntrypoint
	}
	_, hadCCH := takeField(&fields, "cch")
	_, _ = takeField(&fields, "cc_prompt_id")
	_, _ = takeField(&fields, "cc_is_subagent")
	turns := make([]string, len(FirstPartyFields))
	hadTurn := make([]bool, len(FirstPartyFields))
	for i, field := range FirstPartyFields {
		key, _, _ := strings.Cut(field, "=")
		turns[i], hadTurn[i] = takeField(&fields, key)
	}

	var b strings.Builder
	fmt.Fprintf(&b, "%s=%s; %s=%s;", headField, version, entrypointField, entrypoint)
	if hadCCH {
		_, _ = b.WriteString(" ")
		_, _ = b.WriteString(CCHPlaceholderField)
		if subagent {
			_, _ = b.WriteString(" ")
			_, _ = b.WriteString(SubagentField)
		}
	} else if subagent {
		_, _ = b.WriteString(" ")
		_, _ = b.WriteString(SubagentField)
	}
	fmt.Fprintf(&b, " cc_prompt_id=%s;", promptID)
	if !subagent {
		for i, field := range FirstPartyFields {
			key, def, _ := strings.Cut(field, "=")
			value := turns[i]
			if !hadTurn[i] {
				if key == "cc_turn_index" {
					value = fallbackTurn
				} else {
					value = def
				}
			}
			value = strings.TrimRight(value, ";")
			fmt.Fprintf(&b, " %s=%s;", key, value)
		}
	}
	// 未知键按原顺序留在尾部，别丢客户端自己的字段。
	for _, field := range fields {
		fmt.Fprintf(&b, " %s=%s;", field[0], field[1])
	}

	next := b.String()
	if next == text {
		return body
	}
	patched, err := sjson.SetBytes(body, fmt.Sprintf("system.%d.text", index), next)
	if err != nil {
		return body
	}
	return patched
}
