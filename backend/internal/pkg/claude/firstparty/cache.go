package firstparty

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

// 第一方缓存断点。
//
// 照真机算法（`sandbox332/FINDINGS.md` C.2 的反编译原文）放置。金标准
// `sandbox332/ev/cap_fp/01.json`：
//
//	system[2] = {"type":"ephemeral","ttl":"1h","scope":"global"}   // 静态段
//	system[3] = {"type":"ephemeral","ttl":"1h"}                    // 其余（分块器标 org，线上无 scope 键）
//	messages[1] 末块 = {"type":"ephemeral","ttl":"1h"}             // 尾部断点
//
// 规则要点（照原文，不要凭直觉）：
//
//  1. 断点 1 一定落在「可盖章」的最后一条消息。skip 向前跳过 api_system、
//     ephemeral user 与不可盖章消息；wire 上看不到 ephemeral 标记，按没有处理。
//  2. assistant 只有**最后一个 block 可盖章**才算可盖章；thinking /
//     redacted_thinking / 空 text 都不可盖章。
//  3. 断点写在该消息**最后一个** content block 上；user 的字符串 content 先包成单
//     text block。
//  4. 上限 4 个：尾部 + 系统 2 个 + fork pin 1 个。
//  5. 顶层 `cache_control` 存在时不再放 shared head / 分叉前 / fork pin 断点。

// MaxBreakpoints 是上游的断点上限。
const MaxBreakpoints = 4

// GlobalScope 是 `scope:"global"` 的取值。
const GlobalScope = "global"

// AvailableBreakpoints 返回还剩几个断点位置。顶层 `cache_control` 也算占一个。
func AvailableBreakpoints(body []byte) int {
	explicit := 0
	count := func(path string) {
		arr := gjson.GetBytes(body, path)
		if !arr.IsArray() {
			return
		}
		arr.ForEach(func(_, item gjson.Result) bool {
			if explicit >= MaxBreakpoints {
				return false
			}
			if item.Get("cache_control").Exists() {
				explicit++
			}
			return true
		})
	}
	count("tools")
	count("system")
	messages := gjson.GetBytes(body, "messages")
	if messages.IsArray() {
		messages.ForEach(func(_, msg gjson.Result) bool {
			content := msg.Get("content")
			if !content.IsArray() {
				return true
			}
			content.ForEach(func(_, b gjson.Result) bool {
				if explicit >= MaxBreakpoints {
					return false
				}
				if b.Get("cache_control").Exists() {
					explicit++
				}
				return true
			})
			return explicit < MaxBreakpoints
		})
	}
	automatic := 0
	if gjson.GetBytes(body, "cache_control").Exists() {
		automatic = 1
	}
	if explicit > MaxBreakpoints {
		explicit = MaxBreakpoints
	}
	left := MaxBreakpoints - explicit - automatic
	if left < 0 {
		return 0
	}
	return left
}

func blockLongTTL(block gjson.Result) bool {
	return block.Get("cache_control.ttl").String() == OneHourTTL
}

// HasLongHistoryTTL 报告顶层或消息块上有没有 1h 断点。
func HasLongHistoryTTL(body []byte) bool {
	if blockLongTTL(gjson.ParseBytes(body)) {
		return true
	}
	messages := gjson.GetBytes(body, "messages")
	if !messages.IsArray() {
		return false
	}
	found := false
	messages.ForEach(func(_, msg gjson.Result) bool {
		content := msg.Get("content")
		if !content.IsArray() {
			return true
		}
		content.ForEach(func(_, b gjson.Result) bool {
			if blockLongTTL(b) {
				found = true
				return false
			}
			return true
		})
		return !found
	})
	return found
}

// HasLongTTL 报告最终 body 里有没有 1h 断点（任意位置，含顶层与保留的客户端块）。
//
// `extended-cache-ttl` beta 跟着**实际字节**走，不跟计划走。
func HasLongTTL(body []byte) bool {
	if HasLongSystemTTL(body) || HasLongHistoryTTL(body) {
		return true
	}
	tools := gjson.GetBytes(body, "tools")
	if !tools.IsArray() {
		return false
	}
	found := false
	tools.ForEach(func(_, tool gjson.Result) bool {
		if blockLongTTL(tool) {
			found = true
			return false
		}
		return true
	})
	return found
}

// CachingOff 报告缓存关闭开关是否命中（命中即整请求零断点）。
func CachingOff(modelID string, env Env) bool {
	flag := func(name string) bool { return truthy(env(name)) }
	if flag("DISABLE_PROMPT_CACHING") {
		return true
	}
	model := strings.ToLower(modelID)
	for _, pair := range [][2]string{
		{"DISABLE_PROMPT_CACHING_HAIKU", "haiku"},
		{"DISABLE_PROMPT_CACHING_SONNET", "sonnet"},
		{"DISABLE_PROMPT_CACHING_OPUS", "opus"},
		{"DISABLE_PROMPT_CACHING_FABLE", "fable"},
		{"DISABLE_PROMPT_CACHING_MYTHOS", "mythos"},
	} {
		if strings.Contains(model, pair[1]) && flag(pair[0]) {
			return true
		}
	}
	return false
}

// CachePlan 是一次要放的东西。
type CachePlan struct {
	// SystemTTL 是系统块用的 TTL。
	SystemTTL TTL
	// MarkerTTL 是消息块用的 TTL。
	MarkerTTL TTL
	// Scope 表示静态系统块是否带 `scope:"global"`（`scopeRefused` 时降级为不带）。
	Scope bool
	// TopLevel 表示子代理轮要放顶层 `cache_control` + `evict_on_complete`。
	TopLevel bool
	// Subagent 表示系统块是子代理形态（三块、`org` 归属、不带 `scope`）。
	Subagent bool
	// ForkPin 是 fork pin（离线默认关）。
	ForkPin bool
	// CachingOff 表示整请求零断点。
	CachingOff bool
	// SkipCacheWrite 让尾部再往前退一条。
	SkipCacheWrite bool
	// SuppressSharedHead 表示不放 shared head。
	SuppressSharedHead bool
}

// control 构造该 TTL 档位对应的 `cache_control`。键序 type, ttl?, scope? 与真机一致。
func (p CachePlan) control(ttl TTL, scope string) []byte {
	var b strings.Builder
	b.WriteString(`{"type":"ephemeral"`)
	if wire, ok := ttl.Wire(); ok {
		fmt.Fprintf(&b, `,"ttl":%q`, wire)
	}
	if scope != "" {
		fmt.Fprintf(&b, `,"scope":%q`, scope)
	}
	b.WriteString(`}`)
	return []byte(b.String())
}

// topLevelControl 是顶层 `cache_control`，键序 type, ttl?, evict_on_complete。
func topLevelControl(ttl TTL) []byte {
	var b strings.Builder
	b.WriteString(`{"type":"ephemeral"`)
	if wire, ok := ttl.Wire(); ok {
		fmt.Fprintf(&b, `,"ttl":%q`, wire)
	}
	b.WriteString(`,"evict_on_complete":true}`)
	return []byte(b.String())
}

// window 是缓存前缀顺序上的 TTL 夹取窗口。
//
// 线上顺序是 工具块 → 系统块 → 每条消息的每个 content block → 顶层 `cache_control`，
// 而 `1h` 必须全部排在 `5m` 之前。所以某个位置新放的断点只能落在两个界之间：
// 上界 = 它前面所有入站断点的最小值；下界 = 它后面所有入站断点的最大值。
type window struct {
	fixed    []*TTL
	upper    []*TTL
	lower    []*TTL
	system   int
	messages []int
	end      int
}

func ttlOf(block gjson.Result) *TTL {
	if !block.Get("cache_control").Exists() {
		return nil
	}
	value := TTLShort5m
	if blockLongTTL(block) {
		value = TTLLong1h
	}
	return &value
}

func buildWindow(body []byte) *window {
	tools := gjson.GetBytes(body, "tools")
	system := gjson.GetBytes(body, "system")
	fixed := make([]*TTL, 0, 8)
	if tools.IsArray() {
		tools.ForEach(func(_, b gjson.Result) bool {
			fixed = append(fixed, ttlOf(b))
			return true
		})
	}
	toolCount := len(fixed)
	if system.IsArray() {
		system.ForEach(func(_, b gjson.Result) bool {
			fixed = append(fixed, ttlOf(b))
			return true
		})
	}
	messages := make([]int, 0, 8)
	msgArr := gjson.GetBytes(body, "messages")
	if msgArr.IsArray() {
		msgArr.ForEach(func(_, msg gjson.Result) bool {
			messages = append(messages, len(fixed))
			slots := make([]*TTL, 0, 4)
			content := msg.Get("content")
			if content.IsArray() {
				content.ForEach(func(_, b gjson.Result) bool {
					slots = append(slots, ttlOf(b))
					return true
				})
			}
			for len(slots) < 1 {
				slots = append(slots, nil)
			}
			// 消息级控制并到首块的位置上。
			if msg.Get("cache_control").Exists() {
				level := TTLShort5m
				if blockLongTTL(msg) {
					level = TTLLong1h
				}
				slots[0] = &level
			}
			fixed = append(fixed, slots...)
			return true
		})
	}
	end := len(fixed)
	if gjson.GetBytes(body, "cache_control").Exists() {
		level := TTLShort5m
		if blockLongTTL(gjson.ParseBytes(body)) {
			level = TTLLong1h
		}
		fixed = append(fixed, &level)
	} else {
		fixed = append(fixed, nil)
	}

	upper := make([]*TTL, len(fixed))
	var running *TTL
	for i, slot := range fixed {
		upper[i] = running
		if slot != nil {
			if running == nil || *slot < *running {
				v := *slot
				running = &v
			}
		}
	}
	lower := make([]*TTL, len(fixed))
	running = nil
	for i := len(fixed) - 1; i >= 0; i-- {
		lower[i] = running
		if slot := fixed[i]; slot != nil {
			if running == nil || *slot > *running {
				v := *slot
				running = &v
			}
		}
	}
	return &window{fixed: fixed, upper: upper, lower: lower, system: toolCount, messages: messages, end: end}
}

// at 返回该位置的合法 TTL：位置自带断点就用它，否则计划值落进窗口才照用。
func (w *window) at(position int, planned TTL) TTL {
	if position < len(w.fixed) && w.fixed[position] != nil {
		return *w.fixed[position]
	}
	ttl := planned
	if position < len(w.lower) && w.lower[position] != nil && *w.lower[position] > ttl {
		ttl = *w.lower[position]
	}
	if position < len(w.upper) && w.upper[position] != nil && *w.upper[position] < ttl {
		ttl = *w.upper[position]
	}
	return ttl
}

func (w *window) systemAt(index int, planned TTL) TTL { return w.at(w.system+index, planned) }

func (w *window) block(index, block int, planned TTL) TTL {
	if index < len(w.messages) {
		return w.at(w.messages[index]+block, planned)
	}
	return planned
}

func (w *window) top(planned TTL) TTL { return w.at(w.end, planned) }

// stripAllControls 让整请求零断点：只按容器位置删协议控制。
func stripAllControls(body []byte) []byte {
	out := body
	if gjson.GetBytes(out, "cache_control").Exists() {
		if next, err := deletePath(out, "cache_control"); err == nil {
			out = next
		}
	}
	for _, key := range []string{"tools", "system", "messages"} {
		arr := gjson.GetBytes(out, key)
		if !arr.IsArray() {
			continue
		}
		for i := arr.Array(); len(i) > 0; i = i[:0] {
			break
		}
		n := len(arr.Array())
		for idx := 0; idx < n; idx++ {
			path := fmt.Sprintf("%s.%d", key, idx)
			if gjson.GetBytes(out, path+".cache_control").Exists() {
				if next, err := deletePath(out, path+".cache_control"); err == nil {
					out = next
				}
			}
			content := gjson.GetBytes(out, path+".content")
			if !content.IsArray() {
				continue
			}
			for b := 0; b < len(content.Array()); b++ {
				cpath := fmt.Sprintf("%s.content.%d.cache_control", path, b)
				if gjson.GetBytes(out, cpath).Exists() {
					if next, err := deletePath(out, cpath); err == nil {
						out = next
					}
				}
			}
		}
	}
	return out
}

func stampableBlock(block gjson.Result) bool {
	switch block.Get("type").String() {
	case "text":
		text := block.Get("text").String()
		return strings.TrimSpace(text) != ""
	case "thinking", "redacted_thinking":
		return false
	default:
		// 原文只排除上面两类，其余 block 一律可盖章。
		return true
	}
}

func isAPISystem(msg gjson.Result) bool { return msg.Get("role").String() == "system" }
func isEphemeral(msg gjson.Result) bool { return msg.Get("ephemeral").Bool() }

// stampable 报告消息是否可盖章。assistant 只看最后一个 block。
func stampable(msg gjson.Result) bool {
	if msg.Get("role").String() != "assistant" {
		return true
	}
	content := msg.Get("content")
	switch {
	case content.IsArray():
		arr := content.Array()
		if len(arr) == 0 {
			return false
		}
		return stampableBlock(arr[len(arr)-1])
	case content.Type == gjson.String:
		return strings.TrimSpace(content.String()) != ""
	default:
		return true
	}
}

func skippable(msg gjson.Result) bool {
	return isAPISystem(msg) || isEphemeral(msg) || !stampable(msg)
}

// back 从 from 往前找第一条可盖章的消息。
func back(messages []gjson.Result, from int) (int, bool) {
	for at := from; at >= 0; at-- {
		if !skippable(messages[at]) {
			return at, true
		}
	}
	return 0, false
}

// markableAPISystem 报告第 index 条是不是可盖章的末尾 api_system。
func markableAPISystem(messages []gjson.Result, index, le int) bool {
	msg := messages[index]
	if !isAPISystem(msg) || isEphemeral(msg) {
		return false
	}
	for _, between := range messages[le+1 : index] {
		if between.Get("role").String() == "user" && isEphemeral(between) {
			return false
		}
	}
	content := msg.Get("content")
	switch {
	case content.Type == gjson.String:
		return strings.TrimSpace(content.String()) != ""
	case content.IsArray():
		arr := content.Array()
		if len(arr) == 0 {
			return false
		}
		first := arr[0]
		return first.Get("type").String() == "text" &&
			strings.TrimSpace(first.Get("text").String()) != "" &&
			(len(arr) > 1 || first.Get("cache_control").Exists())
	default:
		return false
	}
}

// sharedHeadBlock 返回该消息的 shared head 末块下标。
func sharedHeadBlock(msg gjson.Result) (int, bool) {
	if msg.Get("role").String() != "user" {
		return 0, false
	}
	head := msg.Get("sharedHeadBlocks")
	if !head.Exists() {
		return 0, false
	}
	index := int(head.Int())
	if index < 1 {
		return 0, false
	}
	content := msg.Get("content")
	if !content.IsArray() {
		return 0, false
	}
	arr := content.Array()
	if index-1 >= len(arr) {
		return 0, false
	}
	block := arr[index-1]
	return index - 1, block.Get("type").String() == "text" && strings.TrimSpace(block.Get("text").String()) != ""
}

// divergesAt 返回分叉点消息下标：body 的 `divergesAtMessageId` 优先于 `parentReplyId`。
func divergesAt(body []byte, messages []gjson.Result) (int, bool) {
	for _, key := range []string{"divergesAtMessageId", "parentReplyId"} {
		id := gjson.GetBytes(body, key).String()
		if id == "" {
			continue
		}
		for i, msg := range messages {
			if msg.Get("role").String() == "assistant" && msg.Get("id").String() == id {
				return i, true
			}
		}
	}
	return 0, false
}

// markers 返回该放断点的位置，以及 shared head 的（消息下标, 块下标）。
func markers(body []byte, messages []gjson.Result, canMarkAPISystem bool, plan *CachePlan) ([]int, int, int, bool) {
	indices := make([]int, 0, 4)
	last, ok := back(messages, len(messages)-1)
	if !ok {
		return indices, 0, 0, false
	}
	if plan.SkipCacheWrite {
		previous, ok := back(messages, last-1)
		if !ok {
			return indices, 0, 0, false
		}
		last = previous
	}
	tail := last
	if canMarkAPISystem && !plan.SkipCacheWrite && markableAPISystem(messages, len(messages)-1, last) {
		tail = len(messages) - 1
	}
	indices = append(indices, tail)

	topLevel := gjson.GetBytes(body, "cache_control").Exists() || plan.TopLevel
	sharedIndex, sharedBlock := -1, -1
	for i, msg := range messages {
		if block, ok := sharedHeadBlock(msg); ok {
			sharedIndex, sharedBlock = i, block
			break
		}
	}
	if topLevel || plan.SuppressSharedHead || sharedIndex > tail {
		sharedIndex, sharedBlock = -1, -1
	}

	xt, hasX := divergesAt(body, messages)
	vt, hasV := -1, false
	if hasX && xt > 0 && !topLevel && sharedIndex < 0 {
		vt, hasV = back(messages, xt-1)
	}
	kt, hasK := -1, false
	if hasX && hasV && canMarkAPISystem && markableAPISystem(messages, xt-1, vt) {
		kt, hasK = xt-1, true
	} else if hasV {
		kt, hasK = vt, true
	}
	sn := hasK && kt < tail
	if sn {
		indices = append(indices, kt)
	}
	if plan.ForkPin && !topLevel && !sn && sharedIndex < 0 && !plan.SkipCacheWrite {
		if pin, ok := back(messages, last-1); ok {
			indices = append(indices, pin)
		}
	}
	return indices, sharedIndex, sharedBlock, true
}

func stampBlock(block gjson.Result, path string, control []byte, out []byte) ([]byte, bool) {
	if block.Get("cache_control").Exists() {
		return out, false
	}
	next, err := setRaw(out, path+".cache_control", control)
	if err != nil {
		return out, false
	}
	return next, true
}

func wrapText(text string, control []byte) []byte {
	raw, _ := json.Marshal(text)
	out := append([]byte(`{"type":"text","text":`), raw...)
	out = append(out, `,"cache_control":`...)
	out = append(out, control...)
	return append(out, '}')
}

// targetBlock 返回该消息上断点要落的块下标。
func targetBlock(messages []gjson.Result, index, shared int) (int, bool) {
	if shared >= 0 {
		return shared, true
	}
	if index >= len(messages) {
		return 0, false
	}
	msg := messages[index]
	if isAPISystem(msg) {
		return 0, true
	}
	content := msg.Get("content")
	if !content.IsArray() {
		return 0, true
	}
	arr := content.Array()
	for i := len(arr) - 1; i >= 0; i-- {
		if stampableBlock(arr[i]) {
			return i, true
		}
	}
	return 0, false
}

// stampMessage 把断点写在该消息最后一个 content block 上。
func stampMessage(messages []gjson.Result, index int, out []byte, control []byte, shared int) ([]byte, bool) {
	path := fmt.Sprintf("messages.%d", index)
	msg := messages[index]
	if shared >= 0 {
		content := msg.Get("content")
		if !content.IsArray() || shared >= len(content.Array()) {
			return out, false
		}
		return stampBlock(content.Array()[shared], fmt.Sprintf("%s.content.%d", path, shared), control, out)
	}
	content := msg.Get("content")
	if isAPISystem(msg) {
		switch {
		case content.Type == gjson.String:
			next, err := setRaw(out, path+".content", wrapText(content.String(), control))
			if err != nil {
				return out, false
			}
			return next, true
		case content.IsArray():
			arr := content.Array()
			if len(arr) == 0 {
				return out, false
			}
			return stampBlock(arr[0], path+".content.0", control, out)
		default:
			return out, false
		}
	}
	switch {
	case content.Type == gjson.String:
		next, err := setRaw(out, path+".content", wrapText(content.String(), control))
		if err != nil {
			return out, false
		}
		return next, true
	case content.IsArray():
		arr := content.Array()
		for i := len(arr) - 1; i >= 0; i-- {
			if stampableBlock(arr[i]) {
				return stampBlock(arr[i], fmt.Sprintf("%s.content.%d", path, i), control, out)
			}
		}
		return out, false
	default:
		return out, false
	}
}

// stampSystem 给系统块盖章：主线程 `system[3]`（裸）与 `system[2]`（带 scope），
// 子代理三块形态下 `system[1..]` 都只带裸 ttl。
func stampSystem(out []byte, plan *CachePlan, w *window, budget *int) []byte {
	system := gjson.GetBytes(out, "system")
	if !system.IsArray() {
		return out
	}
	n := len(system.Array())
	targets := make([][2]int, 0, 2)
	if plan.Subagent {
		for i := 1; i < n; i++ {
			targets = append(targets, [2]int{i, 0})
		}
	} else {
		targets = append(targets, [2]int{3, 0}, [2]int{2, 1})
	}
	for _, target := range targets {
		if *budget == 0 {
			return out
		}
		index, scoped := target[0], target[1] == 1
		if index >= n {
			continue
		}
		path := fmt.Sprintf("system.%d", index)
		block := gjson.GetBytes(out, path)
		if block.Get("cache_control").Exists() {
			continue
		}
		scope := ""
		if scoped && plan.Scope {
			scope = GlobalScope
		}
		next, ok := stampBlock(block, path, plan.control(w.systemAt(index, plan.SystemTTL), scope), out)
		if !ok {
			continue
		}
		out = next
		*budget--
	}
	return out
}

// stripScope 把入站系统块上的 `scope` 去掉（保留 type 与 ttl）。
func stripScope(body []byte) []byte {
	out := body
	system := gjson.GetBytes(out, "system")
	if !system.IsArray() {
		return out
	}
	for i := 0; i < len(system.Array()); i++ {
		path := fmt.Sprintf("system.%d.cache_control.scope", i)
		if !gjson.GetBytes(out, path).Exists() {
			continue
		}
		if next, err := deletePath(out, path); err == nil {
			out = next
		}
	}
	return out
}

// autoCacheableSystem 报告自动控制能否落在第 index 条末尾 api_system 上。
func autoCacheableSystem(messages []gjson.Result, index, le int) bool {
	msg := messages[index]
	if !isAPISystem(msg) || isEphemeral(msg) {
		return false
	}
	for _, between := range messages[le+1 : index] {
		if between.Get("role").String() == "user" && isEphemeral(between) {
			return false
		}
	}
	content := msg.Get("content")
	var text string
	switch {
	case content.Type == gjson.String:
		text = content.String()
	case content.IsArray():
		arr := content.Array()
		if len(arr) == 0 {
			return false
		}
		text = arr[0].Get("text").String()
	default:
		return false
	}
	return strings.TrimSpace(text) != ""
}

// lastCacheable 返回整条最后那个可缓存块（消息下标, 块下标）。
func lastCacheable(messages []gjson.Result) (int, int, bool) {
	last := len(messages) - 1
	if last < 0 {
		return 0, 0, false
	}
	previous, ok := back(messages, last)
	if !ok {
		return 0, 0, false
	}
	index := previous
	if autoCacheableSystem(messages, last, previous) {
		index = last
	}
	if isAPISystem(messages[index]) {
		n := 0
		if messages[index].Get("content").IsArray() {
			n = len(messages[index].Get("content").Array())
		}
		if n < 1 {
			return 0, 0, false
		}
		return index, n - 1, true
	}
	block, ok := targetBlock(messages, index, -1)
	if !ok {
		return 0, 0, false
	}
	return index, block, true
}

// stripShortTTL 把显式写出的 `"ttl":"5m"` 去掉：第一方形态下 5m 是「没有 ttl 键」。
func stripShortTTL(body []byte) []byte {
	out := body
	for _, key := range []string{"tools", "system", "messages"} {
		arr := gjson.GetBytes(out, key)
		if !arr.IsArray() {
			continue
		}
		for i := range arr.Array() {
			path := fmt.Sprintf("%s.%d", key, i)
			if gjson.GetBytes(out, path+".cache_control.ttl").String() != "5m" {
				continue
			}
			if next, err := deletePath(out, path+".cache_control.ttl"); err == nil {
				out = next
			}
			content := gjson.GetBytes(out, path+".content")
			if !content.IsArray() {
				continue
			}
			for b := range content.Array() {
				cpath := fmt.Sprintf("%s.content.%d", path, b)
				if gjson.GetBytes(out, cpath+".cache_control.ttl").String() != "5m" {
					continue
				}
				if next, err := deletePath(out, cpath+".cache_control.ttl"); err == nil {
					out = next
				}
			}
		}
	}
	return out
}

// PlaceFirstParty 按真机算法放断点。
//
// `ownSystem` 表示 system 是本管线自己切的（可以按固定下标盖章）；
// `allowHistory` 是 cache_history 开关，只挡消息侧断点。
func PlaceFirstParty(body []byte, plan *CachePlan, ownSystem, allowHistory bool) []byte {
	if plan.CachingOff {
		return stripAllControls(body)
	}
	// 被上游拒过 scope，或者本来就是子代理轮（三块形态一律不带）：摘掉入站控制上的 scope。
	if !plan.Scope || plan.Subagent {
		body = stripScope(body)
	}
	// 第一方形态下 5m 不写 ttl 字段（旧形态是显式写的）。
	body = stripShortTTL(body)
	// 入站断点自带 TTL 时，新断点按前缀顺序夹进合法窗口。
	w := buildWindow(body)
	messagesResult := gjson.GetBytes(body, "messages")
	if !messagesResult.IsArray() {
		return body
	}
	messages := messagesResult.Array()
	indices, sharedIndex, sharedBlock, ok := markers(body, messages, true, plan)
	if !ok {
		return body
	}
	out := body
	// 顶层 `cache_control`：入站已有就沿用；自动控制同样占名额。
	if plan.TopLevel && !gjson.GetBytes(out, "cache_control").Exists() && AvailableBreakpoints(out) > 0 {
		ttl := w.top(plan.MarkerTTL)
		if index, block, ok := lastCacheable(messages); ok {
			ttl = w.block(index, block, plan.MarkerTTL)
		}
		if next, err := setRaw(out, "cache_control", topLevelControl(ttl)); err == nil {
			out = next
		}
	}
	budget := AvailableBreakpoints(out)
	if budget == 0 {
		return out
	}
	// 尾部断点优先，系统块其次。
	for _, index := range indices {
		if budget == 0 || !allowHistory {
			break
		}
		block, ok := targetBlock(messages, index, -1)
		if !ok {
			continue
		}
		control := plan.control(w.block(index, block, plan.MarkerTTL), "")
		if next, ok := stampMessage(messages, index, out, control, -1); ok {
			out = next
			budget--
		}
	}
	// shared head 单独一块，和尾部断点各占一个名额。
	if allowHistory && budget > 0 && sharedIndex >= 0 {
		control := plan.control(w.block(sharedIndex, sharedBlock, plan.MarkerTTL), "")
		if next, ok := stampMessage(messages, sharedIndex, out, control, sharedBlock); ok {
			out = next
			budget--
		}
	}
	if ownSystem {
		out = stampSystem(out, plan, w, &budget)
	}
	return out
}

// EnsureTTLOrder 保证 `1h` 全部排在 `5m` 之前（工具块 → 系统块 → 消息块 → 顶层）。
//
// 与既有 service 层的 normalizeCacheControlTTLOrder 同义，供新形态自检使用。
func EnsureTTLOrder(body []byte) []byte {
	paths := make([]string, 0, 8)
	collect := func(prefix string, arr gjson.Result) {
		if !arr.IsArray() {
			return
		}
		for i := range arr.Array() {
			path := fmt.Sprintf("%s.%d", prefix, i)
			if gjson.GetBytes(body, path+".cache_control").Exists() {
				paths = append(paths, path+".cache_control")
			}
			content := gjson.GetBytes(body, path+".content")
			if !content.IsArray() {
				continue
			}
			for b := range content.Array() {
				cpath := fmt.Sprintf("%s.content.%d", path, b)
				if gjson.GetBytes(body, cpath+".cache_control").Exists() {
					paths = append(paths, cpath+".cache_control")
				}
			}
		}
	}
	collect("tools", gjson.GetBytes(body, "tools"))
	collect("system", gjson.GetBytes(body, "system"))
	collect("messages", gjson.GetBytes(body, "messages"))
	if gjson.GetBytes(body, "cache_control").Exists() {
		paths = append(paths, "cache_control")
	}

	last1h := -1
	for i, path := range paths {
		if gjson.GetBytes(body, path+".ttl").String() != OneHourTTL {
			continue
		}
		if last1h >= 0 && i > last1h+1 {
			for _, between := range paths[last1h+1 : i] {
				if gjson.GetBytes(body, between+".ttl").String() == "" {
					if next, err := deletePath(body, between+".ttl"); err == nil {
						body = next
					}
				}
			}
		}
		last1h = i
	}
	return body
}

// controlTTL 读取某块控制上的 TTL 档位（无控制时返回 false）。
func controlTTL(body []byte, path string) (TTL, bool) {
	if !gjson.GetBytes(body, path+".cache_control").Exists() {
		return TTLShort5m, false
	}
	if gjson.GetBytes(body, path+".cache_control.ttl").String() == OneHourTTL {
		return TTLLong1h, true
	}
	return TTLShort5m, true
}

var _ = sjson.SetBytes
