package firstparty

import "testing"

func ttlEnv(pairs map[string]string) Env {
	return func(name string) string { return pairs[name] }
}

var mainInputs = TTLInputs{}

func TestTheFirstMatchingStepWins(t *testing.T) {
	// 1 压过一切。
	all := map[string]string{
		"FORCE_PROMPT_CACHING_5M":      "1",
		"CLAUDE_CODE_PROMPT_CACHE_TTL": "1h",
		"ENABLE_PROMPT_CACHING_1H":     "1",
	}
	if got := ResolveTTL(ttlEnv(all), mainInputs).System; got != TTLShort5m {
		t.Fatalf("第 1 档应压过一切，实际 %v", got)
	}
	// 2 压过 3、4、5。
	withEnv := map[string]string{
		"CLAUDE_CODE_PROMPT_CACHE_TTL": "1h",
		"RELAY_PROMPT_CACHE_TTL":       "5m",
		"ENABLE_PROMPT_CACHING_1H":     "1",
	}
	if got := ResolveTTL(ttlEnv(withEnv), mainInputs).System; got != TTLLong1h {
		t.Fatalf("第 2 档应生效，实际 %v", got)
	}
	// 3 压过 4、5。
	withSetting := map[string]string{"RELAY_PROMPT_CACHE_TTL": "5m", "ENABLE_PROMPT_CACHING_1H": "1"}
	if got := ResolveTTL(ttlEnv(withSetting), TTLInputs{InboundLong: true}).System; got != TTLShort5m {
		t.Fatalf("第 3 档应生效，实际 %v", got)
	}
	// 4 压过 5。
	if got := ResolveTTL(ttlEnv(map[string]string{"ENABLE_PROMPT_CACHING_1H": "1"}), TTLInputs{InboundLong: true}).System; got != TTLLong1h {
		t.Fatalf("第 4 档应生效，实际 %v", got)
	}
}

func TestTheSubagentVariableIsTheOneThatIsRead(t *testing.T) {
	pairs := map[string]string{
		"CLAUDE_CODE_PROMPT_CACHE_TTL":          "1h",
		"CLAUDE_CODE_SUBAGENT_PROMPT_CACHE_TTL": "5m",
	}
	if got := ResolveTTL(ttlEnv(pairs), mainInputs).System; got != TTLLong1h {
		t.Fatalf("主线程应读主循环变量，实际 %v", got)
	}
	if got := ResolveTTL(ttlEnv(pairs), TTLInputs{Subagent: true}).System; got != TTLShort5m {
		t.Fatalf("子代理应读子代理变量，实际 %v", got)
	}
}

func TestASubscriberGetsOneHourOnTheMainLoopOnly(t *testing.T) {
	subscriber := TTLInputs{Subscriber: true}
	if got := ResolveTTL(ttlEnv(nil), subscriber).System; got != TTLLong1h {
		t.Fatalf("订阅者主循环应给 1h，实际 %v", got)
	}
	if got := ResolveTTL(ttlEnv(nil), TTLInputs{Subscriber: true, Subagent: true}).System; got != TTLShort5m {
		t.Fatalf("子代理不给 1h，实际 %v", got)
	}
	if got := ResolveTTL(ttlEnv(nil), mainInputs).System; got != TTLShort5m {
		t.Fatalf("非订阅者应 5m，实际 %v", got)
	}
}

func TestOverageSkipsTheSubscriberFallback(t *testing.T) {
	if got := ResolveTTL(ttlEnv(nil), TTLInputs{Subscriber: true, Overage: true}).System; got != TTLShort5m {
		t.Fatalf("overage 应 5m，实际 %v", got)
	}
	if got := ResolveTTL(ttlEnv(nil), TTLInputs{InboundLong: true, Overage: true}).System; got != TTLShort5m {
		t.Fatalf("overage 不吸收 frontmatter 1h，实际 %v", got)
	}
}

func TestBedrockSwitchOnlyAppliesToBedrock(t *testing.T) {
	pairs := map[string]string{"ENABLE_PROMPT_CACHING_1H_BEDROCK": "1"}
	if got := ResolveTTL(ttlEnv(pairs), TTLInputs{Bedrock: true}).System; got != TTLLong1h {
		t.Fatalf("Bedrock 档应生效，实际 %v", got)
	}
	if got := ResolveTTL(ttlEnv(pairs), mainInputs).System; got != TTLShort5m {
		t.Fatalf("非 Bedrock 不应生效，实际 %v", got)
	}
}

func TestTheMessagesVariableClampsOnlyTheMarkerTTL(t *testing.T) {
	plan := ResolveTTL(ttlEnv(map[string]string{
		"ENABLE_PROMPT_CACHING_1H":              "1",
		"CLAUDE_CODE_MESSAGES_PROMPT_CACHE_TTL": "5m",
	}), mainInputs)
	if plan.System != TTLLong1h || plan.Marker != TTLShort5m {
		t.Fatalf("只压消息侧：%+v", plan)
	}
}

func TestFiveMinutesIsWrittenAsNoTTLField(t *testing.T) {
	if _, ok := TTLShort5m.Wire(); ok {
		t.Fatal("5m 不该写 ttl")
	}
	if wire, ok := TTLLong1h.Wire(); !ok || wire != "1h" {
		t.Fatal("1h 应写 ttl")
	}
}

func TestUnknownValuesFallThrough(t *testing.T) {
	got := ResolveTTL(ttlEnv(map[string]string{
		"CLAUDE_CODE_PROMPT_CACHE_TTL": "2h",
		"ENABLE_PROMPT_CACHING_1H":     "1",
	}), mainInputs).System
	if got != TTLLong1h {
		t.Fatalf("认不出的取值应落到下一档，实际 %v", got)
	}
	// 空串与 "0" 都不算真。
	if got := ResolveTTL(ttlEnv(map[string]string{"FORCE_PROMPT_CACHING_5M": "0"}), TTLInputs{Subscriber: true}).System; got != TTLLong1h {
		t.Fatalf("\"0\" 不算真，实际 %v", got)
	}
}
