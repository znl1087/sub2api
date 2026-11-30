# Claude Code 第一方出站信封：缺口对照与回滚

本文件是 sub2api 吸收 claude-relay-rs 第一方信封（PR #3 `cch-integration`、PR #5
`cache-shape`）的交付对照表。**只补 sub2api 缺的**，既有行为一律保留；默认开，
`RELAY_ENVELOPE` 可整段回滚。

坐标约定：

- 「来源」指 claude-relay-rs 里的具体断言、真机抓包或 refutation 用例（`tools/refutations/*`）。
- 「验证」同时给单测名与真机样本路径。真机样本是 claude-cli 2.1.332 加
  `_CLAUDE_CODE_ASSUME_FIRST_PARTY_BASE_URL=1` 打到假上游（`testdata/firstparty_capture/fake_upstream.py`）
  落盘的原始请求，由 `gateway_claude_first_party_capture_test.go` 按掩码逐字节比对。
  掩码只盖每次必然不同的值：`cch`、`cc_prompt_id`、`cc_version` 指纹、请求/会话 id、
  `Content-Length`。
- 「开关」列里 `RELAY_ENVELOPE` 缺省 `first-party`；`proxy`（或 `0`）整段回滚到旧的第三方形态。

## 缺口对照（15 条）

| # | 轴 | sub2api 现状（改造前） | 缺口 | 来源 | 落点文件 | 验证 | 开关 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | 出站头集合 | 只有第三方头，无 `x-api-key`/`anthropic-*` 首方组 | 缺 5 个首方头，`x-api-key` 位置不对 | 真机抓包 `golden/002.head`；`wire/mod.rs` 头表 | `internal/pkg/claude/firstparty/envelope.go`、`internal/service/gateway_claude_first_party.go` | `TestWireOrderMatchesRealCapture`、`TestFirstPartyHeadersSitAfterXApp`、`TestFirstPartyCaptureMimicryRebuildsTheSameEnvelope`（`golden/002.head`） | `RELAY_ENVELOPE=proxy` |
| 2 | 头线序 | `headerorder.go` 26 条，缺首方位次 | 线序表短 4 条，首方头会落到队尾 | 同上抓包的逐字节顺序 | `internal/pkg/tlsfingerprint/headerorder.go`（30 条） | `TestRewriteHeaderBlockMatchesRealCapture`、抓包用例 26/26 头集合与顺序 | `RELAY_ENVELOPE=proxy` |
| 3 | betas 整形 | 客户端 beta 串原样透传 | 首方位次下 `thinking` 需随 thinking 走，`advanced-tool-use`/`dangerous-tool-use`/`afk-mode` 需按工具集与权限模式补注 | `billing.rs` beta 断言、`tests/envelope.rs` | `internal/pkg/claude/firstparty/billing.go`、`gateway_claude_first_party.go:shapeFirstPartyBetas` | `TestAPIKeyBetasMatchTheAPIKeyCapture`、`TestOauthBetasMatchTheOauthCapture`、`TestTheThinkingBetaNeedsThinking`、`TestBetasDropByInputs`、`TestProxyBetasAreUntouched` | `RELAY_ENVELOPE=proxy` |
| 4 | system 身份形态 | 第三方两段（identity + 通用段） | 真机是 4 块：静态身份、扩充段、动态上下文、计费块 | `system.rs` 4 块布局、`tests/envelope.rs` | `internal/pkg/claude/firstparty/system.go`、`pipeline.go` | `TestFirstPartyEmitsFourBlocksAndKeepsTheOriginal`、`TestFirstPartyStampsStaticAndRestBlocks`、`TestFirstPartyCaptureMimicryRebuildsTheSameEnvelope`（`golden/002.body`） | `RELAY_ENVELOPE=proxy` |
| 5 | 子代理形态 | 无区分，一律主线程 4 块 | 子代理轮是 3 块拼接，身份句不同 | `tests/envelope.rs` 子代理用例、refutation 抓包 | `system.go`（拼接）、`gateway_claude_first_party.go`（`x-claude-code-request-class` 判子代理） | `TestSubagentShape`、`TestSpliceMergesIntoTheCoveredSentence`、`TestSpliceKeepsInboundOrderAndEachInstructionOnce`、`TestSpliceKeepsCRLF`、`TestSpliceKeepsCodeIndent`、`TestSpliceDeduplicatesIdenticalBlocks` | `RELAY_ENVELOPE=proxy` |
| 6 | 客户端自签 billing 块 | 会被再切一遍，覆盖客户端的签名块 | 客户端已签时只能补字段，system 保持原样 | `systemHasBillingAttributionBlock` 断言 | `pipeline.go`（分支）、`billing.go` | `TestClientSignedBlockKeepsSystemAndGetsFields`、`TestHasAttributionMarkerNeedsEntrypoint`、`TestFirstPartyCaptureMimicryRebuildsTheSameEnvelope`（`golden/002-nobilling.*`） | `RELAY_ENVELOPE=proxy` |
| 7 | billing 块字段 | 无 | 缺 `cc_version`/`cc_entrypoint`/指纹等固定字段与顺序 | `billing.rs` 字段顺序断言 | `billing.go` | `TestAttributionTextFieldOrder`、`TestAttributionDefaultsAndFingerprint`、`TestStampFirstPartyRebuildsFields` | `RELAY_ENVELOPE=proxy` |
| 8 | `diagnostics` | 无 | 缺上一条 assistant 消息 id；首轮是 `null` | `diagnostics.rs`、refutation 用例 | `internal/pkg/claude/firstparty/diagnostics.go` | `TestDiagnosticsFirstTurnGetsNull`、`TestDiagnosticsLastAssistantIDWins`、`TestDiagnosticsSkipsErrorAndVirtualMessages`、`TestDiagnosticsOnlyAcceptsMsgIDs`、`TestDiagnosticsKeepsExistingAndUsesFallback` | `RELAY_ENVELOPE=proxy` |
| 9 | `cc_prompt_id` | 无 | 头体需同源；体里缺 `cc_prompt_id` 字段 | `wire/mod.rs`、`tests/envelope.rs` | `pipeline.go`（先定 id）、`gateway_claude_first_party.go`（出站头复用同一 state） | `TestFirstPartyWritesTailBreakpointAndDiagnostics`、抓包用例断言头体同源 | `RELAY_ENVELOPE=proxy` |
| 10 | `cc_turn_index` | 无 | 只数 user 轮，不数 assistant/tool 轮 | `diagnostics.rs` 计数断言 | `pipeline.go` | `TestTurnIndexCountsUserPromptsOnly` | `RELAY_ENVELOPE=proxy` |
| 11 | `cch` 重算 | 无，客户端值原样透传 | 真机 `cch` 是 body 的哈希，占位符要按首字节字面量定位；291 字节以下/292 字节以上分档 | `cch.rs`、19 组真机向量、11 个转义/截断用例 | `internal/pkg/claude/firstparty/cch.go`、`testdata/cch_vectors/` | `TestReferenceVectorsAllMatch`、`TestGateBoundaryIs291BytesFromTheAnchor`、`TestRealMachineValuesAreReproduced`、`TestRealMachineAnchorsOnTheFirstExactByteLiteral`、`TestAnEscapedLiteralIsNotAnAnchor`、`TestCutDropsModelValueAndMaxTokensRun`、`TestApplyIsIdempotentForFilledBodies` | 单独保留：`proxy` 下也算 `cch` |
| 12 | 缓存断点位置 | 无（第三方不带） | 真机在消息尾部与系统块各放一个断点 | `cache.rs`、`tests/envelope.rs` | `internal/pkg/claude/firstparty/cache.go`、`pipeline.go` | `TestFirstPartyWritesTailBreakpointAndDiagnostics`、`TestCachingOffStripsEveryControl` | `RELAY_ENVELOPE=proxy`、`cache_history` 开关 |
| 13 | `5m` 形态 | 无 | `5m` 在首方形态里写成**不带 `ttl` 键**，不是 `"ttl":"5m"` | `ttl.rs` 断言、真机抓包 | `internal/pkg/claude/firstparty/ttl.go`（`stripShortTTL`） | `TestFiveMinutesIsWrittenAsNoTTLField`、`TestUnknownValuesFallThrough` | `RELAY_ENVELOPE=proxy` |
| 14 | `1h` 断点 | 无 | 订阅者主线程才给 `1h`，overage 跳过兜底，Bedrock 另算，messages 侧只夹 marker | `ttl.rs` 优先级链 | `ttl.go` | `TestTheFirstMatchingStepWins`、`TestASubscriberGetsOneHourOnTheMainLoopOnly`、`TestOverageSkipsTheSubscriberFallback`、`TestBedrockSwitchOnlyAppliesToBedrock`、`TestTheMessagesVariableClampsOnlyTheMarkerTTL` | `RELAY_ENVELOPE=proxy` |
| 15 | 顶层键序 | Go map 字典序 | 真机是固定线序，未知键按原序追加；`scope` 被拒时降级 | `order.rs`、真机抓包 | `internal/pkg/claude/firstparty/order.go`、`pipeline.go` | `TestReorderPutsKnownKeysInCanonicalOrder`、`TestReorderAppendsUnknownKeysInOriginalOrder`、`TestReorderKeepsValuesByteIdentical`、`TestReorderSurvivesBracesAndEscapesInStrings`、`TestScopeRefusedDropsScope`、`TestFirstPartyKeyOrderAndCCH` | `RELAY_ENVELOPE=proxy` |

## 不做的事

- 不改客户端已经发对的字节：字符串 content 只在需要放断点时包成单元素 text 块，其余原样。
- 不给 Fable 5 加通用扩充段（会被 `stop_reason=refusal` 拒）：`Options.ExpansionOmitted`，
  短形态只给最后一块盖字段。
- 不接管计费：信封只影响出站形态，账务仍走原有计费链。

## 回滚

两条路互相独立，按故障面选：

### 行为回滚（首选，秒级、不重建镜像）

```sh
# 部署机 ~/sub2api 下，docker-compose.yml 的 sub2api 服务加：
#   environment:
#     RELAY_ENVELOPE: proxy
docker compose up -d
```

- 适用：首方形态导致上游拒单（400/422/refusal）、首字延迟或缓存命中回退，但**镜像本身没问题**。
- 效果：出站头、system 形态、缓存断点、`diagnostics`、键序全部退回改造前的第三方字节；
  `cch` 重算保留（它不影响第三方形态的正确性，只让 `cch` 与 body 自洽）。
- 恢复：删掉该环境变量再 `docker compose up -d`。

### 镜像回滚（形态改动之外的问题，或要连 `cch` 一起退）

```sh
docker compose down
# docker-compose.yml 的 image 改回：
#   registry.us-east-1.aliyuncs.com/reversegame/sub2api:parity-v0225-r29-claude-oauth-7bed33ab2
docker compose up -d
```

- 适用：镜像起不来、启动即 panic、健康检查不过，或 `RELAY_ENVELOPE=proxy` 仍异常。
- 旧镜像留在服务器上，**不要 prune**，否则这条回滚失效。

### 判据

| 现象 | 用哪条 |
| --- | --- |
| 进程健康，只是上游开始 400/422/refusal | 行为回滚 |
| 容器不 healthy、重启计数上涨、日志 panic | 镜像回滚 |
| 行为回滚后仍异常 | 镜像回滚 |
| 行为回滚后恢复 | 只留 `proxy`，等修好再摘 |
