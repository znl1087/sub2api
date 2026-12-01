# Claude 转发 `device_id` 全链路加固：改造对照与迁移说明

本文件记录 sub2api 对 Claude OAuth / SetupToken 转发链路的 `device_id` 全链路加固改造（P0 / P1 / P2 共 6 项），涵盖问题根因、改造后行为、代码落点、单测覆盖、存量账号零漂移在线迁移机制及实测验证结果。

## P0 / P1 / P2 改造对照表

| 优先级 | # | 改造项 | 改造前问题 | 改造后行为 | 证据与代码路径 | 对应单测 | 回滚或开关说明 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| P0 | 1 | `account_uuid` 为空不跳过统一与伪装 | `gateway_upstream_request.go`、`gateway_count_tokens.go`、`identity_service.go` 三处在 `accountUUID == ""` 时早退，导致 SetupToken 或未保存 `account_uuid` 的 OAuth 账号把客户端真实 `device_id` / `account_uuid` / `session_id` 透传到上游 | 去掉 `accountUUID == ""` 早退门控；只要 `account.IsOAuth()` 且 `!enableMPT` 且有账号级 `device_id`，统一改写 `device_id` 并执行 `session_id` 确定性重写与 15 分钟伪装；`account_uuid` 为空时输出 `""`（不透传客户端自带的外部 `account_uuid`） | `backend/internal/service/identity_service.go`（`RewriteUserID`、`RewriteUserIDWithMasking`）、`backend/internal/service/gateway_upstream_request.go`（`buildUpstreamRequest`）、`backend/internal/service/gateway_count_tokens.go`（`buildCountTokensRequest`） | `TestRewriteUserID_EmptyAccountUUID_UnifiesDeviceIDAndMasksSession`、`TestBuildUpstreamRequest_EmptyAccountUUID_RewritesDeviceIDAndMasksSession`、`TestBuildCountTokensRequest_EmptyAccountUUID_RewritesDeviceIDAndMasksSession` | 运行期可通过管理员设置 `enable_metadata_passthrough=true` 整体退回透传；完整回退需 revert PR |
| P0 | 2 | 账号级 `device_id` 持久化到 Postgres + Redis 容错 | `Fingerprint.ClientID` 仅存 Redis（7 天 TTL），闲置超 7 天或淘汰即换新；且 `GetFingerprint` 遇到任意 Redis 错误（超时/断连）都直接随机生成 `ClientID`，抖动期间每请求漂移 | 引入系统托管持久化字段 `accounts.extra['claude_device_id']`（64 位小写 hex）；`account_repo.go` 提供行锁条件写入 `EnsureClaudeDeviceID` 与只读 `GetClaudeDeviceID`，并在 `lockAndMergeAccountProbeExtra` / `UpdateExtra` / `BulkUpdate` / `admin_account.go` / `account_service.go` 保护该键不被常规编辑误擦除；`scheduler_cache.go` 投影白名单纳入 `claude_device_id`、`claude_user_id`、`anthropic_user_id`；区分 `redis.Nil` 与真实 Redis 错误，Redis 故障时严禁随机生成，依次降级为 `account.Extra` → DB 只读查询 → 基于 `accountID` 的确定性 SHA-256 64 位 hex（不污染 DB/Redis） | `backend/internal/service/account.go`、`backend/internal/service/identity_service.go`、`backend/internal/service/account_service.go`、`backend/internal/service/admin_account.go`、`backend/internal/service/wire.go`、`backend/cmd/server/wire_gen.go`、`backend/internal/repository/account_repo.go`、`backend/internal/repository/scheduler_cache.go` | `TestIdentityService_PersistDeviceID_SurvivesRedisExpiry`、`TestIdentityService_ZeroDriftBackfill_AdoptsExistingRedisClientID`、`TestIdentityService_RedisError_NoRandomDrift`、`TestIdentityService_DBWriteFailureOnCacheMiss_DeterministicNoCachePoison`、`TestAccountRepo_GetClaudeDeviceID`、`TestAccountRepo_EnsureClaudeDeviceID_ConditionalWriteAndReturning`、`TestAccountRepo_UpdateExtraAndBulkUpdate_StripClaudeDeviceID`、`TestLockAndMergeAccountProbeExtra_PreservesClaudeDeviceID`、`TestBuildSchedulerMetadataAccount_KeepsClaudeDeviceIDKeys` | 纯增量 JSONB 键（无需 DDL 迁移）；回退版本后旧代码会忽略 `extra['claude_device_id']` 并继续沿用 Redis 中已有键，无数据破坏 |
| P1 | 3 | 非标准 `metadata.user_id` 强制归一化 | 第三方客户端携带非 Claude Code 格式 `metadata.user_id`（如 `"user-123"`、非法 JSON、非字符串）时，阶段 A 见到非空即跳过，阶段 B `ParseMetadataUserID` 返回 `nil` 直接原样放行，导致非标字符串直出 Anthropic OAuth 上游 | 在 `!enableMPT` 路径上：阶段 A（`buildOAuthMetadataUserID`、`buildOAuthMetadataUserIDFromBody`、`ensureClaudeOAuthMetadataUserID`）仅在现有值能被 `ParseMetadataUserID` 解析时跳过，否则覆写为标准格式；阶段 B（`RewriteUserID` / `RewriteUserIDWithMasking`）对无法解析的非标值或非字符串值，基于 `SHA256(accountID::raw::<rawUserID>)` 生成稳定 UUIDv4 `session_id` 并套用账号 `device_id`、`account_uuid` 与 15 分钟伪装，同时保持 `ParseMetadataUserID` 对现有客户端判定（含 `zz_probe_test.go`）零回归 | `backend/internal/service/identity_service.go`（`RewriteUserID`）、`backend/internal/service/gateway_claude_oauth_body.go`（`ensureClaudeOAuthMetadataUserID`、`buildOAuthMetadataUserID`、`buildOAuthMetadataUserIDFromBody`） | `TestRewriteUserID_NonStandardUserID_NormalizedAndMasked`、`TestStageA_NonStandardMetadataUserID_Overwritten`、`TestBuildUpstreamRequest_NonStandardMetadataUserID_NormalizedUnlessMPTEnabled`、`TestIsClaudeCodeClientProbe` | 管理员开启 `enable_metadata_passthrough=true` 时仍遵守透传语义，原样放行客户端 `metadata.user_id` |
| P1 | 4 | 管理后台测活（`AccountTestService`）复用统一指纹与 `device_id` | `testClaudeAccountConnection` 每次测活都通过 `createTestPayload` → `generateSessionString()` 随机生成全新的 64 位 hex `device_id`、`account_uuid = ""` 并使用全局 `claude.DefaultHeaders()`，与真实转发指纹割裂 | 通过 `ProvideAccountTestService` / `SetIdentityService` 给 `AccountTestService` 注入 `IdentityService`（同步更新 `wire.go` 与 `wire_gen.go`）；对 `account.IsOAuth()` 的 Claude 账号测活时，经 `GetOrCreateFingerprintForAccount` 取账号统一指纹，复用 `RewriteUserIDWithMasking` 写入统一 `device_id` / `account_uuid` / 伪装 `session_id`，应用 `ApplyFingerprint` 设置同源 `User-Agent` 与 `X-Stainless-*`，并同步 `X-Claude-Code-Session-Id` 头；API Key / Vertex 测活路径保持不变 | `backend/internal/service/account_test_service.go`（`SetIdentityService`、`testClaudeAccountConnection`）、`backend/internal/service/wire.go`（`ProvideAccountTestService`）、`backend/cmd/server/wire_gen.go` | `TestAccountTestService_ClaudeOAuthReusesUnifiedFingerprintAndDeviceID`、`TestAccountTestService_ClaudeAPIKeyUnchanged` | 无独立开关；API Key / Vertex 账号不走该分支，回退只需 revert PR |
| P2 | 5 | 统一阶段 A 与阶段 B 的 `device_id` 单一事实来源 | 阶段 A 按 `GetClaudeUserID() > fp.ClientID > generateClientID()` 取值，阶段 B 无条件以 `fp.ClientID` 覆盖，配置旧字段 `claude_user_id` / `anthropic_user_id` 时两阶段口径冲突 | 抽离统一入口 `Account.GetPersistedClaudeDeviceID()` 与 `resolveAccountClaudeDeviceID(account, fp)`（优先级：`extra['claude_device_id']` > 兼容旧字段 `claude_user_id`/`anthropic_user_id` > `fp.ClientID` > `accountID` 确定性派生）；`IdentityService.GetOrCreateFingerprintForAccount` 同步对齐 `fp.ClientID`，阶段 A、阶段 B 与 `AccountTestService` 永远取到同一个 `device_id` | `backend/internal/service/account.go`、`backend/internal/service/identity_service.go`（`resolveAccountClaudeDeviceID`）、`backend/internal/service/gateway_claude_oauth_body.go`、`backend/internal/service/gateway_upstream_request.go`、`backend/internal/service/gateway_count_tokens.go` | `TestStageAAndStageB_UnifiedDeviceIDSource`、`TestBuildOAuthMetadataUserID_FallbackWithoutAccountUUID`、`TestBuildOAuthMetadataUserID_UsesAccountUUIDWhenPresent`、`TestBuildOAuthMetadataUserID_SessionIDStableAcrossTurns` | 无独立开关，向后完全兼容旧 `claude_user_id` / `anthropic_user_id` 字段 |
| P2 | 6 | 冷启动并发生成防竞态 | `getOrCreateFingerprint` 无锁 Get-then-Set，单机或多实例冷启动并发请求会各自随机生成 `ClientID` 出站并互相覆盖 Redis | `IdentityService` 慢路径按 `accountID` 使用 `singleflight.Group` 合并并发创建与回填，返回浅拷贝防止指针共享竞争；DB 侧通过单条 `UPDATE ... SET extra = CASE WHEN ... THEN extra ELSE jsonb_set(...) END ... RETURNING` 在行锁内保证只写一次并返回胜出值；Redis 侧新增 `SetFingerprintNX`（`SET NX`），竞态失败时回读胜出值或按 DB 权威值纠偏 | `backend/internal/service/identity_service.go`（`fpFlight`、`getOrCreateFingerprint`、`getOrCreateFingerprintSlow`）、`backend/internal/repository/identity_cache.go`（`SetFingerprintNX`）、`backend/internal/repository/account_repo.go`（`EnsureClaudeDeviceID`） | `TestIdentityService_ColdStartConcurrency_SingleflightProducesSingleDeviceID`、`TestIdentityService_MultiInstanceSetNXRace`、`TestAccountRepo_EnsureClaudeDeviceID_ConditionalWriteAndReturning` | 进程内自动生效，无额外外部依赖或锁服务 |

## 存量账号在线平滑迁移与零漂移说明

1. **无需停机、无需提前跑批改库**：
   - `claude_device_id` 存储在现有 `accounts.extra` JSONB 列中，不涉及任何表结构 DDL 变更。
2. **存量活跃账号零漂移回填**：
   - 上线前已在跑的账号，`accounts.extra['claude_device_id']` 为空，但 Redis `fingerprint:<accountID>` 中已有正在使用的合法 64 位 hex `ClientID`（且 `device_id_persisted` 为 `false`）。
   - 上线后的首个请求命中 Redis 后，`IdentityService` 进入 `singleflight` 慢路径，**直接沿用该 Redis `ClientID`** 作为候选值调用 `EnsureClaudeDeviceID(ctx, accountID, canonicalRedisClientID)` 原子写入 Postgres，并同步更新单账号调度缓存快照，同时在 Redis 写回 `device_id_persisted: true`。
   - 后续请求走快速路径（零 DB 查询、零 `singleflight`）；即便此后账号闲置超过 7 天导致 Redis 键过期或 Redis 重启清空，系统也会从 DB / 调度快照读回同一个 `claude_device_id`，**上线瞬间与长期运行均零漂移**。
3. **存量显式配置 `claude_user_id` / `anthropic_user_id` 的账号**：
   - 优先沿用该旧字段；若其本身是合法 64 位 hex，同样原子回填到 `claude_device_id`；若为历史自定义非 64 位字符串，继续在阶段 A / B 统一沿用，不破坏既有配置。
4. **故障期间保护（Redis 抖动 / 不可用）**：
   - 当 `GetFingerprint` 返回非 `redis.Nil` 错误时，**严禁把降级值写回 DB 或 Redis**，避免在 Redis 短暂断连期间把尚未回填的存量账号覆盖成另一套 ID。优先读取账号已有 `extra['claude_device_id']`，其次只读查询 DB `GetClaudeDeviceID`，均无结果时退化为 `SHA256("sub2api:claude-device-id:v1:<accountID>")` 确定性 64 位 hex，保证故障窗口内同一账号 `device_id` 恒定不漂移；待 Redis 恢复后仍可正常完成零漂移回填。

## 实测验证命令与结果

在 `backend/` 目录下执行以下验证（基于最新 `origin/master` 基线 `c64b29f80`）：

1. **新增加固单测（repository + service）**：
   ```sh
   go test -v ./internal/repository -run "TestAccountRepo_GetClaudeDeviceID|TestAccountRepo_EnsureClaudeDeviceID|TestAccountRepo_UpdateExtraAndBulkUpdate_StripClaudeDeviceID|TestLockAndMergeAccountProbeExtra_PreservesClaudeDeviceID|TestBuildSchedulerMetadataAccount_KeepsClaudeDeviceIDKeys"
   go test -v ./internal/service -run "TestRewriteUserID_EmptyAccountUUID|TestBuildUpstreamRequest_EmptyAccountUUID|TestBuildCountTokensRequest_EmptyAccountUUID|TestIdentityService_PersistDeviceID|TestIdentityService_ZeroDriftBackfill|TestIdentityService_RedisError|TestIdentityService_DBWriteFailure|TestRewriteUserID_NonStandardUserID|TestStageA_NonStandardMetadataUserID|TestBuildUpstreamRequest_NonStandardMetadataUserID|TestAccountTestService_ClaudeOAuthReusesUnifiedFingerprintAndDeviceID|TestAccountTestService_ClaudeAPIKeyUnchanged|TestStageAAndStageB_UnifiedDeviceIDSource|TestIdentityService_ColdStartConcurrency|TestIdentityService_MultiInstanceSetNXRace"
   ```
   结果：`PASS`（`internal/repository` `0.306s`，`internal/service` `0.506s`）。

2. **受影响全量 package 回归测试**：
   ```sh
   go test ./internal/service/... ./internal/handler/... ./cmd/server/...
   go test ./internal/repository/...
   go test -tags unit ./internal/service/... -run "TestAnthropicMessagesURL|TestAccountTestService|TestIdentityService|TestRewriteUserID|TestBuildUpstreamRequest|TestBuildCountTokensRequest|TestStageA"
   ```
   结果全部 `ok`：
   - `github.com/Wei-Shaw/sub2api/internal/service` (`ok`, `157.229s`)
   - `github.com/Wei-Shaw/sub2api/internal/service/openai_ws_v2` (`ok`, `3.476s`)
   - `github.com/Wei-Shaw/sub2api/internal/repository` (`ok`, `9.596s`；Windows 环境需 `sh` 在 `PATH` 中以运行既有的 `backup_pg_dumper_test.go`)
   - `github.com/Wei-Shaw/sub2api/internal/handler` (`ok`, `39.870s`)
   - `github.com/Wei-Shaw/sub2api/internal/handler/admin` (`ok`, `0.486s`)
   - `github.com/Wei-Shaw/sub2api/internal/handler/dto` (`ok`, `0.191s`)
   - `github.com/Wei-Shaw/sub2api/internal/handler/quotaview` (`ok`, `0.207s`)
   - `github.com/Wei-Shaw/sub2api/cmd/server` (`ok`, `0.215s`)
   - `-tags unit` service 回归 (`ok`, `0.549s`)

3. **静态检查、Lint 与二进制编译（含 Wire 装配验证）**：
   ```sh
   go vet ./...
   golangci-lint run --new-from-rev=origin/master ./...
   go build ./cmd/server
   ```
   结果：均退出码 `0`（`golangci-lint` `0 issues.`），无告警无错误。
