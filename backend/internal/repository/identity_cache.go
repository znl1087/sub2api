package repository

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/service"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
)

const (
	fingerprintKeyPrefix            = "fingerprint:"
	fingerprintTTL                  = 7 * 24 * time.Hour // 7天，配合每24小时懒续期可保持活跃账号永不过期
	maskedSessionKeyPrefix          = "masked_session:"
	maskedSessionTTL                = 15 * time.Minute
	outboundSessionKeyPrefix        = "claude_outbound_session:"
	outboundMessageOwnerKeyPrefix   = "claude_outbound_msg_owner:"
	responsesSessionAnchorKeyPrefix = "claude_responses_session_anchor:"
	outboundSessionDefaultTTL       = 24 * time.Hour
)

// fingerprintKey generates the Redis key for account fingerprint cache.
func fingerprintKey(accountID int64) string {
	return fmt.Sprintf("%s%d", fingerprintKeyPrefix, accountID)
}

// maskedSessionKey generates the Redis key for masked session ID cache.
func maskedSessionKey(accountID int64) string {
	return fmt.Sprintf("%s%d", maskedSessionKeyPrefix, accountID)
}

// outboundSessionKey generates the Redis key for per-conversation outbound session binding.
func outboundSessionKey(sessionKey string) string {
	return outboundSessionKeyPrefix + sessionKey
}

func outboundMessageOwnerKey(messageKey string) string {
	return outboundMessageOwnerKeyPrefix + messageKey
}

func responsesSessionAnchorKey(anchorKey string) string {
	return responsesSessionAnchorKeyPrefix + anchorKey
}

type identityCache struct {
	rdb *redis.Client
}

func NewIdentityCache(rdb *redis.Client) service.IdentityCache {
	return &identityCache{rdb: rdb}
}

func (c *identityCache) GetFingerprint(ctx context.Context, accountID int64) (*service.Fingerprint, error) {
	key := fingerprintKey(accountID)
	val, err := c.rdb.Get(ctx, key).Result()
	if err != nil {
		if errors.Is(err, redis.Nil) {
			return nil, fmt.Errorf("%w: %w", service.ErrIdentityCacheMiss, err)
		}
		return nil, err
	}
	var fp service.Fingerprint
	if err := json.Unmarshal([]byte(val), &fp); err != nil {
		return nil, err
	}
	return &fp, nil
}

func (c *identityCache) SetFingerprint(ctx context.Context, accountID int64, fp *service.Fingerprint) error {
	key := fingerprintKey(accountID)
	val, err := json.Marshal(fp)
	if err != nil {
		return err
	}
	return c.rdb.Set(ctx, key, val, fingerprintTTL).Err()
}

func (c *identityCache) SetFingerprintNX(ctx context.Context, accountID int64, fp *service.Fingerprint) (bool, error) {
	key := fingerprintKey(accountID)
	val, err := json.Marshal(fp)
	if err != nil {
		return false, err
	}
	return c.rdb.SetNX(ctx, key, val, fingerprintTTL).Result()
}

func (c *identityCache) GetMaskedSessionID(ctx context.Context, accountID int64) (string, error) {
	key := maskedSessionKey(accountID)
	val, err := c.rdb.Get(ctx, key).Result()
	if err != nil {
		if err == redis.Nil {
			return "", nil
		}
		return "", err
	}
	return val, nil
}

func (c *identityCache) SetMaskedSessionID(ctx context.Context, accountID int64, sessionID string) error {
	key := maskedSessionKey(accountID)
	return c.rdb.Set(ctx, key, sessionID, maskedSessionTTL).Err()
}

// resolveAndBindOutboundSessionScript 单条原子 Redis Lua 脚本实现代次 CAS 状态机、跨重建 version_token
// 与全宽 int64 精确字符串存储（R2-3 / R2-4 / R3-2 / R3-3）：
//   - 所有整型字段（account_id / gen / prev_account_id / prev_gen）全部以精确十进制正整数字符串保存与比较，
//     在纯字符串上校验范围（<= 9223372036854775807）与 +1 递增，彻底消除 IEEE-754 double 精度丢失；
//   - 对旧版数值 JSON 字段同时校验原始 JSON 顶层 token 必须为纯十进制正整数（拒绝 1.00000000000000001 / 1e0 / 1.5 等），
//     并在续期/命中时立即规范化重写为字符串 JSON + version_token；
//   - session_id 与 version_token 统一采用与 Go 字节级等价的 1..128 纯可打印非空白 ASCII（0x21..0x7e）校验，
//     彻底拒绝 U+00A0 等 Unicode 空白与控制字符；
//   - 续期 EXPIRE 之前必须完整校验全部字段；任何损坏记录严禁 EXPIRE，原子 DEL 后按有界失效重建或返回冲突；
//   - 支持显式空观察 expectedAbsent、跨重建唯一 version_token（与 prev_version_token）及严格跨账号收敛（prev_account_id ~= account_id）。
var resolveAndBindOutboundSessionScript = redis.NewScript(`
local key = KEYS[1]
local targetAcc = ARGV[1]
local initialUUID = ARGV[2]
local rotatedUUID = ARGV[3]
local forceRotate = ARGV[4] == "1"
local ttl = tonumber(ARGV[5])
local expectedAcc = ARGV[6] or ""
local expectedGen = ARGV[7] or ""
local initialGen = ARGV[8] or "1"
local newVer = ARGV[9] or ""
local expectedAbsent = ARGV[10] == "1"
local expectedVer = ARGV[11] or ""
local altVer = ARGV[12] or ""

if not ttl or ttl <= 0 then
	ttl = 86400
end
if expectedAcc == "0" then
	expectedAcc = ""
end
if expectedGen == "0" then
	expectedGen = ""
end

local MAX_INT64_STR = "9223372036854775807"

local function is_valid_pos_int64_str(s)
	if type(s) ~= "string" then
		return false
	end
	if not string.match(s, "^[1-9][0-9]*$") then
		return false
	end
	local n = #s
	if n > 19 then
		return false
	end
	if n == 19 and s > MAX_INT64_STR then
		return false
	end
	return true
end

local function inc_pos_int64_str(s)
	if s == MAX_INT64_STR then
		return nil
	end
	local digits = {}
	local carry = 1
	for i = #s, 1, -1 do
		local d = string.byte(s, i) - 48 + carry
		if d >= 10 then
			digits[i] = string.char(48 + d - 10)
			carry = 1
		else
			digits[i] = string.char(48 + d)
			carry = 0
		end
	end
	if carry == 1 then
		return "1" .. table.concat(digits)
	end
	return table.concat(digits)
end

-- 与 Go IsValidOutboundSessionID / IsValidOutboundVersionToken 字节级等价：
-- 仅允许长度 1..128 的纯可打印非空白 ASCII（0x21..0x7e），拒绝所有 ASCII/Unicode 空白（含 U+00A0）及控制字符。
local function is_valid_ascii_token(s)
	if type(s) ~= "string" then
		return false
	end
	local n = #s
	if n < 1 or n > 128 then
		return false
	end
	for i = 1, n do
		local b = string.byte(s, i)
		if b < 33 or b > 126 then
			return false
		end
	end
	return true
end

local function skip_json_ws(s, i, n)
	while i <= n do
		local b = string.byte(s, i)
		if b == 32 or b == 9 or b == 10 or b == 13 then
			i = i + 1
		else
			break
		end
	end
	return i
end

local function scan_json_string(s, i, n)
	if i > n or string.byte(s, i) ~= 34 then
		return nil
	end
	i = i + 1
	while i <= n do
		local b = string.byte(s, i)
		if b == 92 then
			i = i + 2
		elseif b == 34 then
			return i + 1
		else
			i = i + 1
		end
	end
	return nil
end

local function scan_json_value(s, i, n)
	if i > n then
		return nil, nil
	end
	local start = i
	local b = string.byte(s, i)
	if b == 34 then
		local next_i = scan_json_string(s, i, n)
		if not next_i then
			return nil, nil
		end
		return string.sub(s, start, next_i - 1), next_i
	elseif b == 123 or b == 91 then
		local depth = 0
		while i <= n do
			local ch = string.byte(s, i)
			if ch == 34 then
				local next_i = scan_json_string(s, i, n)
				if not next_i then
					return nil, nil
				end
				i = next_i
			else
				if ch == 123 or ch == 91 then
					depth = depth + 1
				elseif ch == 125 or ch == 93 then
					depth = depth - 1
					if depth == 0 then
						return string.sub(s, start, i), i + 1
					end
				end
				i = i + 1
			end
		end
		return nil, nil
	else
		while i <= n do
			local ch = string.byte(s, i)
			if ch == 44 or ch == 125 or ch == 93 or ch == 32 or ch == 9 or ch == 10 or ch == 13 then
				break
			end
			i = i + 1
		end
		if i == start then
			return nil, nil
		end
		return string.sub(s, start, i - 1), i
	end
end

-- 提取顶层 JSON 对象的字段原始字面量（支持转义引号、嵌套对象/数组及 \uXXXX 键名，拒绝数组 []）。
local function extract_top_level_json_fields(s)
	local n = #s
	local i = skip_json_ws(s, 1, n)
	if i > n or string.byte(s, i) ~= 123 then
		return nil
	end
	i = skip_json_ws(s, i + 1, n)
	local fields = {}
	if i <= n and string.byte(s, i) == 125 then
		return fields
	end
	while i <= n do
		local key_end = scan_json_string(s, i, n)
		if not key_end then
			return nil
		end
		local key_ok, key_name = pcall(cjson.decode, string.sub(s, i, key_end - 1))
		if not key_ok or type(key_name) ~= "string" then
			return nil
		end
		i = skip_json_ws(s, key_end, n)
		if i > n or string.byte(s, i) ~= 58 then
			return nil
		end
		i = skip_json_ws(s, i + 1, n)
		local raw_val, next_i = scan_json_value(s, i, n)
		if not raw_val then
			return nil
		end
		fields[key_name] = raw_val
		i = skip_json_ws(s, next_i, n)
		if i > n then
			return nil
		end
		local sep = string.byte(s, i)
		if sep == 125 then
			return fields
		elseif sep == 44 then
			i = skip_json_ws(s, i + 1, n)
		else
			return nil
		end
	end
	return nil
end

local function parse_pos_int64_field(v, raw_val, missing_default)
	if v == nil then
		if raw_val ~= nil then
			-- 显式 JSON null（如 "gen":null）：一律按损坏字段拒绝
			return nil, false, false
		end
		if missing_default ~= nil then
			return missing_default, true, true
		end
		return nil, false, false
	end
	if type(v) == "string" then
		if is_valid_pos_int64_str(v) then
			return v, true, false
		end
		return nil, false, false
	end
	if type(v) == "number" then
		-- 严禁仅凭 IEEE-754 double 判断旧数值字段：必须校验原始 JSON 顶层字面量为纯正整数，
		-- 拒绝 1.00000000000000001 / 1.0 / 1e0 / 1.5 等非整数字面量，并限制在安全整数范围 [1, 2^53-1] 内。
		if raw_val ~= nil and is_valid_pos_int64_str(raw_val) and
			v >= 1 and v <= 9007199254740991 and math.floor(v) == v and
			string.format("%.0f", v) == raw_val then
			return raw_val, true, true
		end
		return nil, false, false
	end
	return nil, false, false
end

if not is_valid_pos_int64_str(targetAcc) then
	return {"ERR", "invalid_target_account_id"}
end
if not is_valid_pos_int64_str(initialGen) then
	initialGen = "1"
end
if not is_valid_ascii_token(newVer) then
	return {"ERR", "invalid_new_version_token"}
end
if expectedAcc ~= "" and not is_valid_pos_int64_str(expectedAcc) then
	return {"ERR", "invalid_expected_account_id"}
end
if expectedGen ~= "" and not is_valid_pos_int64_str(expectedGen) then
	return {"ERR", "invalid_expected_gen"}
end
if expectedVer ~= "" and not is_valid_ascii_token(expectedVer) then
	return {"ERR", "invalid_expected_version_token"}
end
if expectedAbsent and (expectedAcc ~= "" or expectedGen ~= "" or expectedVer ~= "") then
	return {"ERR", "conflicting_expected_absent"}
end

local hasPresentExpectation = (expectedGen ~= "" or expectedVer ~= "")

local function write_cold_start(from_corrupt)
	if hasPresentExpectation then
		if from_corrupt then
			return {"CONFLICT", "corrupt", "0"}
		end
		return {"CONFLICT", "missing", "0"}
	end
	local sid = initialUUID
	local switched = "0"
	if forceRotate or initialGen ~= "1" or from_corrupt then
		sid = rotatedUUID
		switched = "1"
	end
	if not is_valid_ascii_token(sid) then
		return {"ERR", "invalid_input_session_id"}
	end
	local payload = cjson.encode({
		account_id = targetAcc,
		session_id = sid,
		gen = initialGen,
		version_token = newVer,
	})
	redis.call("SET", key, payload, "EX", ttl)
	return {"OK", sid, initialGen, switched, newVer}
end

local raw = redis.call("GET", key)
if not raw then
	return write_cold_start(false)
end

local ok, stored = pcall(cjson.decode, raw)
if not ok or type(stored) ~= "table" then
	redis.call("DEL", key)
	return write_cold_start(true)
end

local rawFields = extract_top_level_json_fields(raw)
if not rawFields then
	redis.call("DEL", key)
	return write_cold_start(true)
end

local storedAcc, accOK, accMigrated = parse_pos_int64_field(stored["account_id"], rawFields["account_id"], nil)
local storedSID = stored["session_id"]
local sidOK = is_valid_ascii_token(storedSID)
local storedGen, genOK, genMigrated = parse_pos_int64_field(stored["gen"], rawFields["gen"], "1")

local storedVer, verOK, verMigrated = "", true, true
if stored["version_token"] ~= nil or rawFields["version_token"] ~= nil then
	storedVer = stored["version_token"]
	verOK = is_valid_ascii_token(storedVer)
	verMigrated = false
end

local prevAcc, prevAccOK, prevAccMigrated = "", true, false
if stored["prev_account_id"] ~= nil or rawFields["prev_account_id"] ~= nil then
	prevAcc, prevAccOK, prevAccMigrated = parse_pos_int64_field(stored["prev_account_id"], rawFields["prev_account_id"], nil)
end
local prevGen, prevGenOK, prevGenMigrated = "", true, false
if stored["prev_gen"] ~= nil or rawFields["prev_gen"] ~= nil then
	prevGen, prevGenOK, prevGenMigrated = parse_pos_int64_field(stored["prev_gen"], rawFields["prev_gen"], nil)
end
local prevVer, prevVerOK = "", true
if stored["prev_version_token"] ~= nil or rawFields["prev_version_token"] ~= nil then
	prevVer = stored["prev_version_token"]
	prevVerOK = is_valid_ascii_token(prevVer)
end

if not accOK or not sidOK or not genOK or not verOK or not prevAccOK or not prevGenOK or not prevVerOK then
	-- 损坏记录严禁 EXPIRE：原子 DEL 后按有界失效处理
	redis.call("DEL", key)
	return write_cold_start(true)
end

local needsMigration = accMigrated or genMigrated or verMigrated or prevAccMigrated or prevGenMigrated

local function refresh_or_migrate()
	local finalVer = storedVer
	if finalVer == "" then
		finalVer = newVer
	end
	if needsMigration then
		local migrated = {
			account_id = storedAcc,
			session_id = storedSID,
			gen = storedGen,
			version_token = finalVer,
		}
		if prevAcc ~= "" then
			migrated["prev_account_id"] = prevAcc
		end
		if prevGen ~= "" then
			migrated["prev_gen"] = prevGen
		end
		if prevVer ~= "" then
			migrated["prev_version_token"] = prevVer
		end
		redis.call("SET", key, cjson.encode(migrated), "EX", ttl)
	else
		redis.call("EXPIRE", key, ttl)
	end
	return finalVer
end

-- 显式观察到键缺失（expectedAbsent == true），但此刻键已存在（例如并发冷启动已被其他请求抢先写入）：
--   - 同账号、!forceRotate、尚未轮换（prev 为空）且不降低 initialGen 保护 → 安全收敛复用；
--   - 其余情况（例如迟到 A 撞上 B/gen1）严禁覆盖，返回 CONFLICT！
if expectedAbsent then
	if storedAcc == targetAcc and not forceRotate and prevAcc == "" and prevGen == "" and
		(initialGen == "1" or storedGen == initialGen) then
		local finalVer = refresh_or_migrate()
		local sw = "0"
		if storedGen ~= "1" then
			sw = "1"
		end
		return {"OK", storedSID, storedGen, sw, finalVer}
	end
	return {"CONFLICT", storedAcc, storedGen}
end

-- 同号续聊分支（stored.account_id == target 且 !forceRotate）
if storedAcc == targetAcc and not forceRotate then
	local genMatch = (expectedGen == "" or storedGen == expectedGen)
	local accMatch = (expectedAcc == "" or expectedAcc == storedAcc)
	local verMatch = (expectedVer == "" or storedVer == expectedVer)
	if not hasPresentExpectation or (genMatch and accMatch and verMatch) then
		local finalVer = refresh_or_migrate()
		return {"OK", storedSID, storedGen, "0", finalVer}
	end
	-- 并发双请求同时执行跨账号切换 expectedAcc/expectedGen/expectedVer -> targetAcc 的收敛分支（R3-2）：
	-- 必须严格满足 prev_account_id ~= account_id，彻底杜绝强制 B->B 轮换后过时重试误命中收敛分支！
	if prevAcc ~= "" and prevGen ~= "" and prevAcc ~= storedAcc and
		expectedAcc ~= "" and expectedGen ~= "" and
		prevAcc == expectedAcc and prevGen == expectedGen and
		(expectedVer == "" or prevVer == expectedVer) then
		local finalVer = refresh_or_migrate()
		return {"OK", storedSID, storedGen, "1", finalVer}
	end
	-- 代次/版本已前进且非同一跨账号并发切换：拒绝续期与复用
	return {"CONFLICT", storedAcc, storedGen}
end

-- 换号或显式 forceRotate 分支：校验代次、账号与跨重建 version_token CAS，拒绝迟到/过期前请求覆盖新绑定
if hasPresentExpectation then
	local genMatch = (expectedGen == "" or storedGen == expectedGen)
	local accMatch = (expectedAcc == "" or expectedAcc == storedAcc)
	local verMatch = (expectedVer == "" or storedVer == expectedVer)
	if not (genMatch and accMatch and verMatch) then
		return {"CONFLICT", storedAcc, storedGen}
	end
end

local nextGen = inc_pos_int64_str(storedGen)
if not nextGen then
	return {"ERR", "gen_overflow"}
end
local nextSID = rotatedUUID
if nextSID == storedSID and is_valid_ascii_token(initialUUID) and initialUUID ~= storedSID then
	nextSID = initialUUID
end
if not is_valid_ascii_token(nextSID) then
	return {"ERR", "invalid_rotated_session_id"}
end
local nextVer = newVer
if nextVer == storedVer and is_valid_ascii_token(altVer) and altVer ~= storedVer then
	nextVer = altVer
end

local nextRecord = {
	account_id = targetAcc,
	session_id = nextSID,
	gen = nextGen,
	version_token = nextVer,
	prev_account_id = storedAcc,
	prev_gen = storedGen,
}
if storedVer ~= "" then
	nextRecord["prev_version_token"] = storedVer
end
redis.call("SET", key, cjson.encode(nextRecord), "EX", ttl)
return {"OK", nextSID, nextGen, "1", nextVer}
`)

func (c *identityCache) GetOutboundSessionBinding(ctx context.Context, sessionKey string) (*service.OutboundSessionBinding, error) {
	key := outboundSessionKey(sessionKey)
	val, err := c.rdb.Get(ctx, key).Result()
	if err != nil {
		if errors.Is(err, redis.Nil) {
			return nil, nil
		}
		return nil, err
	}
	var binding service.OutboundSessionBinding
	if err := json.Unmarshal([]byte(val), &binding); err != nil {
		// 损坏记录不在此处续期，返回 nil 交由原子 ResolveAndBindOutboundSession 清理重建。
		return nil, nil
	}
	return &binding, nil
}

func (c *identityCache) ResolveAndBindOutboundSession(
	ctx context.Context,
	sessionKey string,
	accountID int64,
	initialUUID string,
	rotatedUUID string,
	opts service.OutboundSessionResolveOptions,
	ttl time.Duration,
) (*service.OutboundSessionResolution, error) {
	if accountID <= 0 {
		return nil, fmt.Errorf("invalid outbound session target account_id: %d", accountID)
	}
	if opts.ExpectedAccountID < 0 || opts.ExpectedGen < 0 {
		return nil, fmt.Errorf("invalid outbound session CAS expectation: account=%d gen=%d", opts.ExpectedAccountID, opts.ExpectedGen)
	}
	if opts.ExpectedVersionToken != "" && !service.IsValidOutboundVersionToken(opts.ExpectedVersionToken) {
		return nil, fmt.Errorf("invalid outbound session expected version_token")
	}
	if opts.ExpectedAbsent && (opts.ExpectedAccountID > 0 || opts.ExpectedGen > 0 || opts.ExpectedVersionToken != "") {
		return nil, errors.New("conflicting outbound session CAS expectation: expected_absent with present expectation")
	}
	if ttl <= 0 {
		ttl = outboundSessionDefaultTTL
	}
	ttlSeconds := int64(ttl / time.Second)
	if ttlSeconds <= 0 {
		ttlSeconds = 1
	}
	forceFlag := "0"
	if opts.ForceRotate {
		forceFlag = "1"
	}
	expectedAbsentFlag := "0"
	if opts.ExpectedAbsent {
		expectedAbsentFlag = "1"
	}
	expectedAccStr := ""
	if opts.ExpectedAccountID > 0 {
		expectedAccStr = strconv.FormatInt(opts.ExpectedAccountID, 10)
	}
	expectedGenStr := ""
	if opts.ExpectedGen > 0 {
		expectedGenStr = strconv.FormatInt(opts.ExpectedGen, 10)
	}
	initialGen := opts.InitialGen
	if initialGen <= 0 {
		initialGen = 1
	}
	newVersionToken := uuid.NewString()
	altVersionToken := uuid.NewString()
	if altVersionToken == newVersionToken {
		altVersionToken = uuid.NewString()
	}

	key := outboundSessionKey(sessionKey)
	res, err := resolveAndBindOutboundSessionScript.Run(
		ctx,
		c.rdb,
		[]string{key},
		strconv.FormatInt(accountID, 10),
		initialUUID,
		rotatedUUID,
		forceFlag,
		ttlSeconds,
		expectedAccStr,
		expectedGenStr,
		strconv.FormatInt(initialGen, 10),
		newVersionToken,
		expectedAbsentFlag,
		opts.ExpectedVersionToken,
		altVersionToken,
	).Slice()
	if err != nil {
		return nil, err
	}
	if len(res) < 2 {
		return nil, fmt.Errorf("unexpected outbound session lua result length: %d", len(res))
	}
	status, ok := res[0].(string)
	if !ok {
		return nil, fmt.Errorf("unexpected outbound session lua status: %T", res[0])
	}
	switch status {
	case "CONFLICT":
		curAcc, _ := res[1].(string)
		curGen := ""
		if len(res) >= 3 {
			curGen, _ = res[2].(string)
		}
		return nil, fmt.Errorf("%w: current_account=%s current_gen=%s", service.ErrOutboundSessionConflict, curAcc, curGen)
	case "ERR":
		reason, _ := res[1].(string)
		return nil, fmt.Errorf("outbound session lua error: %s", reason)
	case "OK":
		if len(res) < 5 {
			return nil, fmt.Errorf("unexpected outbound session lua OK result length: %d", len(res))
		}
		sid, ok := res[1].(string)
		if !ok || !service.IsValidOutboundSessionID(sid) {
			return nil, fmt.Errorf("unexpected outbound session lua session_id: %T", res[1])
		}
		genStr, ok := res[2].(string)
		if !ok {
			return nil, fmt.Errorf("unexpected outbound session lua gen: %T", res[2])
		}
		gen, err := strconv.ParseInt(genStr, 10, 64)
		if err != nil || gen <= 0 {
			return nil, fmt.Errorf("invalid outbound session lua gen %q: %w", genStr, err)
		}
		switchedStr, ok := res[3].(string)
		if !ok {
			return nil, fmt.Errorf("unexpected outbound session lua switched: %T", res[3])
		}
		verToken, ok := res[4].(string)
		if !ok || !service.IsValidOutboundVersionToken(verToken) {
			return nil, fmt.Errorf("unexpected outbound session lua version_token: %T", res[4])
		}
		return &service.OutboundSessionResolution{
			SessionID:       sid,
			Gen:             gen,
			VersionToken:    verToken,
			AccountSwitched: switchedStr == "1",
		}, nil
	default:
		return nil, fmt.Errorf("unknown outbound session lua status: %q", status)
	}
}

func (c *identityCache) SetOutboundMessageAccount(ctx context.Context, messageKey string, accountID int64, ttl time.Duration) error {
	if ttl <= 0 {
		ttl = outboundSessionDefaultTTL
	}
	return c.rdb.Set(ctx, outboundMessageOwnerKey(messageKey), strconv.FormatInt(accountID, 10), ttl).Err()
}

func (c *identityCache) GetOutboundMessageAccount(ctx context.Context, messageKey string) (int64, bool, error) {
	val, err := c.rdb.Get(ctx, outboundMessageOwnerKey(messageKey)).Result()
	if err != nil {
		if errors.Is(err, redis.Nil) {
			return 0, false, nil
		}
		return 0, false, err
	}
	accountID, err := strconv.ParseInt(val, 10, 64)
	if err != nil || accountID <= 0 {
		return 0, false, nil
	}
	return accountID, true, nil
}

func (c *identityCache) SetResponsesSessionAnchor(ctx context.Context, anchorKey string, rootSessionKey string, ttl time.Duration) error {
	if ttl <= 0 {
		ttl = outboundSessionDefaultTTL
	}
	return c.rdb.Set(ctx, responsesSessionAnchorKey(anchorKey), rootSessionKey, ttl).Err()
}

func (c *identityCache) GetResponsesSessionAnchor(ctx context.Context, anchorKey string) (string, bool, error) {
	val, err := c.rdb.Get(ctx, responsesSessionAnchorKey(anchorKey)).Result()
	if err != nil {
		if errors.Is(err, redis.Nil) {
			return "", false, nil
		}
		return "", false, err
	}
	if val == "" {
		return "", false, nil
	}
	return val, true, nil
}
