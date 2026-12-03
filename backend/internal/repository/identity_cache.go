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

// outboundSessionLuaHelpers 是 observeOutboundSessionScript 与 resolveAndBindOutboundSessionScript 共用的
// 严格 RFC 8259 迭代式 JSON 解析器与字段校验器（R2-4 / R3-2 / R3-3），与 Go OutboundSessionBinding.UnmarshalJSON
// 逐字节对齐，完全不依赖 cjson.decode 解析存储记录：
//   - 显式迭代容器栈，仅对容器（'{' 和 '['）计深，最大容器嵌套深度 64（根对象为 1，根内 63 层数组合计 64 接受、64 层合计 65 拒绝），零 Lua 调用栈递归风险；
//   - 严格校验所有字符串（任意层级的键与值）中的转义序列、UTF-16 代理对（拒绝孤立高/低代理，接受合法代理对）与原始 RFC 3629 UTF-8 字节序列；
//   - 顶层 7 个规范字段精确大小写敏感匹配、后出现覆盖先出现（含 \uXXXX 转义键）；
//   - 所有整型字段以纯十进制正整数字符串校验（字符串 [1, 2^63-1]，旧数值字面量 [1, 2^53-1] 且无小数/指数），不经过 IEEE-754 double；
//   - session_id 与 version_token 统一校验为长度 1..128 的纯可打印非空白 ASCII（0x21..0x7e）。
const outboundSessionLuaHelpers = `
local MAX_INT64_STR = "9223372036854775807"
local MAX_SAFE_LEGACY_INT64_STR = "9007199254740991"
local MAX_JSON_CONTAINER_DEPTH = 64

local CANONICAL_KEYS = {
	account_id = true,
	session_id = true,
	gen = true,
	version_token = true,
	prev_account_id = true,
	prev_gen = true,
	prev_version_token = true,
}

local function is_valid_pos_decimal_str(s, max_str)
	if type(s) ~= "string" then
		return false
	end
	if not string.match(s, "^[1-9][0-9]*$") then
		return false
	end
	local n = #s
	local max_n = #max_str
	if n > max_n then
		return false
	end
	if n == max_n and s > max_str then
		return false
	end
	return true
end

local function is_valid_pos_int64_str(s)
	return is_valid_pos_decimal_str(s, MAX_INT64_STR)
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

local function is_digit(b)
	return b ~= nil and b >= 48 and b <= 57
end

local function parse_hex4(s, i, n)
	if i + 3 > n then
		return nil
	end
	local val = 0
	for k = 0, 3 do
		local b = string.byte(s, i + k)
		local d
		if b >= 48 and b <= 57 then
			d = b - 48
		elseif b >= 65 and b <= 70 then
			d = b - 55
		elseif b >= 97 and b <= 102 then
			d = b - 87
		else
			return nil
		end
		val = val * 16 + d
	end
	return val
end

local function encode_utf8(cp)
	if cp <= 127 then
		return string.char(cp)
	elseif cp <= 2047 then
		local b1 = 192 + math.floor(cp / 64)
		local b2 = 128 + (cp % 64)
		return string.char(b1, b2)
	elseif cp <= 65535 then
		local b1 = 224 + math.floor(cp / 4096)
		local b2 = 128 + (math.floor(cp / 64) % 64)
		local b3 = 128 + (cp % 64)
		return string.char(b1, b2, b3)
	else
		local b1 = 240 + math.floor(cp / 262144)
		local b2 = 128 + (math.floor(cp / 4096) % 64)
		local b3 = 128 + (math.floor(cp / 64) % 64)
		local b4 = 128 + (cp % 64)
		return string.char(b1, b2, b3, b4)
	end
end

local function parse_json_string(s, i, n, need_decode)
	if i > n or string.byte(s, i) ~= 34 then
		return nil, nil
	end
	i = i + 1
	local parts = nil
	local seg_start = i
	if need_decode then
		parts = {}
	end
	while i <= n do
		local b = string.byte(s, i)
		if b == 34 then
			if not need_decode then
				return i + 1, nil
			end
			if #parts == 0 then
				return i + 1, string.sub(s, seg_start, i - 1)
			end
			if i > seg_start then
				parts[#parts + 1] = string.sub(s, seg_start, i - 1)
			end
			return i + 1, table.concat(parts)
		elseif b < 32 then
			return nil, nil
		elseif b == 92 then
			if need_decode and i > seg_start then
				parts[#parts + 1] = string.sub(s, seg_start, i - 1)
			end
			if i + 1 > n then
				return nil, nil
			end
			local esc = string.byte(s, i + 1)
			if esc == 34 then
				if need_decode then parts[#parts + 1] = string.char(34) end
				i = i + 2
			elseif esc == 92 then
				if need_decode then parts[#parts + 1] = string.char(92) end
				i = i + 2
			elseif esc == 47 then
				if need_decode then parts[#parts + 1] = string.char(47) end
				i = i + 2
			elseif esc == 98 then
				if need_decode then parts[#parts + 1] = string.char(8) end
				i = i + 2
			elseif esc == 102 then
				if need_decode then parts[#parts + 1] = string.char(12) end
				i = i + 2
			elseif esc == 110 then
				if need_decode then parts[#parts + 1] = string.char(10) end
				i = i + 2
			elseif esc == 114 then
				if need_decode then parts[#parts + 1] = string.char(13) end
				i = i + 2
			elseif esc == 116 then
				if need_decode then parts[#parts + 1] = string.char(9) end
				i = i + 2
			elseif esc == 117 then
				local u1 = parse_hex4(s, i + 2, n)
				if not u1 then
					return nil, nil
				end
				if u1 >= 56320 and u1 <= 57343 then
					-- 孤立低代理（U+DC00..U+DFFF）：拒绝
					return nil, nil
				end
				local cp = u1
				i = i + 6
				if u1 >= 55296 and u1 <= 56319 then
					-- 高代理（U+D800..U+DBFF）必须紧跟合法低代理 \uDC00..\uDFFF
					if i + 5 > n or string.byte(s, i) ~= 92 or string.byte(s, i + 1) ~= 117 then
						return nil, nil
					end
					local u2 = parse_hex4(s, i + 2, n)
					if not u2 or u2 < 56320 or u2 > 57343 then
						return nil, nil
					end
					cp = 65536 + (u1 - 55296) * 1024 + (u2 - 56320)
					i = i + 6
				end
				if need_decode then
					parts[#parts + 1] = encode_utf8(cp)
				end
			else
				return nil, nil
			end
			if need_decode then
				seg_start = i
			end
		elseif b < 128 then
			i = i + 1
		else
			-- 严格 RFC 3629 UTF-8 校验（拒绝过长编码、超 U+10FFFF 与原始 UTF-8 代理码点）
			if b >= 194 and b <= 223 then
				if i + 1 > n then
					return nil, nil
				end
				local b2 = string.byte(s, i + 1)
				if b2 < 128 or b2 > 191 then
					return nil, nil
				end
				i = i + 2
			elseif b >= 224 and b <= 239 then
				if i + 2 > n then
					return nil, nil
				end
				local b2 = string.byte(s, i + 1)
				local b3 = string.byte(s, i + 2)
				if b3 < 128 or b3 > 191 then
					return nil, nil
				end
				if b == 224 then
					if b2 < 160 or b2 > 191 then
						return nil, nil
					end
				elseif b == 237 then
					if b2 < 128 or b2 > 159 then
						return nil, nil
					end
				elseif b2 < 128 or b2 > 191 then
					return nil, nil
				end
				i = i + 3
			elseif b >= 240 and b <= 244 then
				if i + 3 > n then
					return nil, nil
				end
				local b2 = string.byte(s, i + 1)
				local b3 = string.byte(s, i + 2)
				local b4 = string.byte(s, i + 3)
				if b3 < 128 or b3 > 191 or b4 < 128 or b4 > 191 then
					return nil, nil
				end
				if b == 240 then
					if b2 < 144 or b2 > 191 then
						return nil, nil
					end
				elseif b == 244 then
					if b2 < 128 or b2 > 143 then
						return nil, nil
					end
				elseif b2 < 128 or b2 > 191 then
					return nil, nil
				end
				i = i + 4
			else
				return nil, nil
			end
		end
	end
	return nil, nil
end

local function validate_json_number(s, i, n)
	if i > n then
		return nil
	end
	if string.byte(s, i) == 45 then
		i = i + 1
		if i > n then
			return nil
		end
	end
	local b = string.byte(s, i)
	if b == 48 then
		i = i + 1
		if i <= n and is_digit(string.byte(s, i)) then
			return nil
		end
	elseif b >= 49 and b <= 57 then
		i = i + 1
		while i <= n and is_digit(string.byte(s, i)) do
			i = i + 1
		end
	else
		return nil
	end
	if i <= n and string.byte(s, i) == 46 then
		i = i + 1
		if i > n or not is_digit(string.byte(s, i)) then
			return nil
		end
		while i <= n and is_digit(string.byte(s, i)) do
			i = i + 1
		end
	end
	if i <= n then
		local eb = string.byte(s, i)
		if eb == 101 or eb == 69 then
			i = i + 1
			if i <= n then
				local sb = string.byte(s, i)
				if sb == 43 or sb == 45 then
					i = i + 1
				end
			end
			if i > n or not is_digit(string.byte(s, i)) then
				return nil
			end
			while i <= n and is_digit(string.byte(s, i)) do
				i = i + 1
			end
		end
	end
	return i
end

-- 显式迭代栈解析顶层 JSON 对象，仅统计容器深度（MAX_JSON_CONTAINER_DEPTH = 64），
-- 不调用 cjson.decode，直接提取并解转义 7 个顶层规范字段（精确大小写匹配 + 后出现覆盖先出现）。
local function parse_and_validate_top_level_json(s)
	if type(s) ~= "string" then
		return nil
	end
	local n = #s
	local i = skip_json_ws(s, 1, n)
	if i > n or string.byte(s, i) ~= 123 then
		return nil
	end
	i = i + 1

	-- 1 = OBJ_START, 2 = OBJ_AFTER_VAL, 3 = ARR_START, 4 = ARR_AFTER_VAL
	local stack = { 1 }
	local depth = 1
	local expect_value = false
	local top_key = nil
	local fields = {}

	while depth > 0 do
		i = skip_json_ws(s, i, n)
		if i > n then
			return nil
		end

		if expect_value then
			local is_top_field = (depth == 1 and top_key ~= nil)
			local b = string.byte(s, i)
			if b == 123 then
				if is_top_field then
					fields[top_key] = { kind = "other" }
					top_key = nil
				end
				depth = depth + 1
				if depth > MAX_JSON_CONTAINER_DEPTH then
					return nil
				end
				stack[depth] = 1
				expect_value = false
				i = i + 1
			elseif b == 91 then
				if is_top_field then
					fields[top_key] = { kind = "other" }
					top_key = nil
				end
				depth = depth + 1
				if depth > MAX_JSON_CONTAINER_DEPTH then
					return nil
				end
				stack[depth] = 3
				expect_value = false
				i = i + 1
			elseif b == 34 then
				local next_i, decoded = parse_json_string(s, i, n, is_top_field)
				if not next_i then
					return nil
				end
				if is_top_field then
					fields[top_key] = { kind = "string", val = decoded }
					top_key = nil
				end
				i = next_i
				expect_value = false
			elseif b == 45 or (b >= 48 and b <= 57) then
				local next_i = validate_json_number(s, i, n)
				if not next_i then
					return nil
				end
				if is_top_field then
					fields[top_key] = { kind = "number", raw = string.sub(s, i, next_i - 1) }
					top_key = nil
				end
				i = next_i
				expect_value = false
			elseif b == 116 then
				if i + 3 > n or string.sub(s, i, i + 3) ~= "true" then
					return nil
				end
				if is_top_field then
					fields[top_key] = { kind = "other" }
					top_key = nil
				end
				i = i + 4
				expect_value = false
			elseif b == 102 then
				if i + 4 > n or string.sub(s, i, i + 4) ~= "false" then
					return nil
				end
				if is_top_field then
					fields[top_key] = { kind = "other" }
					top_key = nil
				end
				i = i + 5
				expect_value = false
			elseif b == 110 then
				if i + 3 > n or string.sub(s, i, i + 3) ~= "null" then
					return nil
				end
				if is_top_field then
					fields[top_key] = { kind = "other" }
					top_key = nil
				end
				i = i + 4
				expect_value = false
			else
				return nil
			end
		else
			local frame = stack[depth]
			local b = string.byte(s, i)
			if frame == 1 then
				if b == 125 then
					i = i + 1
					depth = depth - 1
				elseif b == 34 then
					local next_i, key_str = parse_json_string(s, i, n, depth == 1)
					if not next_i then
						return nil
					end
					i = skip_json_ws(s, next_i, n)
					if i > n or string.byte(s, i) ~= 58 then
						return nil
					end
					i = i + 1
					stack[depth] = 2
					if depth == 1 then
						if CANONICAL_KEYS[key_str] then
							top_key = key_str
						else
							top_key = nil
						end
					end
					expect_value = true
				else
					return nil
				end
			elseif frame == 2 then
				if b == 125 then
					i = i + 1
					depth = depth - 1
				elseif b == 44 then
					i = skip_json_ws(s, i + 1, n)
					if i > n or string.byte(s, i) ~= 34 then
						return nil
					end
					local next_i, key_str = parse_json_string(s, i, n, depth == 1)
					if not next_i then
						return nil
					end
					i = skip_json_ws(s, next_i, n)
					if i > n or string.byte(s, i) ~= 58 then
						return nil
					end
					i = i + 1
					if depth == 1 then
						if CANONICAL_KEYS[key_str] then
							top_key = key_str
						else
							top_key = nil
						end
					end
					expect_value = true
				else
					return nil
				end
			elseif frame == 3 then
				if b == 93 then
					i = i + 1
					depth = depth - 1
				else
					stack[depth] = 4
					expect_value = true
				end
			else
				if b == 93 then
					i = i + 1
					depth = depth - 1
				elseif b == 44 then
					i = i + 1
					expect_value = true
				else
					return nil
				end
			end
		end
	end

	if skip_json_ws(s, i, n) ~= n + 1 then
		return nil
	end
	return fields
end

local function parse_pos_int64_field(field, missing_default)
	if field == nil then
		if missing_default ~= nil then
			return missing_default, true, true
		end
		return nil, false, false
	end
	if field.kind == "string" then
		if is_valid_pos_decimal_str(field.val, MAX_INT64_STR) then
			return field.val, true, false
		end
		return nil, false, false
	end
	if field.kind == "number" then
		if is_valid_pos_decimal_str(field.raw, MAX_SAFE_LEGACY_INT64_STR) then
			return field.raw, true, true
		end
		return nil, false, false
	end
	return nil, false, false
end

local function parse_and_validate_outbound_record(raw)
	local fields = parse_and_validate_top_level_json(raw)
	if not fields then
		return nil
	end

	local storedAcc, accOK, accMigrated = parse_pos_int64_field(fields["account_id"], nil)

	local sidField = fields["session_id"]
	local storedSID = ""
	local sidOK = false
	if sidField ~= nil and sidField.kind == "string" and is_valid_ascii_token(sidField.val) then
		storedSID = sidField.val
		sidOK = true
	end

	local storedGen, genOK, genMigrated = parse_pos_int64_field(fields["gen"], "1")

	local storedVer, verOK, verMigrated = "", true, true
	local verField = fields["version_token"]
	if verField ~= nil then
		verMigrated = false
		if verField.kind == "string" and is_valid_ascii_token(verField.val) then
			storedVer = verField.val
			verOK = true
		else
			verOK = false
		end
	end

	local prevAcc, prevAccOK, prevAccMigrated = "", true, false
	if fields["prev_account_id"] ~= nil then
		prevAcc, prevAccOK, prevAccMigrated = parse_pos_int64_field(fields["prev_account_id"], nil)
	end
	local prevGen, prevGenOK, prevGenMigrated = "", true, false
	if fields["prev_gen"] ~= nil then
		prevGen, prevGenOK, prevGenMigrated = parse_pos_int64_field(fields["prev_gen"], nil)
	end
	local prevVer, prevVerOK = "", true
	local prevVerField = fields["prev_version_token"]
	if prevVerField ~= nil then
		if prevVerField.kind == "string" and is_valid_ascii_token(prevVerField.val) then
			prevVer = prevVerField.val
			prevVerOK = true
		else
			prevVerOK = false
		end
	end

	if not accOK or not sidOK or not genOK or not verOK or not prevAccOK or not prevGenOK or not prevVerOK then
		return nil
	end

	return {
		account_id = storedAcc,
		session_id = storedSID,
		gen = storedGen,
		version_token = storedVer,
		prev_account_id = prevAcc,
		prev_gen = prevGen,
		prev_version_token = prevVer,
		needs_migration = accMigrated or genMigrated or verMigrated or prevAccMigrated or prevGenMigrated,
	}
end
`

// observeOutboundSessionScript 原子观察共享出站会话绑定（R3-2 / R3-3）：
//   - 使用与 resolveAndBindOutboundSessionScript 完全一致的严格 RFC 8259 与字段校验；
//   - 缺失或损坏记录直接返回 MISS / INVALID，绝不修改或续期；
//   - 已带合法 version_token 的稳态记录零写入直接返回；
//   - 合法的旧版无 version_token 记录就地原子升级为规范字符串 JSON 并分配新 version_token，
//     严格保留原 session_id 与剩余 TTL（绝不延长过期时间）。
var observeOutboundSessionScript = redis.NewScript(`
local key = KEYS[1]
local newVer = ARGV[1] or ""
local altVer = ARGV[2] or ""
` + outboundSessionLuaHelpers + `
local raw = redis.call("GET", key)
if not raw then
	return {"MISS"}
end

local rec = parse_and_validate_outbound_record(raw)
if not rec then
	return {"INVALID"}
end

local finalVer = rec.version_token
if finalVer == "" then
	if not is_valid_ascii_token(newVer) then
		return {"ERR", "invalid_new_version_token"}
	end
	local pttl = redis.call("PTTL", key)
	if pttl == -2 then
		return {"MISS"}
	end
	finalVer = newVer
	if finalVer == rec.prev_version_token and is_valid_ascii_token(altVer) and altVer ~= rec.prev_version_token then
		finalVer = altVer
	end
	local migrated = {
		account_id = rec.account_id,
		session_id = rec.session_id,
		gen = rec.gen,
		version_token = finalVer,
	}
	if rec.prev_account_id ~= "" then
		migrated["prev_account_id"] = rec.prev_account_id
	end
	if rec.prev_gen ~= "" then
		migrated["prev_gen"] = rec.prev_gen
	end
	if rec.prev_version_token ~= "" then
		migrated["prev_version_token"] = rec.prev_version_token
	end
	local encoded = cjson.encode(migrated)
	if pttl == -1 then
		redis.call("SET", key, encoded)
	else
		if pttl < 1 then
			pttl = 1
		end
		redis.call("SET", key, encoded, "PX", pttl)
	end
end

return {"OK", rec.account_id, rec.session_id, rec.gen, finalVer, rec.prev_account_id, rec.prev_gen, rec.prev_version_token}
`)

// resolveAndBindOutboundSessionScript 单条原子 Redis Lua 脚本实现代次 CAS 状态机、跨重建 version_token
// 与全宽 int64 精确字符串存储（R2-3 / R2-4 / R3-2 / R3-3）：
//   - 所有整型字段（account_id / gen / prev_account_id / prev_gen）全部以精确十进制正整数字符串保存与比较，
//     在纯字符串上校验范围（<= 9223372036854775807）与 +1 递增，彻底消除 IEEE-754 double 精度丢失；
//   - 续期 EXPIRE 之前对完整存储载荷执行严格 RFC 8259 校验与字段校验；任何损坏或非标准 JSON 严禁 EXPIRE，
//     原子 DEL 后按有界失效重建或返回冲突；
//   - 严格匹配 version_token（storedVer == expectedVer）：绝不允许空 expectedVer 通配匹配已带 version_token 的绑定；
//     仅当存量未迁移旧记录同样无 version_token 时允许空 expectedVer 命中并就地保留 session_id 补齐 version_token；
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
` + outboundSessionLuaHelpers + `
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

local hasPresentExpectation = (expectedAcc ~= "" or expectedGen ~= "" or expectedVer ~= "")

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

local rec = parse_and_validate_outbound_record(raw)
if not rec then
	-- 损坏或非标准 RFC 8259 JSON 记录严禁 EXPIRE：原子 DEL 后按有界失效处理
	redis.call("DEL", key)
	return write_cold_start(true)
end

local storedAcc = rec.account_id
local storedSID = rec.session_id
local storedGen = rec.gen
local storedVer = rec.version_token
local prevAcc = rec.prev_account_id
local prevGen = rec.prev_gen
local prevVer = rec.prev_version_token
local needsMigration = rec.needs_migration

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
	local verMatch = (storedVer == expectedVer)
	if not hasPresentExpectation or (genMatch and accMatch and verMatch) then
		local finalVer = refresh_or_migrate()
		return {"OK", storedSID, storedGen, "0", finalVer}
	end
	-- 并发双请求同时执行跨账号切换 expectedAcc/expectedGen/expectedVer -> targetAcc 的收敛分支（R3-2）：
	-- 必须严格满足 prev_account_id ~= account_id、expectedVer 与 prevVer 均非空且精确相等，
	-- 彻底杜绝强制 B->B 轮换后过时重试、旧无版本前驱记录或空 expectedVer 通配误命中收敛分支！
	if prevAcc ~= "" and prevGen ~= "" and prevAcc ~= storedAcc and
		expectedAcc ~= "" and expectedGen ~= "" and
		expectedVer ~= "" and prevVer ~= "" and
		prevAcc == expectedAcc and prevGen == expectedGen and
		prevVer == expectedVer then
		local finalVer = refresh_or_migrate()
		return {"OK", storedSID, storedGen, "1", finalVer}
	end
	-- 代次/版本已前进且非同一跨账号并发切换：拒绝续期与复用
	return {"CONFLICT", storedAcc, storedGen}
end

-- 换号或显式 forceRotate 分支：校验代次、账号与跨重建 version_token CAS，严禁空 expectedVer 通配匹配带版本记录
if hasPresentExpectation then
	local genMatch = (expectedGen == "" or storedGen == expectedGen)
	local accMatch = (expectedAcc == "" or expectedAcc == storedAcc)
	local verMatch = (storedVer == expectedVer)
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
	newVersionToken := uuid.NewString()
	altVersionToken := uuid.NewString()
	if altVersionToken == newVersionToken {
		altVersionToken = uuid.NewString()
	}

	res, err := observeOutboundSessionScript.Run(ctx, c.rdb, []string{key}, newVersionToken, altVersionToken).Slice()
	if err != nil {
		return nil, err
	}
	if len(res) < 1 {
		return nil, fmt.Errorf("unexpected outbound session observe lua result length: %d", len(res))
	}
	status, ok := res[0].(string)
	if !ok {
		return nil, fmt.Errorf("unexpected outbound session observe lua status: %T", res[0])
	}
	switch status {
	case "MISS", "INVALID":
		// 缺失或损坏记录均返回 nil（绝不在此处续期），交由原子 ResolveAndBindOutboundSession 清理重建。
		return nil, nil
	case "ERR":
		reason := ""
		if len(res) >= 2 {
			reason, _ = res[1].(string)
		}
		return nil, fmt.Errorf("outbound session observe lua error: %s", reason)
	case "OK":
		if len(res) < 8 {
			return nil, fmt.Errorf("unexpected outbound session observe lua OK result length: %d", len(res))
		}
		accStr, ok := res[1].(string)
		if !ok {
			return nil, fmt.Errorf("unexpected outbound session observe account_id: %T", res[1])
		}
		accID, err := strconv.ParseInt(accStr, 10, 64)
		if err != nil || accID <= 0 {
			return nil, fmt.Errorf("invalid outbound session observe account_id %q: %w", accStr, err)
		}
		sid, ok := res[2].(string)
		if !ok || !service.IsValidOutboundSessionID(sid) {
			return nil, fmt.Errorf("unexpected outbound session observe session_id: %T", res[2])
		}
		genStr, ok := res[3].(string)
		if !ok {
			return nil, fmt.Errorf("unexpected outbound session observe gen: %T", res[3])
		}
		gen, err := strconv.ParseInt(genStr, 10, 64)
		if err != nil || gen <= 0 {
			return nil, fmt.Errorf("invalid outbound session observe gen %q: %w", genStr, err)
		}
		verToken, ok := res[4].(string)
		if !ok || !service.IsValidOutboundVersionToken(verToken) {
			return nil, fmt.Errorf("unexpected outbound session observe version_token: %T", res[4])
		}
		var prevAccID int64
		if prevAccStr, ok := res[5].(string); ok && prevAccStr != "" {
			prevAccID, err = strconv.ParseInt(prevAccStr, 10, 64)
			if err != nil || prevAccID <= 0 {
				return nil, fmt.Errorf("invalid outbound session observe prev_account_id %q: %w", prevAccStr, err)
			}
		}
		var prevGen int64
		if prevGenStr, ok := res[6].(string); ok && prevGenStr != "" {
			prevGen, err = strconv.ParseInt(prevGenStr, 10, 64)
			if err != nil || prevGen <= 0 {
				return nil, fmt.Errorf("invalid outbound session observe prev_gen %q: %w", prevGenStr, err)
			}
		}
		var prevVerToken string
		if s, ok := res[7].(string); ok && s != "" {
			if !service.IsValidOutboundVersionToken(s) {
				return nil, fmt.Errorf("invalid outbound session observe prev_version_token")
			}
			prevVerToken = s
		}
		return &service.OutboundSessionBinding{
			AccountID:        accID,
			SessionID:        sid,
			Gen:              gen,
			VersionToken:     verToken,
			PrevAccountID:    prevAccID,
			PrevGen:          prevGen,
			PrevVersionToken: prevVerToken,
		}, nil
	default:
		return nil, fmt.Errorf("unknown outbound session observe lua status: %q", status)
	}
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
