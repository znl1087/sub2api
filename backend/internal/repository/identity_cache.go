package repository

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/service"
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

// resolveAndBindOutboundSessionScript 单条原子 Redis Lua 脚本实现代次 CAS 状态机与全宽 int64 精确字符串存储：
//   - 所有整型字段（account_id / gen / prev_account_id / prev_gen）全部以精确十进制正整数字符串保存与比较，
//     在纯字符串上校验范围（<= 9223372036854775807）与 +1 递增，彻底消除 IEEE-754 double 精度丢失；
//   - 兼容旧版安全整数范围内（1..2^53-1）的数值型记录与缺失 gen 的旧记录；
//   - 续期 EXPIRE 之前必须完整校验全部字段；任何损坏记录（坏 JSON、小数 gen、空白/控制字符 sid、
//     超界旧数值）严禁 EXPIRE，原子 DEL 后按有界失效重建或返回冲突；
//   - 支持 expectedAccountID / expectedGen 代次 CAS：拒绝迟到请求覆盖已生效的新账号绑定，
//     拒绝过时 B->B 重试复用旧代次，并让并发双请求同时 A/gen1 -> B 收敛到同一个 B/gen2 且均知晓 switched=true。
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

local function is_valid_session_id(s)
	if type(s) ~= "string" or s == "" then
		return false
	end
	local trimmed = string.match(s, "^%s*(.-)%s*$")
	if not trimmed or trimmed == "" or trimmed ~= s then
		return false
	end
	if string.match(s, "[%c]") then
		return false
	end
	return true
end

local function parse_pos_int64_field(v, missing_default)
	if v == nil then
		if missing_default ~= nil then
			return missing_default, true
		end
		return nil, false
	end
	if type(v) == "string" then
		if is_valid_pos_int64_str(v) then
			return v, true
		end
		return nil, false
	end
	if type(v) == "number" then
		-- 仅在 IEEE-754 double 安全正整数范围 [1, 2^53-1] 内无损迁移旧数值记录
		if v >= 1 and v <= 9007199254740991 and math.floor(v) == v then
			local s = string.format("%.0f", v)
			if is_valid_pos_int64_str(s) then
				return s, true
			end
		end
		return nil, false
	end
	return nil, false
end

if not is_valid_pos_int64_str(targetAcc) then
	return {"ERR", "invalid_target_account_id"}
end
if not is_valid_pos_int64_str(initialGen) then
	initialGen = "1"
end
if expectedAcc ~= "" and not is_valid_pos_int64_str(expectedAcc) then
	return {"ERR", "invalid_expected_account_id"}
end
if expectedGen ~= "" and not is_valid_pos_int64_str(expectedGen) then
	return {"ERR", "invalid_expected_gen"}
end

local function write_cold_start(from_corrupt)
	if expectedGen ~= "" then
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
	if not is_valid_session_id(sid) then
		return {"ERR", "invalid_input_session_id"}
	end
	local payload = cjson.encode({
		account_id = targetAcc,
		session_id = sid,
		gen = initialGen,
	})
	redis.call("SET", key, payload, "EX", ttl)
	return {"OK", sid, initialGen, switched}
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

local storedAcc, accOK = parse_pos_int64_field(stored["account_id"], nil)
local storedSID = stored["session_id"]
local sidOK = is_valid_session_id(storedSID)
local missingGen = (stored["gen"] == nil)
local storedGen, genOK = parse_pos_int64_field(stored["gen"], "1")

local prevAcc, prevAccOK = "", true
if stored["prev_account_id"] ~= nil then
	prevAcc, prevAccOK = parse_pos_int64_field(stored["prev_account_id"], nil)
end
local prevGen, prevGenOK = "", true
if stored["prev_gen"] ~= nil then
	prevGen, prevGenOK = parse_pos_int64_field(stored["prev_gen"], nil)
end

if not accOK or not sidOK or not genOK or not prevAccOK or not prevGenOK then
	-- 损坏记录严禁 EXPIRE：原子 DEL 后按有界失效处理
	redis.call("DEL", key)
	return write_cold_start(true)
end

-- 同号续聊分支（stored.account_id == target 且 !forceRotate）
if storedAcc == targetAcc and not forceRotate then
	if expectedGen == "" or (storedGen == expectedGen and (expectedAcc == "" or expectedAcc == storedAcc)) then
		if missingGen then
			-- 兼容迁移缺少 gen 的旧数值记录为新精确字符串格式
			local migrated = {
				account_id = storedAcc,
				session_id = storedSID,
				gen = storedGen,
			}
			if prevAcc ~= "" then
				migrated["prev_account_id"] = prevAcc
			end
			if prevGen ~= "" then
				migrated["prev_gen"] = prevGen
			end
			redis.call("SET", key, cjson.encode(migrated), "EX", ttl)
		else
			redis.call("EXPIRE", key, ttl)
		end
		return {"OK", storedSID, storedGen, "0"}
	end
	-- 并发双请求同时执行 expectedAcc/expectedGen -> targetAcc 切换的收敛分支
	if prevGen ~= "" and prevAcc ~= "" and prevGen == expectedGen and prevAcc == expectedAcc then
		redis.call("EXPIRE", key, ttl)
		return {"OK", storedSID, storedGen, "1"}
	end
	-- 代次已前进且非同一并发切换（例如 B->B 重试期望 gen2 但已被推进到 gen4）：拒绝续期与复用
	return {"CONFLICT", storedAcc, storedGen}
end

-- 换号或显式 forceRotate 分支：校验代次 CAS，拒绝迟到请求覆盖已生效的新绑定
if expectedGen ~= "" then
	if storedGen ~= expectedGen or (expectedAcc ~= "" and storedAcc ~= expectedAcc) then
		return {"CONFLICT", storedAcc, storedGen}
	end
end

local nextGen = inc_pos_int64_str(storedGen)
if not nextGen then
	return {"ERR", "gen_overflow"}
end
local nextSID = rotatedUUID
if nextSID == storedSID and is_valid_session_id(initialUUID) and initialUUID ~= storedSID then
	nextSID = initialUUID
end
if not is_valid_session_id(nextSID) then
	return {"ERR", "invalid_rotated_session_id"}
end

local payload = cjson.encode({
	account_id = targetAcc,
	session_id = nextSID,
	gen = nextGen,
	prev_account_id = storedAcc,
	prev_gen = storedGen,
})
redis.call("SET", key, payload, "EX", ttl)
return {"OK", nextSID, nextGen, "1"}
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
		if len(res) < 4 {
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
		return &service.OutboundSessionResolution{
			SessionID:       sid,
			Gen:             gen,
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
