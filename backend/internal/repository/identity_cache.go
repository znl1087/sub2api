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
	fingerprintKeyPrefix      = "fingerprint:"
	fingerprintTTL            = 7 * 24 * time.Hour // 7天，配合每24小时懒续期可保持活跃账号永不过期
	maskedSessionKeyPrefix    = "masked_session:"
	maskedSessionTTL          = 15 * time.Minute
	outboundSessionKeyPrefix  = "claude_outbound_session:"
	outboundSessionDefaultTTL = 24 * time.Hour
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

// resolveAndBindOutboundSessionScript 单条原子 Redis Lua 脚本完成出站会话绑定的读取、创建、
// 同号仅 EXPIRE 续期（不覆写 JSON）与跨号/强制轮换（原子递增 gen 并写入新 UUID）。
var resolveAndBindOutboundSessionScript = redis.NewScript(`
local key = KEYS[1]
local targetAcc = tonumber(ARGV[1])
local initialUUID = ARGV[2]
local rotatedUUID = ARGV[3]
local forceRotate = ARGV[4] == "1"
local ttl = tonumber(ARGV[5])
if not ttl or ttl <= 0 then
	ttl = 86400
end

local raw = redis.call("GET", key)
if not raw then
	local gen = 1
	local sid = initialUUID
	local switched = "0"
	if forceRotate then
		sid = rotatedUUID
		switched = "1"
	end
	local payload = cjson.encode({account_id = targetAcc, session_id = sid, gen = gen})
	redis.call("SET", key, payload, "EX", ttl)
	return {sid, tostring(gen), switched}
end

local ok, stored = pcall(cjson.decode, raw)
if not ok or type(stored) ~= "table" then
	local gen = 1
	local sid = initialUUID
	local switched = "0"
	if forceRotate then
		sid = rotatedUUID
		switched = "1"
	end
	local payload = cjson.encode({account_id = targetAcc, session_id = sid, gen = gen})
	redis.call("SET", key, payload, "EX", ttl)
	return {sid, tostring(gen), switched}
end

local storedAcc = tonumber(stored["account_id"]) or 0
local storedSID = stored["session_id"]
local storedGen = tonumber(stored["gen"]) or 1
if storedGen <= 0 then
	storedGen = 1
end

if storedAcc == targetAcc and type(storedSID) == "string" and storedSID ~= "" and not forceRotate then
	redis.call("EXPIRE", key, ttl)
	return {storedSID, tostring(storedGen), "0"}
end

local nextGen = storedGen + 1
local nextSID = rotatedUUID
if type(storedSID) == "string" and nextSID == storedSID and initialUUID ~= "" and initialUUID ~= storedSID then
	nextSID = initialUUID
end
local switched = "0"
if forceRotate or (storedAcc ~= 0 and storedAcc ~= targetAcc) then
	switched = "1"
end
local payload = cjson.encode({account_id = targetAcc, session_id = nextSID, gen = nextGen})
redis.call("SET", key, payload, "EX", ttl)
return {nextSID, tostring(nextGen), switched}
`)

func (c *identityCache) ResolveAndBindOutboundSession(
	ctx context.Context,
	sessionKey string,
	accountID int64,
	initialUUID string,
	rotatedUUID string,
	forceRotate bool,
	ttl time.Duration,
) (*service.OutboundSessionResolution, error) {
	if ttl <= 0 {
		ttl = outboundSessionDefaultTTL
	}
	ttlSeconds := int64(ttl / time.Second)
	if ttlSeconds <= 0 {
		ttlSeconds = 1
	}
	forceFlag := "0"
	if forceRotate {
		forceFlag = "1"
	}

	key := outboundSessionKey(sessionKey)
	res, err := resolveAndBindOutboundSessionScript.Run(
		ctx,
		c.rdb,
		[]string{key},
		accountID,
		initialUUID,
		rotatedUUID,
		forceFlag,
		ttlSeconds,
	).Slice()
	if err != nil {
		return nil, err
	}
	if len(res) < 3 {
		return nil, fmt.Errorf("unexpected outbound session lua result length: %d", len(res))
	}
	sid, ok := res[0].(string)
	if !ok || sid == "" {
		return nil, fmt.Errorf("unexpected outbound session lua session_id: %T", res[0])
	}
	genStr, ok := res[1].(string)
	if !ok {
		return nil, fmt.Errorf("unexpected outbound session lua gen: %T", res[1])
	}
	gen, err := strconv.ParseInt(genStr, 10, 64)
	if err != nil {
		return nil, fmt.Errorf("invalid outbound session lua gen %q: %w", genStr, err)
	}
	switchedStr, ok := res[2].(string)
	if !ok {
		return nil, fmt.Errorf("unexpected outbound session lua switched: %T", res[2])
	}
	return &service.OutboundSessionResolution{
		SessionID:       sid,
		Gen:             gen,
		AccountSwitched: switchedStr == "1",
	}, nil
}
