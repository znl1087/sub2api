package repository

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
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
		return nil, err
	}
	return &binding, nil
}

func (c *identityCache) SetOutboundSessionBinding(ctx context.Context, sessionKey string, binding *service.OutboundSessionBinding, ttl time.Duration) error {
	if ttl <= 0 {
		ttl = outboundSessionDefaultTTL
	}
	key := outboundSessionKey(sessionKey)
	val, err := json.Marshal(binding)
	if err != nil {
		return err
	}
	return c.rdb.Set(ctx, key, val, ttl).Err()
}

func (c *identityCache) SetOutboundSessionBindingNX(ctx context.Context, sessionKey string, binding *service.OutboundSessionBinding, ttl time.Duration) (bool, error) {
	if ttl <= 0 {
		ttl = outboundSessionDefaultTTL
	}
	key := outboundSessionKey(sessionKey)
	val, err := json.Marshal(binding)
	if err != nil {
		return false, err
	}
	return c.rdb.SetNX(ctx, key, val, ttl).Result()
}
