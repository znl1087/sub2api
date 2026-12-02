package repository

import (
	"context"
	"testing"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/service"
	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"
)

// 24h retention 的会话在后续未显式传 retention 的轮次里以默认 1h TTL 重绑/刷新
// 同一账号时，剩余的长 TTL 不得被缩回 1h；换绑到其他账号则按新 TTL 重写。
func TestGatewayCacheStickySessionTTLOnlyExtends(t *testing.T) {
	const (
		groupID = int64(7)
		session = "sticky-long-retention"
		account = int64(9401)
		other   = int64(9499)
		longTTL = 24 * time.Hour
		short   = time.Hour
	)
	newCache := func(t *testing.T) (*miniredis.Miniredis, service.GatewayCache) {
		t.Helper()
		mr := miniredis.RunT(t)
		client := redis.NewClient(&redis.Options{Addr: mr.Addr()})
		t.Cleanup(func() { _ = client.Close() })
		return mr, NewGatewayCache(client)
	}
	key := buildSessionKey(groupID, session)
	ctx := context.Background()

	t.Run("refresh keeps the longer remaining TTL", func(t *testing.T) {
		mr, cache := newCache(t)
		require.NoError(t, cache.SetSessionAccountID(ctx, groupID, session, account, longTTL))
		require.NoError(t, cache.RefreshSessionTTL(ctx, groupID, session, short))
		require.Equal(t, longTTL, mr.TTL(key))
	})

	t.Run("refresh extends a shorter remaining TTL", func(t *testing.T) {
		mr, cache := newCache(t)
		require.NoError(t, cache.SetSessionAccountID(ctx, groupID, session, account, short))
		mr.FastForward(30 * time.Minute)
		require.NoError(t, cache.RefreshSessionTTL(ctx, groupID, session, short))
		require.Equal(t, short, mr.TTL(key))
		require.NoError(t, cache.RefreshSessionTTL(ctx, groupID, session, longTTL))
		require.Equal(t, longTTL, mr.TTL(key))
	})

	t.Run("refresh does not create a missing key", func(t *testing.T) {
		mr, cache := newCache(t)
		require.NoError(t, cache.RefreshSessionTTL(ctx, groupID, session, short))
		require.False(t, mr.Exists(key))
	})

	t.Run("rebinding the same account keeps the longer remaining TTL", func(t *testing.T) {
		mr, cache := newCache(t)
		require.NoError(t, cache.SetSessionAccountID(ctx, groupID, session, account, longTTL))
		require.NoError(t, cache.SetSessionAccountID(ctx, groupID, session, account, short))
		require.Equal(t, longTTL, mr.TTL(key))
		got, err := cache.GetSessionAccountID(ctx, groupID, session)
		require.NoError(t, err)
		require.Equal(t, account, got)
	})

	t.Run("rebinding the same account extends a shorter remaining TTL", func(t *testing.T) {
		mr, cache := newCache(t)
		require.NoError(t, cache.SetSessionAccountID(ctx, groupID, session, account, short))
		require.NoError(t, cache.SetSessionAccountID(ctx, groupID, session, account, longTTL))
		require.Equal(t, longTTL, mr.TTL(key))
	})

	t.Run("binding another account resets to the new TTL", func(t *testing.T) {
		mr, cache := newCache(t)
		require.NoError(t, cache.SetSessionAccountID(ctx, groupID, session, account, longTTL))
		require.NoError(t, cache.SetSessionAccountID(ctx, groupID, session, other, short))
		require.Equal(t, short, mr.TTL(key))
		got, err := cache.GetSessionAccountID(ctx, groupID, session)
		require.NoError(t, err)
		require.Equal(t, other, got)
	})

	t.Run("compare-and-bind on the same account keeps the longer remaining TTL", func(t *testing.T) {
		mr, cache := newCache(t)
		comparable, ok := cache.(service.GatewayStickySessionCompareCache)
		require.True(t, ok)
		require.NoError(t, cache.SetSessionAccountID(ctx, groupID, session, account, longTTL))
		bound, err := comparable.CompareAndBindSessionAccountID(ctx, groupID, session, account, nil, short)
		require.NoError(t, err)
		require.True(t, bound)
		require.Equal(t, longTTL, mr.TTL(key))
	})
}
