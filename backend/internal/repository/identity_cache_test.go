//go:build unit

package repository

import (
	"context"
	"math"
	"testing"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/service"
	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"
)

func TestFingerprintKey(t *testing.T) {
	tests := []struct {
		name      string
		accountID int64
		expected  string
	}{
		{
			name:      "normal_account_id",
			accountID: 123,
			expected:  "fingerprint:123",
		},
		{
			name:      "zero_account_id",
			accountID: 0,
			expected:  "fingerprint:0",
		},
		{
			name:      "negative_account_id",
			accountID: -1,
			expected:  "fingerprint:-1",
		},
		{
			name:      "max_int64",
			accountID: math.MaxInt64,
			expected:  "fingerprint:9223372036854775807",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := fingerprintKey(tc.accountID)
			require.Equal(t, tc.expected, got)
		})
	}
}

func TestOutboundSessionKey(t *testing.T) {
	require.Equal(t, "claude_outbound_session:abc123", outboundSessionKey("abc123"))
}

func TestIdentityCache_OutboundSessionBinding(t *testing.T) {
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })

	cache := &identityCache{rdb: rdb}
	ctx := context.Background()

	// Miss returns nil, nil
	got, err := cache.GetOutboundSessionBinding(ctx, "sesshash1")
	require.NoError(t, err)
	require.Nil(t, got)

	// SetNX succeeds first time, fails second time without overwriting
	b1 := &service.OutboundSessionBinding{AccountID: 11, SessionID: "11111111-1111-4111-8111-111111111111"}
	ok, err := cache.SetOutboundSessionBindingNX(ctx, "sesshash1", b1, time.Hour)
	require.NoError(t, err)
	require.True(t, ok)

	b2 := &service.OutboundSessionBinding{AccountID: 22, SessionID: "22222222-2222-4222-8222-222222222222"}
	ok, err = cache.SetOutboundSessionBindingNX(ctx, "sesshash1", b2, time.Hour)
	require.NoError(t, err)
	require.False(t, ok)

	got, err = cache.GetOutboundSessionBinding(ctx, "sesshash1")
	require.NoError(t, err)
	require.Equal(t, b1, got)

	// Set overwrites on account switch and defaults TTL when <= 0
	err = cache.SetOutboundSessionBinding(ctx, "sesshash1", b2, 0)
	require.NoError(t, err)
	got, err = cache.GetOutboundSessionBinding(ctx, "sesshash1")
	require.NoError(t, err)
	require.Equal(t, b2, got)
	require.Greater(t, mr.TTL(outboundSessionKey("sesshash1")), 23*time.Hour)
}
