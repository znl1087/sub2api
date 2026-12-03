//go:build unit

package repository

import (
	"context"
	"encoding/json"
	"math"
	"sync"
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

	const (
		sidA1 = "11111111-1111-4111-8111-111111111111"
		sidA2 = "22222222-2222-4222-8222-222222222222"
		sidB1 = "33333333-3333-4333-8333-333333333333"
		sidB2 = "44444444-4444-4444-8444-444444444444"
		sidA3 = "55555555-5555-4555-8555-555555555555"
	)

	// 1. Cold start: creates {account_id: 11, session_id: sidA1, gen: 1}, switched=false
	res, err := cache.ResolveAndBindOutboundSession(ctx, "sesshash1", 11, sidA1, sidA2, false, time.Hour)
	require.NoError(t, err)
	require.Equal(t, &service.OutboundSessionResolution{SessionID: sidA1, Gen: 1, AccountSwitched: false}, res)
	require.Greater(t, mr.TTL(outboundSessionKey("sesshash1")), 50*time.Minute)

	// 2. Same account without forceRotate: EXPIRE only (no JSON overwrite), gen stays 1, switched=false
	mr.FastForward(30 * time.Minute)
	res, err = cache.ResolveAndBindOutboundSession(ctx, "sesshash1", 11, sidA2, sidB1, false, 0)
	require.NoError(t, err)
	require.Equal(t, &service.OutboundSessionResolution{SessionID: sidA1, Gen: 1, AccountSwitched: false}, res)
	require.Greater(t, mr.TTL(outboundSessionKey("sesshash1")), 23*time.Hour)

	// 3. Concurrent A->B: two goroutines simultaneously resolve for account 22 -> BOTH get the exact same sid_B and gen==2!
	start := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(2)
	results := make([]*service.OutboundSessionResolution, 2)
	errs := make([]error, 2)
	rotUUIDs := []string{sidB1, sidB2}
	for i := 0; i < 2; i++ {
		go func(idx int) {
			defer wg.Done()
			<-start
			results[idx], errs[idx] = cache.ResolveAndBindOutboundSession(ctx, "sesshash1", 22, sidA2, rotUUIDs[idx], false, time.Hour)
		}(i)
	}
	close(start)
	wg.Wait()
	require.NoError(t, errs[0])
	require.NoError(t, errs[1])
	require.Equal(t, results[0].SessionID, results[1].SessionID, "concurrent A->B must converge on a single B UUID")
	require.Equal(t, int64(2), results[0].Gen)
	require.Equal(t, int64(2), results[1].Gen)
	require.True(t, results[0].AccountSwitched != results[1].AccountSwitched, "exactly one goroutine performs the atomic switch")

	// Verify raw Redis JSON matches winner
	raw, err := mr.Get(outboundSessionKey("sesshash1"))
	require.NoError(t, err)
	var stored service.OutboundSessionBinding
	require.NoError(t, json.Unmarshal([]byte(raw), &stored))
	require.Equal(t, int64(22), stored.AccountID)
	require.Equal(t, results[0].SessionID, stored.SessionID)
	require.Equal(t, int64(2), stored.Gen)

	// 4. Switch back B->A: gen increments to 3, brand new sidA3, switched=true
	res, err = cache.ResolveAndBindOutboundSession(ctx, "sesshash1", 11, sidA1, sidA3, false, time.Hour)
	require.NoError(t, err)
	require.Equal(t, &service.OutboundSessionResolution{SessionID: sidA3, Gen: 3, AccountSwitched: true}, res)

	// 5. Explicit forceRotate on same account increments gen to 4 and rotates
	res, err = cache.ResolveAndBindOutboundSession(ctx, "sesshash1", 11, sidA1, sidA2, true, time.Hour)
	require.NoError(t, err)
	require.Equal(t, &service.OutboundSessionResolution{SessionID: sidA2, Gen: 4, AccountSwitched: true}, res)
}

func TestIdentityCache_B1_DualIdentityServiceInstancesAndInterleavedRefresh(t *testing.T) {
	mr := miniredis.RunT(t)
	rdb1 := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	rdb2 := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() {
		_ = rdb1.Close()
		_ = rdb2.Close()
	})

	svc1 := service.NewIdentityService(NewIdentityCache(rdb1))
	svc2 := service.NewIdentityService(NewIdentityCache(rdb2))

	accA := &service.Account{ID: 101, Platform: service.PlatformAnthropic, Type: service.AccountTypeOAuth}
	accB := &service.Account{ID: 202, Platform: service.PlatformAnthropic, Type: service.AccountTypeOAuth}
	ctx := context.Background()

	// Seed binding on Account A via instance 1
	seed, err := svc1.ResolveOutboundSessionID(ctx, accA, "ak:7|sess:b1-dual-instance", false)
	require.NoError(t, err)
	require.Equal(t, int64(1), seed.Gen)
	require.False(t, seed.AccountSwitched)

	// Subtest 1: Two separate IdentityService instances concurrently switch A -> B via real Redis Lua script.
	const workers = 16
	start := make(chan struct{})
	var ready sync.WaitGroup
	ready.Add(workers)
	var done sync.WaitGroup
	done.Add(workers)

	results := make([]service.OutboundSessionResolution, workers)
	errs := make([]error, workers)
	for i := 0; i < workers; i++ {
		go func(idx int) {
			defer done.Done()
			svc := svc1
			if idx%2 == 1 {
				svc = svc2
			}
			ready.Done()
			<-start
			results[idx], errs[idx] = svc.ResolveOutboundSessionID(ctx, accB, "ak:7|sess:b1-dual-instance", false)
		}(i)
	}
	ready.Wait()
	close(start)
	done.Wait()

	switchedCount := 0
	for i := 0; i < workers; i++ {
		require.NoError(t, errs[i])
		require.Equal(t, results[0].SessionID, results[i].SessionID, "dual IdentityService instances must converge on a single sid_B")
		require.NotEqual(t, seed.SessionID, results[i].SessionID)
		require.Equal(t, int64(2), results[i].Gen, "gen must increment exactly once from 1 to 2")
		if results[i].AccountSwitched {
			switchedCount++
		}
	}
	require.Equal(t, 1, switchedCount, "exactly one caller atomically transitions A -> B")

	// Subtest 2: Interleaved A refresh and B switch across two instances never overwrites B back to old sid_A.
	seed2, err := svc1.ResolveOutboundSessionID(ctx, accA, "ak:7|sess:b1-interleave", false)
	require.NoError(t, err)
	require.Equal(t, int64(1), seed2.Gen)

	start2 := make(chan struct{})
	var ready2 sync.WaitGroup
	ready2.Add(2)
	var done2 sync.WaitGroup
	done2.Add(2)

	var resA, resB service.OutboundSessionResolution
	var errA, errB error
	go func() {
		defer done2.Done()
		ready2.Done()
		<-start2
		resA, errA = svc1.ResolveOutboundSessionID(ctx, accA, "ak:7|sess:b1-interleave", false)
	}()
	go func() {
		defer done2.Done()
		ready2.Done()
		<-start2
		resB, errB = svc2.ResolveOutboundSessionID(ctx, accB, "ak:7|sess:b1-interleave", false)
	}()
	ready2.Wait()
	close(start2)
	done2.Wait()
	require.NoError(t, errA)
	require.NoError(t, errB)

	// Regardless of atomic order (A-before-B or B-before-A):
	// - If A ran first: resA got seed2 (gen 1, EXPIRE only), then B ran -> gen 2 sid_B; Redis holds B/sid_B/gen=2.
	// - If B ran first: resB got gen 2 sid_B, then A ran -> rotated to brand-new gen 3 sid_A2 != seed2.SessionID!
	// In NEITHER ordering can old seed2.SessionID overwrite B's binding!
	require.NotEqual(t, seed2.SessionID, resB.SessionID)
	if resA.Gen == 1 {
		require.Equal(t, seed2.SessionID, resA.SessionID)
		require.Equal(t, int64(2), resB.Gen)
		// Next B request continues cleanly on sid_B with gen still 2 (no overwrite back to A!)
		nextB, err := svc1.ResolveOutboundSessionID(ctx, accB, "ak:7|sess:b1-interleave", false)
		require.NoError(t, err)
		require.Equal(t, resB.SessionID, nextB.SessionID)
		require.Equal(t, int64(2), nextB.Gen)
	} else {
		require.Equal(t, int64(2), resB.Gen)
		require.Equal(t, int64(3), resA.Gen)
		require.NotEqual(t, seed2.SessionID, resA.SessionID, "late A after B must rotate to fresh UUID, never write back old sid_A")
		require.NotEqual(t, resB.SessionID, resA.SessionID)
	}
}
