//go:build unit

package repository

import (
	"context"
	"encoding/json"
	"math"
	"os"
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

	// 1. Cold start: creates {account_id: "11", session_id: sidA1, gen: "1"}, switched=false
	res, err := cache.ResolveAndBindOutboundSession(ctx, "sesshash1", 11, sidA1, sidA2, service.OutboundSessionResolveOptions{}, time.Hour)
	require.NoError(t, err)
	require.Equal(t, &service.OutboundSessionResolution{SessionID: sidA1, Gen: 1, AccountSwitched: false}, res)
	require.Greater(t, mr.TTL(outboundSessionKey("sesshash1")), 50*time.Minute)

	// 2. Same account without forceRotate: EXPIRE only (no JSON overwrite), gen stays 1, switched=false
	mr.FastForward(30 * time.Minute)
	res, err = cache.ResolveAndBindOutboundSession(ctx, "sesshash1", 11, sidA2, sidB1, service.OutboundSessionResolveOptions{}, 0)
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
			results[idx], errs[idx] = cache.ResolveAndBindOutboundSession(ctx, "sesshash1", 22, sidA2, rotUUIDs[idx], service.OutboundSessionResolveOptions{}, time.Hour)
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
	require.Equal(t, int64(11), stored.PrevAccountID)
	require.Equal(t, int64(1), stored.PrevGen)

	// 4. Switch back B->A: gen increments to 3, brand new sidA3, switched=true
	res, err = cache.ResolveAndBindOutboundSession(ctx, "sesshash1", 11, sidA1, sidA3, service.OutboundSessionResolveOptions{}, time.Hour)
	require.NoError(t, err)
	require.Equal(t, &service.OutboundSessionResolution{SessionID: sidA3, Gen: 3, AccountSwitched: true}, res)

	// 5. Explicit forceRotate on same account increments gen to 4 and rotates
	res, err = cache.ResolveAndBindOutboundSession(ctx, "sesshash1", 11, sidA1, sidA2, service.OutboundSessionResolveOptions{ForceRotate: true}, time.Hour)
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

func runOutboundSessionR2Suite(t *testing.T, rdbA, rdbB *redis.Client) {
	t.Helper()
	ctx := context.Background()
	cacheA := NewIdentityCache(rdbA)
	cacheB := NewIdentityCache(rdbB)
	svcA := service.NewIdentityService(cacheA)
	svcB := service.NewIdentityService(cacheB)

	accA := &service.Account{ID: 11, Platform: service.PlatformAnthropic, Type: service.AccountTypeOAuth}
	accB := &service.Account{ID: 22, Platform: service.PlatformAnthropic, Type: service.AccountTypeOAuth}

	const (
		sidA1 = "11111111-1111-4111-8111-111111111111"
		sidA2 = "22222222-2222-4222-8222-222222222222"
		sidB1 = "33333333-3333-4333-8333-333333333333"
		sidB2 = "44444444-4444-4444-8444-444444444444"
		sidA3 = "55555555-5555-4555-8555-555555555555"
	)

	// R2-3 (1): Barrier test — delayed A holding expected=A/gen1 after B/gen2 commits MUST be rejected, Redis stays B/gen2!
	t.Run("R2_3_DelayedARejectedAfterBCommits", func(t *testing.T) {
		conv := "ak:1|sess:" + t.Name()
		seed, err := svcA.ResolveOutboundSessionID(ctx, accA, conv, false)
		require.NoError(t, err)
		require.Equal(t, int64(1), seed.Gen)

		observedA, err := svcA.ObserveOutboundSession(ctx, conv)
		require.NoError(t, err)
		require.NotNil(t, observedA)
		require.Equal(t, accA.ID, observedA.AccountID)
		require.Equal(t, int64(1), observedA.Gen)

		observedB, err := svcB.ObserveOutboundSession(ctx, conv)
		require.NoError(t, err)
		require.NotNil(t, observedB)
		require.Equal(t, accA.ID, observedB.AccountID)
		require.Equal(t, int64(1), observedB.Gen)

		ready := make(chan struct{})
		proceed := make(chan struct{})
		var delayedErr error
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			close(ready)
			<-proceed
			_, delayedErr = svcA.ResolveOutboundSessionIDWithOptions(ctx, accA, conv, service.OutboundSessionResolveOptions{
				ExpectedAccountID: observedA.AccountID,
				ExpectedGen:       observedA.Gen,
			})
		}()

		<-ready
		bRes, err := svcB.ResolveOutboundSessionIDWithOptions(ctx, accB, conv, service.OutboundSessionResolveOptions{
			ExpectedAccountID: observedB.AccountID,
			ExpectedGen:       observedB.Gen,
		})
		require.NoError(t, err)
		require.Equal(t, int64(2), bRes.Gen)
		require.True(t, bRes.AccountSwitched)
		require.NotEqual(t, seed.SessionID, bRes.SessionID)

		close(proceed)
		wg.Wait()
		require.ErrorIs(t, delayedErr, service.ErrOutboundSessionConflict, "delayed A holding expected=A/gen1 must be rejected")

		// Redis MUST remain untouched at B/gen2 with same sid_B
		after, err := svcB.ObserveOutboundSession(ctx, conv)
		require.NoError(t, err)
		require.NotNil(t, after)
		require.Equal(t, accB.ID, after.AccountID)
		require.Equal(t, int64(2), after.Gen)
		require.Equal(t, bRes.SessionID, after.SessionID)
		require.Equal(t, accA.ID, after.PrevAccountID)
		require.Equal(t, int64(1), after.PrevGen)
	})

	// R2-3 (2): Valid switch-back B/gen2 -> A after observing B/gen2 succeeds with A/gen3 and brand new UUID v4.
	t.Run("R2_3_ValidSwitchBackBToAAfterObservingGen2", func(t *testing.T) {
		conv := "ak:1|sess:" + t.Name()
		a1, err := svcA.ResolveOutboundSessionID(ctx, accA, conv, false)
		require.NoError(t, err)
		b2, err := svcB.ResolveOutboundSessionIDWithOptions(ctx, accB, conv, service.OutboundSessionResolveOptions{
			ExpectedAccountID: accA.ID,
			ExpectedGen:       a1.Gen,
		})
		require.NoError(t, err)
		require.Equal(t, int64(2), b2.Gen)

		obsB, err := svcA.ObserveOutboundSession(ctx, conv)
		require.NoError(t, err)
		require.Equal(t, accB.ID, obsB.AccountID)
		require.Equal(t, int64(2), obsB.Gen)

		a3, err := svcA.ResolveOutboundSessionIDWithOptions(ctx, accA, conv, service.OutboundSessionResolveOptions{
			ExpectedAccountID: obsB.AccountID,
			ExpectedGen:       obsB.Gen,
		})
		require.NoError(t, err)
		require.Equal(t, int64(3), a3.Gen)
		require.True(t, a3.AccountSwitched)
		require.NotEqual(t, a1.SessionID, a3.SessionID)
		require.NotEqual(t, b2.SessionID, a3.SessionID)
	})

	// R2-3 (3): Concurrent two requests both observing A/gen1 switching to B converge on SAME B/gen2 and BOTH see switched=true!
	t.Run("R2_3_ConcurrentDualRequestsAToBConvergeWithBothSwitchedTrue", func(t *testing.T) {
		conv := "ak:1|sess:" + t.Name()
		seed, err := svcA.ResolveOutboundSessionID(ctx, accA, conv, false)
		require.NoError(t, err)

		start := make(chan struct{})
		ready := make(chan struct{}, 2)
		var wg sync.WaitGroup
		var got [2]service.OutboundSessionResolution
		var errs [2]error
		for i, svc := range []*service.IdentityService{svcA, svcB} {
			idx := i
			s := svc
			wg.Add(1)
			go func() {
				defer wg.Done()
				ready <- struct{}{}
				<-start
				got[idx], errs[idx] = s.ResolveOutboundSessionIDWithOptions(ctx, accB, conv, service.OutboundSessionResolveOptions{
					ExpectedAccountID: accA.ID,
					ExpectedGen:       seed.Gen,
				})
			}()
		}
		<-ready
		<-ready
		close(start)
		wg.Wait()

		require.NoError(t, errs[0])
		require.NoError(t, errs[1])
		require.Equal(t, got[0].SessionID, got[1].SessionID)
		require.NotEqual(t, seed.SessionID, got[0].SessionID)
		require.Equal(t, int64(2), got[0].Gen)
		require.Equal(t, int64(2), got[1].Gen)
		require.True(t, got[0].AccountSwitched, "first concurrent A/gen1->B caller must know switched=true")
		require.True(t, got[1].AccountSwitched, "second converged A/gen1->B caller must also know switched=true")
	})

	// R2-3 (4): B->B retry succeeds when Redis is still at B/gen2, but returns ErrOutboundSessionConflict when Redis moved to B/gen4.
	t.Run("R2_3_SameAccountBToBRetryValidatesSharedGen", func(t *testing.T) {
		conv := "ak:1|sess:" + t.Name()
		_, err := svcA.ResolveOutboundSessionID(ctx, accA, conv, false)
		require.NoError(t, err)
		b2, err := svcB.ResolveOutboundSessionIDWithOptions(ctx, accB, conv, service.OutboundSessionResolveOptions{
			ExpectedAccountID: accA.ID,
			ExpectedGen:       1,
		})
		require.NoError(t, err)
		require.Equal(t, int64(2), b2.Gen)

		// No external interference: B->B retry with expected=B/gen2 reuses exact same B/gen2!
		b2Retry, err := svcB.ResolveOutboundSessionIDWithOptions(ctx, accB, conv, service.OutboundSessionResolveOptions{
			ExpectedAccountID: accB.ID,
			ExpectedGen:       2,
		})
		require.NoError(t, err)
		require.Equal(t, b2.SessionID, b2Retry.SessionID)
		require.Equal(t, int64(2), b2Retry.Gen)
		require.False(t, b2Retry.AccountSwitched)

		// External requests advance binding: B/gen2 -> A/gen3 -> B/gen4
		a3, err := svcA.ResolveOutboundSessionIDWithOptions(ctx, accA, conv, service.OutboundSessionResolveOptions{
			ExpectedAccountID: accB.ID,
			ExpectedGen:       2,
		})
		require.NoError(t, err)
		require.Equal(t, int64(3), a3.Gen)
		b4, err := svcB.ResolveOutboundSessionIDWithOptions(ctx, accB, conv, service.OutboundSessionResolveOptions{
			ExpectedAccountID: accA.ID,
			ExpectedGen:       3,
		})
		require.NoError(t, err)
		require.Equal(t, int64(4), b4.Gen)
		require.NotEqual(t, b2.SessionID, b4.SessionID)

		// Stale B->B retry expecting B/gen2 MUST fail with ErrOutboundSessionConflict!
		_, staleErr := svcB.ResolveOutboundSessionIDWithOptions(ctx, accB, conv, service.OutboundSessionResolveOptions{
			ExpectedAccountID: accB.ID,
			ExpectedGen:       2,
		})
		require.ErrorIs(t, staleErr, service.ErrOutboundSessionConflict)
	})

	// R2-4 (1): Corrupt bindings (fractional gen, whitespace/control sid, bad JSON) NEVER renew TTL and never trap in permanent 503.
	t.Run("R2_4_CorruptBindingsNeverRenewTTLAndHealCleanly", func(t *testing.T) {
		corruptCases := []struct {
			name string
			raw  string
		}{
			{"fractional_gen", `{"account_id":11,"session_id":"` + sidA1 + `","gen":1.5}`},
			{"zero_gen", `{"account_id":11,"session_id":"` + sidA1 + `","gen":0}`},
			{"negative_gen", `{"account_id":11,"session_id":"` + sidA1 + `","gen":-2}`},
			{"whitespace_sid", `{"account_id":"11","session_id":"   ","gen":"1"}`},
			{"padded_sid", `{"account_id":"11","session_id":" ` + sidA1 + ` ","gen":"1"}`},
			{"control_char_sid", "{\"account_id\":\"11\",\"session_id\":\"abc\\ndef\",\"gen\":\"1\"}"},
			{"invalid_json", `{corrupt`},
		}
		for _, tc := range corruptCases {
			t.Run(tc.name, func(t *testing.T) {
				scope := t.Name()
				key := outboundSessionKey(scope)
				require.NoError(t, rdbA.Set(ctx, key, tc.raw, 30*time.Second).Err())

				// With expectedGen > 0: atomically DEL (no EXPIRE!) and return conflict so next fresh request recovers.
				_, err := cacheA.ResolveAndBindOutboundSession(ctx, scope, 11, sidA2, sidB1, service.OutboundSessionResolveOptions{
					ExpectedAccountID: 11,
					ExpectedGen:       1,
				}, time.Hour)
				require.ErrorIs(t, err, service.ErrOutboundSessionConflict)
				require.Equal(t, int64(0), rdbA.Exists(ctx, key).Val(), "corrupt key must be DELeted, never renewed")

				// With expectedGen == 0: atomically DEL and heal into clean string-encoded binding decodable by Go.
				require.NoError(t, rdbA.Set(ctx, key, tc.raw, 30*time.Second).Err())
				healed, err := cacheB.ResolveAndBindOutboundSession(ctx, scope, 11, sidA2, sidB1, service.OutboundSessionResolveOptions{}, time.Hour)
				require.NoError(t, err)
				require.Equal(t, int64(1), healed.Gen)
				require.Equal(t, sidB1, healed.SessionID)
				require.True(t, healed.AccountSwitched)

				rawAfter, err := rdbA.Get(ctx, key).Result()
				require.NoError(t, err)
				var decoded service.OutboundSessionBinding
				require.NoError(t, json.Unmarshal([]byte(rawAfter), &decoded))
				require.Equal(t, int64(11), decoded.AccountID)
				require.Equal(t, sidB1, decoded.SessionID)
				require.Equal(t, int64(1), decoded.Gen)
			})
		}
	})

	// R2-4 (2): Full-width int64 account IDs beyond 2^53-1 are stored & compared as exact decimal strings without precision loss.
	t.Run("R2_4_FullWidthInt64AccountIDsIsolatedExact", func(t *testing.T) {
		const (
			accHigh1 int64 = 9007199254740992 // 2^53 (above IEEE-754 double safe integer)
			accHigh2 int64 = 9007199254740993 // 2^53 + 1
			accMax1  int64 = math.MaxInt64 - 1
			accMax2  int64 = math.MaxInt64
		)
		scope := t.Name()
		key := outboundSessionKey(scope)

		// Write accHigh1 via Lua -> stored as exact string "9007199254740992"
		r1, err := cacheA.ResolveAndBindOutboundSession(ctx, scope, accHigh1, sidA1, sidA2, service.OutboundSessionResolveOptions{}, time.Hour)
		require.NoError(t, err)
		require.Equal(t, sidA1, r1.SessionID)
		require.Equal(t, int64(1), r1.Gen)

		// Adjacent accHigh2 MUST be recognized as a DIFFERENT account and rotate to gen=2!
		r2, err := cacheB.ResolveAndBindOutboundSession(ctx, scope, accHigh2, sidB1, sidB2, service.OutboundSessionResolveOptions{
			ExpectedAccountID: accHigh1,
			ExpectedGen:       1,
		}, time.Hour)
		require.NoError(t, err)
		require.Equal(t, sidB2, r2.SessionID)
		require.Equal(t, int64(2), r2.Gen)
		require.True(t, r2.AccountSwitched)

		raw, err := rdbA.Get(ctx, key).Result()
		require.NoError(t, err)
		require.Contains(t, raw, `"account_id":"9007199254740993"`)
		require.Contains(t, raw, `"prev_account_id":"9007199254740992"`)
		var decoded service.OutboundSessionBinding
		require.NoError(t, json.Unmarshal([]byte(raw), &decoded))
		require.Equal(t, accHigh2, decoded.AccountID)
		require.Equal(t, accHigh1, decoded.PrevAccountID)
		require.Equal(t, int64(2), decoded.Gen)
		require.Equal(t, int64(1), decoded.PrevGen)

		// MaxInt64-1 vs MaxInt64 also strictly distinguished
		r3, err := cacheA.ResolveAndBindOutboundSession(ctx, scope, accMax1, sidA1, sidA3, service.OutboundSessionResolveOptions{}, time.Hour)
		require.NoError(t, err)
		require.Equal(t, int64(3), r3.Gen)
		r4, err := cacheB.ResolveAndBindOutboundSession(ctx, scope, accMax2, sidA1, sidB1, service.OutboundSessionResolveOptions{}, time.Hour)
		require.NoError(t, err)
		require.Equal(t, int64(4), r4.Gen)
		require.True(t, r4.AccountSwitched)

		// Legacy unsafe numeric > 2^53-1 is NOT treated as matching adjacent int64; atomically replaced with clean string record.
		legacyScope := t.Name() + "_legacy_unsafe"
		legacyKey := outboundSessionKey(legacyScope)
		require.NoError(t, rdbA.Set(ctx, legacyKey, `{"account_id":9007199254740992,"session_id":"`+sidA1+`","gen":1}`, time.Minute).Err())
		rLegacy, err := cacheB.ResolveAndBindOutboundSession(ctx, legacyScope, accHigh2, sidB1, sidB2, service.OutboundSessionResolveOptions{}, time.Hour)
		require.NoError(t, err)
		require.NotEqual(t, sidA1, rLegacy.SessionID, "unsafe legacy numeric > 2^53-1 must never reuse old sidA1 for adjacent int64 account")
		require.Equal(t, sidB2, rLegacy.SessionID)
		require.True(t, rLegacy.AccountSwitched)
	})

	// R2-4 (3): Legacy numeric record missing gen migrates cleanly to string format; complete legacy safe numeric record retains JSON on refresh.
	t.Run("R2_4_LegacyMissingGenMigratesAndSafeLegacyRefreshes", func(t *testing.T) {
		scopeMissingGen := t.Name() + "_missing_gen"
		keyMissing := outboundSessionKey(scopeMissingGen)
		require.NoError(t, rdbA.Set(ctx, keyMissing, `{"account_id":11,"session_id":"`+sidA1+`"}`, time.Minute).Err())

		got, err := cacheA.ResolveAndBindOutboundSession(ctx, scopeMissingGen, 11, sidA2, sidB1, service.OutboundSessionResolveOptions{}, time.Hour)
		require.NoError(t, err)
		require.Equal(t, &service.OutboundSessionResolution{SessionID: sidA1, Gen: 1, AccountSwitched: false}, got)

		migratedRaw, err := rdbA.Get(ctx, keyMissing).Result()
		require.NoError(t, err)
		require.Contains(t, migratedRaw, `"account_id":"11"`)
		require.Contains(t, migratedRaw, `"gen":"1"`)
		var decoded service.OutboundSessionBinding
		require.NoError(t, json.Unmarshal([]byte(migratedRaw), &decoded))
		require.Equal(t, int64(11), decoded.AccountID)
		require.Equal(t, sidA1, decoded.SessionID)
		require.Equal(t, int64(1), decoded.Gen)

		// Safe numeric record with gen present: same-account refresh retains original JSON bytes and extends TTL.
		scopeComplete := t.Name() + "_complete"
		keyComplete := outboundSessionKey(scopeComplete)
		rawComplete := `{ "account_id":11, "session_id":"` + sidA1 + `", "gen":2, "unknown":"escaped \" quote \\ backslash" }`
		require.NoError(t, rdbA.Set(ctx, keyComplete, rawComplete, time.Minute).Err())
		got2, err := cacheA.ResolveAndBindOutboundSession(ctx, scopeComplete, 11, sidA2, sidB1, service.OutboundSessionResolveOptions{}, time.Hour)
		require.NoError(t, err)
		require.Equal(t, &service.OutboundSessionResolution{SessionID: sidA1, Gen: 2, AccountSwitched: false}, got2)
		require.Equal(t, rawComplete, rdbA.Get(ctx, keyComplete).Val())
		require.Greater(t, rdbA.TTL(ctx, keyComplete).Val(), 55*time.Minute)
	})
}

func TestIdentityCache_R2_3_And_R2_4_Miniredis(t *testing.T) {
	mr := miniredis.RunT(t)
	rdbA := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	rdbB := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() {
		_ = rdbA.Close()
		_ = rdbB.Close()
	})
	runOutboundSessionR2Suite(t, rdbA, rdbB)
}

func TestIdentityCache_R2_3_And_R2_4_RealRedisSocket(t *testing.T) {
	socket := os.Getenv("PR5_R2_REDIS_SOCKET")
	if socket == "" {
		t.Skip("PR5_R2_REDIS_SOCKET not set; skipping real Redis socket verification")
	}
	rdbA := redis.NewClient(&redis.Options{Network: "unix", Addr: socket})
	rdbB := redis.NewClient(&redis.Options{Network: "unix", Addr: socket})
	t.Cleanup(func() {
		_ = rdbA.Close()
		_ = rdbB.Close()
	})
	require.NoError(t, rdbA.Ping(context.Background()).Err())
	runOutboundSessionR2Suite(t, rdbA, rdbB)
}
