//go:build unit

package repository

import (
	"context"
	"encoding/json"
	"math"
	"os"
	"strings"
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

	// 1. Cold start: creates {account_id: "11", session_id: sidA1, gen: "1", version_token: ...}, switched=false
	res, err := cache.ResolveAndBindOutboundSession(ctx, "sesshash1", 11, sidA1, sidA2, service.OutboundSessionResolveOptions{}, time.Hour)
	require.NoError(t, err)
	require.Equal(t, sidA1, res.SessionID)
	require.Equal(t, int64(1), res.Gen)
	require.False(t, res.AccountSwitched)
	require.True(t, service.IsValidOutboundVersionToken(res.VersionToken))
	ver1 := res.VersionToken
	require.Greater(t, mr.TTL(outboundSessionKey("sesshash1")), 50*time.Minute)

	// 2. Same account without forceRotate: EXPIRE only (no JSON overwrite), gen stays 1, version_token stays ver1, switched=false
	mr.FastForward(30 * time.Minute)
	res, err = cache.ResolveAndBindOutboundSession(ctx, "sesshash1", 11, sidA2, sidB1, service.OutboundSessionResolveOptions{}, 0)
	require.NoError(t, err)
	require.Equal(t, &service.OutboundSessionResolution{SessionID: sidA1, Gen: 1, VersionToken: ver1, AccountSwitched: false}, res)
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
	require.Equal(t, results[0].VersionToken, stored.VersionToken)
	require.NotEqual(t, ver1, stored.VersionToken)
	require.Equal(t, int64(11), stored.PrevAccountID)
	require.Equal(t, int64(1), stored.PrevGen)
	require.Equal(t, ver1, stored.PrevVersionToken)

	// 4. Switch back B->A: gen increments to 3, brand new sidA3 & new version_token, switched=true
	res, err = cache.ResolveAndBindOutboundSession(ctx, "sesshash1", 11, sidA1, sidA3, service.OutboundSessionResolveOptions{}, time.Hour)
	require.NoError(t, err)
	require.Equal(t, sidA3, res.SessionID)
	require.Equal(t, int64(3), res.Gen)
	require.True(t, res.AccountSwitched)
	require.True(t, service.IsValidOutboundVersionToken(res.VersionToken))
	require.NotEqual(t, stored.VersionToken, res.VersionToken)
	ver3 := res.VersionToken

	// 5. Explicit forceRotate on same account increments gen to 4 and rotates sid & version_token
	res, err = cache.ResolveAndBindOutboundSession(ctx, "sesshash1", 11, sidA1, sidA2, service.OutboundSessionResolveOptions{ForceRotate: true}, time.Hour)
	require.NoError(t, err)
	require.Equal(t, sidA2, res.SessionID)
	require.Equal(t, int64(4), res.Gen)
	require.True(t, res.AccountSwitched)
	require.True(t, service.IsValidOutboundVersionToken(res.VersionToken))
	require.NotEqual(t, ver3, res.VersionToken)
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
				ExpectedAccountID:    observedA.AccountID,
				ExpectedGen:          observedA.Gen,
				ExpectedVersionToken: observedA.VersionToken,
			})
		}()

		<-ready
		bRes, err := svcB.ResolveOutboundSessionIDWithOptions(ctx, accB, conv, service.OutboundSessionResolveOptions{
			ExpectedAccountID:    observedB.AccountID,
			ExpectedGen:          observedB.Gen,
			ExpectedVersionToken: observedB.VersionToken,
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
			ExpectedAccountID:    accA.ID,
			ExpectedGen:          a1.Gen,
			ExpectedVersionToken: a1.VersionToken,
		})
		require.NoError(t, err)
		require.Equal(t, int64(2), b2.Gen)

		obsB, err := svcA.ObserveOutboundSession(ctx, conv)
		require.NoError(t, err)
		require.Equal(t, accB.ID, obsB.AccountID)
		require.Equal(t, int64(2), obsB.Gen)

		a3, err := svcA.ResolveOutboundSessionIDWithOptions(ctx, accA, conv, service.OutboundSessionResolveOptions{
			ExpectedAccountID:    obsB.AccountID,
			ExpectedGen:          obsB.Gen,
			ExpectedVersionToken: obsB.VersionToken,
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
					ExpectedAccountID:    accA.ID,
					ExpectedGen:          seed.Gen,
					ExpectedVersionToken: seed.VersionToken,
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
		a1Seed, err := svcA.ResolveOutboundSessionID(ctx, accA, conv, false)
		require.NoError(t, err)
		b2, err := svcB.ResolveOutboundSessionIDWithOptions(ctx, accB, conv, service.OutboundSessionResolveOptions{
			ExpectedAccountID:    accA.ID,
			ExpectedGen:          a1Seed.Gen,
			ExpectedVersionToken: a1Seed.VersionToken,
		})
		require.NoError(t, err)
		require.Equal(t, int64(2), b2.Gen)

		// No external interference: B->B retry with expected=B/gen2 reuses exact same B/gen2!
		b2Retry, err := svcB.ResolveOutboundSessionIDWithOptions(ctx, accB, conv, service.OutboundSessionResolveOptions{
			ExpectedAccountID:    accB.ID,
			ExpectedGen:          b2.Gen,
			ExpectedVersionToken: b2.VersionToken,
		})
		require.NoError(t, err)
		require.Equal(t, b2.SessionID, b2Retry.SessionID)
		require.Equal(t, int64(2), b2Retry.Gen)
		require.False(t, b2Retry.AccountSwitched)

		// External requests advance binding: B/gen2 -> A/gen3 -> B/gen4
		a3, err := svcA.ResolveOutboundSessionIDWithOptions(ctx, accA, conv, service.OutboundSessionResolveOptions{
			ExpectedAccountID:    accB.ID,
			ExpectedGen:          b2.Gen,
			ExpectedVersionToken: b2.VersionToken,
		})
		require.NoError(t, err)
		require.Equal(t, int64(3), a3.Gen)
		b4, err := svcB.ResolveOutboundSessionIDWithOptions(ctx, accB, conv, service.OutboundSessionResolveOptions{
			ExpectedAccountID:    accA.ID,
			ExpectedGen:          a3.Gen,
			ExpectedVersionToken: a3.VersionToken,
		})
		require.NoError(t, err)
		require.Equal(t, int64(4), b4.Gen)
		require.NotEqual(t, b2.SessionID, b4.SessionID)

		// Stale B->B retry expecting B/gen2 MUST fail with ErrOutboundSessionConflict!
		_, staleErr := svcB.ResolveOutboundSessionIDWithOptions(ctx, accB, conv, service.OutboundSessionResolveOptions{
			ExpectedAccountID:    accB.ID,
			ExpectedGen:          b2.Gen,
			ExpectedVersionToken: b2.VersionToken,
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
			ExpectedAccountID:    accHigh1,
			ExpectedGen:          r1.Gen,
			ExpectedVersionToken: r1.VersionToken,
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

	// R2-4 (3) & R3-3: Valid legacy numeric records (missing gen / missing version_token) migrate immediately
	// to canonical string JSON with version_token; already-canonical string records refresh via EXPIRE only.
	t.Run("R2_4_LegacyMissingGenMigratesAndSafeLegacyRefreshes", func(t *testing.T) {
		scopeMissingGen := t.Name() + "_missing_gen"
		keyMissing := outboundSessionKey(scopeMissingGen)
		require.NoError(t, rdbA.Set(ctx, keyMissing, `{"account_id":11,"session_id":"`+sidA1+`"}`, time.Minute).Err())

		got, err := cacheA.ResolveAndBindOutboundSession(ctx, scopeMissingGen, 11, sidA2, sidB1, service.OutboundSessionResolveOptions{}, time.Hour)
		require.NoError(t, err)
		require.Equal(t, sidA1, got.SessionID)
		require.Equal(t, int64(1), got.Gen)
		require.False(t, got.AccountSwitched)
		require.True(t, service.IsValidOutboundVersionToken(got.VersionToken))

		migratedRaw, err := rdbA.Get(ctx, keyMissing).Result()
		require.NoError(t, err)
		require.Contains(t, migratedRaw, `"account_id":"11"`)
		require.Contains(t, migratedRaw, `"gen":"1"`)
		require.Contains(t, migratedRaw, `"version_token":"`+got.VersionToken+`"`)
		var decoded service.OutboundSessionBinding
		require.NoError(t, json.Unmarshal([]byte(migratedRaw), &decoded))
		require.Equal(t, int64(11), decoded.AccountID)
		require.Equal(t, sidA1, decoded.SessionID)
		require.Equal(t, int64(1), decoded.Gen)
		require.Equal(t, got.VersionToken, decoded.VersionToken)

		// Safe legacy numeric record with gen present (and escaped unknown field): migrated cleanly to canonical string JSON + version_token.
		scopeLegacyComplete := t.Name() + "_complete_legacy"
		keyLegacyComplete := outboundSessionKey(scopeLegacyComplete)
		rawLegacyComplete := `{ "account_id":11, "session_id":"` + sidA1 + `", "gen":2, "unknown":"escaped \" quote \\ backslash" }`
		require.NoError(t, rdbA.Set(ctx, keyLegacyComplete, rawLegacyComplete, time.Minute).Err())
		got2, err := cacheA.ResolveAndBindOutboundSession(ctx, scopeLegacyComplete, 11, sidA2, sidB1, service.OutboundSessionResolveOptions{}, time.Hour)
		require.NoError(t, err)
		require.Equal(t, sidA1, got2.SessionID)
		require.Equal(t, int64(2), got2.Gen)
		require.False(t, got2.AccountSwitched)
		require.True(t, service.IsValidOutboundVersionToken(got2.VersionToken))
		migratedCompleteRaw := rdbA.Get(ctx, keyLegacyComplete).Val()
		require.Contains(t, migratedCompleteRaw, `"account_id":"11"`)
		require.Contains(t, migratedCompleteRaw, `"gen":"2"`)
		require.Contains(t, migratedCompleteRaw, `"version_token":"`+got2.VersionToken+`"`)
		require.Greater(t, rdbA.TTL(ctx, keyLegacyComplete).Val(), 55*time.Minute)

		// Already-canonical string record with version_token: same-account refresh does EXPIRE only without rewriting JSON bytes.
		scopeCanonical := t.Name() + "_canonical"
		keyCanonical := outboundSessionKey(scopeCanonical)
		rawCanonical := `{ "account_id":"11", "session_id":"` + sidA1 + `", "gen":"2", "version_token":"v-fixed-token", "unknown":"escaped \" quote \\ backslash" }`
		require.NoError(t, rdbA.Set(ctx, keyCanonical, rawCanonical, time.Minute).Err())
		got3, err := cacheA.ResolveAndBindOutboundSession(ctx, scopeCanonical, 11, sidA2, sidB1, service.OutboundSessionResolveOptions{
			ExpectedAccountID:    11,
			ExpectedGen:          2,
			ExpectedVersionToken: "v-fixed-token",
		}, time.Hour)
		require.NoError(t, err)
		require.Equal(t, &service.OutboundSessionResolution{SessionID: sidA1, Gen: 2, VersionToken: "v-fixed-token", AccountSwitched: false}, got3)
		require.Equal(t, rawCanonical, rdbA.Get(ctx, keyCanonical).Val())
		require.Greater(t, rdbA.TTL(ctx, keyCanonical).Val(), 55*time.Minute)
	})
}

func runOutboundSessionR3Suite(t *testing.T, rdbA, rdbB *redis.Client) {
	t.Helper()
	ctx := context.Background()
	cacheA := NewIdentityCache(rdbA)
	cacheB := NewIdentityCache(rdbB)

	const (
		sid1 = "11111111-1111-4111-8111-111111111111"
		sid2 = "22222222-2222-4222-8222-222222222222"
		sid3 = "33333333-3333-4333-8333-333333333333"
		sid4 = "44444444-4444-4444-8444-444444444444"
	)

	// R3-2 (1): Dual cold-start miss -> B writes gen1 first -> delayed A with ExpectedAbsent=true conflicts;
	// concurrent same-account B with ExpectedAbsent=true safely converges to B/gen1.
	t.Run("R3_2_DualColdStartExpectedAbsentRejectsCrossAccountAndConvergesSameAccount", func(t *testing.T) {
		scope := t.Name()
		obsA, err := cacheA.GetOutboundSessionBinding(ctx, scope)
		require.NoError(t, err)
		require.Nil(t, obsA)
		obsB, err := cacheB.GetOutboundSessionBinding(ctx, scope)
		require.NoError(t, err)
		require.Nil(t, obsB)

		// B wins cold start with ExpectedAbsent=true
		resB1, err := cacheB.ResolveAndBindOutboundSession(ctx, scope, 202, sid1, sid2, service.OutboundSessionResolveOptions{
			ExpectedAbsent: true,
		}, time.Hour)
		require.NoError(t, err)
		require.Equal(t, int64(1), resB1.Gen)
		require.Equal(t, sid1, resB1.SessionID)
		require.False(t, resB1.AccountSwitched)
		require.True(t, service.IsValidOutboundVersionToken(resB1.VersionToken))

		// Delayed A with ExpectedAbsent=true MUST be rejected (never clobber B/gen1 into A/gen2)!
		_, err = cacheA.ResolveAndBindOutboundSession(ctx, scope, 101, sid3, sid4, service.OutboundSessionResolveOptions{
			ExpectedAbsent: true,
		}, time.Hour)
		require.ErrorIs(t, err, service.ErrOutboundSessionConflict)

		stored, err := cacheA.GetOutboundSessionBinding(ctx, scope)
		require.NoError(t, err)
		require.NotNil(t, stored)
		require.Equal(t, int64(202), stored.AccountID)
		require.Equal(t, int64(1), stored.Gen)
		require.Equal(t, sid1, stored.SessionID)
		require.Equal(t, resB1.VersionToken, stored.VersionToken)

		// Second concurrent B with ExpectedAbsent=true and !ForceRotate converges safely to B/gen1!
		resB2, err := cacheA.ResolveAndBindOutboundSession(ctx, scope, 202, sid3, sid4, service.OutboundSessionResolveOptions{
			ExpectedAbsent: true,
		}, time.Hour)
		require.NoError(t, err)
		require.Equal(t, resB1, resB2)
	})

	// R3-2 (2): A/gen1(V1) expires and is recreated as A/gen1(V2) -> stale pre-expiry request carrying (A, 1, V1)
	// MUST conflict both when attempting A->B switch and when trying to converge onto post-expiry A->B switch.
	t.Run("R3_2_RecreatedBindingVersionTokenRejectsPreExpiryRequest", func(t *testing.T) {
		scope := t.Name()
		key := outboundSessionKey(scope)

		first, err := cacheA.ResolveAndBindOutboundSession(ctx, scope, 101, sid1, sid2, service.OutboundSessionResolveOptions{}, time.Minute)
		require.NoError(t, err)
		before, err := cacheA.GetOutboundSessionBinding(ctx, scope)
		require.NoError(t, err)
		require.NotNil(t, before)
		require.Equal(t, first.VersionToken, before.VersionToken)

		// Simulate key expiration & recreation as a brand-new A/gen1(V2)
		require.NoError(t, rdbA.Del(ctx, key).Err())
		recreated, err := cacheB.ResolveAndBindOutboundSession(ctx, scope, 101, sid2, sid3, service.OutboundSessionResolveOptions{}, time.Minute)
		require.NoError(t, err)
		require.Equal(t, int64(1), recreated.Gen)
		require.NotEqual(t, first.SessionID, recreated.SessionID)
		require.NotEqual(t, first.VersionToken, recreated.VersionToken)

		// Pre-expiry request holding (A, 1, V1) trying to switch to B MUST conflict!
		_, err = cacheA.ResolveAndBindOutboundSession(ctx, scope, 202, sid3, sid4, service.OutboundSessionResolveOptions{
			ExpectedAccountID:    before.AccountID,
			ExpectedGen:          before.Gen,
			ExpectedVersionToken: before.VersionToken,
		}, time.Minute)
		require.ErrorIs(t, err, service.ErrOutboundSessionConflict)

		// Redis still holds recreated A/gen1(V2) untouched
		after, err := cacheB.GetOutboundSessionBinding(ctx, scope)
		require.NoError(t, err)
		require.Equal(t, int64(101), after.AccountID)
		require.Equal(t, recreated.SessionID, after.SessionID)
		require.Equal(t, recreated.VersionToken, after.VersionToken)

		// Even after valid post-expiry switch A/gen1(V2) -> B/gen2(V3), stale pre-expiry (A, 1, V1) -> B MUST NOT converge!
		switched, err := cacheB.ResolveAndBindOutboundSession(ctx, scope, 202, sid3, sid4, service.OutboundSessionResolveOptions{
			ExpectedAccountID:    after.AccountID,
			ExpectedGen:          after.Gen,
			ExpectedVersionToken: after.VersionToken,
		}, time.Minute)
		require.NoError(t, err)
		require.Equal(t, int64(2), switched.Gen)
		require.True(t, switched.AccountSwitched)

		_, err = cacheA.ResolveAndBindOutboundSession(ctx, scope, 202, sid3, sid4, service.OutboundSessionResolveOptions{
			ExpectedAccountID:    before.AccountID,
			ExpectedGen:          before.Gen,
			ExpectedVersionToken: before.VersionToken,
		}, time.Minute)
		require.ErrorIs(t, err, service.ErrOutboundSessionConflict)
	})

	// R3-2 (3): Forced same-account rotation B/gen2 -> B/gen3 saves prev_account=B; stale B/gen2 -> B retry
	// MUST NOT match the cross-account convergence branch and MUST return ErrOutboundSessionConflict.
	t.Run("R3_2_ForcedSameAccountRotationDisallowsStaleConvergence", func(t *testing.T) {
		scope := t.Name()
		b1, err := cacheA.ResolveAndBindOutboundSession(ctx, scope, 202, sid1, sid2, service.OutboundSessionResolveOptions{}, time.Minute)
		require.NoError(t, err)
		bObs, err := cacheA.GetOutboundSessionBinding(ctx, scope)
		require.NoError(t, err)
		require.NotNil(t, bObs)

		b2, err := cacheB.ResolveAndBindOutboundSession(ctx, scope, 202, sid2, sid3, service.OutboundSessionResolveOptions{
			ForceRotate:          true,
			ExpectedAccountID:    bObs.AccountID,
			ExpectedGen:          bObs.Gen,
			ExpectedVersionToken: bObs.VersionToken,
		}, time.Minute)
		require.NoError(t, err)
		require.Equal(t, int64(2), b2.Gen)
		require.NotEqual(t, b1.SessionID, b2.SessionID)
		require.NotEqual(t, b1.VersionToken, b2.VersionToken)

		// Stale B/gen1 retry MUST conflict (both with and without ExpectedVersionToken)
		_, err = cacheA.ResolveAndBindOutboundSession(ctx, scope, 202, sid3, sid4, service.OutboundSessionResolveOptions{
			ExpectedAccountID:    bObs.AccountID,
			ExpectedGen:          bObs.Gen,
			ExpectedVersionToken: bObs.VersionToken,
		}, time.Minute)
		require.ErrorIs(t, err, service.ErrOutboundSessionConflict)

		_, err = cacheA.ResolveAndBindOutboundSession(ctx, scope, 202, sid3, sid4, service.OutboundSessionResolveOptions{
			ExpectedAccountID: bObs.AccountID,
			ExpectedGen:       bObs.Gen,
		}, time.Minute)
		require.ErrorIs(t, err, service.ErrOutboundSessionConflict)
	})

	// R3-2 (4): Normal concurrent A/gen1(V1) -> B still converges cleanly, and valid bounce-back B/gen2(V2) -> A/gen3(V3) succeeds.
	t.Run("R3_2_CrossAccountConcurrentConvergenceAndValidBounceBack", func(t *testing.T) {
		scope := t.Name()
		a1, err := cacheA.ResolveAndBindOutboundSession(ctx, scope, 101, sid1, sid2, service.OutboundSessionResolveOptions{}, time.Minute)
		require.NoError(t, err)

		optsFromA := service.OutboundSessionResolveOptions{
			ExpectedAccountID:    101,
			ExpectedGen:          a1.Gen,
			ExpectedVersionToken: a1.VersionToken,
		}
		b2First, err := cacheA.ResolveAndBindOutboundSession(ctx, scope, 202, sid1, sid2, optsFromA, time.Minute)
		require.NoError(t, err)
		require.Equal(t, int64(2), b2First.Gen)
		require.True(t, b2First.AccountSwitched)

		b2Second, err := cacheB.ResolveAndBindOutboundSession(ctx, scope, 202, sid1, sid3, optsFromA, time.Minute)
		require.NoError(t, err)
		require.Equal(t, b2First, b2Second, "concurrent A/gen1(V1)->B must converge to identical B/gen2(V2)")

		a3, err := cacheA.ResolveAndBindOutboundSession(ctx, scope, 101, sid1, sid4, service.OutboundSessionResolveOptions{
			ExpectedAccountID:    202,
			ExpectedGen:          b2First.Gen,
			ExpectedVersionToken: b2First.VersionToken,
		}, time.Minute)
		require.NoError(t, err)
		require.Equal(t, int64(3), a3.Gen)
		require.True(t, a3.AccountSwitched)
		require.Equal(t, sid4, a3.SessionID)
		require.NotEqual(t, b2First.VersionToken, a3.VersionToken)
	})

	// R3-3: Unicode whitespace SID (U+00A0), double-rounded fractional gen (1.00000000000000001),
	// scientific notation, unsafe legacy numbers, overlong SID, bad version_token, and JSON array
	// MUST NEVER receive EXPIRE and MUST heal cleanly without trapping in 503.
	t.Run("R3_3_InvalidSIDAndNonIntegerRawLiteralsNeverRenewAndHeal", func(t *testing.T) {
		const shortTTL = 30 * time.Second
		const renewTTL = 8 * time.Minute
		longSID := strings.Repeat("a", 129)

		invalidCases := map[string]string{
			"unicode_nbsp_sid":                 `{"account_id":"101","session_id":"\u00a0","gen":"1"}`,
			"unicode_ideographic_space_sid":    `{"account_id":"101","session_id":"\u3000","gen":"1"}`,
			"unicode_mixed_sid":                `{"account_id":"101","session_id":"abc\u00a0def","gen":"1"}`,
			"overlong_sid_129":                 `{"account_id":"101","session_id":"` + longSID + `","gen":"1"}`,
			"fraction_below_double_resolution": `{"account_id":"101","session_id":"` + sid1 + `","gen":1.00000000000000001}`,
			"fraction_point_zero":              `{"account_id":"101","session_id":"` + sid1 + `","gen":1.0}`,
			"scientific_notation_gen":          `{"account_id":"101","session_id":"` + sid1 + `","gen":1e0}`,
			"fractional_gen_1_5":               `{"account_id":"101","session_id":"` + sid1 + `","gen":1.5}`,
			"unicode_escaped_key_bad_gen":      `{"account_id":"101","session_id":"` + sid1 + `","\u0067en":1.00000000000000001}`,
			"unsafe_legacy_number":             `{"account_id":9007199254740993,"session_id":"` + sid1 + `","gen":"1"}`,
			"overflow_int64_account":           `{"account_id":"9223372036854775808","session_id":"` + sid1 + `","gen":"1"}`,
			"invalid_version_token_nbsp":       `{"account_id":"101","session_id":"` + sid1 + `","gen":"1","version_token":"\u00a0"}`,
			"json_array_instead_of_object":     `["101","` + sid1 + `","1"]`,
			"null_gen":                         `{"account_id":"101","session_id":"` + sid1 + `","gen":null}`,
		}
		for name, raw := range invalidCases {
			t.Run(name, func(t *testing.T) {
				scope := t.Name()
				key := outboundSessionKey(scope)

				// Case A: With present expectation -> atomically DELeted (never EXPIREd) and returns Conflict
				require.NoError(t, rdbA.Set(ctx, key, raw, shortTTL).Err())
				_, err := cacheA.ResolveAndBindOutboundSession(ctx, scope, 101, sid2, sid3, service.OutboundSessionResolveOptions{
					ExpectedAccountID: 101,
					ExpectedGen:       1,
				}, renewTTL)
				require.ErrorIs(t, err, service.ErrOutboundSessionConflict)
				require.Equal(t, int64(0), rdbA.Exists(ctx, key).Val(), "corrupt binding must be DELeted, never renewed")

				// Case B: Unobserved -> atomically replaced with fresh clean canonical binding decodable by Go
				require.NoError(t, rdbA.Set(ctx, key, raw, shortTTL).Err())
				healed, err := cacheB.ResolveAndBindOutboundSession(ctx, scope, 101, sid2, sid3, service.OutboundSessionResolveOptions{}, renewTTL)
				require.NoError(t, err)
				require.Equal(t, sid3, healed.SessionID)
				require.Equal(t, int64(1), healed.Gen)
				require.True(t, healed.AccountSwitched)
				require.True(t, service.IsValidOutboundVersionToken(healed.VersionToken))

				gotRaw, err := rdbA.Get(ctx, key).Result()
				require.NoError(t, err)
				require.NotEqual(t, raw, gotRaw, "malformed value must be replaced before TTL renewal")
				require.Greater(t, rdbA.TTL(ctx, key).Val(), shortTTL)

				binding, err := cacheA.GetOutboundSessionBinding(ctx, scope)
				require.NoError(t, err)
				require.NotNil(t, binding)
				require.Equal(t, int64(101), binding.AccountID)
				require.Equal(t, healed.SessionID, binding.SessionID)
				require.Equal(t, healed.VersionToken, binding.VersionToken)
			})
		}

		// Valid legacy numeric with nested/escaped decoy "gen":1.5 inside unknown field still migrates cleanly!
		t.Run("valid_legacy_with_nested_and_escaped_decoys_migrates_cleanly", func(t *testing.T) {
			scope := t.Name()
			key := outboundSessionKey(scope)
			raw := `{"unknown":"\"gen\":1.5","nested":{"gen":1.5,"arr":[1,2]},"account_id":9007199254740991,"session_id":"` + sid1 + `"}`
			require.NoError(t, rdbA.Set(ctx, key, raw, shortTTL).Err())
			before, err := cacheA.GetOutboundSessionBinding(ctx, scope)
			require.NoError(t, err)
			require.NotNil(t, before)
			require.Equal(t, int64(9007199254740991), before.AccountID)
			require.Equal(t, int64(1), before.Gen)
			require.True(t, service.IsValidOutboundVersionToken(before.VersionToken), "observing legacy record must atomically assign version_token")

			res, err := cacheB.ResolveAndBindOutboundSession(ctx, scope, 9007199254740991, sid2, sid3, service.OutboundSessionResolveOptions{
				ExpectedAccountID:    before.AccountID,
				ExpectedGen:          before.Gen,
				ExpectedVersionToken: before.VersionToken,
			}, renewTTL)
			require.NoError(t, err)
			require.Equal(t, sid1, res.SessionID)
			require.Equal(t, int64(1), res.Gen)
			require.False(t, res.AccountSwitched)
			require.Equal(t, before.VersionToken, res.VersionToken)

			migrated, err := rdbA.Get(ctx, key).Result()
			require.NoError(t, err)
			require.Contains(t, migrated, `"account_id":"9007199254740991"`)
			require.Contains(t, migrated, `"gen":"1"`)
			require.Contains(t, migrated, `"version_token":"`+res.VersionToken+`"`)
		})
	})
}

func runOutboundSessionR4Suite(t *testing.T, rdbA, rdbB *redis.Client) {
	t.Helper()
	ctx := context.Background()
	cacheA := NewIdentityCache(rdbA)
	cacheB := NewIdentityCache(rdbB)

	const (
		sid1 = "11111111-1111-4111-8111-111111111111"
		sid2 = "22222222-2222-4222-8222-222222222222"
		sid3 = "33333333-3333-4333-8333-333333333333"
		sid4 = "44444444-4444-4444-8444-444444444444"
	)

	// R3-2 (Round 4 Blocker 2): Atomic version_token assignment on observing legacy versionless record
	// preserves original session_id and remaining TTL, and prevents pre-expiry observation from overwriting recreated A/gen1.
	t.Run("R4_LegacyObservationAssignsVersionTokenPreservesTTLAndSurvivesExpiry", func(t *testing.T) {
		scope := t.Name()
		key := outboundSessionKey(scope)
		const legacy = `{"account_id":101,"session_id":"legacy-ascii-session"}`
		const initialTTL = 30 * time.Second
		require.NoError(t, rdbA.Set(ctx, key, legacy, initialTTL).Err())

		before, err := cacheA.GetOutboundSessionBinding(ctx, scope)
		require.NoError(t, err)
		require.NotNil(t, before)
		require.Equal(t, int64(101), before.AccountID)
		require.Equal(t, "legacy-ascii-session", before.SessionID)
		require.Equal(t, int64(1), before.Gen)
		require.True(t, service.IsValidOutboundVersionToken(before.VersionToken), "observing legacy versionless record must atomically assign version_token")

		// Remaining TTL must NOT be extended by observation
		pttl := rdbA.PTTL(ctx, key).Val()
		require.Greater(t, pttl, time.Duration(0))
		require.LessOrEqual(t, pttl, initialTTL)

		// Stored JSON must now be canonical string-encoded JSON with same session_id and new version_token
		migratedRaw, err := rdbA.Get(ctx, key).Result()
		require.NoError(t, err)
		require.Contains(t, migratedRaw, `"account_id":"101"`)
		require.Contains(t, migratedRaw, `"gen":"1"`)
		require.Contains(t, migratedRaw, `"session_id":"legacy-ascii-session"`)
		require.Contains(t, migratedRaw, `"version_token":"`+before.VersionToken+`"`)

		// Steady-state second read returns exact same version_token without rewriting
		again, err := cacheB.GetOutboundSessionBinding(ctx, scope)
		require.NoError(t, err)
		require.Equal(t, before, again)

		// Expire key and recreate A/gen1 with fresh session_id & version_token
		require.NoError(t, rdbA.Del(ctx, key).Err())
		recreated, err := cacheB.ResolveAndBindOutboundSession(ctx, scope, 101, sid2, sid3, service.OutboundSessionResolveOptions{ExpectedAbsent: true}, time.Minute)
		require.NoError(t, err)
		require.Equal(t, int64(1), recreated.Gen)
		require.NotEqual(t, before.SessionID, recreated.SessionID)
		require.NotEqual(t, before.VersionToken, recreated.VersionToken)

		// Delayed request using pre-expiry observed legacy snapshot MUST conflict and leave recreated A/gen1 intact
		_, err = cacheA.ResolveAndBindOutboundSession(ctx, scope, 102, sid3, sid4, service.OutboundSessionResolveOptions{
			ExpectedAccountID:    before.AccountID,
			ExpectedGen:          before.Gen,
			ExpectedVersionToken: before.VersionToken,
		}, time.Minute)
		require.ErrorIs(t, err, service.ErrOutboundSessionConflict)

		current, err := cacheB.GetOutboundSessionBinding(ctx, scope)
		require.NoError(t, err)
		require.NotNil(t, current)
		require.Equal(t, int64(101), current.AccountID)
		require.Equal(t, int64(1), current.Gen)
		require.Equal(t, recreated.SessionID, current.SessionID)
		require.Equal(t, recreated.VersionToken, current.VersionToken)
	})

	// R3-2 (Round 4 Blocker 2): Empty ExpectedVersionToken MUST NEVER wildcard-match a versioned binding,
	// while still allowing direct resolution of an unmigrated legacy versionless binding without prior observe.
	t.Run("R4_EmptyExpectedVersionTokenNeverWildcardsVersionedBinding", func(t *testing.T) {
		scope := t.Name()
		created, err := cacheA.ResolveAndBindOutboundSession(ctx, scope, 101, sid1, sid2, service.OutboundSessionResolveOptions{ExpectedAbsent: true}, time.Minute)
		require.NoError(t, err)
		require.NotEmpty(t, created.VersionToken)

		// Same-account CAS with empty ExpectedVersionToken against versioned record -> CONFLICT
		_, err = cacheA.ResolveAndBindOutboundSession(ctx, scope, 101, sid2, sid3, service.OutboundSessionResolveOptions{
			ExpectedAccountID: 101,
			ExpectedGen:       1,
		}, time.Minute)
		require.ErrorIs(t, err, service.ErrOutboundSessionConflict)

		// Cross-account CAS with empty ExpectedVersionToken against versioned record -> CONFLICT
		_, err = cacheA.ResolveAndBindOutboundSession(ctx, scope, 102, sid2, sid3, service.OutboundSessionResolveOptions{
			ExpectedAccountID: 101,
			ExpectedGen:       1,
		}, time.Minute)
		require.ErrorIs(t, err, service.ErrOutboundSessionConflict)

		// Switch properly to B/gen2 with valid version_token, then verify convergence also rejects empty ExpectedVersionToken
		b2, err := cacheB.ResolveAndBindOutboundSession(ctx, scope, 102, sid2, sid3, service.OutboundSessionResolveOptions{
			ExpectedAccountID:    101,
			ExpectedGen:          1,
			ExpectedVersionToken: created.VersionToken,
		}, time.Minute)
		require.NoError(t, err)
		require.Equal(t, int64(2), b2.Gen)

		_, err = cacheA.ResolveAndBindOutboundSession(ctx, scope, 102, sid2, sid4, service.OutboundSessionResolveOptions{
			ExpectedAccountID: 101,
			ExpectedGen:       1,
		}, time.Minute)
		require.ErrorIs(t, err, service.ErrOutboundSessionConflict)

		// Direct resolution of an UNMIGRATED legacy versionless record (without prior observe) with empty ExpectedVersionToken
		// keeps existing session_id and upgrades to canonical string JSON + version_token.
		legacyScope := t.Name() + "_unmigrated_legacy_direct"
		legacyKey := outboundSessionKey(legacyScope)
		require.NoError(t, rdbA.Set(ctx, legacyKey, `{"account_id":9007199254740991,"session_id":"legacy-direct-sid"}`, 30*time.Second).Err())
		directRes, err := cacheA.ResolveAndBindOutboundSession(ctx, legacyScope, 9007199254740991, sid2, sid3, service.OutboundSessionResolveOptions{
			ExpectedAccountID: 9007199254740991,
			ExpectedGen:       1,
		}, time.Minute)
		require.NoError(t, err)
		require.Equal(t, "legacy-direct-sid", directRes.SessionID)
		require.Equal(t, int64(1), directRes.Gen)
		require.False(t, directRes.AccountSwitched)
		require.True(t, service.IsValidOutboundVersionToken(directRes.VersionToken))
		rawAfter, err := rdbA.Get(ctx, legacyKey).Result()
		require.NoError(t, err)
		require.Contains(t, rawAfter, `"account_id":"9007199254740991"`)
		require.Contains(t, rawAfter, `"gen":"1"`)
		require.Contains(t, rawAfter, `"version_token":"`+directRes.VersionToken+`"`)
	})

	// R6 / R3-2: Observing a legacy record with prev_account_id and prev_gen but no prev_version_token
	// must NOT let an empty ExpectedVersionToken enter cross-account convergence or extend TTL.
	t.Run("R6_LegacyPredecessorRequiresNonEmptyVersionToken", func(t *testing.T) {
		scope := t.Name()
		key := outboundSessionKey(scope)
		const raw = `{"account_id":"102","session_id":"b-current","gen":"2","prev_account_id":"101","prev_gen":"1"}`
		require.NoError(t, rdbA.Set(ctx, key, raw, 30*time.Second).Err())

		current, err := cacheB.GetOutboundSessionBinding(ctx, scope)
		require.NoError(t, err)
		require.NotNil(t, current)
		require.NotEmpty(t, current.VersionToken)
		require.EqualValues(t, 101, current.PrevAccountID)
		require.EqualValues(t, 1, current.PrevGen)
		require.Empty(t, current.PrevVersionToken)

		before := rdbA.PTTL(ctx, key).Val()
		got, err := cacheB.ResolveAndBindOutboundSession(ctx, scope, 102, "initial", "rotated",
			service.OutboundSessionResolveOptions{ExpectedAccountID: 101, ExpectedGen: 1}, time.Minute)
		require.ErrorIs(t, err, service.ErrOutboundSessionConflict)
		require.Nil(t, got)
		require.LessOrEqual(t, rdbA.PTTL(ctx, key).Val(), before, "rejected tokenless predecessor convergence must not extend TTL")

		// Control: versioned predecessor with matching non-empty prev_version_token still converges cleanly.
		vScope := t.Name() + "_versioned_prev"
		vKey := outboundSessionKey(vScope)
		const vRaw = `{"account_id":"102","session_id":"b-versioned","gen":"2","version_token":"tok-b2","prev_account_id":"101","prev_gen":"1","prev_version_token":"tok-a1"}`
		require.NoError(t, rdbA.Set(ctx, vKey, vRaw, 30*time.Second).Err())
		converged, err := cacheB.ResolveAndBindOutboundSession(ctx, vScope, 102, "initial", "rotated",
			service.OutboundSessionResolveOptions{ExpectedAccountID: 101, ExpectedGen: 1, ExpectedVersionToken: "tok-a1"}, time.Minute)
		require.NoError(t, err)
		require.NotNil(t, converged)
		require.True(t, converged.AccountSwitched)
		require.Equal(t, "b-versioned", converged.SessionID)
		require.Equal(t, "tok-b2", converged.VersionToken)
	})

	// Steady-state read of an already-versioned record does zero writes (leaves raw bytes & TTL untouched).
	t.Run("R4_SteadyStateObserveVersionedRecordIsReadOnly", func(t *testing.T) {
		scope := t.Name()
		key := outboundSessionKey(scope)
		raw := `{"account_id":"101","session_id":"` + sid1 + `","gen":"2","version_token":"fixed-v-tok","extra":{"k":[true,false,null,-0.5e+2]}}`
		require.NoError(t, rdbA.Set(ctx, key, raw, 30*time.Second).Err())

		got, err := cacheA.GetOutboundSessionBinding(ctx, scope)
		require.NoError(t, err)
		require.NotNil(t, got)
		require.Equal(t, int64(101), got.AccountID)
		require.Equal(t, sid1, got.SessionID)
		require.Equal(t, int64(2), got.Gen)
		require.Equal(t, "fixed-v-tok", got.VersionToken)
		require.Equal(t, raw, rdbA.Get(ctx, key).Val(), "steady-state read of versioned record must not rewrite Redis value")
	})

	// R3-3 (Round 4 Blocker 3): Strict RFC 8259 JSON validation parity between Go and Redis Lua across extra/nested fields.
	t.Run("R4_StrictRFC8259MalformedJSONParityNeverRenews", func(t *testing.T) {
		const shortTTL = 30 * time.Second
		const renewTTL = 8 * time.Minute
		deepNested := strings.Repeat("[", 70) + "1" + strings.Repeat("]", 70)

		malformedCases := []struct {
			name string
			raw  string
		}{
			{"unknown_nan", `{"account_id":"101","session_id":"old-sid","gen":"1","version_token":"old-token","extra":NaN}`},
			{"unknown_nested_infinity", `{"account_id":"101","session_id":"old-sid","gen":"1","version_token":"old-token","extra":{"nested":[Infinity]}}`},
			{"unknown_neg_infinity", `{"account_id":"101","session_id":"old-sid","gen":"1","version_token":"old-token","extra":-Infinity}`},
			{"unknown_leading_zero", `{"account_id":"101","session_id":"old-sid","gen":"1","version_token":"old-token","extra":01}`},
			{"unknown_neg_leading_zero", `{"account_id":"101","session_id":"old-sid","gen":"1","version_token":"old-token","extra":-01}`},
			{"unknown_plus_sign", `{"account_id":"101","session_id":"old-sid","gen":"1","version_token":"old-token","extra":+1}`},
			{"unknown_trailing_dot", `{"account_id":"101","session_id":"old-sid","gen":"1","version_token":"old-token","extra":1.}`},
			{"unknown_leading_dot", `{"account_id":"101","session_id":"old-sid","gen":"1","version_token":"old-token","extra":.5}`},
			{"unknown_incomplete_exp", `{"account_id":"101","session_id":"old-sid","gen":"1","version_token":"old-token","extra":1e+}`},
			{"trailing_comma_object", `{"account_id":"101","session_id":"old-sid","gen":"1","version_token":"old-token",}`},
			{"trailing_comma_array", `{"account_id":"101","session_id":"old-sid","gen":"1","version_token":"old-token","extra":[1,]}`},
			{"unescaped_control_char", "{\"account_id\":\"101\",\"session_id\":\"old-sid\",\"gen\":\"1\",\"version_token\":\"old-token\",\"extra\":\"a\nb\"}"},
			{"invalid_escape_seq", `{"account_id":"101","session_id":"old-sid","gen":"1","version_token":"old-token","extra":"\x20"}`},
			{"trailing_garbage", `{"account_id":"101","session_id":"old-sid","gen":"1","version_token":"old-token"}{}`},
			{"excessive_nesting_depth", `{"account_id":"101","session_id":"old-sid","gen":"1","version_token":"old-token","extra":` + deepNested + `}`},
		}

		for _, tc := range malformedCases {
			t.Run(tc.name, func(t *testing.T) {
				var rejectedDecoded service.OutboundSessionBinding
				require.Error(t, json.Unmarshal([]byte(tc.raw), &rejectedDecoded), "Go json.Unmarshal must reject %s", tc.name)
				scope := t.Name()
				key := outboundSessionKey(scope)

				// 1. Observe returns nil without modifying or renewing the key
				require.NoError(t, rdbA.Set(ctx, key, tc.raw, shortTTL).Err())
				obs, err := cacheB.GetOutboundSessionBinding(ctx, scope)
				require.NoError(t, err)
				require.Nil(t, obs)
				require.Equal(t, tc.raw, rdbA.Get(ctx, key).Val())
				require.LessOrEqual(t, rdbA.PTTL(ctx, key).Val(), shortTTL)

				// 2. Resolve with ExpectedAbsent=true replaces malformed value cleanly (NEVER EXPIREs original)
				res, err := cacheB.ResolveAndBindOutboundSession(ctx, scope, 101, sid1, sid2, service.OutboundSessionResolveOptions{ExpectedAbsent: true}, renewTTL)
				require.NoError(t, err)
				require.Equal(t, sid2, res.SessionID)
				require.True(t, res.AccountSwitched)
				require.True(t, service.IsValidOutboundVersionToken(res.VersionToken))

				current, err := rdbA.Get(ctx, key).Result()
				require.NoError(t, err)
				require.NotEqual(t, tc.raw, current, "malformed value must be replaced, never renewed with EXPIRE")
				require.Greater(t, rdbA.PTTL(ctx, key).Val(), shortTTL)
				var decoded service.OutboundSessionBinding
				require.NoError(t, json.Unmarshal([]byte(current), &decoded))
				require.Equal(t, res.SessionID, decoded.SessionID)
				require.Equal(t, res.VersionToken, decoded.VersionToken)

				// 3. Resolve with present expectation atomically DELetes corrupt value and returns Conflict
				require.NoError(t, rdbA.Set(ctx, key, tc.raw, shortTTL).Err())
				_, err = cacheA.ResolveAndBindOutboundSession(ctx, scope, 101, sid3, sid4, service.OutboundSessionResolveOptions{
					ExpectedAccountID:    101,
					ExpectedGen:          1,
					ExpectedVersionToken: "old-token",
				}, renewTTL)
				require.ErrorIs(t, err, service.ErrOutboundSessionConflict)
				require.Equal(t, int64(0), rdbA.Exists(ctx, key).Val(), "corrupt key must be DELeted, never renewed")
			})
		}
	})
}

func runOutboundSessionR5JSONParitySuite(t *testing.T, rdbWriter, rdbReader *redis.Client) {
	t.Helper()
	ctx := context.Background()
	cache := NewIdentityCache(rdbReader)
	const canonical = `{"account_id":"101","session_id":"old-sid","gen":"7","version_token":"old-token"}`
	extra := func(value string) string {
		return canonical[:len(canonical)-1] + `,"extra":` + value + `}`
	}
	nested := func(arrays int) string {
		return strings.Repeat("[", arrays) + "0" + strings.Repeat("]", arrays)
	}

	cases := []struct {
		name   string
		raw    string
		wantOK bool
	}{
		{"nan", extra("NaN"), false},
		{"nested_infinity", extra(`{"values":[Infinity]}`), false},
		{"negative_infinity", extra("-Infinity"), false},
		{"leading_zero", extra("01"), false},
		{"leading_plus", extra("+1"), false},
		{"bare_decimal", extra(".5"), false},
		{"no_fraction_digits", extra("5."), false},
		{"no_exponent_digits", extra("5e-"), false},
		{"object_trailing_comma", extra(`{"n":1,}`), false},
		{"array_trailing_comma", extra("[1,]"), false},
		{"top_trailing_comma", canonical[:len(canonical)-1] + ",}", false},
		{"unescaped_control", extra("\"a\x01b\""), false},
		{"unescaped_tab", extra("\"a\tb\""), false},
		{"invalid_escape", extra(`"a\vb"`), false},
		{"invalid_hex_escape", extra(`"\u12x4"`), false},
		{"broken_literal_boundary", extra("truex"), false},
		{"trailing_token", canonical + ` null`, false},
		{"truncated_json", canonical[:len(canonical)-1], false},
		{"nbsp_sid", strings.Replace(canonical, "old-sid", `old\u00a0sid`, 1), false},
		{"fractional_gen", strings.Replace(canonical, `"7"`, "1.5", 1), false},
		{"rounded_fractional_gen", strings.Replace(canonical, `"7"`, "1.00000000000000001", 1), false},
		{"unsafe_numeric_account", strings.Replace(canonical, `"101"`, "9007199254740992", 1), false},
		{"out_of_range_gen", strings.Replace(canonical, `"7"`, `"9223372036854775808"`, 1), false},
		{"null_gen", strings.Replace(canonical, `"7"`, "null", 1), false},
		{"wide_int64", `{"account_id":"9223372036854775807","gen":"9223372036854775806","session_id":"old-sid","version_token":"old-token","prev_account_id":"9223372036854775806","prev_gen":"9223372036854775805","prev_version_token":"prior-token"}`, true},
		{"escaped_key_and_last_duplicate_wins", `{"account_id":0,"acc\u006funt_id":"101","session_id":"first","session_id":"old-sid","gen":"7","version_token":"old-token"}`, true},
		{"escaped_session_and_extension", strings.Replace(extra(`{"z":"\u0001\n\t\"\\\/","n":[-0,0.1,1e+5],"v":[true,false,null]}`), "old-sid", `old\u002dsid`, 1), true},
		{"rfc_whitespace", " \r\n\t" + canonical + "\r \t\n", true},
		{"depth_63_containers", extra(nested(62)), true},
		{"depth_64_containers", extra(nested(63)), true},
		{"depth_65_containers", extra(nested(64)), false},
		{"depth_64_object_with_scalar", extra(strings.Repeat("[", 62) + `{"k":"v"}` + strings.Repeat("]", 62)), true},
		{"depth_65_object_inside_64", extra(strings.Repeat("[", 63) + `{}` + strings.Repeat("]", 63)), false},
		{"unpaired_surrogate_in_extension_value", extra(`"\ud800"`), false},
		{"unpaired_surrogate_in_extension_key", extra(`{"\udfff":true}`), false},
		{"high_surrogate_followed_by_non_low", extra(`"\ud800\u0041"`), false},
		{"high_surrogate_followed_by_high", extra(`"\ud800\ud800"`), false},
		{"valid_surrogate_pair_in_extension_value", extra(`"\ud83d\ude00"`), true},
		{"valid_surrogate_pair_in_extension_key", extra(`{"\ud83d\ude00":true}`), true},
		{"case_mismatched_canonical_key", `{"ACCOUNT_ID":"101","session_id":"old-sid","gen":"7","version_token":"old-token"}`, false},
		{"huge_exponent_in_extension", extra("1e500"), true},
		{"invalid_raw_utf8_ff", extra("\"\xff\""), false},
		{"invalid_raw_utf8_overlong", extra("\"\xc0\xaf\""), false},
		{"invalid_raw_utf8_surrogate", extra("\"\xed\xa0\x80\""), false},
		{"invalid_raw_utf8_above_max", extra("\"\xf4\x90\x80\x80\""), false},
		{"valid_raw_utf8_multibyte", extra("\"你好😀\""), true},
		{"duplicate_canonical_last_invalid", `{"account_id":"101","account_id":0,"session_id":"old-sid","gen":"7","version_token":"old-token"}`, false},
		{"empty_version_token", strings.Replace(canonical, `"old-token"`, `""`, 1), false},
	}

	for _, tc := range cases {
		t.Run("R5_JSONParity/"+tc.name, func(t *testing.T) {
			scope := t.Name()
			key := outboundSessionKey(scope)

			var goBinding service.OutboundSessionBinding
			goErr := json.Unmarshal([]byte(tc.raw), &goBinding)
			require.Equal(t, tc.wantOK, goErr == nil, "Go json.Unmarshal mismatch for %s: err=%v", tc.name, goErr)

			require.NoError(t, rdbWriter.Set(ctx, key, tc.raw, 30*time.Second).Err())
			before, err := rdbWriter.PTTL(ctx, key).Result()
			require.NoError(t, err)

			observed, err := cache.GetOutboundSessionBinding(ctx, scope)
			require.NoError(t, err)
			require.Equal(t, tc.wantOK, observed != nil, "Go/Redis Lua observer parity mismatch for %s", tc.name)
			after, err := rdbWriter.PTTL(ctx, key).Result()
			require.NoError(t, err)
			require.LessOrEqual(t, after, before)
			require.Equal(t, tc.raw, rdbWriter.Get(ctx, key).Val(), "observation must not rewrite or renew")

			account := int64(101)
			opts := service.OutboundSessionResolveOptions{ExpectedAbsent: true}
			if tc.wantOK {
				account = goBinding.AccountID
				require.Equal(t, goBinding, *observed)
				opts = service.OutboundSessionResolveOptions{
					ExpectedAccountID:    observed.AccountID,
					ExpectedGen:          observed.Gen,
					ExpectedVersionToken: observed.VersionToken,
				}
			}

			resolved, err := cache.ResolveAndBindOutboundSession(ctx, scope, account, "new-cold-sid", "new-rotated-sid", opts, 3*time.Minute)
			require.NoError(t, err)
			require.NotNil(t, resolved)

			current, err := rdbWriter.Get(ctx, key).Result()
			require.NoError(t, err)
			var currentBinding service.OutboundSessionBinding
			require.NoError(t, json.Unmarshal([]byte(current), &currentBinding))

			if tc.wantOK {
				require.Equal(t, tc.raw, current, "valid record must renew in place without rewriting")
				require.Equal(t, goBinding.SessionID, resolved.SessionID)
				require.Equal(t, goBinding.VersionToken, resolved.VersionToken)
				require.False(t, resolved.AccountSwitched)
			} else {
				require.NotEqual(t, tc.raw, current, "rejected record must be replaced, never EXPIREd in place")
				require.Equal(t, "new-rotated-sid", resolved.SessionID)
				require.True(t, resolved.AccountSwitched)
				require.Equal(t, resolved.VersionToken, currentBinding.VersionToken)
				require.NotContains(t, current, `"old-sid"`)
			}
		})
	}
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
	runOutboundSessionR3Suite(t, rdbA, rdbB)
	runOutboundSessionR4Suite(t, rdbA, rdbB)
	runOutboundSessionR5JSONParitySuite(t, rdbA, rdbB)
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
	runOutboundSessionR3Suite(t, rdbA, rdbB)
	runOutboundSessionR4Suite(t, rdbA, rdbB)
	runOutboundSessionR5JSONParitySuite(t, rdbA, rdbB)
}
