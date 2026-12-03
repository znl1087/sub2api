//go:build unit

package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/pkg/claude"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

// ============================================================================
// R3-1 · In-service 400 Retries (Messages & CountTokens) Must Revalidate Shared CAS
// ============================================================================

func TestR3_1_InService400RetryRevalidatesSharedCAS(t *testing.T) {
	const (
		rawSID = "31415926-5358-4793-8384-626433832795"
		body   = `{"model":"claude-opus-5-5","max_tokens":64,"messages":[{"role":"user","content":"q1"},{"role":"assistant","content":[{"type":"thinking","thinking":"test","signature":"old"},{"type":"text","text":"a1"}]},{"role":"user","content":"q2"}]}`
	)

	advanceShared := func(t *testing.T, svc *IdentityService, key string, target *Account) OutboundSessionResolution {
		t.Helper()
		ctx := context.Background()
		obs, err := svc.ObserveOutboundSession(ctx, key)
		require.NoError(t, err)
		opts := OutboundSessionResolveOptions{}
		if obs != nil {
			opts.ExpectedAccountID = obs.AccountID
			opts.ExpectedGen = obs.Gen
			opts.ExpectedVersionToken = obs.VersionToken
		} else {
			opts.ExpectedAbsent = true
		}
		res, err := svc.ResolveOutboundSessionIDWithOptions(ctx, target, key, opts)
		require.NoError(t, err)
		return res
	}

	for _, path := range []string{"/v1/messages", "/v1/messages/count_tokens"} {
		for _, advanced := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/advanced_%t", strings.TrimPrefix(path, "/v1/"), advanced), func(t *testing.T) {
				ctx := context.Background()
				c, rec := newGinContextWithAPIKey(t, path, http.Header{
					"User-Agent":               {"claude-cli/2.1.332 (external, cli)"},
					"X-Claude-Code-Session-Id": {rawSID},
				}, 521)
				parsed, err := ParseGatewayRequest(NewRequestBodyRef([]byte(body)), PlatformAnthropic)
				require.NoError(t, err)

				accA := newOAuthAccountWithVersion(5201, strings.Repeat("5a", 32), "r31-a", "2.1.332", nil)
				accB := newOAuthAccountWithVersion(5202, strings.Repeat("5b", 32), "r31-b", "2.1.332", nil)
				cache := newHardeningIdentityCache()
				other := NewIdentityService(cache)
				key := ExtractRawOAuthSessionIdentity(c, []byte(body), parsed).ClientSessionKey
				require.Equal(t, int64(1), advanceShared(t, other, key, accA).Gen)

				isCount := strings.HasSuffix(path, "/count_tokens")
				var latest OutboundSessionResolution
				upstream := &scriptedClaudeUpstream{
					handler: func(idx int, _ *http.Request, _ []byte) (*http.Response, error) {
						if idx == 0 {
							if advanced {
								require.Equal(t, int64(3), advanceShared(t, other, key, accA).Gen)
								latest = advanceShared(t, other, key, accB)
								require.Equal(t, int64(4), latest.Gen)
							}
							return jsonResponse(http.StatusBadRequest, `{"type":"error","error":{"type":"invalid_request_error","message":"messages.1.content.0: Invalid signature in thinking block"}}`), nil
						}
						if isCount {
							return jsonResponse(http.StatusOK, `{"input_tokens":20}`), nil
						}
						return makeJSONMessageResponse("msg_r31_ok"), nil
					},
				}

				gw := newTestGatewayServiceForHardening(t, cache, upstream, true, false)
				gw.ObserveClaudeOAuthSessionBinding(ctx, c, []byte(body), parsed)
				if isCount {
					err = gw.ForwardCountTokens(ctx, c, accB, parsed)
				} else {
					_, err = gw.Forward(ctx, c, accB, parsed)
				}

				if advanced {
					require.ErrorIs(t, err, ErrOutboundSessionConflict)
					require.Len(t, upstream.requests, 1, "stale 400 retry must abort before making a second upstream call")
					if isCount {
						require.Equal(t, http.StatusServiceUnavailable, rec.Code)
					}
					return
				}

				require.NoError(t, err)
				require.Equal(t, http.StatusOK, rec.Code)
				require.Len(t, upstream.requests, 2)
				require.Equal(t,
					getHeaderRaw(upstream.requests[0].Header, "X-Claude-Code-Session-Id"),
					getHeaderRaw(upstream.requests[1].Header, "X-Claude-Code-Session-Id"),
					"unchanged generation 400 retry must reuse the same B/gen2 SID",
				)
			})
		}
	}

	// Verify that when Forward(B) was invoked via handler failover (ctx carries PrevAttemptedAccountID=A),
	// an in-service 400 retry on unchanged B/gen2 still reuses B/gen2 without mistakenly force-rotating!
	t.Run("after_handler_failover_unchanged_400_retry_reuses_B_gen2", func(t *testing.T) {
		ctx := context.Background()
		c, rec := newGinContextWithAPIKey(t, "/v1/messages", http.Header{
			"User-Agent":               {"claude-cli/2.1.332 (external, cli)"},
			"X-Claude-Code-Session-Id": {rawSID},
		}, 522)
		parsed, err := ParseGatewayRequest(NewRequestBodyRef([]byte(body)), PlatformAnthropic)
		require.NoError(t, err)

		accA := newOAuthAccountWithVersion(5211, strings.Repeat("5c", 32), "r31-fa", "2.1.332", nil)
		accB := newOAuthAccountWithVersion(5212, strings.Repeat("5d", 32), "r31-fb", "2.1.332", nil)
		cache := newHardeningIdentityCache()
		other := NewIdentityService(cache)
		key := ExtractRawOAuthSessionIdentity(c, []byte(body), parsed).ClientSessionKey
		require.Equal(t, int64(1), advanceShared(t, other, key, accA).Gen)

		upstream := &scriptedClaudeUpstream{
			handler: func(idx int, _ *http.Request, _ []byte) (*http.Response, error) {
				if idx == 0 {
					return jsonResponse(http.StatusBadRequest, `{"type":"error","error":{"type":"invalid_request_error","message":"messages.1.content.0: Invalid signature in thinking block"}}`), nil
				}
				return makeJSONMessageResponse("msg_r31_failover_ok"), nil
			},
		}
		gw := newTestGatewayServiceForHardening(t, cache, upstream, true, false)
		gw.ObserveClaudeOAuthSessionBinding(ctx, c, []byte(body), parsed)
		failoverCtx := WithPrevAttemptedAccountID(WithAccountSwitchCount(ctx, 1, false), accA.ID)
		_, err = gw.Forward(failoverCtx, c, accB, parsed)
		require.NoError(t, err)
		require.Equal(t, http.StatusOK, rec.Code)
		require.Len(t, upstream.requests, 2)
		require.Equal(t,
			getHeaderRaw(upstream.requests[0].Header, "X-Claude-Code-Session-Id"),
			getHeaderRaw(upstream.requests[1].Header, "X-Claude-Code-Session-Id"),
		)
		stored, err := other.ObserveOutboundSession(ctx, key)
		require.NoError(t, err)
		require.Equal(t, int64(2), stored.Gen, "in-service 400 retry must stay on B/gen2 rather than force-rotating to gen3")
	})
}

// ============================================================================
// R3-2 · Explicit ExpectedAbsent, Cross-Recreation VersionToken, Disallow Same-Account Convergence
// ============================================================================

func TestR3_2_InMemoryAndServiceCAS_AbsentExpiryAndForcedRotation(t *testing.T) {
	t.Run("service_dual_cold_start_miss_delayed_A_must_not_clobber_B_gen1", func(t *testing.T) {
		const (
			rawSID = "31415926-5358-4793-8384-626433832796"
			raw    = `{"model":"claude-opus-5-5","max_tokens":64,"messages":[{"role":"user","content":"question"}]}`
		)
		ctx := context.Background()
		accA := newOAuthAccountWithVersion(5301, strings.Repeat("6a", 32), "r32-a", "2.1.332", nil)
		accB := newOAuthAccountWithVersion(5302, strings.Repeat("6b", 32), "r32-b", "2.1.332", nil)
		hdr := http.Header{
			"User-Agent":               {"claude-cli/2.1.332 (external, cli)"},
			"X-Claude-Code-Session-Id": {rawSID},
		}
		cA, _ := newGinContextWithAPIKey(t, "/v1/messages", hdr, 531)
		cB, _ := newGinContextWithAPIKey(t, "/v1/messages", hdr, 531)
		cache := newHardeningIdentityCache()
		upstream := &scriptedClaudeUpstream{
			handler: func(_ int, _ *http.Request, _ []byte) (*http.Response, error) {
				return makeJSONMessageResponse("msg_r32_first"), nil
			},
		}
		gw := newTestGatewayServiceForHardening(t, cache, upstream, true, false)
		parsedA, err := ParseGatewayRequest(NewRequestBodyRef([]byte(raw)), PlatformAnthropic)
		require.NoError(t, err)
		parsedB, err := ParseGatewayRequest(NewRequestBodyRef([]byte(raw)), PlatformAnthropic)
		require.NoError(t, err)

		// Both A and B observe a missing key (ExpectedAbsent=true)
		gw.ObserveClaudeOAuthSessionBinding(ctx, cA, []byte(raw), parsedA)
		gw.ObserveClaudeOAuthSessionBinding(ctx, cB, []byte(raw), parsedB)

		// B commits gen1 first
		_, err = gw.Forward(ctx, cB, accB, parsedB)
		require.NoError(t, err)

		// Delayed A MUST conflict and NOT overwrite B/gen1 with A/gen2
		_, err = gw.Forward(ctx, cA, accA, parsedA)
		require.ErrorIs(t, err, ErrOutboundSessionConflict)
		require.Len(t, upstream.requests, 1)

		stored, err := gw.identityService.ObserveOutboundSession(ctx, claudeOAuthRawSessionIdentityFrom(cB).ClientSessionKey)
		require.NoError(t, err)
		require.NotNil(t, stored)
		require.Equal(t, accB.ID, stored.AccountID)
		require.Equal(t, int64(1), stored.Gen)
	})

	t.Run("in_memory_expiry_recreation_forced_rotation_and_cross_account_convergence", func(t *testing.T) {
		store := make(map[string]*OutboundSessionBinding)
		var mu sync.Mutex
		const (
			sid1 = "11111111-1111-4111-8111-111111111111"
			sid2 = "22222222-2222-4222-8222-222222222222"
			sid3 = "33333333-3333-4333-8333-333333333333"
			sid4 = "44444444-4444-4444-8444-444444444444"
		)

		// 1. Expiration & recreation: A/gen1(V1) expires -> fresh A/gen1(V2) -> stale (A,1,V1)->B conflicts!
		r1, err := ResolveAndBindOutboundSessionInMemory(&mu, store, "k_exp", 101, sid1, sid2, OutboundSessionResolveOptions{ExpectedAbsent: true})
		require.NoError(t, err)
		before := GetOutboundSessionBindingInMemory(&mu, store, "k_exp")
		require.Equal(t, r1.VersionToken, before.VersionToken)

		delete(store, "k_exp")
		fresh, err := ResolveAndBindOutboundSessionInMemory(&mu, store, "k_exp", 101, sid2, sid3, OutboundSessionResolveOptions{ExpectedAbsent: true})
		require.NoError(t, err)
		require.NotEqual(t, before.VersionToken, fresh.VersionToken)

		_, err = ResolveAndBindOutboundSessionInMemory(&mu, store, "k_exp", 202, sid3, sid4, OutboundSessionResolveOptions{
			ExpectedAccountID:    before.AccountID,
			ExpectedGen:          before.Gen,
			ExpectedVersionToken: before.VersionToken,
		})
		require.ErrorIs(t, err, ErrOutboundSessionConflict)

		// 2. Forced same-account rotation B/gen1 -> B/gen2: stale B/gen1 retry MUST conflict!
		_, err = ResolveAndBindOutboundSessionInMemory(&mu, store, "k_force", 202, sid1, sid2, OutboundSessionResolveOptions{})
		require.NoError(t, err)
		bBefore := GetOutboundSessionBindingInMemory(&mu, store, "k_force")
		bAfter, err := ResolveAndBindOutboundSessionInMemory(&mu, store, "k_force", 202, sid2, sid3, OutboundSessionResolveOptions{
			ForceRotate:          true,
			ExpectedAccountID:    bBefore.AccountID,
			ExpectedGen:          bBefore.Gen,
			ExpectedVersionToken: bBefore.VersionToken,
		})
		require.NoError(t, err)
		require.Equal(t, int64(2), bAfter.Gen)

		_, err = ResolveAndBindOutboundSessionInMemory(&mu, store, "k_force", 202, sid3, sid4, OutboundSessionResolveOptions{
			ExpectedAccountID:    bBefore.AccountID,
			ExpectedGen:          bBefore.Gen,
			ExpectedVersionToken: bBefore.VersionToken,
		})
		require.ErrorIs(t, err, ErrOutboundSessionConflict)

		// 3. Normal concurrent A/gen1(V1) -> B converges and valid bounce-back B/gen2(V2) -> A/gen3(V3) succeeds
		a1, err := ResolveAndBindOutboundSessionInMemory(&mu, store, "k_conv", 101, sid1, sid2, OutboundSessionResolveOptions{})
		require.NoError(t, err)
		opts := OutboundSessionResolveOptions{ExpectedAccountID: 101, ExpectedGen: a1.Gen, ExpectedVersionToken: a1.VersionToken}
		b2a, err := ResolveAndBindOutboundSessionInMemory(&mu, store, "k_conv", 202, sid1, sid2, opts)
		require.NoError(t, err)
		b2b, err := ResolveAndBindOutboundSessionInMemory(&mu, store, "k_conv", 202, sid1, sid3, opts)
		require.NoError(t, err)
		require.Equal(t, b2a, b2b)
		require.True(t, b2a.AccountSwitched)

		a3, err := ResolveAndBindOutboundSessionInMemory(&mu, store, "k_conv", 101, sid1, sid4, OutboundSessionResolveOptions{
			ExpectedAccountID:    202,
			ExpectedGen:          b2a.Gen,
			ExpectedVersionToken: b2a.VersionToken,
		})
		require.NoError(t, err)
		require.Equal(t, int64(3), a3.Gen)
		require.True(t, a3.AccountSwitched)
		require.NotEqual(t, b2a.VersionToken, a3.VersionToken)
	})
}

// ============================================================================
// R3-3 · Strict Printable ASCII SID / VersionToken & Raw Integer Grammar in Go
// ============================================================================

func TestR3_3_GoBindingJSONStrictASCIISIDAndIntegerValidation(t *testing.T) {
	require.False(t, IsValidOutboundSessionID("\u00a0"))
	require.False(t, IsValidOutboundSessionID("\u3000"))
	require.False(t, IsValidOutboundSessionID("abc\u00a0def"))
	require.False(t, IsValidOutboundSessionID("   "))
	require.False(t, IsValidOutboundSessionID("a b"))
	require.False(t, IsValidOutboundSessionID(strings.Repeat("a", 129)))
	require.True(t, IsValidOutboundSessionID("31415926-5358-4793-8384-626433832795"))

	badJSONs := []string{
		`{"account_id":"101","session_id":"\u00a0","gen":"1"}`,
		`{"account_id":"101","session_id":"valid-sid","gen":1.00000000000000001}`,
		`{"account_id":"101","session_id":"valid-sid","gen":1.5}`,
		`{"account_id":9007199254740993,"session_id":"valid-sid","gen":"1"}`,
		`{"account_id":"101","session_id":"valid-sid","gen":"1","version_token":"\u00a0"}`,
	}
	for _, raw := range badJSONs {
		var b OutboundSessionBinding
		require.Error(t, json.Unmarshal([]byte(raw), &b), "raw=%s must fail Go UnmarshalJSON", raw)
	}

	var good OutboundSessionBinding
	require.NoError(t, json.Unmarshal([]byte(`{"account_id":"9007199254740993","session_id":"valid-sid","gen":"2","version_token":"v-tok-1"}`), &good))
	require.Equal(t, int64(9007199254740993), good.AccountID)
	require.Equal(t, int64(2), good.Gen)
	require.Equal(t, "v-tok-1", good.VersionToken)
}

// ============================================================================
// R3-4 · MPT=true Cold Unverified Short CountTokens Must Never Restore Old Metadata
// ============================================================================

func TestR3_4_MPTColdStartCountTokensNeverRestoresLostPassthrough(t *testing.T) {
	const (
		clientSID = "31415926-5358-4793-8384-626433832799"
		firstTurn = `[{"role":"user","content":"initial question"}]`
		history   = `[{"role":"user","content":"initial question"},{"role":"assistant","content":"answer"},{"role":"user","content":"follow up"}]`
	)

	for _, bAccountUUID := range []string{"review-b", ""} {
		t.Run("b_account_uuid_"+bAccountUUID, func(t *testing.T) {
			ctx := context.Background()
			accA := newOAuthAccountWithVersion(5401, strings.Repeat("aa", 32), "", "2.1.332", nil)
			accB := newOAuthAccountWithVersion(5402, strings.Repeat("bb", 32), bAccountUUID, "2.1.332", nil)
			cache := newHardeningIdentityCache()
			upstream := &scriptedClaudeUpstream{
				handler: func(i int, req *http.Request, _ []byte) (*http.Response, error) {
					if strings.HasSuffix(req.URL.Path, "/count_tokens") {
						return jsonResponse(http.StatusOK, `{"input_tokens":30}`), nil
					}
					return makeJSONMessageResponse(fmt.Sprintf("msg_r34_%d", i)), nil
				},
			}
			gw := newTestGatewayServiceForHardening(t, cache, upstream, true, true)
			inbound := FormatMetadataUserID(strings.Repeat("aa", 32), "", clientSID, "2.1.332")

			send := func(acc *Account, path, messages string) (*http.Request, string, *claudeOAuthAttemptSessionState) {
				t.Helper()
				raw := []byte(fmt.Sprintf(`{"model":"claude-opus-5-5","max_tokens":64,"metadata":{"user_id":%q},"messages":%s}`, inbound, messages))
				c, _ := newGinContextWithAPIKey(t, path, http.Header{
					"User-Agent":               {"claude-cli/2.1.332 (external, cli)"},
					"X-Claude-Code-Session-Id": {clientSID},
				}, 541)
				p, err := ParseGatewayRequest(NewRequestBodyRef(raw), PlatformAnthropic)
				require.NoError(t, err)
				gw.ObserveClaudeOAuthSessionBinding(ctx, c, raw, p)
				if strings.HasSuffix(path, "/count_tokens") {
					require.NoError(t, gw.ForwardCountTokens(ctx, c, acc, p))
				} else {
					_, err = gw.Forward(ctx, c, acc, p)
					require.NoError(t, err)
				}
				idx := len(upstream.requests) - 1
				return upstream.requests[idx], gjson.GetBytes(upstream.bodies[idx], "metadata.user_id").String(), claudeOAuthAttemptSessionFrom(c)
			}

			// 1. Single-turn Messages on A (empty account_uuid) -> gen=1 passthrough
			_, oldUID, first := send(accA, "/v1/messages", firstTurn)
			require.Equal(t, inbound, oldUID)
			require.Equal(t, int64(1), first.Gen)

			// 2. Switch to B -> gen=2
			_, _, switched := send(accB, "/v1/messages", history)
			require.Equal(t, int64(2), switched.Gen)

			// 3. Clear Redis session binding
			cache.mu.Lock()
			clear(cache.sessionBindings)
			cache.mu.Unlock()

			// 4. Short 1-turn CountTokens to B with old inbound SID -> MUST rotate (gen=2), NEVER restore old raw metadata/SID!
			ctReq, countUID, countState := send(accB, "/v1/messages/count_tokens", firstTurn)
			require.Equal(t, int64(2), countState.Gen, "cold CountTokens must never establish gen=1 passthrough")
			require.NotEqual(t, inbound, countUID)
			countParsed := ParseMetadataUserID(countUID)
			require.NotNil(t, countParsed)
			require.NotEqual(t, clientSID, countParsed.SessionID)
			require.Equal(t, countParsed.SessionID, getHeaderRaw(ctReq.Header, "X-Claude-Code-Session-Id"))

			// 5. Following multi-turn Messages to B -> hits B/gen2, NEVER restores old raw metadata/SID!
			msgReq, followerUID, follower := send(accB, "/v1/messages", history)
			require.Equal(t, int64(2), follower.Gen)
			require.NotEqual(t, inbound, followerUID)
			followerParsed := ParseMetadataUserID(followerUID)
			require.NotNil(t, followerParsed)
			require.Equal(t, countParsed.SessionID, followerParsed.SessionID)
			require.NotEqual(t, clientSID, followerParsed.SessionID)
			require.Equal(t, followerParsed.SessionID, getHeaderRaw(msgReq.Header, "X-Claude-Code-Session-Id"))
		})
	}
}

// ============================================================================
// R3-5 · Verified Header-Only X-Claude-Code-Prev-Message-Id Bidirectional Ownership
// ============================================================================

func TestR3_5_HeaderOnlyPreviousMessageIDBidirectionalOwnership(t *testing.T) {
	ctx := context.Background()
	accA := newOAuthAccountWithVersion(5501, strings.Repeat("7a", 32), "r35-a", "2.1.332", nil)
	accB := newOAuthAccountWithVersion(5502, strings.Repeat("7b", 32), "r35-b", "2.1.332", nil)
	const (
		apiKeyID = 551
		rawSID   = "31415926-5358-4793-8384-626433832797"
		single   = `[{"role":"user","content":"q"}]`
		history  = `[{"role":"user","content":"q"},{"role":"assistant","content":"a"},{"role":"user","content":"follow"}]`
		msgA     = "msg_r35_owned_by_a"
		msgB     = "msg_r35_owned_by_b"
	)
	inboundUID := FormatMetadataUserID(strings.Repeat("7d", 32), "r35-a", rawSID, "2.1.332")

	for _, mpt := range []bool{false, true} {
		t.Run(fmt.Sprintf("MPT_%t", mpt), func(t *testing.T) {
			cache := newHardeningIdentityCache()
			upstream := &scriptedClaudeUpstream{
				handler: func(i int, req *http.Request, _ []byte) (*http.Response, error) {
					if strings.HasSuffix(req.URL.Path, "/count_tokens") {
						return jsonResponse(http.StatusOK, `{"input_tokens":42}`), nil
					}
					if i == 0 {
						return makeJSONMessageResponse(msgA), nil
					}
					return makeJSONMessageResponse(msgB), nil
				},
			}
			gw := newTestGatewayServiceForHardening(t, cache, upstream, true, mpt)

			send := func(acc *Account, path, messages string, prevHeaders []string) (*http.Request, []byte, *claudeOAuthAttemptSessionState) {
				t.Helper()
				raw := []byte(fmt.Sprintf(`{"model":"claude-opus-5-5","max_tokens":64,"metadata":{"user_id":%q},"messages":%s}`, inboundUID, messages))
				hdr := http.Header{
					"User-Agent":               {"claude-cli/2.1.332 (external, cli)"},
					"X-Claude-Code-Session-Id": {rawSID},
				}
				if len(prevHeaders) > 0 {
					hdr["X-Claude-Code-Prev-Message-Id"] = prevHeaders
				}
				c, _ := newGinContextWithAPIKey(t, path, hdr, apiKeyID)
				parsed, err := ParseGatewayRequest(NewRequestBodyRef(raw), PlatformAnthropic)
				require.NoError(t, err)
				gw.ObserveClaudeOAuthSessionBinding(ctx, c, raw, parsed)
				if strings.HasSuffix(path, "/count_tokens") {
					require.NoError(t, gw.ForwardCountTokens(ctx, c, acc, parsed))
				} else {
					_, err = gw.Forward(ctx, c, acc, parsed)
					require.NoError(t, err)
				}
				idx := len(upstream.requests) - 1
				return upstream.requests[idx], upstream.bodies[idx], claudeOAuthAttemptSessionFrom(c)
			}

			// Turn 1 on A records msgA -> A; Turn 2 switches to B and records msgB -> B
			_, _, stA := send(accA, "/v1/messages", single, nil)
			require.Equal(t, int64(1), stA.Gen)
			_, _, stB := send(accB, "/v1/messages", history, []string{msgA})
			require.Equal(t, int64(2), stB.Gen)

			for _, path := range []string{"/v1/messages", "/v1/messages/count_tokens"} {
				t.Run(strings.TrimPrefix(path, "/v1/"), func(t *testing.T) {
					// B's own verified header-only X-Claude-Code-Prev-Message-Id MUST pass through outbound!
					reqOwn, _, _ := send(accB, path, history, []string{msgB})
					require.Equal(t, msgB, getHeaderRaw(reqOwn.Header, "X-Claude-Code-Prev-Message-Id"),
						"verified same-account header-only X-Claude-Code-Prev-Message-Id must be forwarded outbound")

					// Foreign A's header-only ID MUST be stripped
					reqForeign, _, _ := send(accB, path, history, []string{msgA})
					require.Empty(t, getHeaderRaw(reqForeign.Header, "X-Claude-Code-Prev-Message-Id"))

					// Unknown header-only ID MUST be stripped
					reqUnknown, _, _ := send(accB, path, history, []string{"msg_unknown_owner"})
					require.Empty(t, getHeaderRaw(reqUnknown.Header, "X-Claude-Code-Prev-Message-Id"))

					// Conflicting duplicate headers MUST be stripped
					reqDup, _, _ := send(accB, path, history, []string{msgB, msgA})
					require.Empty(t, getHeaderRaw(reqDup.Header, "X-Claude-Code-Prev-Message-Id"))
				})
			}
		})
	}
}

// ============================================================================
// R3-6 · Responses previous_response_id Anchor Read & Write Errors Fail-Closed
// ============================================================================

type r3FailingAnchorCache struct {
	*hardeningIdentityCache
	failNextRead  bool
	failNextWrite bool
}

func (c *r3FailingAnchorCache) GetResponsesSessionAnchor(ctx context.Context, key string) (string, bool, error) {
	if c.failNextRead {
		c.failNextRead = false
		return "", false, errors.New("simulated Redis anchor GET failure")
	}
	return c.hardeningIdentityCache.GetResponsesSessionAnchor(ctx, key)
}

func (c *r3FailingAnchorCache) SetResponsesSessionAnchor(ctx context.Context, key, value string, ttl time.Duration) error {
	if c.failNextWrite {
		c.failNextWrite = false
		return errors.New("simulated Redis anchor SET failure")
	}
	return c.hardeningIdentityCache.SetResponsesSessionAnchor(ctx, key, value, ttl)
}

func TestR3_6_ResponsesAnchorReadWriteFailClosed(t *testing.T) {
	ctx := context.Background()
	accA := newOAuthAccountWithVersion(5601, strings.Repeat("8a", 32), "r36-a", "2.1.332", nil)
	cache := &r3FailingAnchorCache{hardeningIdentityCache: newHardeningIdentityCache()}
	upstream := &scriptedClaudeUpstream{
		handler: func(i int, _ *http.Request, _ []byte) (*http.Response, error) {
			return makeSSEMessageResponse(fmt.Sprintf("msg_r36_%d", i+1)), nil
		},
	}
	gw := newTestGatewayServiceForHardening(t, cache, upstream, true, false)

	callResponses := func(apiKey int64, stream bool, prevRespID string) (int, string, string, error) {
		payload := map[string]any{
			"model":  "claude-opus-5-5",
			"input":  "hello",
			"stream": stream,
		}
		if prevRespID != "" {
			payload["previous_response_id"] = prevRespID
		}
		raw, err := json.Marshal(payload)
		require.NoError(t, err)
		c, rec := newGinContextWithAPIKey(t, "/v1/responses", http.Header{"User-Agent": {"resp-client/1.0"}}, apiKey)
		gw.ObserveClaudeOAuthSessionBinding(ctx, c, raw, nil)
		_, err = gw.ForwardAsResponses(ctx, c, accA, raw, nil)
		respID := gjson.GetBytes(rec.Body.Bytes(), "id").String()
		return rec.Code, rec.Body.String(), respID, err
	}

	// 1. Healthy turn 1 establishes a response ID and anchor
	code1, body1, respID1, err := callResponses(561, false, "")
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, code1, body1)
	require.NotEmpty(t, respID1)

	// 2. Simulated Redis GET error while resolving previous_response_id -> ErrOutboundSessionUnavailable, ZERO upstream calls!
	cache.failNextRead = true
	upstreamBefore := len(upstream.requests)
	_, _, _, err = callResponses(561, true, respID1)
	require.ErrorIs(t, err, ErrOutboundSessionUnavailable)
	require.Len(t, upstream.requests, upstreamBefore, "anchor GET failure must fail closed with zero upstream calls")

	// 3. Simulated Redis SET error on non-streaming Responses -> ErrOutboundSessionUnavailable, HTTP 503 (never 200 with response_id!)
	cache.failNextWrite = true
	codeNonStream, bodyNonStream, _, err := callResponses(562, false, "")
	require.ErrorIs(t, err, ErrOutboundSessionUnavailable)
	require.Equal(t, http.StatusServiceUnavailable, codeNonStream, bodyNonStream)
	require.Empty(t, gjson.Get(bodyNonStream, "id").String(), "non-streaming anchor write failure must not publish a response id")

	// 4. Simulated Redis SET error on streaming Responses -> ErrOutboundSessionUnavailable, emits response.failed,
	//    NEVER forwards response.created / response.completed with unpersisted response.id!
	cache.failNextWrite = true
	_, bodyStream, _, err := callResponses(563, true, "")
	require.ErrorIs(t, err, ErrOutboundSessionUnavailable)
	require.Contains(t, bodyStream, "event: response.failed", bodyStream)
	require.Contains(t, bodyStream, `"status":"failed"`, bodyStream)
	require.Contains(t, bodyStream, `"code":"service_unavailable"`, bodyStream)
	require.NotContains(t, bodyStream, "event: response.created", "must not forward response.created when anchor persistence fails")
	require.NotContains(t, bodyStream, "event: response.completed", "must not forward response.completed when anchor persistence fails")
	require.NotContains(t, bodyStream, "msg_r36_", "must not leak unpersisted upstream message/response id")
}

// ============================================================================
// N1 · gateway_claude_version_prompt Strict Billing Header Prefix Boundary
// ============================================================================

func TestN1_VersionPromptStrictBillingHeaderBoundary(t *testing.T) {
	const (
		note           = "x-anthropic-billing-header-note: cc_version=2.1.332.abc; cc_entrypoint=cli;"
		customIdentity = "You are Claude Code for an internal project."
	)
	require.False(t, isClaudeVersionBillingBlock(note))
	require.True(t, isClaudeVersionBillingBlock("x-anthropic-billing-header: cc_version=2.1.332.abc; cc_entrypoint=cli;"))

	body := []byte(fmt.Sprintf(
		`{"model":"claude-opus-5-5","max_tokens":64,"system":[{"type":"text","text":%q},{"type":"text","text":%q}],"messages":[{"role":"user","content":"hi"}]}`,
		note, customIdentity,
	))
	profile := claude.VersionProfile{
		Version:        "2.1.332",
		IdentityPrompt: "profile identity fixture",
		Variants:       []claude.PromptVariant{{Prompt: "profile prompt fixture"}},
	}
	got := applyClaudeVersionSystemPrompt(body, profile, "claude-opus-5-5")
	require.Equal(t, note, gjson.GetBytes(got, "system.0.text").String())
	require.Equal(t, customIdentity, gjson.GetBytes(got, "system.1.text").String(),
		"version-prompt path must not misclassify x-anthropic-billing-header-note as billing marker")

	// Also verify non-passthrough API-key buildUpstreamRequest path preserves custom adjacent text block
	apiKeyAcc := &Account{
		ID:       5701,
		Platform: PlatformAnthropic,
		Type:     AccountTypeAPIKey,
		Extra:    map[string]any{"claude_cli_version": "2.1.332"},
	}
	gw := newTestGatewayServiceForHardening(t, newHardeningIdentityCache(), &scriptedClaudeUpstream{}, true, false)
	c, _ := newGinContextWithAPIKey(t, "/v1/messages", http.Header{"User-Agent": {"custom-sdk/1.0"}}, 571)
	_, wireBody, err := gw.buildUpstreamRequest(context.Background(), c, apiKeyAcc, body, "sk-ant-test", "apikey", "claude-opus-5-5", false, false)
	require.NoError(t, err)
	require.Equal(t, note, gjson.GetBytes(wireBody, "system.0.text").String())
	require.Equal(t, customIdentity, gjson.GetBytes(wireBody, "system.1.text").String())
}

// Keep unused-time guard clean if helper tests expand.
var _ = time.Second
