//go:build unit

package service

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/Wei-Shaw/sub2api/internal/pkg/tlsfingerprint"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

// ============================================================================
// R2-3 · Same-Account B->B Retry Validates Shared CAS State & Rejects Stale Gen
// ============================================================================

func TestR2_3_SameAccountBToBRetryValidatesSharedStateAndRejectsStaleGen(t *testing.T) {
	cache := newHardeningIdentityCache()
	gw := newTestGatewayServiceForHardening(t, cache, &recordingTLSUpstream{}, true, false)

	accA := newOAuthAccountWithVersion(1001, strings.Repeat("4a", 32), "r23-a", "2.1.332", nil)
	accB := newOAuthAccountWithVersion(1002, strings.Repeat("4b", 32), "r23-b", "2.1.332", nil)

	hdrs := http.Header{"X-Claude-Code-Session-Id": {"aba24242-1111-4222-8333-444444444444"}}
	c1, _ := newGinContextWithAPIKey(t, "/v1/messages", hdrs, 108)
	c2, _ := newGinContextWithAPIKey(t, "/v1/messages", hdrs, 108)
	c3, _ := newGinContextWithAPIKey(t, "/v1/messages", hdrs, 108)
	ctx := context.Background()

	resolve := func(c *gin.Context, acc *Account, prev int64) (*claudeOAuthAttemptSessionState, error) {
		resetClaudeOAuthAttemptState(c)
		reqCtx := ctx
		if prev != 0 {
			reqCtx = WithPrevAttemptedAccountID(reqCtx, prev)
		}
		return gw.resolveClaudeOAuthAttemptSession(reqCtx, c, acc, nil, nil)
	}

	// Request 1: A/gen1 -> failover to B/gen2
	sA1, err := resolve(c1, accA, 0)
	require.NoError(t, err)
	require.Equal(t, int64(1), sA1.Gen)

	sB2, err := resolve(c1, accB, accA.ID)
	require.NoError(t, err)
	require.Equal(t, int64(2), sB2.Gen)
	require.True(t, sB2.AccountSwitched)

	// Sub-case 1: No external interference -> B->B retry validates shared B/gen2, reuses sid_B and keeps AccountSwitched=true.
	sB2Retry, err := resolve(c1, accB, accB.ID)
	require.NoError(t, err)
	require.Equal(t, sB2.OutboundSession, sB2Retry.OutboundSession)
	require.Equal(t, int64(2), sB2Retry.Gen)
	require.True(t, sB2Retry.AccountSwitched, "B->B retry after A->B must preserve AccountSwitched=true")

	// External Request 2 & 3 advance shared state: B/gen2 -> A/gen3 -> B/gen4
	sA3, err := resolve(c2, accA, 0)
	require.NoError(t, err)
	require.Equal(t, int64(3), sA3.Gen)

	sB4, err := resolve(c3, accB, 0)
	require.NoError(t, err)
	require.Equal(t, int64(4), sB4.Gen)
	require.NotEqual(t, sB2.OutboundSession, sB4.OutboundSession)

	// Sub-case 2: Request 1 retries B->B expecting B/gen2 after Redis moved to B/gen4 -> MUST fail with ErrOutboundSessionConflict!
	_, staleErr := resolve(c1, accB, accB.ID)
	require.ErrorIs(t, staleErr, ErrOutboundSessionConflict, "B->B retry must validate shared state and reject stale gen2 after gen4 committed")
}

func TestR2_3_InMemoryCASDelayedAConvergenceAndValidSwitchBack(t *testing.T) {
	store := make(map[string]*OutboundSessionBinding)
	var mu sync.Mutex

	const (
		sidA1 = "11111111-1111-4111-8111-111111111111"
		sidB1 = "22222222-2222-4222-8222-222222222222"
		sidB2 = "33333333-3333-4333-8333-333333333333"
		sidA3 = "44444444-4444-4444-8444-444444444444"
	)

	// Establish A/gen1
	r1, err := ResolveAndBindOutboundSessionInMemory(&mu, store, "k1", 11, sidA1, sidB1, OutboundSessionResolveOptions{})
	require.NoError(t, err)
	require.Equal(t, int64(1), r1.Gen)

	// Concurrent dual A/gen1 -> B switches converge to SAME B/gen2 with switched=true for both
	rB1, err := ResolveAndBindOutboundSessionInMemory(&mu, store, "k1", 22, sidA1, sidB1, OutboundSessionResolveOptions{
		ExpectedAccountID: 11, ExpectedGen: 1, ExpectedVersionToken: r1.VersionToken,
	})
	require.NoError(t, err)
	require.Equal(t, int64(2), rB1.Gen)
	require.True(t, rB1.AccountSwitched)

	rB2, err := ResolveAndBindOutboundSessionInMemory(&mu, store, "k1", 22, sidA1, sidB2, OutboundSessionResolveOptions{
		ExpectedAccountID: 11, ExpectedGen: 1, ExpectedVersionToken: r1.VersionToken,
	})
	require.NoError(t, err)
	require.Equal(t, rB1.SessionID, rB2.SessionID)
	require.Equal(t, int64(2), rB2.Gen)
	require.True(t, rB2.AccountSwitched)

	// Delayed A holding expected=A/gen1 is rejected without touching B/gen2
	_, err = ResolveAndBindOutboundSessionInMemory(&mu, store, "k1", 11, sidA1, sidA3, OutboundSessionResolveOptions{
		ExpectedAccountID: 11, ExpectedGen: 1, ExpectedVersionToken: r1.VersionToken,
	})
	require.ErrorIs(t, err, ErrOutboundSessionConflict)
	require.Equal(t, int64(22), store["k1"].AccountID)
	require.Equal(t, int64(2), store["k1"].Gen)

	// Valid switch-back B/gen2 -> A after observing B/gen2 succeeds with A/gen3
	rA3, err := ResolveAndBindOutboundSessionInMemory(&mu, store, "k1", 11, sidA1, sidA3, OutboundSessionResolveOptions{
		ExpectedAccountID: 22, ExpectedGen: 2, ExpectedVersionToken: rB1.VersionToken,
	})
	require.NoError(t, err)
	require.Equal(t, int64(3), rA3.Gen)
	require.Equal(t, sidA3, rA3.SessionID)
	require.True(t, rA3.AccountSwitched)
}

// ============================================================================
// R2-5 · Cross-Request Follower previous_message_id Ownership & Passthrough Expiry
// ============================================================================

type scriptedClaudeUpstream struct {
	mu       sync.Mutex
	requests []*http.Request
	bodies   [][]byte
	handler  func(callIdx int, req *http.Request, body []byte) (*http.Response, error)
}

func (u *scriptedClaudeUpstream) Do(req *http.Request, _ string, _ int64, _ int) (*http.Response, error) {
	return u.record(req)
}

func (u *scriptedClaudeUpstream) DoWithTLS(req *http.Request, _ string, _ int64, _ int, _ *tlsfingerprint.Profile) (*http.Response, error) {
	return u.record(req)
}

func (u *scriptedClaudeUpstream) record(req *http.Request) (*http.Response, error) {
	var bodyBytes []byte
	if req.Body != nil {
		bodyBytes, _ = io.ReadAll(req.Body)
	}
	u.mu.Lock()
	idx := len(u.requests)
	u.requests = append(u.requests, req.Clone(req.Context()))
	u.bodies = append(u.bodies, bodyBytes)
	h := u.handler
	u.mu.Unlock()
	if h != nil {
		return h(idx, req, bodyBytes)
	}
	return makeSSEMessageResponse(fmt.Sprintf("msg_auto_%d", idx)), nil
}

func makeSSEMessageResponse(msgID string) *http.Response {
	sse := fmt.Sprintf(
		"event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":%q,\"type\":\"message\",\"role\":\"assistant\",\"model\":\"claude-opus-5-5\",\"content\":[],\"usage\":{\"input_tokens\":10,\"output_tokens\":1}}}\n\n"+
			"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n"+
			"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"ok\"}}\n\n"+
			"event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n"+
			"event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":2}}\n\n"+
			"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
		msgID,
	)
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": []string{"text/event-stream"}},
		Body:       io.NopCloser(strings.NewReader(sse)),
	}
}

func makeJSONMessageResponse(msgID string) *http.Response {
	payload := fmt.Sprintf(`{"id":%q,"type":"message","role":"assistant","model":"claude-opus-5-5","content":[{"type":"text","text":"ok"}],"stop_reason":"end_turn","usage":{"input_tokens":10,"output_tokens":2}}`, msgID)
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader(payload)),
	}
}

func TestR2_5_FollowerPreviousMessageIDOwnershipAndPassthroughExpiry(t *testing.T) {
	const clientSID = "aba24242-1111-4222-8333-444444444444"

	for _, mpt := range []bool{false, true} {
		t.Run(fmt.Sprintf("metadata_passthrough_%t", mpt), func(t *testing.T) {
			cache := newHardeningIdentityCache()
			accA := newOAuthAccountWithVersion(1001, strings.Repeat("4a", 32), "r25-uuid-a", "2.1.332", nil)
			accB := newOAuthAccountWithVersion(1002, strings.Repeat("4b", 32), "r25-uuid-b", "2.1.332", nil)

			upstream := &scriptedClaudeUpstream{
				handler: func(idx int, req *http.Request, _ []byte) (*http.Response, error) {
					if strings.Contains(req.URL.Path, "count_tokens") {
						return &http.Response{
							StatusCode: http.StatusOK,
							Header:     http.Header{"Content-Type": []string{"application/json"}},
							Body:       io.NopCloser(strings.NewReader(`{"input_tokens":42}`)),
						}, nil
					}
					switch idx {
					case 0:
						return makeSSEMessageResponse("msg_owned_by_a_1"), nil
					case 1:
						return makeSSEMessageResponse("msg_owned_by_b_1"), nil
					case 4:
						return makeJSONMessageResponse("msg_owned_by_b_nonstream"), nil
					default:
						return makeSSEMessageResponse(fmt.Sprintf("msg_b_extra_%d", idx)), nil
					}
				},
			}
			gw := newTestGatewayServiceForHardening(t, cache, upstream, true, mpt)

			// Client UID matching Account A for Turn 1 fresh passthrough eligibility
			clientUID := FormatMetadataUserID(strings.Repeat("7d", 32), "r25-uuid-a", clientSID, "2.1.332")

			send := func(acc *Account, path string, stream bool, prevBodyID, prevHdrID string, multiTurn bool) (*http.Request, []byte, *claudeOAuthAttemptSessionState) {
				msgs := `[{"role":"user","content":"hello"}]`
				if multiTurn {
					msgs = `[{"role":"user","content":"turn 1"},{"role":"assistant","content":[{"type":"text","text":"ans"}]},{"role":"user","content":"turn 2"}]`
				}
				diagPart := ""
				if prevBodyID != "" {
					diagPart = fmt.Sprintf(`,"diagnostics":{"previous_message_id":%q}`, prevBodyID)
				}
				streamPart := ""
				if stream && !strings.HasSuffix(path, "/count_tokens") {
					streamPart = `,"stream":true`
				}
				body := []byte(fmt.Sprintf(
					`{"model":"claude-opus-5-5","max_tokens":64%s,"metadata":{"user_id":%q}%s,"system":[{"type":"text","text":"x-anthropic-billing-header: cc_version=2.1.332.abc; cc_entrypoint=cli;"},{"type":"text","text":"You are Claude Code, Anthropic's official CLI for Claude."}],"messages":%s}`,
					streamPart, clientUID, diagPart, msgs,
				))
				hdrs := http.Header{
					"User-Agent":               {"claude-cli/2.1.332 (external, cli)"},
					"X-Claude-Code-Session-Id": {clientSID},
				}
				if prevHdrID != "" {
					hdrs.Set("X-Claude-Code-Prev-Message-Id", prevHdrID)
				}
				c, _ := newGinContextWithAPIKey(t, path, hdrs, 108)
				parsed, err := ParseGatewayRequest(NewRequestBodyRef(body), PlatformAnthropic)
				require.NoError(t, err)
				if strings.HasSuffix(path, "/count_tokens") {
					require.NoError(t, gw.ForwardCountTokens(context.Background(), c, acc, parsed))
				} else {
					_, err = gw.Forward(context.Background(), c, acc, parsed)
					require.NoError(t, err)
				}
				n := len(upstream.requests) - 1
				return upstream.requests[n], upstream.bodies[n], claudeOAuthAttemptSessionFrom(c)
			}

			// Call 0: Turn 1 on Account A (fresh single turn) -> produces msg_owned_by_a_1 (SSE message_start)
			_, _, stA := send(accA, "/v1/messages", true, "", "", false)
			require.Equal(t, int64(1), stA.Gen)

			// Call 1: Messages switches A -> B (gen=2), carrying A's msg_owned_by_a_1 -> stripped! B produces msg_owned_by_b_1.
			reqB1, bodyB1, stB1 := send(accB, "/v1/messages", true, "msg_owned_by_a_1", "msg_owned_by_a_1", true)
			require.True(t, stB1.AccountSwitched)
			require.Equal(t, int64(2), stB1.Gen)
			require.Equal(t, gjson.Null, gjson.GetBytes(bodyB1, "diagnostics.previous_message_id").Type)
			require.Empty(t, getHeaderRaw(reqB1.Header, "X-Claude-Code-Prev-Message-Id"))

			// Call 2: Follow-up count_tokens on B (gen=2, AccountSwitched=false!) carrying A's msg_owned_by_a_1 -> MUST STILL strip!
			reqCT, bodyCT, stCT := send(accB, "/v1/messages/count_tokens", false, "msg_owned_by_a_1", "msg_owned_by_a_1", true)
			require.False(t, stCT.AccountSwitched)
			require.Equal(t, int64(2), stCT.Gen)
			require.Equal(t, stB1.OutboundSession, stCT.OutboundSession)
			require.Equal(t, gjson.Null, gjson.GetBytes(bodyCT, "diagnostics.previous_message_id").Type, "follower count_tokens must NOT leak A's previous_message_id to B")
			require.Empty(t, getHeaderRaw(reqCT.Header, "X-Claude-Code-Prev-Message-Id"), "follower count_tokens must NOT leak A's prev message header to B")

			// Call 3: Follow-up messages #2 on B carrying unknown/unrecorded msg_prior_owner -> MUST strip!
			reqB2, bodyB2, _ := send(accB, "/v1/messages", true, "msg_prior_owner", "msg_prior_owner", true)
			require.Equal(t, gjson.Null, gjson.GetBytes(bodyB2, "diagnostics.previous_message_id").Type, "unknown previous_message_id must be stripped on B")
			require.Empty(t, getHeaderRaw(reqB2.Header, "X-Claude-Code-Prev-Message-Id"))

			// Call 4: Non-streaming messages on B carrying B's OWN msg_owned_by_b_1 -> MUST PASS THROUGH! Returns non-streaming msg_owned_by_b_nonstream.
			_, bodyB3, _ := send(accB, "/v1/messages", false, "msg_owned_by_b_1", "msg_owned_by_b_1", true)
			require.Equal(t, "msg_owned_by_b_1", gjson.GetBytes(bodyB3, "diagnostics.previous_message_id").String(), "B's own msg_owned_by_b_1 must pass through on B")

			// Call 5: Next turn on B carrying non-streaming msg_owned_by_b_nonstream -> MUST PASS THROUGH!
			_, bodyB4, _ := send(accB, "/v1/messages", true, "msg_owned_by_b_nonstream", "msg_owned_by_b_nonstream", true)
			require.Equal(t, "msg_owned_by_b_nonstream", gjson.GetBytes(bodyB4, "diagnostics.previous_message_id").String())

			// Call 6 (MPT=true): Clear Redis session binding -> multi-turn continuation to B MUST NOT restore old raw metadata/SID/previous_message_id!
			if mpt {
				cache.mu.Lock()
				clear(cache.sessionBindings)
				clear(cache.messageOwners)
				cache.mu.Unlock()

				reqAfterExpire, bodyAfterExpire, stAfterExpire := send(accB, "/v1/messages", true, "msg_owned_by_a_1", "msg_owned_by_a_1", true)
				require.Equal(t, int64(2), stAfterExpire.Gen, "expired binding with multi-turn/foreign metadata must cold-start at gen=2 (non-passthrough)")
				require.True(t, stAfterExpire.AccountSwitched)
				gotUID := gjson.GetBytes(bodyAfterExpire, "metadata.user_id").String()
				require.NotEqual(t, clientUID, gotUID, "MPT=true after binding expiry must NEVER restore old raw metadata.user_id")
				parsedUID := ParseMetadataUserID(gotUID)
				require.NotNil(t, parsedUID)
				require.Regexp(t, uuidv4Pattern, parsedUID.SessionID)
				require.NotEqual(t, clientSID, parsedUID.SessionID, "MPT=true after binding expiry must rotate to a fresh UUID v4")
				require.Equal(t, parsedUID.SessionID, getHeaderRaw(reqAfterExpire.Header, "X-Claude-Code-Session-Id"))
				require.Equal(t, gjson.Null, gjson.GetBytes(bodyAfterExpire, "diagnostics.previous_message_id").Type)
				require.Empty(t, getHeaderRaw(reqAfterExpire.Header, "X-Claude-Code-Prev-Message-Id"))
			}
		})
	}

	// Verify firstparty mimicry envelope suppresses unverified assistant history backfill on B follower.
	t.Run("firstparty_mimicry_follower_suppresses_prior_account_assistant_history_backfill", func(t *testing.T) {
		t.Setenv("RELAY_ENVELOPE", "firstparty")
		cache := newHardeningIdentityCache()
		upstream := &scriptedClaudeUpstream{}
		gw := newTestGatewayServiceForHardening(t, cache, upstream, true, false)
		accA := newOAuthAccountWithVersion(1011, strings.Repeat("5a", 32), "r25-m-a", "2.1.332", nil)
		accB := newOAuthAccountWithVersion(1012, strings.Repeat("5b", 32), "r25-m-b", "2.1.332", nil)

		gw.identityService.RecordOutboundMessageOwner(context.Background(), 200, "msg_from_acc_a", accA.ID)
		sendMimic := func(acc *Account, histMsgID string) []byte {
			body := []byte(fmt.Sprintf(`{"model":"claude-opus-5-5","stream":true,"messages":[{"role":"user","content":"q1"},{"role":"assistant","id":%q,"content":[{"type":"text","text":"a1"}]},{"role":"user","content":"q2"}]}`, histMsgID))
			c, _ := newGinContextWithAPIKey(t, "/v1/messages", http.Header{
				"User-Agent":   {"opencode/1.0"},
				"X-Session-Id": {"r25-mimic-conv"},
			}, 200)
			p, err := ParseGatewayRequest(NewRequestBodyRef(body), PlatformAnthropic)
			require.NoError(t, err)
			_, err = gw.Forward(context.Background(), c, acc, p)
			require.NoError(t, err)
			return upstream.bodies[len(upstream.bodies)-1]
		}

		// Turn 1 on A: msg_from_acc_a owned by A -> populated
		bA := sendMimic(accA, "msg_from_acc_a")
		require.Equal(t, "msg_from_acc_a", gjson.GetBytes(bA, "diagnostics.previous_message_id").String())

		// Turn 2 switches to B -> suppressed
		bB1 := sendMimic(accB, "msg_from_acc_a")
		require.Equal(t, gjson.Null, gjson.GetBytes(bB1, "diagnostics.previous_message_id").Type)

		// Turn 3 follower on B (AccountSwitched=false!) still carrying A's assistant id in history -> MUST STILL be suppressed!
		bB2 := sendMimic(accB, "msg_from_acc_a")
		require.Equal(t, gjson.Null, gjson.GetBytes(bB2, "diagnostics.previous_message_id").Type)

		// Turn 4 on B carrying B's own recorded msg_auto_1 (produced on Turn 2!) -> allowed!
		bB3 := sendMimic(accB, "msg_auto_1")
		require.Equal(t, "msg_auto_1", gjson.GetBytes(bB3, "diagnostics.previous_message_id").String())
	})
}

// ============================================================================
// R2-6 · Responses Anchors: conversation > previous_response_id chain, never merge via prompt_cache_key
// ============================================================================

func TestR2_6_ResponsesConversationPriorityAndPreviousResponseIDChain(t *testing.T) {
	t.Run("conversation_strictly_overrides_shared_prompt_cache_key", func(t *testing.T) {
		cache := newHardeningIdentityCache()
		upstream := &scriptedClaudeUpstream{}
		gw := newTestGatewayServiceForHardening(t, cache, upstream, true, false)
		accA := newOAuthAccountWithVersion(2001, strings.Repeat("6a", 32), "r26-a", "2.1.332", nil)

		sendResp := func(rawJSON string) (string, string) {
			c, _ := newGinContextWithAPIKey(t, "/v1/responses", http.Header{"User-Agent": {"openai-sdk/1.0"}}, 301)
			_, err := gw.ForwardAsResponses(context.Background(), c, accA, []byte(rawJSON), nil)
			require.NoError(t, err)
			ident := claudeOAuthRawSessionIdentityFrom(c)
			require.NotNil(t, ident)
			uid := ParseMetadataUserID(gjson.GetBytes(upstream.bodies[len(upstream.bodies)-1], "metadata.user_id").String())
			require.NotNil(t, uid)
			return ident.ClientSessionKey, uid.SessionID
		}

		// Same API key + same prompt_cache_key + different conversation (conv_1 vs conv_2) -> MUST NOT merge!
		key1, sid1 := sendResp(`{"model":"claude-opus-5-5","prompt_cache_key":"shared-prefix","conversation":"conv_1","input":"hello"}`)
		key2, sid2 := sendResp(`{"model":"claude-opus-5-5","prompt_cache_key":"shared-prefix","conversation":"conv_2","input":"hello"}`)
		key1Obj, sid1Obj := sendResp(`{"model":"claude-opus-5-5","prompt_cache_key":"shared-prefix","conversation":{"id":"conv_1"},"input":"turn 2"}`)
		require.NotEqual(t, key1, key2)
		require.NotEqual(t, sid1, sid2)
		require.Equal(t, key1, key1Obj, "string conversation and object conversation.id with same value must map to same session key")
		require.Equal(t, sid1, sid1Obj)

		// Bare prompt_cache_key without conversation -> isolated per request, never merges two unrelated conversations!
		_, bare1 := sendResp(`{"model":"claude-opus-5-5","prompt_cache_key":"shared-prefix","input":"hello"}`)
		_, bare2 := sendResp(`{"model":"claude-opus-5-5","prompt_cache_key":"shared-prefix","input":"hello"}`)
		require.NotEqual(t, bare1, bare2)
	})

	for _, streaming := range []bool{false, true} {
		t.Run(fmt.Sprintf("previous_response_id_3_turn_chain_stream_%t", streaming), func(t *testing.T) {
			cache := newHardeningIdentityCache()
			respCounter := 0
			upstream := &scriptedClaudeUpstream{
				handler: func(_ int, _ *http.Request, _ []byte) (*http.Response, error) {
					respCounter++
					return makeSSEMessageResponse(fmt.Sprintf("resp_turn_%d", respCounter)), nil
				},
			}
			gw := newTestGatewayServiceForHardening(t, cache, upstream, true, false)
			accA := newOAuthAccountWithVersion(2011, strings.Repeat("6b", 32), "r26-b1", "2.1.332", nil)
			accB := newOAuthAccountWithVersion(2012, strings.Repeat("6c", 32), "r26-b2", "2.1.332", nil)

			callResponses := func(apiKeyID int64, acc *Account, prevRespID, text string) (rootKey, outboundSID, returnedRespID string) {
				payload := map[string]any{
					"model":  "claude-opus-5-5",
					"stream": streaming,
					"input":  text,
				}
				if prevRespID != "" {
					payload["previous_response_id"] = prevRespID
				}
				rawBody, err := json.Marshal(payload)
				require.NoError(t, err)
				c, rec := newGinContextWithAPIKey(t, "/v1/responses", http.Header{"User-Agent": {"openai-sdk/1.0"}}, apiKeyID)
				_, err = gw.ForwardAsResponses(context.Background(), c, acc, rawBody, nil)
				require.NoError(t, err)

				ident := claudeOAuthRawSessionIdentityFrom(c)
				require.NotNil(t, ident)
				uid := ParseMetadataUserID(gjson.GetBytes(upstream.bodies[len(upstream.bodies)-1], "metadata.user_id").String())
				require.NotNil(t, uid)

				if streaming {
					// Extract response.id from response.created SSE data line
					for _, line := range strings.Split(rec.Body.String(), "\n") {
						if strings.HasPrefix(line, "data: ") {
							id := gjson.Get(strings.TrimPrefix(line, "data: "), "response.id").String()
							if id != "" {
								returnedRespID = id
								break
							}
						}
					}
				} else {
					returnedRespID = gjson.GetBytes(rec.Body.Bytes(), "id").String()
				}
				require.NotEmpty(t, returnedRespID)
				return ident.ClientSessionKey, uid.SessionID, returnedRespID
			}

			// 3 continuous turns on Account A under API Key 401 -> MUST map to SAME rootSessionKey and SAME outbound UUID!
			rk1, sid1, resp1 := callResponses(401, accA, "", "turn 1")
			rk2, sid2, resp2 := callResponses(401, accA, resp1, "turn 2")
			rk3, sid3, resp3 := callResponses(401, accA, resp2, "turn 3")
			require.Equal(t, rk1, rk2, "turn 2 with previous_response_id=resp1 must map to turn 1's rootSessionKey")
			require.Equal(t, rk1, rk3, "turn 3 with previous_response_id=resp2 must map to turn 1's rootSessionKey")
			require.Equal(t, sid1, sid2)
			require.Equal(t, sid1, sid3)
			require.NotEqual(t, resp1, resp2)
			require.NotEqual(t, resp2, resp3)

			// Cross-API-Key attempt (API Key 402 passing resp1) -> MUST NOT reuse API Key 401's rootSessionKey or UUID!
			rkCross, sidCross, _ := callResponses(402, accA, resp1, "hijack attempt")
			require.NotEqual(t, rk1, rkCross, "cross-API-key previous_response_id must not reuse another key's rootSessionKey")
			require.NotEqual(t, sid1, sidCross)

			// Turn 4 switches Account A -> Account B with previous_response_id=resp3 -> rotates to brand-new UUID v4!
			rk4, sid4, resp4 := callResponses(401, accB, resp3, "turn 4 after switch")
			require.Equal(t, rk1, rk4)
			require.Regexp(t, uuidv4Pattern, sid4)
			require.NotEqual(t, sid1, sid4, "account switch on chained Responses turn must rotate outbound UUID")

			// Turn 5 continues on Account B with previous_response_id=resp4 -> reuses sid4!
			rk5, sid5, _ := callResponses(401, accB, resp4, "turn 5 on B")
			require.Equal(t, rk1, rk5)
			require.Equal(t, sid4, sid5)
		})
	}
}

// ============================================================================
// N1 · Strict Billing Attribution Prefix Boundary & Single Semicolon Parser
// ============================================================================

func TestN1_BillingHeaderStrictPrefixBoundaryAndUnifiedParser(t *testing.T) {
	t.Run("ordinary_system_text_with_similar_prefix_untouched", func(t *testing.T) {
		cases := []string{
			"x-anthropic-billing-header-note: user documentation; cc_entrypoint=example; cc_version=2.1.332.abc;",
			"x-anthropic-billing-header-notes user guide cc_version=2.1.332.abc; cc_entrypoint=cli;",
			"x-anthropic-billing-header_custom: cc_entrypoint=cli; cc_version=2.1.332.abc;",
			"x-anthropic-billing-header without colon cc_version=2.1.332.abc;",
		}
		for _, text := range cases {
			body := []byte(fmt.Sprintf(`{"system":[{"type":"text","text":%q}],"messages":[{"role":"user","content":"hello world testing fingerprint"}]}`, text))

			_, _, _, found := extractBillingHeaderFields(body)
			require.False(t, found, "ordinary text %q must not be parsed as billing header", text)
			require.False(t, systemHasFirstPartyBillingAttributionBlock(body))

			stripped := stripBillingAttributionBlocksFromSystem(body)
			require.Equal(t, text, gjson.GetBytes(stripped, "system.0.text").String(), "ordinary text %q must not be stripped", text)

			synced := syncBillingHeaderVersionAndEntrypoint(body, "claude-cli/2.1.350 (external, sdk-cli)", EntrypointSDKCLI)
			require.Equal(t, text, gjson.GetBytes(synced, "system.0.text").String(), "ordinary text %q must not be rewritten by sync", text)

			refreshed := refreshBillingAttributionFingerprint(body)
			require.Equal(t, text, gjson.GetBytes(refreshed, "system.0.text").String(), "ordinary text %q must not be rewritten by refresh", text)
		}
	})

	t.Run("refreshBillingAttributionFingerprint_reuses_strict_semicolon_parser", func(t *testing.T) {
		body := []byte(`{"system":[{"type":"text","text":"x-anthropic-billing-header: cc_version_min=2.1.332.000; x_cc_version=2.1.332.000; cc_version = 2.1.332.000 ; cc_entrypoint=cli;"}],"messages":[{"role":"user","content":"hello world testing fingerprint sample"}]}`)
		refreshed := refreshBillingAttributionFingerprint(body)
		got := gjson.GetBytes(refreshed, "system.0.text").String()
		wantFP := computeClaudeCodeFingerprint(body, "2.1.332")

		require.Contains(t, got, "cc_version_min=2.1.332.000", "extended key cc_version_min must not be touched")
		require.Contains(t, got, "x_cc_version=2.1.332.000", "extended key x_cc_version must not be touched")
		require.Contains(t, got, "cc_version=2.1.332."+wantFP, "exact cc_version must have recomputed fingerprint")
	})

	t.Run("conflicting_duplicate_cc_entrypoint_rejected", func(t *testing.T) {
		body := []byte(`{"system":[{"type":"text","text":"x-anthropic-billing-header: cc_version=2.1.332.abc; cc_entrypoint=cli; cc_entrypoint=t3-code;"}],"messages":[{"role":"user","content":"hi"}]}`)
		require.False(t, systemHasFirstPartyBillingAttributionBlock(body))
		require.False(t, isVerifiedFirstPartyClaudeCodeRequest(context.Background(), "Go-http-client/1.1", "", body))
	})
}
