package service

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/config"
	"github.com/Wei-Shaw/sub2api/internal/pkg/claude"
	"github.com/Wei-Shaw/sub2api/internal/pkg/claude/firstparty"
	"github.com/Wei-Shaw/sub2api/internal/pkg/tlsfingerprint"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

// ============================================================================
// Helpers for Round 1 Blocker Regression & Concurrency Tests
// ============================================================================

type recordingTLSUpstream struct {
	mu           sync.Mutex
	responses    []*http.Response
	requests     []*http.Request
	bodies       [][]byte
	tlsProfiles  []*tlsfingerprint.Profile
	statusByCall func(idx int, req *http.Request, body []byte) *http.Response
}

func (u *recordingTLSUpstream) Do(req *http.Request, _ string, _ int64, _ int) (*http.Response, error) {
	return u.record(req, nil)
}

func (u *recordingTLSUpstream) DoWithTLS(req *http.Request, _ string, _ int64, _ int, profile *tlsfingerprint.Profile) (*http.Response, error) {
	return u.record(req, profile)
}

func (u *recordingTLSUpstream) record(req *http.Request, profile *tlsfingerprint.Profile) (*http.Response, error) {
	var bodyBytes []byte
	if req.Body != nil {
		bodyBytes, _ = io.ReadAll(req.Body)
	}
	u.mu.Lock()
	idx := len(u.requests)
	u.requests = append(u.requests, req.Clone(req.Context()))
	u.bodies = append(u.bodies, bodyBytes)
	u.tlsProfiles = append(u.tlsProfiles, profile)
	fn := u.statusByCall
	var resp *http.Response
	if idx < len(u.responses) {
		resp = u.responses[idx]
	}
	u.mu.Unlock()

	if fn != nil {
		return fn(idx, req, bodyBytes), nil
	}
	if resp != nil {
		return resp, nil
	}
	if strings.Contains(req.URL.Path, "count_tokens") {
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{"application/json"}},
			Body:       io.NopCloser(strings.NewReader(`{"input_tokens":42}`)),
		}, nil
	}
	if gjson.GetBytes(bodyBytes, "stream").Bool() {
		sse := "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_ok\",\"type\":\"message\",\"role\":\"assistant\",\"model\":\"claude-opus-5-5\",\"content\":[],\"stop_reason\":null,\"stop_sequence\":null,\"usage\":{\"input_tokens\":10,\"output_tokens\":0}}}\n\n" +
			"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n" +
			"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"ok\"}}\n\n" +
			"event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n" +
			"event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\",\"stop_sequence\":null},\"usage\":{\"output_tokens\":5}}\n\n" +
			"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{"text/event-stream"}},
			Body:       io.NopCloser(strings.NewReader(sse)),
		}, nil
	}
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader(`{"id":"msg_ok","type":"message","role":"assistant","model":"claude-opus-5-5","content":[{"type":"text","text":"ok"}],"usage":{"input_tokens":10,"output_tokens":5}}`)),
	}, nil
}

type stubClaudeUsageFetcher struct {
	mu      sync.Mutex
	seenUAs []string
	seenFPs []*Fingerprint
}

func (f *stubClaudeUsageFetcher) FetchUsage(_ context.Context, _, _ string) (*ClaudeUsageResponse, error) {
	return &ClaudeUsageResponse{}, nil
}

func (f *stubClaudeUsageFetcher) FetchUsageWithOptions(_ context.Context, opts *ClaudeUsageFetchOptions) (*ClaudeUsageResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if opts != nil && opts.Fingerprint != nil {
		f.seenUAs = append(f.seenUAs, opts.Fingerprint.UserAgent)
		f.seenFPs = append(f.seenFPs, cloneFingerprint(opts.Fingerprint))
	}
	return &ClaudeUsageResponse{}, nil
}

type spyFingerprintCache struct {
	*hardeningIdentityCache
	onGetFingerprint func(accountID int64)
	setFingerprintN  atomic.Int32
}

func (c *spyFingerprintCache) GetFingerprint(ctx context.Context, accountID int64) (*Fingerprint, error) {
	if c.onGetFingerprint != nil {
		c.onGetFingerprint(accountID)
	}
	return c.hardeningIdentityCache.GetFingerprint(ctx, accountID)
}

func (c *spyFingerprintCache) SetFingerprint(ctx context.Context, accountID int64, fp *Fingerprint) error {
	c.setFingerprintN.Add(1)
	return c.hardeningIdentityCache.SetFingerprint(ctx, accountID, fp)
}

func newTestGatewayServiceForHardening(t *testing.T, cache IdentityCache, upstream HTTPUpstream, enableFP, enableMPT bool) *GatewayService {
	t.Helper()
	cfg := &config.Config{Gateway: config.GatewayConfig{MaxLineSize: defaultMaxLineSize}}
	return &GatewayService{
		cfg:                  cfg,
		responseHeaderFilter: compileResponseHeaderFilter(cfg),
		httpUpstream:         upstream,
		identityService:      NewIdentityService(cache),
		settingService:       withGatewayForwardingSettings(t, enableFP, enableMPT),
		rateLimitService:     NewRateLimitService(&noopRateLimitAccountRepo{}, nil, cfg, nil, nil),
		deferredService:      &DeferredService{},
	}
}

func jsonResponse(status int, body string) *http.Response {
	return &http.Response{
		StatusCode: status,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader(body)),
	}
}

// ============================================================================
// B1 · Atomic Outbound Session Cache: Concurrent A->B & Interleaved A/B + Dual Instances
// ============================================================================

func TestB1_ConcurrentSwitchAtoB_BarrierAndDualInstancesAndInterleavedRefresh(t *testing.T) {
	t.Run("sync_barrier_concurrent_A_to_B_converges_on_single_sidB_gen2", func(t *testing.T) {
		cache := newHardeningIdentityCache()
		svc := NewIdentityService(cache)
		accA := newOAuthAccountWithVersion(101, strings.Repeat("a1", 32), "acc-a", "2.1.332", nil)
		accB := newOAuthAccountWithVersion(202, strings.Repeat("b2", 32), "acc-b", "2.1.332", nil)

		seed, err := svc.ResolveOutboundSessionID(context.Background(), accA, "ak:7|sess:b1-barrier", false)
		require.NoError(t, err)
		require.Equal(t, int64(1), seed.Gen)

		const workers = 16
		ready := make(chan struct{}, workers)
		release := make(chan struct{})
		results := make([]OutboundSessionResolution, workers)
		errs := make([]error, workers)
		var wg sync.WaitGroup
		wg.Add(workers)
		for i := 0; i < workers; i++ {
			go func(idx int) {
				defer wg.Done()
				ready <- struct{}{}
				<-release
				results[idx], errs[idx] = svc.ResolveOutboundSessionID(context.Background(), accB, "ak:7|sess:b1-barrier", false)
			}(i)
		}
		for i := 0; i < workers; i++ {
			<-ready
		}
		close(release)
		wg.Wait()

		switched := 0
		for i := 0; i < workers; i++ {
			require.NoError(t, errs[i])
			require.Regexp(t, uuidv4Pattern, results[i].SessionID)
			require.NotEqual(t, seed.SessionID, results[i].SessionID)
			require.Equal(t, results[0].SessionID, results[i].SessionID, "concurrent A->B must emit one identical sid_B")
			require.Equal(t, int64(2), results[i].Gen, "gen must increment once from 1 to 2")
			if results[i].AccountSwitched {
				switched++
			}
		}
		require.Equal(t, 1, switched)
	})

	t.Run("sync_barrier_interleaved_A_and_B_never_overwrites_B_back_to_old_A", func(t *testing.T) {
		cache := newHardeningIdentityCache()
		svc := NewIdentityService(cache)
		accA := newOAuthAccountWithVersion(101, strings.Repeat("a1", 32), "acc-a", "2.1.332", nil)
		accB := newOAuthAccountWithVersion(202, strings.Repeat("b2", 32), "acc-b", "2.1.332", nil)

		for iter := 0; iter < 50; iter++ {
			key := fmt.Sprintf("ak:7|sess:b1-interleave-%d", iter)
			seed, err := svc.ResolveOutboundSessionID(context.Background(), accA, key, false)
			require.NoError(t, err)
			require.Equal(t, int64(1), seed.Gen)

			release := make(chan struct{})
			var ready sync.WaitGroup
			ready.Add(2)
			var done sync.WaitGroup
			done.Add(2)

			var resA, resB OutboundSessionResolution
			var errA, errB error
			go func() {
				defer done.Done()
				ready.Done()
				<-release
				resA, errA = svc.ResolveOutboundSessionID(context.Background(), accA, key, false)
			}()
			go func() {
				defer done.Done()
				ready.Done()
				<-release
				resB, errB = svc.ResolveOutboundSessionID(context.Background(), accB, key, false)
			}()
			ready.Wait()
			close(release)
			done.Wait()

			require.NoError(t, errA)
			require.NoError(t, errB)
			require.NotEqual(t, seed.SessionID, resB.SessionID)
			if resA.Gen == 1 {
				// A refreshed first (EXPIRE-only), then B switched -> stored must remain B/gen=2.
				require.Equal(t, seed.SessionID, resA.SessionID)
				require.Equal(t, int64(2), resB.Gen)
				followB, err := svc.ResolveOutboundSessionID(context.Background(), accB, key, false)
				require.NoError(t, err)
				require.Equal(t, resB.SessionID, followB.SessionID)
				require.Equal(t, int64(2), followB.Gen)
			} else {
				// B switched first (gen=2), then A ran -> A rotated to brand-new gen=3, never writing back old seed.SessionID.
				require.Equal(t, int64(2), resB.Gen)
				require.Equal(t, int64(3), resA.Gen)
				require.NotEqual(t, seed.SessionID, resA.SessionID)
				require.NotEqual(t, resB.SessionID, resA.SessionID)
			}
		}
	})

	t.Run("dual_IdentityService_instances_sharing_cache_concurrent_A_to_B", func(t *testing.T) {
		sharedCache := newHardeningIdentityCache()
		svc1 := NewIdentityService(sharedCache)
		svc2 := NewIdentityService(sharedCache)
		accA := newOAuthAccountWithVersion(101, strings.Repeat("a1", 32), "acc-a", "2.1.332", nil)
		accB := newOAuthAccountWithVersion(202, strings.Repeat("b2", 32), "acc-b", "2.1.332", nil)

		seed, err := svc1.ResolveOutboundSessionID(context.Background(), accA, "ak:7|sess:b1-dual-svc", false)
		require.NoError(t, err)
		require.Equal(t, int64(1), seed.Gen)

		const workers = 12
		release := make(chan struct{})
		var ready, done sync.WaitGroup
		ready.Add(workers)
		done.Add(workers)
		results := make([]OutboundSessionResolution, workers)
		errs := make([]error, workers)
		for i := 0; i < workers; i++ {
			go func(idx int) {
				defer done.Done()
				svc := svc1
				if idx%2 == 1 {
					svc = svc2
				}
				ready.Done()
				<-release
				results[idx], errs[idx] = svc.ResolveOutboundSessionID(context.Background(), accB, "ak:7|sess:b1-dual-svc", false)
			}(i)
		}
		ready.Wait()
		close(release)
		done.Wait()

		for i := 0; i < workers; i++ {
			require.NoError(t, errs[i])
			require.Equal(t, results[0].SessionID, results[i].SessionID)
			require.NotEqual(t, seed.SessionID, results[i].SessionID)
			require.Equal(t, int64(2), results[i].Gen)
		}
	})
}

// ============================================================================
// B2 · Same-Account Retry After Switch (A -> B -> B) Reuses sid_B Across All 4 Entrypoints
// ============================================================================

func TestB2_SameAccountRetryAfterSwitchReusesSidB_AllFourEntrypoints(t *testing.T) {
	endpoints := []string{"messages", "count_tokens", "chat_completions", "responses"}
	for _, ep := range endpoints {
		t.Run(ep, func(t *testing.T) {
			cache := newHardeningIdentityCache()
			upstream := &recordingTLSUpstream{
				responses: []*http.Response{
					jsonResponse(http.StatusTooManyRequests, `{"type":"error","error":{"type":"rate_limit_error","message":"a 429"}}`),
					jsonResponse(http.StatusServiceUnavailable, `{"type":"error","error":{"type":"overloaded_error","message":"b 503"}}`),
					nil, // 3rd call succeeds with 200
				},
			}
			gw := newTestGatewayServiceForHardening(t, cache, upstream, true, false)

			accA := newOAuthAccountWithVersion(11, strings.Repeat("1a", 32), "uuid-a", "2.1.332", nil)
			accB := newOAuthAccountWithVersion(22, strings.Repeat("2b", 32), "uuid-b", "2.1.332", nil)

			rawSID := "11112222-3333-4444-8555-666677778888"
			clientUID := FormatMetadataUserID(strings.Repeat("cc", 32), "client-acc", rawSID, "2.1.332")

			var (
				path    string
				rawBody []byte
				hdrs    http.Header
			)
			switch ep {
			case "messages":
				path = "/v1/messages"
				rawBody = []byte(`{"model":"claude-opus-5-5","metadata":{"user_id":` + strconvQuote(clientUID) + `},"messages":[{"role":"user","content":"b2 test"}]}`)
				hdrs = http.Header{
					"User-Agent":                    []string{"claude-cli/2.1.332 (external, cli)"},
					"X-Claude-Code-Session-Id":      []string{rawSID},
					"X-Claude-Code-Prev-Message-Id": []string{"msg_from_account_a"},
				}
			case "count_tokens":
				path = "/v1/messages/count_tokens"
				rawBody = []byte(`{"model":"claude-opus-5-5","metadata":{"user_id":` + strconvQuote(clientUID) + `},"messages":[{"role":"user","content":"b2 test"}]}`)
				hdrs = http.Header{
					"User-Agent":                    []string{"claude-cli/2.1.332 (external, cli)"},
					"X-Claude-Code-Session-Id":      []string{rawSID},
					"X-Claude-Code-Prev-Message-Id": []string{"msg_from_account_a"},
				}
			case "chat_completions":
				path = "/v1/chat/completions"
				rawBody = []byte(`{"model":"claude-opus-5-5","messages":[{"role":"user","content":"b2 chat test"}]}`)
				hdrs = http.Header{
					"User-Agent":                    []string{"openai-python/1.50.0"},
					"X-Claude-Code-Session-Id":      []string{rawSID},
					"X-Claude-Code-Prev-Message-Id": []string{"msg_from_account_a"},
				}
			case "responses":
				path = "/v1/responses"
				rawBody = []byte(`{"model":"claude-opus-5-5","metadata":{"user_id":` + strconvQuote(clientUID) + `},"input":"b2 responses test"}`)
				hdrs = http.Header{
					"User-Agent":                    []string{"openai-python/1.50.0"},
					"X-Claude-Code-Prev-Message-Id": []string{"msg_from_account_a"},
				}
			}

			c, _ := newGinContextWithAPIKey(t, path, hdrs, 99)

			runAttempt := func(ctx context.Context, acc *Account) error {
				switch ep {
				case "messages":
					parsed, err := ParseGatewayRequest(NewRequestBodyRef(append([]byte(nil), rawBody...)), PlatformAnthropic)
					require.NoError(t, err)
					_, err = gw.Forward(ctx, c, acc, parsed)
					return err
				case "count_tokens":
					parsed, err := ParseGatewayRequest(NewRequestBodyRef(append([]byte(nil), rawBody...)), PlatformAnthropic)
					require.NoError(t, err)
					return gw.ForwardCountTokens(ctx, c, acc, parsed)
				case "chat_completions":
					parsed, err := ParseGatewayRequest(NewRequestBodyRef(append([]byte(nil), rawBody...)), PlatformOpenAI)
					require.NoError(t, err)
					_, err = gw.ForwardAsChatCompletions(ctx, c, acc, append([]byte(nil), rawBody...), parsed)
					return err
				case "responses":
					parsed, err := ParseGatewayRequest(NewRequestBodyRef(append([]byte(nil), rawBody...)), PlatformOpenAI)
					require.NoError(t, err)
					_, err = gw.ForwardAsResponses(ctx, c, acc, append([]byte(nil), rawBody...), parsed)
					return err
				}
				return nil
			}

			// Attempt 1: Account A (prev=0, switchCount=0) -> 429 failover
			ctx1 := WithPrevAttemptedAccountID(context.Background(), 0)
			var failoverErr *UpstreamFailoverError
			require.ErrorAs(t, runAttempt(ctx1, accA), &failoverErr)

			// Attempt 2: Switch A -> B (prev=11, switchCount=1) -> 503 failover
			ctx2 := WithPrevAttemptedAccountID(WithAccountSwitchCount(context.Background(), 1, true), accA.ID)
			require.ErrorAs(t, runAttempt(ctx2, accB), &failoverErr)

			// Attempt 3: Retry B -> B (prev=22, historical switchCount still 1!) -> 200 OK
			ctx3 := WithPrevAttemptedAccountID(WithAccountSwitchCount(context.Background(), 1, true), accB.ID)
			require.NoError(t, runAttempt(ctx3, accB))

			require.Len(t, upstream.requests, 3)

			extractSID := func(idx int) string {
				uid := ParseMetadataUserID(gjson.GetBytes(upstream.bodies[idx], "metadata.user_id").String())
				require.NotNil(t, uid)
				hdrSID := getHeaderRaw(upstream.requests[idx].Header, "X-Claude-Code-Session-Id")
				require.Equal(t, uid.SessionID, hdrSID)
				return uid.SessionID
			}

			sidA := extractSID(0)
			sidB1 := extractSID(1)
			sidB2 := extractSID(2)

			require.Regexp(t, uuidv4Pattern, sidA)
			require.Regexp(t, uuidv4Pattern, sidB1)
			require.NotEqual(t, sidA, sidB1, "A -> B switch must generate fresh sid_B")
			require.Equal(t, sidB1, sidB2, "B -> B retry with historical SwitchCount=1 must reuse the exact same sid_B")
			require.Empty(t, getHeaderRaw(upstream.requests[1].Header, "X-Claude-Code-Prev-Message-Id"))
			require.Empty(t, getHeaderRaw(upstream.requests[2].Header, "X-Claude-Code-Prev-Message-Id"), "B -> B retry after A->B switch must keep previous_message_id cleared")
		})
	}
}

// ============================================================================
// B3 · Session Key Isolation & Explicit Priority & Pre-Conversion Extraction
// ============================================================================

func TestB3_AnonymousIsolationHeaderPriorityAndResponsesPreAPICompatExtraction(t *testing.T) {
	t.Run("anonymous_same_hello_and_image_only_conversations_never_merge", func(t *testing.T) {
		cache := newHardeningIdentityCache()
		upstream := &recordingTLSUpstream{}
		gw := newTestGatewayServiceForHardening(t, cache, upstream, true, false)
		accA := newOAuthAccountWithVersion(101, strings.Repeat("a1", 32), "uuid-a", "2.1.332", nil)

		sendAnon := func(body string) string {
			c, _ := newGinContextWithAPIKey(t, "/v1/messages", http.Header{
				"User-Agent": []string{"opencode/1.0.0"},
			}, 77)
			parsed, err := ParseGatewayRequest(NewRequestBodyRef([]byte(body)), PlatformAnthropic)
			require.NoError(t, err)
			_, err = gw.Forward(context.Background(), c, accA, parsed)
			require.NoError(t, err)
			lastBody := upstream.bodies[len(upstream.bodies)-1]
			uid := ParseMetadataUserID(gjson.GetBytes(lastBody, "metadata.user_id").String())
			require.NotNil(t, uid)
			return uid.SessionID
		}

		hello1 := sendAnon(`{"model":"claude-opus-5-5","messages":[{"role":"user","content":"hello"}]}`)
		hello2 := sendAnon(`{"model":"claude-opus-5-5","messages":[{"role":"user","content":"hello"}]}`)
		require.Regexp(t, uuidv4Pattern, hello1)
		require.Regexp(t, uuidv4Pattern, hello2)
		require.NotEqual(t, hello1, hello2, "two independent anonymous 'hello' conversations under same API key/IP/UA must not merge")

		imgBody := `{"model":"claude-opus-5-5","messages":[{"role":"user","content":[{"type":"image","source":{"type":"base64","media_type":"image/png","data":"iVBORw0KGgo="}}]}]}`
		img1 := sendAnon(imgBody)
		img2 := sendAnon(imgBody)
		require.Regexp(t, uuidv4Pattern, img1)
		require.Regexp(t, uuidv4Pattern, img2)
		require.NotEqual(t, img1, img2, "two independent anonymous image-only conversations must not merge")
	})

	t.Run("explicit_X_Claude_Code_Session_Id_beats_plain_metadata_user_id", func(t *testing.T) {
		cache := newHardeningIdentityCache()
		gw := newTestGatewayServiceForHardening(t, cache, nil, true, false)
		acc := newOAuthAccountWithVersion(101, strings.Repeat("a1", 32), "uuid-a", "2.1.332", nil)

		send := func(hdrSID string) string {
			body := []byte(`{"model":"claude-opus-5-5","metadata":{"user_id":"user-fixed"},"messages":[{"role":"user","content":"hi"}]}`)
			c, _ := newGinContextWithAPIKey(t, "/v1/messages", http.Header{
				"User-Agent":               []string{"claude-cli/2.1.332 (external, cli)"},
				"X-Claude-Code-Session-Id": []string{hdrSID},
			}, 55)
			req, wireBody, err := gw.buildUpstreamRequest(context.Background(), c, acc, body, "tok", "oauth", "claude-opus-5-5", true, false)
			require.NoError(t, err)
			uid := ParseMetadataUserID(gjson.GetBytes(wireBody, "metadata.user_id").String())
			require.NotNil(t, uid)
			require.Equal(t, uid.SessionID, getHeaderRaw(req.Header, "X-Claude-Code-Session-Id"))
			return uid.SessionID
		}

		sid1a := send("11111111-aaaa-4bbb-8ccc-000000000001")
		sid1b := send("11111111-aaaa-4bbb-8ccc-000000000001")
		sid2 := send("22222222-aaaa-4bbb-8ccc-000000000002")

		require.Equal(t, sid1a, sid1b, "repeat turn with same header SID stays stable")
		require.NotEqual(t, sid1a, sid2, "explicit X-Claude-Code-Session-Id must override plain metadata.user_id='user-fixed'")
	})

	t.Run("responses_extracts_metadata_user_id_and_explicit_anchors_before_apicompat", func(t *testing.T) {
		cache := newHardeningIdentityCache()
		upstream := &recordingTLSUpstream{}
		gw := newTestGatewayServiceForHardening(t, cache, upstream, true, false)
		acc := newOAuthAccountWithVersion(101, strings.Repeat("a1", 32), "uuid-a", "2.1.332", nil)

		sendResp := func(rawBody string) string {
			c, _ := newGinContextWithAPIKey(t, "/v1/responses", http.Header{
				"User-Agent": []string{"openai-python/1.50.0"},
			}, 66)
			parsed, err := ParseGatewayRequest(NewRequestBodyRef([]byte(rawBody)), PlatformOpenAI)
			require.NoError(t, err)
			_, err = gw.ForwardAsResponses(context.Background(), c, acc, []byte(rawBody), parsed)
			require.NoError(t, err)
			lastBody := upstream.bodies[len(upstream.bodies)-1]
			uid := ParseMetadataUserID(gjson.GetBytes(lastBody, "metadata.user_id").String())
			require.NotNil(t, uid)
			return uid.SessionID
		}

		// JSON format metadata.user_id (stripped by apicompat unless frozen beforehand!)
		jsonUID1 := FormatMetadataUserID(strings.Repeat("11", 32), "", "aaaaaaaa-1111-4111-8111-111111111111", "2.1.332")
		jsonUID2 := FormatMetadataUserID(strings.Repeat("11", 32), "", "bbbbbbbb-2222-4222-8222-222222222222", "2.1.332")
		s1a := sendResp(`{"model":"claude-opus-5-5","metadata":{"user_id":` + strconvQuote(jsonUID1) + `},"input":"same text"}`)
		s1b := sendResp(`{"model":"claude-opus-5-5","metadata":{"user_id":` + strconvQuote(jsonUID1) + `},"input":"same text"}`)
		s2 := sendResp(`{"model":"claude-opus-5-5","metadata":{"user_id":` + strconvQuote(jsonUID2) + `},"input":"same text"}`)
		require.Equal(t, s1a, s1b)
		require.NotEqual(t, s1a, s2, "/v1/responses must extract JSON metadata.user_id before apicompat strips it")

		// Legacy concatenated format metadata.user_id
		legacyUID1 := FormatMetadataUserID(strings.Repeat("22", 32), "acc", "cccccccc-3333-4333-8333-333333333333", "2.1.70")
		legacyUID2 := FormatMetadataUserID(strings.Repeat("22", 32), "acc", "dddddddd-4444-4444-8444-444444444444", "2.1.70")
		l1 := sendResp(`{"model":"claude-opus-5-5","metadata":{"user_id":` + strconvQuote(legacyUID1) + `},"input":"same text"}`)
		l2 := sendResp(`{"model":"claude-opus-5-5","metadata":{"user_id":` + strconvQuote(legacyUID2) + `},"input":"same text"}`)
		require.NotEqual(t, l1, l2, "/v1/responses must extract legacy metadata.user_id before apicompat strips it")

		// Explicit OpenAI/Responses conversation anchor (string & object) merges same conversation,
		// while bare shared prompt_cache_key must NOT merge unrelated conversations (R2-6).
		conv1a := sendResp(`{"model":"claude-opus-5-5","conversation":"conv-alpha","prompt_cache_key":"shared-pck","input":"hello"}`)
		conv1b := sendResp(`{"model":"claude-opus-5-5","conversation":{"id":"conv-alpha"},"prompt_cache_key":"shared-pck","input":"follow up"}`)
		conv2 := sendResp(`{"model":"claude-opus-5-5","conversation":"conv-beta","prompt_cache_key":"shared-pck","input":"hello"}`)
		require.Equal(t, conv1a, conv1b)
		require.NotEqual(t, conv1a, conv2, "same prompt_cache_key with different conversation IDs must never merge")

		pckOnly1 := sendResp(`{"model":"claude-opus-5-5","prompt_cache_key":"shared-pck-only","input":"hello"}`)
		pckOnly2 := sendResp(`{"model":"claude-opus-5-5","prompt_cache_key":"shared-pck-only","input":"hello"}`)
		require.NotEqual(t, pckOnly1, pckOnly2, "bare shared prompt_cache_key without conversation must not merge unrelated conversations")
	})
}

// ============================================================================
// B4 · messages & count_tokens Derive Byte-Identical Keys Under Proxy IP + Disabled Envelope
// ============================================================================

func TestB4_MessagesAndCountTokensShareKeyUnderProxyIPAndDisabledEnvelope(t *testing.T) {
	t.Setenv("RELAY_ENVELOPE", "proxy")

	cache := newHardeningIdentityCache()
	upstream := &recordingTLSUpstream{}
	gw := newTestGatewayServiceForHardening(t, cache, upstream, true, false)

	accA := newOAuthAccountWithVersion(101, strings.Repeat("a1", 32), "uuid-a", "2.1.332", nil)
	accB := newOAuthAccountWithVersion(202, strings.Repeat("b2", 32), "uuid-b", "2.1.332", nil)

	rawBody := []byte(`{"model":"claude-opus-5-5","system":"custom sys","metadata":{"user_id":"opaque-tenant-user-42"},"messages":[{"role":"user","content":"b4 shared key"}]}`)
	headers := http.Header{
		"User-Agent":      []string{"custom-sdk/2.0.0"},
		"X-Forwarded-For": []string{"198.51.100.77, 10.0.0.5"},
	}

	makeCtx := func(path string) (*gin.Context, *ParsedRequest) {
		c, _ := newGinContextWithAPIKey(t, path, headers, 42)
		c.Request.RemoteAddr = "10.0.0.5:54321"
		parsed, err := ParseGatewayRequest(NewRequestBodyRef(append([]byte(nil), rawBody...)), PlatformAnthropic)
		require.NoError(t, err)
		parsed.SessionContext = &SessionContext{ClientIP: "198.51.100.77", UserAgent: "custom-sdk/2.0.0"}
		return c, parsed
	}

	// Verify byte-identical raw extracted key before any rewrite.
	cMsg1, pMsg1 := makeCtx("/v1/messages")
	cCT1, pCT1 := makeCtx("/v1/messages/count_tokens")
	keyMsg := ExtractRawOAuthSessionIdentity(cMsg1, pMsg1.Body.Bytes(), pMsg1)
	keyCT := ExtractRawOAuthSessionIdentity(cCT1, pCT1.Body.Bytes(), pCT1)
	require.NotEmpty(t, keyMsg)
	require.Equal(t, keyMsg, keyCT, "messages and count_tokens must derive byte-identical raw session keys")

	// Forward messages on Account A, then count_tokens on Account A -> same UUID!
	_, err := gw.Forward(context.Background(), cMsg1, accA, pMsg1)
	require.NoError(t, err)
	require.NoError(t, gw.ForwardCountTokens(context.Background(), cCT1, accA, pCT1))

	sidMsgA := ParseMetadataUserID(gjson.GetBytes(upstream.bodies[0], "metadata.user_id").String()).SessionID
	sidCTA := ParseMetadataUserID(gjson.GetBytes(upstream.bodies[1], "metadata.user_id").String()).SessionID
	require.Equal(t, sidMsgA, sidCTA, "messages and count_tokens must share the same outbound UUID on Account A")

	// Switch to Account B: messages rotates, count_tokens follows the exact same rotated sid_B!
	cMsgB, pMsgB := makeCtx("/v1/messages")
	cCTB, pCTB := makeCtx("/v1/messages/count_tokens")
	_, err = gw.Forward(context.Background(), cMsgB, accB, pMsgB)
	require.NoError(t, err)
	require.NoError(t, gw.ForwardCountTokens(context.Background(), cCTB, accB, pCTB))

	sidMsgB := ParseMetadataUserID(gjson.GetBytes(upstream.bodies[2], "metadata.user_id").String()).SessionID
	sidCTB := ParseMetadataUserID(gjson.GetBytes(upstream.bodies[3], "metadata.user_id").String()).SessionID
	require.NotEqual(t, sidMsgA, sidMsgB)
	require.Equal(t, sidMsgB, sidCTB, "messages and count_tokens must rotate together to the exact same sid_B")
}

// ============================================================================
// B6 · All Five Metadata Shapes Populate BOTH metadata.user_id AND X-Claude-Code-Session-Id
// ============================================================================

func TestB6_AllFiveMetadataShapesSyncBothBodyAndHeader_MessagesAndCountTokens(t *testing.T) {
	inputs := []struct {
		name string
		body string
	}{
		{"header_only_no_metadata", `{"model":"claude-opus-5-5","messages":[{"role":"user","content":"hi"}]}`},
		{"empty_metadata_object", `{"model":"claude-opus-5-5","metadata":{},"messages":[{"role":"user","content":"hi"}]}`},
		{"empty_user_id_string", `{"model":"claude-opus-5-5","metadata":{"user_id":""},"messages":[{"role":"user","content":"hi"}]}`},
		{"null_user_id", `{"model":"claude-opus-5-5","metadata":{"user_id":null},"messages":[{"role":"user","content":"hi"}]}`},
		{"non_standard_user_id", `{"model":"claude-opus-5-5","metadata":{"user_id":"plain-nonstandard-id"},"messages":[{"role":"user","content":"hi"}]}`},
	}

	for _, endpoint := range []string{"messages", "count_tokens"} {
		for _, tc := range inputs {
			t.Run(endpoint+"/"+tc.name, func(t *testing.T) {
				cache := newHardeningIdentityCache()
				gw := newTestGatewayServiceForHardening(t, cache, nil, true, false)
				devHex := strings.Repeat("6b", 32)
				acc := newOAuthAccountWithVersion(601, devHex, "acc-601", "2.1.332", nil)
				rawHeaderSID := "66666666-1111-4222-8333-444444444444"

				c, _ := newGinContextWithAPIKey(t, "/v1/"+endpoint, http.Header{
					"User-Agent":               []string{"claude-cli/2.1.332 (external, cli)"},
					"X-Claude-Code-Session-Id": []string{rawHeaderSID},
				}, 77)

				var (
					req      *http.Request
					wireBody []byte
					err      error
				)
				if endpoint == "messages" {
					req, wireBody, err = gw.buildUpstreamRequest(context.Background(), c, acc, []byte(tc.body), "tok", "oauth", "claude-opus-5-5", true, false)
				} else {
					req, wireBody, err = gw.buildCountTokensRequest(context.Background(), c, acc, []byte(tc.body), "tok", "oauth", "claude-opus-5-5", false)
				}
				require.NoError(t, err)

				gotUID := gjson.GetBytes(wireBody, "metadata.user_id").String()
				require.NotEmpty(t, gotUID, "body metadata.user_id must always be written")
				parsed := ParseMetadataUserID(gotUID)
				require.NotNil(t, parsed, "body metadata.user_id must be valid Claude format")
				require.Equal(t, devHex, parsed.DeviceID)
				require.Equal(t, "acc-601", parsed.AccountUUID)
				require.Regexp(t, uuidv4Pattern, parsed.SessionID)
				require.NotEqual(t, rawHeaderSID, parsed.SessionID)

				gotHdr := getHeaderRaw(req.Header, "X-Claude-Code-Session-Id")
				require.Equal(t, parsed.SessionID, gotHdr, "header X-Claude-Code-Session-Id must equal body metadata.user_id.session_id")
			})
		}
	}
}

// ============================================================================
// B7 · Redis Failure Fail-Closed (Zero Upstream Calls) & Expired Binding Never Resurrects Old A
// ============================================================================

func TestB7_RedisErrorFailClosedAndExpiredBindingNeverResurrectsOldA(t *testing.T) {
	t.Run("redis_outage_fails_closed_with_zero_upstream_calls_on_all_paths", func(t *testing.T) {
		cache := newHardeningIdentityCache()
		cache.sessionGetErr = errors.New("redis connection refused")
		upstream := &recordingTLSUpstream{}
		gw := newTestGatewayServiceForHardening(t, cache, upstream, true, false)

		accA := newOAuthAccountWithVersion(701, strings.Repeat("7a", 32), "acc-7a", "2.1.332", nil)
		accB := newOAuthAccountWithVersion(702, strings.Repeat("7b", 32), "acc-7b", "2.1.332", nil)

		rawSID := "77777777-1111-4222-8333-444444444444"
		uid := FormatMetadataUserID(strings.Repeat("cc", 32), "", rawSID, "2.1.332")

		// Forward (messages) returns ErrOutboundSessionUnavailable (handler maps to HTTP 503).
		c1, _ := newGinContextWithAPIKey(t, "/v1/messages", http.Header{
			"User-Agent":               []string{"claude-cli/2.1.332 (external, cli)"},
			"X-Claude-Code-Session-Id": []string{rawSID},
		}, 7)
		p1, err := ParseGatewayRequest(NewRequestBodyRef([]byte(`{"model":"claude-opus-5-5","metadata":{"user_id":`+strconvQuote(uid)+`},"messages":[{"role":"user","content":"hi"}]}`)), PlatformAnthropic)
		require.NoError(t, err)
		_, err = gw.Forward(context.Background(), c1, accA, p1)
		require.ErrorIs(t, err, ErrOutboundSessionUnavailable)

		// Same-request failover attempt to B also fails closed
		_, err = gw.Forward(WithPrevAttemptedAccountID(context.Background(), accA.ID), c1, accB, p1)
		require.ErrorIs(t, err, ErrOutboundSessionUnavailable)

		// ForwardCountTokens
		c2, rec2 := newGinContextWithAPIKey(t, "/v1/messages/count_tokens", http.Header{
			"User-Agent":               []string{"claude-cli/2.1.332 (external, cli)"},
			"X-Claude-Code-Session-Id": []string{rawSID},
		}, 7)
		p2, err := ParseGatewayRequest(NewRequestBodyRef([]byte(`{"model":"claude-opus-5-5","messages":[{"role":"user","content":"hi"}]}`)), PlatformAnthropic)
		require.NoError(t, err)
		err = gw.ForwardCountTokens(context.Background(), c2, accB, p2)
		require.ErrorIs(t, err, ErrOutboundSessionUnavailable)
		require.Equal(t, http.StatusServiceUnavailable, rec2.Code)

		// ForwardAsChatCompletions
		c3, _ := newGinContextWithAPIKey(t, "/v1/chat/completions", http.Header{
			"User-Agent":               []string{"openai-python/1.50.0"},
			"X-Claude-Code-Session-Id": []string{rawSID},
		}, 7)
		chatBody := []byte(`{"model":"claude-opus-5-5","messages":[{"role":"user","content":"hi"}]}`)
		p3, err := ParseGatewayRequest(NewRequestBodyRef(chatBody), PlatformOpenAI)
		require.NoError(t, err)
		_, err = gw.ForwardAsChatCompletions(context.Background(), c3, accA, chatBody, p3)
		require.ErrorIs(t, err, ErrOutboundSessionUnavailable)

		// ForwardAsResponses
		c4, _ := newGinContextWithAPIKey(t, "/v1/responses", http.Header{
			"User-Agent":               []string{"openai-python/1.50.0"},
			"X-Claude-Code-Session-Id": []string{rawSID},
		}, 7)
		respBody := []byte(`{"model":"claude-opus-5-5","input":"hi"}`)
		p4, err := ParseGatewayRequest(NewRequestBodyRef(respBody), PlatformOpenAI)
		require.NoError(t, err)
		_, err = gw.ForwardAsResponses(context.Background(), c4, accA, respBody, p4)
		require.ErrorIs(t, err, ErrOutboundSessionUnavailable)

		require.Empty(t, upstream.requests, "Redis outage must fail closed with zero upstream requests sent")
	})

	t.Run("masking_false_expired_binding_return_to_A_generates_fresh_uuid", func(t *testing.T) {
		cache := newHardeningIdentityCache()
		svc := NewIdentityService(cache)
		accA := newOAuthAccountWithVersion(701, strings.Repeat("7a", 32), "acc-7a", "2.1.332", map[string]any{
			"session_id_masking_enabled": false,
		})

		res1, err := svc.ResolveOutboundSessionID(context.Background(), accA, "ak:7|sess:expire-test", false)
		require.NoError(t, err)
		require.Regexp(t, uuidv4Pattern, res1.SessionID)

		// Simulate Redis TTL expiry by clearing bindings map.
		cache.mu.Lock()
		cache.sessionBindings = make(map[string]*OutboundSessionBinding)
		cache.mu.Unlock()

		res2, err := svc.ResolveOutboundSessionID(context.Background(), accA, "ak:7|sess:expire-test", false)
		require.NoError(t, err)
		require.Regexp(t, uuidv4Pattern, res2.SessionID)
		require.NotEqual(t, res1.SessionID, res2.SessionID, "masking=false after TTL expiry must never resurrect old A UUID")
	})
}

// ============================================================================
// B8 · Switch Clears diagnostics.previous_message_id (Body + Assistant Backfill + Header)
//      & enable_metadata_passthrough=true Enforces Rotation on Switch and Gen > 1
// ============================================================================

func TestB8_SwitchClearsPreviousMessageIDEverywhereAndMPTSafeOnSwitch(t *testing.T) {
	t.Run("enable_metadata_passthrough_true_keeps_same_account_but_rotates_on_switch_and_gen_gt_1", func(t *testing.T) {
		cache := newHardeningIdentityCache()
		upstream := &recordingTLSUpstream{}
		gw := newTestGatewayServiceForHardening(t, cache, upstream, true, true)

		accA := newOAuthAccountWithVersion(801, strings.Repeat("8a", 32), "uuid-8a", "2.1.332", nil)
		accB := newOAuthAccountWithVersion(802, strings.Repeat("8b", 32), "uuid-8b", "2.1.332", nil)

		rawSID := "88888888-1111-4222-8333-444444444444"
		// 全新单轮请求携带空 account_uuid（如 API-key 模式 CLI）或与当前账号匹配的 account_uuid，
		// 可在冷启动时建立已验证的 gen=1 直通绑定（R2-5）。
		rawClientUID := FormatMetadataUserID(strings.Repeat("cc", 32), "uuid-8a", rawSID, "2.1.332")

		sendBody := func(acc *Account, rawBody []byte, prevHdr string) (*http.Request, []byte) {
			hdrs := http.Header{
				"User-Agent":               []string{"claude-cli/2.1.332 (external, cli)"},
				"X-Claude-Code-Session-Id": []string{rawSID},
			}
			if prevHdr != "" {
				hdrs.Set("X-Claude-Code-Prev-Message-Id", prevHdr)
			}
			c, _ := newGinContextWithAPIKey(t, "/v1/messages", hdrs, 88)
			parsed, err := ParseGatewayRequest(NewRequestBodyRef(rawBody), PlatformAnthropic)
			require.NoError(t, err)
			_, err = gw.Forward(context.Background(), c, acc, parsed)
			require.NoError(t, err)
			n := len(upstream.requests) - 1
			return upstream.requests[n], upstream.bodies[n]
		}

		// Turn 1 on Account A (fresh single-turn -> gen=1 verified passthrough binding).
		freshBody := []byte(`{"model":"claude-opus-5-5","metadata":{"user_id":` + strconvQuote(rawClientUID) + `},"system":[{"type":"text","text":"x-anthropic-billing-header: cc_version=2.1.332.abc; cc_entrypoint=cli;"},{"type":"text","text":"You are Claude Code, Anthropic's official CLI for Claude."}],"messages":[{"role":"user","content":"turn 1"}]}`)
		reqA1, bodyA1 := sendBody(accA, freshBody, "")
		require.Equal(t, rawClientUID, gjson.GetBytes(bodyA1, "metadata.user_id").String())
		require.Equal(t, rawSID, getHeaderRaw(reqA1.Header, "X-Claude-Code-Session-Id"))

		// Simulate Account A producing msg_body_from_a & msg_hdr_from_a, then Turn 2 continues on Account A (gen=1).
		gw.identityService.RecordOutboundMessageOwner(context.Background(), 88, "msg_body_from_a", accA.ID)
		gw.identityService.RecordOutboundMessageOwner(context.Background(), 88, "msg_hdr_from_a", accA.ID)
		followUpBody := []byte(`{"model":"claude-opus-5-5","metadata":{"user_id":` + strconvQuote(rawClientUID) + `},"diagnostics":{"previous_message_id":"msg_body_from_a","thinking_enabled":true},"system":[{"type":"text","text":"x-anthropic-billing-header: cc_version=2.1.332.abc; cc_entrypoint=cli;"},{"type":"text","text":"You are Claude Code, Anthropic's official CLI for Claude."}],"messages":[{"role":"user","content":"turn 1"},{"role":"assistant","id":"msg_hist_from_a","content":[{"type":"text","text":"ans"}]},{"role":"user","content":"turn 2"}]}`)
		reqA2, bodyA2 := sendBody(accA, followUpBody, "msg_hdr_from_a")
		require.Equal(t, rawClientUID, gjson.GetBytes(bodyA2, "metadata.user_id").String())
		require.Equal(t, rawSID, getHeaderRaw(reqA2.Header, "X-Claude-Code-Session-Id"))
		require.Equal(t, "msg_body_from_a", gjson.GetBytes(bodyA2, "diagnostics.previous_message_id").String())

		// Turn 3 switches A -> B: MUST rotate SID & clear body diagnostics.previous_message_id + header!
		reqB1, bodyB1 := sendBody(accB, followUpBody, "msg_hdr_from_a")
		uidB1 := ParseMetadataUserID(gjson.GetBytes(bodyB1, "metadata.user_id").String())
		require.NotNil(t, uidB1)
		require.Regexp(t, uuidv4Pattern, uidB1.SessionID)
		require.NotEqual(t, rawSID, uidB1.SessionID, "MPT=true must NOT leak old Account A raw SID to Account B on switch")
		require.Equal(t, uidB1.SessionID, getHeaderRaw(reqB1.Header, "X-Claude-Code-Session-Id"))
		require.Empty(t, getHeaderRaw(reqB1.Header, "X-Claude-Code-Prev-Message-Id"))
		prevInBodyB1 := gjson.GetBytes(bodyB1, "diagnostics.previous_message_id")
		require.True(t, !prevInBodyB1.Exists() || prevInBodyB1.Type == gjson.Null, "body diagnostics.previous_message_id must be cleared on switch")

		// Turn 4 continues on Account B (gen=2 > 1): MUST keep sid_B and STILL strip Account A's previous_message_id!
		reqB2, bodyB2 := sendBody(accB, followUpBody, "msg_hdr_from_a")
		uidB2 := ParseMetadataUserID(gjson.GetBytes(bodyB2, "metadata.user_id").String())
		require.NotNil(t, uidB2)
		require.Equal(t, uidB1.SessionID, uidB2.SessionID, "Turn 4 on B under MPT=true must stay on rotated sid_B, never revert to rawSID")
		require.Equal(t, uidB1.SessionID, getHeaderRaw(reqB2.Header, "X-Claude-Code-Session-Id"))
		require.Empty(t, getHeaderRaw(reqB2.Header, "X-Claude-Code-Prev-Message-Id"))
		prevInBodyB2 := gjson.GetBytes(bodyB2, "diagnostics.previous_message_id")
		require.True(t, !prevInBodyB2.Exists() || prevInBodyB2.Type == gjson.Null, "Account B follow-up must still clear Account A's previous_message_id")
	})

	t.Run("mimicry_firstparty_switch_blocks_assistant_history_and_body_backfill", func(t *testing.T) {
		t.Setenv("RELAY_ENVELOPE", "firstparty")
		cache := newHardeningIdentityCache()
		upstream := &recordingTLSUpstream{}
		gw := newTestGatewayServiceForHardening(t, cache, upstream, true, false)

		accA := newOAuthAccountWithVersion(803, strings.Repeat("8c", 32), "uuid-8c", "2.1.332", nil)
		accB := newOAuthAccountWithVersion(804, strings.Repeat("8d", 32), "uuid-8d", "2.1.332", nil)

		makeBody := func() []byte {
			return []byte(`{"model":"claude-opus-5-5","diagnostics":{"previous_message_id":"msg_preexisting_a"},"messages":[{"role":"user","content":"q1"},{"role":"assistant","id":"msg_assistant_hist_a","content":[{"type":"text","text":"a1"}]},{"role":"user","content":"q2"}]}`)
		}
		makeHdrs := func() http.Header {
			return http.Header{
				"User-Agent":                    []string{"opencode/1.0.0"},
				"X-Session-Id":                  []string{"b8-mimic-conv"},
				"X-Claude-Code-Prev-Message-Id": []string{"msg_hdr_from_a"},
			}
		}

		// Turn 1 on A: firstparty diagnostics populates previous_message_id normally.
		cA, _ := newGinContextWithAPIKey(t, "/v1/messages", makeHdrs(), 89)
		pA, err := ParseGatewayRequest(NewRequestBodyRef(makeBody()), PlatformAnthropic)
		require.NoError(t, err)
		_, err = gw.Forward(context.Background(), cA, accA, pA)
		require.NoError(t, err)

		// Turn 2 switches A -> B: SuppressPreviousMessageID blocks header, pre-existing body, AND assistant-history backfill!
		cB, _ := newGinContextWithAPIKey(t, "/v1/messages", makeHdrs(), 89)
		pB, err := ParseGatewayRequest(NewRequestBodyRef(makeBody()), PlatformAnthropic)
		require.NoError(t, err)
		_, err = gw.Forward(context.Background(), cB, accB, pB)
		require.NoError(t, err)

		reqB := upstream.requests[1]
		bodyB := upstream.bodies[1]
		require.Empty(t, getHeaderRaw(reqB.Header, "X-Claude-Code-Prev-Message-Id"))
		prevB := gjson.GetBytes(bodyB, "diagnostics.previous_message_id")
		require.Equal(t, gjson.Null, prevB.Type, "firstparty switch must force diagnostics.previous_message_id=null without assistant-history backfill")
	})
}

// ============================================================================
// B9 · Real CLI Passthrough Single Version Source of Truth (Bidirectional + Redis Skew)
// ============================================================================

func TestB9_RealClaudeCodePassthroughSingleVersionSourceOfTruth(t *testing.T) {
	cases := []struct {
		name           string
		clientVer      string
		accountVer     string
		cachedRedisUA  string
		apiKeyClient   bool
		clientPkgVer   string
		clientRunVer   string
		wantOutboundUA string
	}{
		{
			name:           "older_real_2.1.320_hitting_2.1.332_account",
			clientVer:      "2.1.320",
			accountVer:     "2.1.332",
			wantOutboundUA: "claude-cli/2.1.320 (external, cli)",
		},
		{
			name:           "newer_real_2.1.334_hitting_2.1.325_account_with_apikey_client_betas",
			clientVer:      "2.1.334",
			accountVer:     "2.1.325",
			apiKeyClient:   true,
			wantOutboundUA: "claude-cli/2.1.334 (external, cli)",
		},
		{
			name:           "real_2.1.332_not_clobbered_by_higher_2.1.334_in_redis",
			clientVer:      "2.1.332",
			accountVer:     "2.1.325",
			cachedRedisUA:  "claude-cli/2.1.334 (external, sdk-cli)",
			clientPkgVer:   "0.128.0-client",
			clientRunVer:   "v26.12.1-client",
			wantOutboundUA: "claude-cli/2.1.332 (external, cli)",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cache := newHardeningIdentityCache()
			if tc.cachedRedisUA != "" {
				cache.fingerprints[901] = &Fingerprint{
					ClientID:                strings.Repeat("9a", 32),
					UserAgent:               tc.cachedRedisUA,
					StainlessPackageVersion: "0.999.0-stale-redis",
					StainlessRuntimeVersion: "v99.0.0-stale-redis",
					UpdatedAt:               time.Now().Unix(),
				}
			}
			upstream := &recordingTLSUpstream{}
			gw := newTestGatewayServiceForHardening(t, cache, upstream, true, false)
			gw.tlsFPProfileService = &TLSFingerprintProfileService{}

			acc := newOAuthAccountWithVersion(901, strings.Repeat("9a", 32), "uuid-901", tc.accountVer, map[string]any{
				"enable_tls_fingerprint": true,
			})

			clientSystem := "You are Claude Code, Anthropic's official CLI for Claude."
			clientPrompt := "Client-owned system prompt for " + tc.clientVer
			clientUID := FormatMetadataUserID(strings.Repeat("cc", 32), "client-acc", "99999999-aaaa-4bbb-8ccc-111111111111", tc.clientVer)
			rawBody := []byte(`{"model":"claude-opus-5-5","metadata":{"user_id":` + strconvQuote(clientUID) + `},"system":[{"type":"text","text":"x-anthropic-billing-header: cc_version=` + tc.clientVer + `.abc; cc_entrypoint=cli;"},{"type":"text","text":` + strconvQuote(clientSystem) + `},{"type":"text","text":` + strconvQuote(clientPrompt) + `}],"messages":[{"role":"user","content":"b9 coherence check"}]}`)

			hdrs := http.Header{
				"User-Agent": []string{"claude-cli/" + tc.clientVer + " (external, cli)"},
			}
			if tc.apiKeyClient {
				// Simulate real CLI operating in api-key auth mode (no oauth-2025-04-20 beta).
				hdrs.Set("Anthropic-Beta", claude.BetaClaudeCode)
			} else {
				hdrs.Set("Anthropic-Beta", claude.BetaClaudeCode+","+claude.BetaOAuth)
			}
			if tc.clientPkgVer != "" {
				hdrs.Set("X-Stainless-Package-Version", tc.clientPkgVer)
			}
			if tc.clientRunVer != "" {
				hdrs.Set("X-Stainless-Runtime-Version", tc.clientRunVer)
			}

			c, _ := newGinContextWithAPIKey(t, "/v1/messages", hdrs, 91)
			parsed, err := ParseGatewayRequest(NewRequestBodyRef(rawBody), PlatformAnthropic)
			require.NoError(t, err)
			_, err = gw.Forward(context.Background(), c, acc, parsed)
			require.NoError(t, err)
			require.Len(t, upstream.requests, 1)

			req := upstream.requests[0]
			wireBody := upstream.bodies[0]
			tlsProf := upstream.tlsProfiles[0]

			// 1. Outbound User-Agent == clientVer
			require.Equal(t, tc.wantOutboundUA, getHeaderRaw(req.Header, "User-Agent"))
			// 2. Billing cc_version == clientVer with accurate fingerprint
			billing := gjson.GetBytes(wireBody, "system.0.text").String()
			require.Contains(t, billing, "cc_version="+tc.clientVer+"."+computeClaudeCodeFingerprint(wireBody, tc.clientVer)+";")
			require.Contains(t, billing, "cc_entrypoint=cli;")
			// 3. Client system untouched
			require.Equal(t, clientSystem, gjson.GetBytes(wireBody, "system.1.text").String())
			require.Equal(t, clientPrompt, gjson.GetBytes(wireBody, "system.2.text").String())
			// 4. TLS profile matches BuildVersionProfile(clientVer), NOT accountVer
			require.NotNil(t, tlsProf)
			require.Equal(t, claude.BuildVersionProfile(tc.clientVer).TLSProfile().Name, tlsProf.Name)
			// 5. Base betas for api-key-mode CLI follow BuildVersionProfile(clientVer), NOT stale accountVer
			if tc.apiKeyClient {
				wantBetas := claude.BuildVersionProfile(tc.clientVer).BetasForModel("claude-opus-5-5")
				gotBeta := getHeaderRaw(req.Header, "anthropic-beta")
				for _, b := range wantBetas {
					if b == claude.BetaExtendedCacheTTL {
						continue
					}
					require.Contains(t, gotBeta, b, "base beta %s from BuildVersionProfile(%s) must be present", b, tc.clientVer)
				}
			}
			// 6. Client's own Stainless package/runtime versions preserved against Redis skew
			if tc.clientPkgVer != "" {
				require.Equal(t, tc.clientPkgVer, getHeaderRaw(req.Header, "X-Stainless-Package-Version"))
				require.Equal(t, tc.clientRunVer, getHeaderRaw(req.Header, "X-Stainless-Runtime-Version"))
			}
		})
	}
}

// ============================================================================
// B10 · Proxy UA (Go-http-client) + Valid Billing Under FP Disabled + Plain count_tokens Mimicry
// ============================================================================

func TestB10_ProxyUADerivesCLIUAWhenFPDisabled_AndPlainCountTokensMimicry(t *testing.T) {
	t.Run("fp_disabled_Go_http_client_with_valid_firstparty_billing_derives_CLI_UA", func(t *testing.T) {
		for _, ep := range []string{"messages", "count_tokens"} {
			t.Run(ep, func(t *testing.T) {
				cache := newHardeningIdentityCache()
				upstream := &recordingTLSUpstream{}
				// enable_fingerprint_unification = FALSE
				gw := newTestGatewayServiceForHardening(t, cache, upstream, false, false)
				acc := newOAuthAccountWithVersion(1001, strings.Repeat("10", 32), "uuid-1001", "2.1.325", nil)

				rawBody := []byte(`{"model":"claude-opus-5-5","system":[{"type":"text","text":"x-anthropic-billing-header: cc_version=2.1.332.aaa; cc_entrypoint=cli;"},{"type":"text","text":"You are Claude Code, Anthropic's official CLI for Claude."}],"messages":[{"role":"user","content":"via upstream proxy"}]}`)
				c, _ := newGinContextWithAPIKey(t, "/v1/"+ep, http.Header{
					"User-Agent":               []string{"Go-http-client/1.1"},
					"X-Claude-Code-Session-Id": []string{"10101010-1111-4222-8333-444444444444"},
				}, 10)
				parsed, err := ParseGatewayRequest(NewRequestBodyRef(rawBody), PlatformAnthropic)
				require.NoError(t, err)

				if ep == "messages" {
					_, err = gw.Forward(context.Background(), c, acc, parsed)
				} else {
					err = gw.ForwardCountTokens(context.Background(), c, acc, parsed)
				}
				require.NoError(t, err)
				require.Len(t, upstream.requests, 1)

				gotUA := getHeaderRaw(upstream.requests[0].Header, "User-Agent")
				require.Equal(t, "claude-cli/2.1.332 (external, cli)", gotUA, "must never send Go-http-client/1.1 alongside cc_entrypoint=cli to Anthropic OAuth")
				billing := gjson.GetBytes(upstream.bodies[0], "system.0.text").String()
				require.Contains(t, billing, "cc_version=2.1.332."+computeClaudeCodeFingerprint(upstream.bodies[0], "2.1.332")+";")
				require.Contains(t, billing, "cc_entrypoint=cli;")
			})
		}
	})

	t.Run("plain_third_party_count_tokens_without_system_uses_complete_mimicry_headers_and_session", func(t *testing.T) {
		cache := newHardeningIdentityCache()
		upstream := &recordingTLSUpstream{}
		gw := newTestGatewayServiceForHardening(t, cache, upstream, false, false)
		acc := newOAuthAccountWithVersion(1002, strings.Repeat("12", 32), "uuid-1002", "2.1.326", nil)
		wantProfile := acc.ClaudeVersionProfile()

		rawBody := []byte(`{"model":"claude-opus-5-5","messages":[{"role":"user","content":"count my tokens"}]}`)
		c, _ := newGinContextWithAPIKey(t, "/v1/messages/count_tokens", http.Header{
			"User-Agent":      []string{"opencode/1.2.3"},
			"X-Stainless-OS":  []string{"CustomEvilOS"},
			"X-Stainless-Pkg": []string{"evil-pkg"},
			"X-Session-Id":    []string{"third-party-ct-sess"},
		}, 12)
		parsed, err := ParseGatewayRequest(NewRequestBodyRef(rawBody), PlatformAnthropic)
		require.NoError(t, err)

		require.NoError(t, gw.ForwardCountTokens(context.Background(), c, acc, parsed))
		require.Len(t, upstream.requests, 1)

		req := upstream.requests[0]
		wireBody := upstream.bodies[0]

		require.Equal(t, wantProfile.UserAgent(), getHeaderRaw(req.Header, "User-Agent"))
		require.Equal(t, wantProfile.StainlessPackageVersion, getHeaderRaw(req.Header, "X-Stainless-Package-Version"))
		require.Equal(t, wantProfile.StainlessRuntimeVersion, getHeaderRaw(req.Header, "X-Stainless-Runtime-Version"))
		require.Equal(t, "cli", getHeaderRaw(req.Header, "x-app"))
		require.Contains(t, getHeaderRaw(req.Header, "anthropic-beta"), claude.BetaOAuth)
		require.Contains(t, getHeaderRaw(req.Header, "anthropic-beta"), claude.BetaTokenCounting)
		require.NotContains(t, getHeaderRaw(req.Header, "User-Agent"), "opencode")
		require.Empty(t, getHeaderRaw(req.Header, "X-Stainless-Pkg"))

		uid := ParseMetadataUserID(gjson.GetBytes(wireBody, "metadata.user_id").String())
		require.NotNil(t, uid)
		require.Equal(t, strings.Repeat("12", 32), uid.DeviceID)
		require.Equal(t, "uuid-1002", uid.AccountUUID)
		require.Equal(t, uid.SessionID, getHeaderRaw(req.Header, "X-Claude-Code-Session-Id"))
	})
}

// ============================================================================
// B11 · Third-Party Harnesses & Contradictory UA/Billing Forced Into OAuth Mimicry
// ============================================================================

func TestB11_ThirdPartyHarnessesForcedIntoMimicry_ZeroLeakZeroFingerprintPollution(t *testing.T) {
	cases := []struct {
		name      string
		inUA      string
		billingEP string
		billingV  string
	}{
		{
			name:      "t3_code_agent_sdk",
			inUA:      "claude-cli/2.1.334 (external, t3-code, agent-sdk/0.3.321)",
			billingEP: "t3-code",
			billingV:  "2.1.334",
		},
		{
			name:      "orca_agent_sdk",
			inUA:      "claude-cli/2.1.333 (external, orca, agent-sdk/0.3.330)",
			billingEP: "orca",
			billingV:  "2.1.333",
		},
		{
			name:      "go_http_client_with_t3_code_billing",
			inUA:      "Go-http-client/1.1",
			billingEP: "t3-code",
			billingV:  "2.1.334",
		},
		{
			name:      "contradictory_cli_ua_and_t3_code_billing",
			inUA:      "claude-cli/2.1.332 (external, cli)",
			billingEP: "t3-code",
			billingV:  "2.1.332",
		},
		{
			name:      "contradictory_cli_ua_and_sdk_cli_billing",
			inUA:      "claude-cli/2.1.332 (external, cli)",
			billingEP: "sdk-cli",
			billingV:  "2.1.332",
		},
	}

	for _, ep := range []string{"messages", "count_tokens"} {
		for _, tc := range cases {
			t.Run(ep+"/"+tc.name, func(t *testing.T) {
				cache := newHardeningIdentityCache()
				upstream := &recordingTLSUpstream{}
				gw := newTestGatewayServiceForHardening(t, cache, upstream, true, false)

				acc := newOAuthAccountWithVersion(1101, strings.Repeat("b1", 32), "uuid-1101", "2.1.326", nil)
				wantProfile := acc.ClaudeVersionProfile()

				rawBody := []byte(`{"model":"claude-opus-5-5","system":[{"type":"text","text":"x-anthropic-billing-header: cc_version=` + tc.billingV + `.abc; cc_entrypoint=` + tc.billingEP + `;"},{"type":"text","text":"You are a Claude agent, built on Anthropic's Claude Agent SDK."}],"messages":[{"role":"user","content":"third party harness request"}]}`)
				c, _ := newGinContextWithAPIKey(t, "/v1/"+ep, http.Header{
					"User-Agent": []string{tc.inUA},
				}, 50)
				parsed, err := ParseGatewayRequest(NewRequestBodyRef(rawBody), PlatformAnthropic)
				require.NoError(t, err)

				if ep == "messages" {
					_, err = gw.Forward(context.Background(), c, acc, parsed)
				} else {
					err = gw.ForwardCountTokens(context.Background(), c, acc, parsed)
				}
				require.NoError(t, err)
				require.Len(t, upstream.requests, 1)

				req := upstream.requests[0]
				wireBody := upstream.bodies[0]

				// Must enter mimicry: outbound UA matches accountProfile (2.1.326 sdk-cli), NOT 2.1.334/t3-code/orca!
				require.Equal(t, wantProfile.UserAgent(), getHeaderRaw(req.Header, "User-Agent"))
				// Zero third-party harness identifiers anywhere in outbound headers or wire body.
				headerDump := fmt.Sprintf("%v", req.Header)
				for _, forbidden := range []string{"t3-code", "orca", "agent-sdk"} {
					require.NotContains(t, headerDump, forbidden)
					require.NotContains(t, string(wireBody), forbidden)
				}
				if ep == "messages" {
					billing := gjson.GetBytes(wireBody, "system.0.text").String()
					require.Contains(t, billing, "cc_version=2.1.326.")
					require.Contains(t, billing, "cc_entrypoint=sdk-cli;")
				} else {
					// count_tokens strips the third-party billing block completely.
					require.NotContains(t, string(wireBody), "x-anthropic-billing-header:")
				}
				// Fingerprint cache must NOT be polluted by 2.1.334 / t3-code / orca / agent-sdk!
				fp := cache.fingerprints[1101]
				require.NotNil(t, fp)
				require.Equal(t, wantProfile.UserAgent(), fp.UserAgent, "mimicry must never pollute account fingerprint cache with third-party UA")
			})
		}
	}

	t.Run("apikey_account_remains_unaffected_for_third_party_harness", func(t *testing.T) {
		upstream := &recordingTLSUpstream{}
		cfg := &config.Config{Gateway: config.GatewayConfig{MaxLineSize: defaultMaxLineSize}}
		gw := &GatewayService{
			cfg:                  cfg,
			responseHeaderFilter: compileResponseHeaderFilter(cfg),
			httpUpstream:         upstream,
			settingService:       withGatewayForwardingSettings(t, true, false),
			deferredService:      &DeferredService{},
		}
		apiAcc := &Account{
			ID:          1102,
			Name:        "apikey-acc",
			Platform:    PlatformAnthropic,
			Type:        AccountTypeAPIKey,
			Concurrency: 5,
			Credentials: map[string]any{"api_key": "sk-ant-test"},
			Status:      StatusActive,
			Schedulable: true,
		}
		rawBody := []byte(`{"model":"claude-opus-5-5","messages":[{"role":"user","content":"apikey ok"}]}`)
		c, _ := newGinContextWithAPIKey(t, "/v1/messages", http.Header{
			"User-Agent": []string{"claude-cli/2.1.334 (external, t3-code, agent-sdk/0.3.321)"},
		}, 50)
		parsed, err := ParseGatewayRequest(NewRequestBodyRef(rawBody), PlatformAnthropic)
		require.NoError(t, err)
		_, err = gw.Forward(context.Background(), c, apiAcc, parsed)
		require.NoError(t, err)
		require.Len(t, upstream.requests, 1)
	})
}

// ============================================================================
// B12 · /usage Probe Never Calls SetFingerprint & Sanitizes Dirty Cached UA In Memory
// ============================================================================

func TestB12_UsageProbeNeverCallsSetFingerprintAndSanitizesDirtyCachedUA(t *testing.T) {
	t.Run("concurrent_usage_probe_never_rolls_back_db_claude_device_id_backfill", func(t *testing.T) {
		baseCache := newHardeningIdentityCache()
		oldClientID := strings.Repeat("00", 32)
		persistedDeviceID := strings.Repeat("db", 32)
		// Initial poisoned cache entry without device_id_persisted.
		baseCache.fingerprints[1201] = &Fingerprint{
			ClientID:          oldClientID,
			UserAgent:         "claude-cli/2.1.334 (external, t3-code, agent-sdk/0.3.321)",
			DeviceIDPersisted: false,
			UpdatedAt:         time.Now().Unix(),
		}

		enteredUsageGet := make(chan struct{})
		releaseUsageGet := make(chan struct{})
		var usageOnce sync.Once
		spyCache := &spyFingerprintCache{
			hardeningIdentityCache: baseCache,
			onGetFingerprint: func(accountID int64) {
				usageOnce.Do(func() {
					close(enteredUsageGet)
					<-releaseUsageGet
				})
			},
		}

		fetcher := &stubClaudeUsageFetcher{}
		usageSvc := &AccountUsageService{
			usageFetcher:  fetcher,
			identityCache: spyCache,
		}
		store := newFakeClaudeDeviceIDStore()
		store.values[1201] = persistedDeviceID
		idSvc := NewIdentityService(baseCache)
		idSvc.SetDeviceIDStore(store)

		// Account without extra['claude_device_id'] in snapshot simulates pre-backfill account;
		// IdentityService queries DB store and backfills persistedDeviceID + DeviceIDPersisted=true into Redis!
		acc := newOAuthAccountWithVersion(1201, "", "uuid-1201", "2.1.332", nil)
		delete(acc.Extra, ClaudeDeviceIDExtraKey)

		// Start /usage probe; pause right as it reads stale cache entry.
		usageDone := make(chan error, 1)
		go func() {
			_, err := usageSvc.fetchOAuthUsageRaw(context.Background(), acc)
			usageDone <- err
		}()
		<-enteredUsageGet

		// Meanwhile, messages path runs IdentityService and reconciles persisted DB claude_device_id into Redis!
		reconciledFP, err := idSvc.GetOrCreateFingerprintForAccount(context.Background(), acc, headersWithUA("claude-cli/2.1.332 (external, cli)"))
		require.NoError(t, err)
		require.Equal(t, persistedDeviceID, reconciledFP.ClientID)
		require.True(t, reconciledFP.DeviceIDPersisted)

		// Release /usage probe to finish.
		close(releaseUsageGet)
		require.NoError(t, <-usageDone)

		// /usage must NEVER call SetFingerprint and must NEVER roll back ClientID / DeviceIDPersisted!
		require.Equal(t, int32(0), spyCache.setFingerprintN.Load(), "/usage probe must never call SetFingerprint")
		stored := baseCache.fingerprints[1201]
		require.Equal(t, persistedDeviceID, stored.ClientID)
		require.True(t, stored.DeviceIDPersisted)
		require.Len(t, fetcher.seenUAs, 1)
		require.Equal(t, "claude-cli/2.1.334 (external, sdk-cli)", fetcher.seenUAs[0])
	})

	t.Run("dirty_non_cli_and_unparseable_cached_UAs_fallback_to_account_profile_in_memory", func(t *testing.T) {
		acc := newOAuthAccountWithVersion(1202, strings.Repeat("12", 32), "uuid-1202", "2.1.326", nil)
		wantDefaultUA := acc.ClaudeVersionProfile().UserAgent()

		dirtyCases := []struct {
			name   string
			cached string
			wantUA string
		}{
			{"non_cli_curl", "curl/8.0.0", wantDefaultUA},
			{"non_cli_go_http", "Go-http-client/1.1", wantDefaultUA},
			{"unparseable_cli", "claude-cli/not-a-version (external, cli)", wantDefaultUA},
			{"malformed_sentinel_cli", "claude-cli/999.0.0 (external, cli)", wantDefaultUA},
			{"poisoned_t3_code_cli", "claude-cli/2.1.334 (external, t3-code, agent-sdk/0.3.321)", "claude-cli/2.1.334 (external, sdk-cli)"},
		}

		for _, tc := range dirtyCases {
			t.Run(tc.name, func(t *testing.T) {
				baseCache := newHardeningIdentityCache()
				baseCache.fingerprints[1202] = &Fingerprint{
					ClientID:  strings.Repeat("12", 32),
					UserAgent: tc.cached,
					UpdatedAt: time.Now().Unix(),
				}
				spyCache := &spyFingerprintCache{hardeningIdentityCache: baseCache}
				fetcher := &stubClaudeUsageFetcher{}
				usageSvc := &AccountUsageService{
					usageFetcher:  fetcher,
					identityCache: spyCache,
				}

				_, err := usageSvc.fetchOAuthUsageRaw(context.Background(), acc)
				require.NoError(t, err)
				require.Equal(t, int32(0), spyCache.setFingerprintN.Load())
				require.Len(t, fetcher.seenUAs, 1)
				require.Equal(t, tc.wantUA, fetcher.seenUAs[0])
				// Verify cached struct wasn't mutated in place either.
				require.Equal(t, tc.cached, baseCache.fingerprints[1202].UserAgent)
			})
		}
	})
}

// ============================================================================
// N1 · Billing Header Strict Key Boundaries, Whitespace Around '=', Final Wire CCH
// ============================================================================

func TestN1_BillingHeaderWhitespaceKeyBoundariesAndFinalWireCCH(t *testing.T) {
	t.Run("parses_whitespace_and_ignores_extended_key_substrings", func(t *testing.T) {
		raw := `{"model":"claude-opus-5-5","system":[{"type":"text","text":"x-anthropic-billing-header: cc_version = 2.1.81.df2 ; cc_entrypoint = t3-code ; cc_version_min=1.0.0; x_cc_entrypoint=keep-me; cc_entrypoint_extra=also-keep; cch=d8726;"}],"messages":[{"role":"user","content":"hello n1 test message"}]}`

		ver, ep, cch, found := extractBillingHeaderFields([]byte(raw))
		require.True(t, found)
		require.Equal(t, "2.1.81", ver)
		require.Equal(t, "t3-code", ep)
		require.Equal(t, "d8726", cch)

		synced := syncBillingHeaderVersionAndEntrypoint([]byte(raw), "claude-cli/2.1.332 (external, sdk-cli)", EntrypointSDKCLI)
		billing := gjson.GetBytes(synced, "system.0.text").String()
		require.Contains(t, billing, "cc_version=2.1.332."+computeClaudeCodeFingerprint(synced, "2.1.332"))
		require.Contains(t, billing, "cc_entrypoint=sdk-cli")
		require.Contains(t, billing, "cc_version_min=1.0.0")
		require.Contains(t, billing, "x_cc_entrypoint=keep-me")
		require.Contains(t, billing, "cc_entrypoint_extra=also-keep")
		require.NotContains(t, billing, "t3-code")

		// Final wire CCH recomputed accurately against final serialized bytes (matches ApplyCCH).
		finalized := recomputeFinalBillingCCH(synced)
		_, _, newCCH, ok := extractBillingHeaderFields(finalized)
		require.True(t, ok)
		require.Regexp(t, `^[0-9a-f]{5}$`, newCCH)
		require.NotEqual(t, "d8726", newCCH, "stale legacy cch must be recomputed against final wire bytes")

		// Verify recomputed cch equals firstparty.ApplyCCH on zeroed finalized bytes.
		zeroed := bytes.Replace(append([]byte(nil), finalized...), []byte("cch="+newCCH), []byte("cch=00000"), 1)
		wantHash, applied := firstparty.ApplyCCH(zeroed)
		require.True(t, applied)
		require.Equal(t, wantHash, newCCH)
	})

	t.Run("strips_stale_cch_when_outside_firstparty_gate_window", func(t *testing.T) {
		padding := strings.Repeat("x", 350)
		raw := `{"model":"claude-opus-5-5","system":[{"type":"text","text":"` + padding + `"},{"type":"text","text":"x-anthropic-billing-header: cc_version=2.1.332.abc; cc_entrypoint=cli; cch=d8726;"}],"messages":[{"role":"user","content":"outside gate"}]}`
		finalized := recomputeFinalBillingCCH([]byte(raw))
		billing := gjson.GetBytes(finalized, "system.1.text").String()
		require.NotContains(t, billing, "cch=", "stale cch outside firstparty gate window must be stripped")
		require.Contains(t, billing, "cc_version=2.1.332.abc")
		require.Contains(t, billing, "cc_entrypoint=cli")
	})
}

// ============================================================================
// N2 · RELAY_ENVELOPE=proxy + Fable 5 Skips Generic Expansion System Prompt Blocks
// ============================================================================

func TestN2_ProxyEnvelopeFableSkipsGenericExpansionBlocks(t *testing.T) {
	t.Setenv("RELAY_ENVELOPE", "proxy")

	prev := gatewayForwardingCache.Load()
	blocksJSON, err := json.Marshal([]string{
		"You are a Claude agent, built on Anthropic's Claude Agent SDK.",
		"GENERIC_EXPANSION_BLOCK_MUST_NOT_APPEAR_ON_FABLE",
	})
	require.NoError(t, err)

	gatewayForwardingCache.Store(&cachedGatewayForwardingSettings{
		openAITTFTMode:                   OpenAITTFTModeSemantic,
		fingerprintUnification:           true,
		metadataPassthrough:              false,
		claudeOAuthSystemPromptInjection: true,
		claudeOAuthSystemPrompt:          "You are a Claude agent, built on Anthropic's Claude Agent SDK.",
		claudeOAuthSystemPromptBlocks:    string(blocksJSON),
		expiresAt:                        time.Now().Add(time.Minute).UnixNano(),
	})
	t.Cleanup(func() {
		if prev == nil {
			gatewayForwardingCache.Store((*cachedGatewayForwardingSettings)(nil))
			return
		}
		gatewayForwardingCache.Store(prev)
	})

	cache := newHardeningIdentityCache()
	upstream := &recordingTLSUpstream{}
	cfg := &config.Config{Gateway: config.GatewayConfig{MaxLineSize: defaultMaxLineSize}}
	gw := &GatewayService{
		cfg:                  cfg,
		responseHeaderFilter: compileResponseHeaderFilter(cfg),
		httpUpstream:         upstream,
		identityService:      NewIdentityService(cache),
		settingService:       NewSettingService(&hardeningSettingRepo{values: map[string]string{}}, cfg),
		rateLimitService:     NewRateLimitService(&noopRateLimitAccountRepo{}, nil, cfg, nil, nil),
		deferredService:      &DeferredService{},
	}

	acc := newOAuthAccountWithVersion(1301, strings.Repeat("f5", 32), "uuid-f5", "2.1.332", nil)
	rawBody := []byte(`{"model":"claude-fable-5-2","system":"user custom system","messages":[{"role":"user","content":"fable proxy envelope test"}]}`)
	c, _ := newGinContextWithAPIKey(t, "/v1/messages", http.Header{
		"User-Agent": []string{"opencode/1.0.0"},
	}, 13)
	parsed, err := ParseGatewayRequest(NewRequestBodyRef(rawBody), PlatformAnthropic)
	require.NoError(t, err)

	_, err = gw.Forward(context.Background(), c, acc, parsed)
	require.NoError(t, err)
	require.Len(t, upstream.bodies, 1)

	wireStr := string(upstream.bodies[0])
	require.Contains(t, wireStr, "x-anthropic-billing-header:")
	require.Contains(t, wireStr, "You are Claude Code, Anthropic's official CLI for Claude.")
	require.NotContains(t, wireStr, "GENERIC_EXPANSION_BLOCK_MUST_NOT_APPEAR_ON_FABLE", "Fable 5 in RELAY_ENVELOPE=proxy mode must not receive generic expansion blocks")
}
