//go:build unit && linux

package handler

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/repository"
	"github.com/Wei-Shaw/sub2api/internal/service"
	"github.com/alicebob/miniredis/v2"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

type r5RetryDebugBarrierCache struct {
	service.IdentityCache
	armed         atomic.Bool
	enteredBuild  chan struct{}
	buildSignaled atomic.Bool
	retryCASCount atomic.Int32
}

func (c *r5RetryDebugBarrierCache) GetOutboundMessageAccount(ctx context.Context, key string) (int64, bool, error) {
	if c.armed.Load() && c.buildSignaled.CompareAndSwap(false, true) {
		close(c.enteredBuild)
	}
	return c.IdentityCache.GetOutboundMessageAccount(ctx, key)
}

func (c *r5RetryDebugBarrierCache) ResolveAndBindOutboundSession(
	ctx context.Context,
	key string,
	accountID int64,
	initialID string,
	rotatedID string,
	opts service.OutboundSessionResolveOptions,
	ttl time.Duration,
) (*service.OutboundSessionResolution, error) {
	if c.armed.Load() {
		c.retryCASCount.Add(1)
	}
	return c.IdentityCache.ResolveAndBindOutboundSession(ctx, key, accountID, initialID, rotatedID, opts, ttl)
}

func runHandlerR5MessagesRetryDebugFIFOSuite(t *testing.T, rdbAdmin, rdbClient *redis.Client) {
	t.Helper()
	ctx := context.Background()
	actor := service.NewIdentityService(repository.NewIdentityCache(rdbAdmin))
	group := &service.Group{ID: 9970, Hydrated: true, Platform: service.PlatformAnthropic, Status: service.StatusActive}
	accA := newHandlerOAuthAccount(9971, group.ID, 1, strings.Repeat("3a", 32), "r5-fifo-a")
	accB := newHandlerOAuthAccount(9972, group.ID, 2, strings.Repeat("3b", 32), "r5-fifo-b")
	const apiKey = 9973
	const prevMsg = "msg_r5_fifo_owned_by_b"

	for _, advance := range []bool{true, false} {
		t.Run(fmt.Sprintf("advance_%t", advance), func(t *testing.T) {
			fifo := filepath.Join(t.TempDir(), "gateway-debug.fifo")
			require.NoError(t, unix.Mkfifo(fifo, 0600))
			fd, err := unix.Open(fifo, unix.O_RDWR|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
			require.NoError(t, err)
			t.Cleanup(func() { _ = unix.Close(fd) })
			t.Setenv("SUB2API_DEBUG_GATEWAY_BODY", fifo)

			pipeDrainer := func() func() {
				stop, done := make(chan struct{}), make(chan struct{})
				go func() {
					defer close(done)
					buf := make([]byte, 8192)
					for {
						select {
						case <-stop:
							return
						default:
							if _, err := unix.Read(fd, buf); err != nil {
								time.Sleep(time.Millisecond)
							}
						}
					}
				}()
				return sync.OnceFunc(func() { close(stop); <-done })
			}
			stopInitialDrain := pipeDrainer()
			defer stopInitialDrain()

			clientSID := uuid.NewString()
			inbound := service.FormatMetadataUserID(strings.Repeat("3b", 32), "r5-fifo-b", clientSID, "2.1.332")
			raw := fmt.Sprintf(`{"model":"claude-opus-5-5","max_tokens":64,"metadata":{"user_id":%q},"messages":[{"role":"user","content":"q1"},{"role":"assistant","content":[{"type":"thinking","thinking":"fixture","signature":"old"},{"type":"text","text":"a1"}]},{"role":"user","content":"q2"}]}`, inbound)
			c, rec := makeR2HandlerGinContext(group, "/v1/messages", raw, apiKey)
			c.Request.Header.Set("X-Claude-Code-Session-Id", clientSID)
			c.Request.Header.Set("X-Claude-Code-Prev-Message-Id", prevMsg)
			key := service.ExtractRawOAuthSessionIdentity(c, []byte(raw), nil).ClientSessionKey

			resolve := func(acc *service.Account, opts service.OutboundSessionResolveOptions) service.OutboundSessionResolution {
				t.Helper()
				out, err := actor.ResolveOutboundSessionIDWithOptions(ctx, acc, key, opts)
				require.NoError(t, err)
				return out
			}
			snapshot := func(acc *service.Account, res service.OutboundSessionResolution) service.OutboundSessionResolveOptions {
				return service.OutboundSessionResolveOptions{
					ExpectedAccountID:    acc.ID,
					ExpectedGen:          res.Gen,
					ExpectedVersionToken: res.VersionToken,
				}
			}

			a1 := resolve(accA, service.OutboundSessionResolveOptions{ExpectedAbsent: true})
			b2 := resolve(accB, snapshot(accA, a1))
			require.EqualValues(t, 2, b2.Gen)
			actor.RecordOutboundMessageOwner(ctx, apiKey, prevMsg, accB.ID)

			cache := &r5RetryDebugBarrierCache{
				IdentityCache: repository.NewIdentityCache(rdbClient),
				enteredBuild:  make(chan struct{}),
			}
			var (
				calls  atomic.Int64
				sentMu sync.Mutex
				sent   []string
			)
			upstream := r3UpstreamHook(func(req *http.Request) (*http.Response, error) {
				sentMu.Lock()
				sent = append(sent, req.Header.Get("X-Claude-Code-Session-Id"))
				sentMu.Unlock()
				if calls.Add(1) == 1 {
					// Stop draining and fill the FIFO so the retry's synchronous debugLogGatewaySnapshot write blocks!
					stopInitialDrain()
					for _, size := range []int{4096, 1} {
						data := make([]byte, size)
						for {
							if _, err := unix.Write(fd, data); err != nil {
								if err == unix.EAGAIN {
									break
								}
								return nil, err
							}
						}
					}
					cache.armed.Store(true)
					return makeHandlerResp(http.StatusBadRequest, `{"type":"error","error":{"type":"invalid_request_error","message":"messages.1.content.0: Invalid signature in thinking block"}}`), nil
				}
				return makeHandlerResp(http.StatusOK, `{"id":"msg_r5_debug_retry","type":"message","role":"assistant","model":"claude-opus-5-5","content":[{"type":"text","text":"ok"}],"stop_reason":"end_turn","usage":{"input_tokens":10,"output_tokens":2}}`), nil
			})
			slots := &r2CountingConcurrencyCache{}
			h := buildHandlerR4WithCache(t, group, accB, slots, cache, nil, upstream)

			done := make(chan struct{})
			go func() {
				defer close(done)
				h.Messages(c)
			}()

			var stopReleaseDrain func()
			release := sync.OnceFunc(func() { stopReleaseDrain = pipeDrainer() })
			defer func() {
				release()
				select {
				case <-done:
				case <-time.After(5 * time.Second):
				}
				if stopReleaseDrain != nil {
					stopReleaseDrain()
				}
			}()

			// Wait until the retry enters buildUpstreamRequest (just before blocking on the full debug FIFO).
			select {
			case <-cache.enteredBuild:
			case <-done:
				t.Fatal("request completed before retry entered buildUpstreamRequest")
			case <-time.After(5 * time.Second):
				t.Fatal("retry never entered buildUpstreamRequest")
			}

			// Give the retry goroutine a brief moment to block inside debugLogGatewaySnapshot on the full FIFO,
			// and verify the retry CAS has NOT fired before the debug write completes.
			time.Sleep(30 * time.Millisecond)
			require.Zero(t, cache.retryCASCount.Load(), "retry CAS must NOT run before synchronous SUB2API_DEBUG_GATEWAY_BODY write completes")
			require.EqualValues(t, 1, calls.Load())

			var b4 service.OutboundSessionResolution
			if advance {
				a3 := resolve(accA, snapshot(accB, b2))
				b4 = resolve(accB, snapshot(accA, a3))
				require.EqualValues(t, 4, b4.Gen)
				require.NotEqual(t, b2.SessionID, b4.SessionID)
			}

			// Unblock the debug FIFO; dispatch-boundary CAS now runs immediately before DoWithTLS.
			release()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("gateway did not finish after draining the debug FIFO")
			}

			require.EqualValues(t, 1, cache.retryCASCount.Load(), "dispatch-boundary CAS must run once after debug write finishes")
			require.Equal(t, slots.accountIn.Load(), slots.accountOut.Load())
			require.Equal(t, slots.userIn.Load(), slots.userOut.Load())

			sentMu.Lock()
			gotSent := append([]string(nil), sent...)
			sentMu.Unlock()
			if advance {
				require.Equal(t, http.StatusServiceUnavailable, rec.Code, rec.Body.String())
				require.Equal(t, []string{b2.SessionID}, gotSent, "stale B/gen2 retry must never be dispatched after B/gen4 commits while blocked on debug write")
			} else {
				require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
				require.Equal(t, []string{b2.SessionID, b2.SessionID}, gotSent, "unchanged B/gen2 retry must succeed after debug write drains")
			}
		})
	}
}

func TestHandler_R5_Miniredis_MessagesRetryDebugFIFODispatchCAS(t *testing.T) {
	mr := miniredis.RunT(t)
	rdbAdmin := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	rdbClient := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() {
		_ = rdbAdmin.Close()
		_ = rdbClient.Close()
	})
	runHandlerR5MessagesRetryDebugFIFOSuite(t, rdbAdmin, rdbClient)
}

func TestHandler_R5_RealRedisSocket_MessagesRetryDebugFIFODispatchCAS(t *testing.T) {
	socket := os.Getenv("PR5_R2_REDIS_SOCKET")
	if socket == "" {
		t.Skip("PR5_R2_REDIS_SOCKET not set; skipping real Redis socket verification")
	}
	rdbAdmin := redis.NewClient(&redis.Options{Network: "unix", Addr: socket})
	rdbClient := redis.NewClient(&redis.Options{Network: "unix", Addr: socket})
	t.Cleanup(func() {
		_ = rdbAdmin.Close()
		_ = rdbClient.Close()
	})
	require.NoError(t, rdbAdmin.Ping(context.Background()).Err())
	require.NoError(t, rdbClient.Ping(context.Background()).Err())
	runHandlerR5MessagesRetryDebugFIFOSuite(t, rdbAdmin, rdbClient)
}

func handlerR6DrainFIFO(fd int) func() {
	stop, finished := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(finished)
		buf := make([]byte, 16384)
		for {
			select {
			case <-stop:
				return
			default:
				if _, err := unix.Read(fd, buf); err != nil {
					time.Sleep(time.Millisecond)
				}
			}
		}
	}()
	return sync.OnceFunc(func() { close(stop); <-finished })
}

func handlerR6FillFIFO(fd int) error {
	for _, size := range []int{4096, 1} {
		buf := make([]byte, size)
		for {
			if _, err := unix.Write(fd, buf); err != nil {
				if err == unix.EAGAIN {
					break
				}
				return err
			}
		}
	}
	return nil
}

func runHandlerR6DispatchDebugFIFOMatrixSuite(t *testing.T, rdbAdmin, rdbClient *redis.Client) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	actor := service.NewIdentityService(repository.NewIdentityCache(rdbAdmin))
	const sig = `{"type":"error","error":{"type":"invalid_request_error","message":"messages.1.content.0: Invalid signature in thinking block"}}`
	const sigTool = `{"type":"error","error":{"type":"invalid_request_error","message":"messages.1.content.0: Invalid signature in tool_use block"}}`
	const budget = `{"type":"error","error":{"type":"invalid_request_error","message":"thinking.budget_tokens must be >= 1024"}}`
	const expired = `{"type":"error","error":{"type":"authentication_error","message":"expired token"}}`
	const chat = `{"model":"claude-opus-5-5","messages":[{"role":"user","content":"hello"}],"stream":false}`
	const responses = `{"model":"claude-opus-5-5","input":"hello","stream":false}`

	for _, tc := range []struct {
		name, path, raw, model string
		call                   func(*GatewayHandler, *gin.Context)
		status                 int
		failures               []string
	}{
		{"messages_initial", "/v1/messages", "", "claude-opus-5-5", (*GatewayHandler).Messages, 0, nil},
		{"chat_initial", "/v1/chat/completions", chat, "", (*GatewayHandler).ChatCompletions, 0, nil},
		{"responses_initial", "/v1/responses", responses, "", (*GatewayHandler).Responses, 0, nil},
		{"messages_signature_1", "/v1/messages", "", "claude-opus-5-5", (*GatewayHandler).Messages, http.StatusBadRequest, []string{sig}},
		{"messages_signature_2", "/v1/messages", "", "claude-opus-5-5", (*GatewayHandler).Messages, http.StatusBadRequest, []string{sig, sigTool}},
		{"messages_budget", "/v1/messages", "", "claude-opus-4-6", (*GatewayHandler).Messages, http.StatusBadRequest, []string{budget}},
		{"messages_401", "/v1/messages", "", "claude-opus-5-5", (*GatewayHandler).Messages, http.StatusUnauthorized, []string{expired}},
		{"chat_401", "/v1/chat/completions", chat, "", (*GatewayHandler).ChatCompletions, http.StatusUnauthorized, []string{expired}},
		{"responses_401", "/v1/responses", responses, "", (*GatewayHandler).Responses, http.StatusUnauthorized, []string{expired}},
	} {
		for _, advance := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s/advance_%t", tc.name, advance), func(t *testing.T) {
				group := &service.Group{ID: 99680, Hydrated: true, Platform: service.PlatformAnthropic, Status: service.StatusActive}
				a := newHandlerOAuthAccount(99681, group.ID, 1, strings.Repeat("3a", 32), "")
				b := newHandlerOAuthAccount(99682, group.ID, 2, strings.Repeat("3b", 32), "")
				sid := uuid.NewString()
				raw := tc.raw
				if raw == "" {
					raw = handlerR6MessagesBody(sid, tc.model)
				}
				c, rec := makeR2HandlerGinContext(group, tc.path, raw, 99689)
				c.Request.Header.Set("X-Claude-Code-Session-Id", sid)
				key := service.ExtractRawOAuthSessionIdentity(c, []byte(raw), nil).ClientSessionKey
				start := handlerR6StartB(t, actor, a, b, key)

				fifo := filepath.Join(t.TempDir(), "gateway-debug.fifo")
				require.NoError(t, unix.Mkfifo(fifo, 0600))
				fd, err := unix.Open(fifo, unix.O_RDWR|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
				require.NoError(t, err)
				t.Cleanup(func() { _ = unix.Close(fd) })
				t.Setenv("SUB2API_DEBUG_GATEWAY_BODY", fifo)
				stopFirst := handlerR6DrainFIFO(fd)
				defer stopFirst()

				var (
					calls, before atomic.Int64
					armed         atomic.Bool
					setupMu       sync.Mutex
					setupErr      error
					sentMu        sync.Mutex
					sent, tokens  []string
					repo          *handlerR6RotatedAccountRepo
				)
				entered := make(chan struct{})
				publish := sync.OnceFunc(func() { close(entered) })
				cache := &handlerR6DispatchCache{IdentityCache: repository.NewIdentityCache(rdbClient)}
				fill := func() {
					stopFirst()
					err := handlerR6FillFIFO(fd)
					setupMu.Lock()
					setupErr = err
					setupMu.Unlock()
					before.Store(cache.resolves.Load())
					armed.Store(true)
				}
				if len(tc.failures) == 0 {
					cache.onAfterResolve = func(index int64, _ *service.OutboundSessionResolution, err error) {
						if index == 1 && err == nil {
							fill()
							publish()
						}
					}
				} else {
					cache.onFingerprint = func() {
						if armed.Load() {
							publish()
						}
					}
				}

				upstream := r3UpstreamHook(func(req *http.Request) (*http.Response, error) {
					var authorization string
					for header, values := range req.Header {
						if strings.EqualFold(header, "Authorization") && len(values) > 0 {
							authorization = values[0]
							break
						}
					}
					sentMu.Lock()
					sent = append(sent, req.Header.Get("X-Claude-Code-Session-Id"))
					tokens = append(tokens, authorization)
					sentMu.Unlock()
					index := int(calls.Add(1))
					if index <= len(tc.failures) {
						if index == len(tc.failures) {
							fill()
							if tc.status == http.StatusUnauthorized {
								repo.useRotated.Store(true)
							}
						}
						return makeHandlerResp(tc.status, tc.failures[index-1]), nil
					}
					if tc.path == "/v1/messages" {
						return makeHandlerResp(http.StatusOK, handlerR6MessagesOK), nil
					}
					return &http.Response{
						StatusCode: http.StatusOK,
						Header:     http.Header{"Content-Type": {"text/event-stream"}},
						Body:       io.NopCloser(strings.NewReader(handlerR6StreamOK)),
					}, nil
				})
				slots := &r2CountingConcurrencyCache{}
				var h *GatewayHandler
				h, repo = buildHandlerR6DispatchHandler(t, group, b, cache, upstream, slots)
				done := make(chan struct{})
				go func() { defer close(done); tc.call(h, c) }()
				var stopSecond func()
				release := sync.OnceFunc(func() { stopSecond = handlerR6DrainFIFO(fd) })
				defer func() {
					release()
					select {
					case <-done:
					case <-time.After(4 * time.Second):
					}
					if stopSecond != nil {
						stopSecond()
					}
				}()

				handlerR6Wait(t, entered, "did not reach the targeted request build")
				setupMu.Lock()
				gotSetupErr := setupErr
				setupMu.Unlock()
				require.NoError(t, gotSetupErr)
				require.EqualValues(t, len(tc.failures), calls.Load())
				assert.Never(t, func() bool { return cache.resolves.Load() != before.Load() }, 40*time.Millisecond, time.Millisecond,
					"dispatch CAS must be after the synchronous FIFO write")
				if advance {
					_ = handlerR6Bounce(t, actor, a, b, key, start)
				}
				release()
				handlerR6Wait(t, done, "handler did not finish once FIFO was drained")

				require.Equal(t, before.Load()+1, cache.resolves.Load())
				require.Equal(t, slots.accountIn.Load(), slots.accountOut.Load())
				require.Equal(t, slots.userIn.Load(), slots.userOut.Load())
				if tc.status == http.StatusUnauthorized {
					require.Positive(t, repo.reloads.Load())
				}
				wantCode, wantCalls := http.StatusOK, len(tc.failures)+1
				sentMu.Lock()
				gotSent := append([]string(nil), sent...)
				gotTokens := append([]string(nil), tokens...)
				sentMu.Unlock()
				if advance {
					wantCode, wantCalls = http.StatusServiceUnavailable, len(tc.failures)
				} else if tc.status == http.StatusUnauthorized {
					require.NotEmpty(t, gotTokens)
					require.Equal(t, "Bearer fresh-r6-test-token", gotTokens[len(gotTokens)-1])
				}
				require.Equal(t, wantCode, rec.Code, rec.Body.String())
				require.Len(t, gotSent, wantCalls)
				for _, wireSID := range gotSent {
					require.Equal(t, start.SessionID, wireSID)
				}
			})
		}
	}
}

func TestHandler_R6_Miniredis_DispatchDebugFIFOMatrix(t *testing.T) {
	mr := miniredis.RunT(t)
	rdbAdmin := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	rdbClient := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() {
		_ = rdbAdmin.Close()
		_ = rdbClient.Close()
	})
	runHandlerR6DispatchDebugFIFOMatrixSuite(t, rdbAdmin, rdbClient)
}

func TestHandler_R6_RealRedisSocket_DispatchDebugFIFOMatrix(t *testing.T) {
	socket := os.Getenv("PR5_R2_REDIS_SOCKET")
	if socket == "" {
		t.Skip("PR5_R2_REDIS_SOCKET not set; skipping real Redis socket verification")
	}
	rdbAdmin := redis.NewClient(&redis.Options{Network: "unix", Addr: socket})
	rdbClient := redis.NewClient(&redis.Options{Network: "unix", Addr: socket})
	t.Cleanup(func() {
		_ = rdbAdmin.Close()
		_ = rdbClient.Close()
	})
	require.NoError(t, rdbAdmin.Ping(context.Background()).Err())
	require.NoError(t, rdbClient.Ping(context.Background()).Err())
	runHandlerR6DispatchDebugFIFOMatrixSuite(t, rdbAdmin, rdbClient)
}
