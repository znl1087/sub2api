//go:build unit && linux

package handler

import (
	"context"
	"fmt"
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
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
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
