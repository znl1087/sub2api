package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/Wei-Shaw/sub2api/internal/config"
	"github.com/Wei-Shaw/sub2api/internal/pkg/gemini"
	"github.com/stretchr/testify/require"
)

type geminiAdmissionTestUpstream struct {
	HTTPUpstream
	mu       sync.Mutex
	requests []*http.Request
	handler  func(req *http.Request, callIndex int) (*http.Response, error)
}

func (u *geminiAdmissionTestUpstream) Do(req *http.Request, _ string, _ int64, _ int) (*http.Response, error) {
	u.mu.Lock()
	u.requests = append(u.requests, req)
	callIndex := len(u.requests)
	handler := u.handler
	u.mu.Unlock()
	return handler(req, callIndex)
}

func (u *geminiAdmissionTestUpstream) requestCount() int {
	u.mu.Lock()
	defer u.mu.Unlock()
	return len(u.requests)
}

func (u *geminiAdmissionTestUpstream) pageTokens() []string {
	u.mu.Lock()
	defer u.mu.Unlock()
	tokens := make([]string, 0, len(u.requests))
	for _, req := range u.requests {
		tokens = append(tokens, req.URL.Query().Get("pageToken"))
	}
	return tokens
}

func newGeminiAdmissionJSONResponse(status int, body string) *http.Response {
	return &http.Response{
		StatusCode: status,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader(body)),
	}
}

func newGeminiAdmissionTestAccount(id int64, apiKey string) *Account {
	return &Account{
		ID:          id,
		Platform:    PlatformGemini,
		Type:        AccountTypeAPIKey,
		Credentials: map[string]any{"api_key": apiKey},
	}
}

func TestForwardListModelsForAdmission_AggregatesPaginatedCatalogAndCaches(t *testing.T) {
	upstream := &geminiAdmissionTestUpstream{
		handler: func(req *http.Request, _ int) (*http.Response, error) {
			switch req.URL.Query().Get("pageToken") {
			case "":
				return newGeminiAdmissionJSONResponse(http.StatusOK,
					`{"models":[{"name":"models/gemini-page-1"},{"name":"models/gemini-shared","displayName":"First"}],"nextPageToken":"tok-2"}`), nil
			case "tok-2":
				return newGeminiAdmissionJSONResponse(http.StatusOK,
					`{"models":[{"name":"models/gemini-shared","displayName":"Duplicate"},{"name":"models/gemini-page-2"}],"nextPageToken":"tok-3"}`), nil
			case "tok-3":
				return newGeminiAdmissionJSONResponse(http.StatusOK,
					`{"models":[{"name":"models/gemini-page-3"}]}`), nil
			default:
				return nil, fmt.Errorf("unexpected pageToken %q", req.URL.Query().Get("pageToken"))
			}
		},
	}
	svc := NewGeminiMessagesCompatService(nil, nil, nil, nil, nil, nil, upstream, nil, &config.Config{})
	account := newGeminiAdmissionTestAccount(101, "api-key-paged")

	first, err := svc.ForwardListModelsForAdmission(context.Background(), account)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, first.StatusCode)
	require.NotContains(t, string(first.Body), "nextPageToken")
	require.Equal(t, []string{"", "tok-2", "tok-3"}, upstream.pageTokens())

	var parsed gemini.ModelsListResponse
	require.NoError(t, json.Unmarshal(first.Body, &parsed))
	require.Len(t, parsed.Models, 4)
	require.Equal(t, "models/gemini-page-1", parsed.Models[0].Name)
	require.Equal(t, "models/gemini-shared", parsed.Models[1].Name)
	require.Equal(t, "First", parsed.Models[1].DisplayName)
	require.Equal(t, "models/gemini-page-2", parsed.Models[2].Name)
	require.Equal(t, "models/gemini-page-3", parsed.Models[3].Name)

	// Second admission check must hit the credential-scoped cache without re-fetching upstream pages.
	second, err := svc.ForwardListModelsForAdmission(context.Background(), account)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, second.StatusCode)
	require.Equal(t, string(first.Body), string(second.Body))
	require.Equal(t, 3, upstream.requestCount())
}

func TestForwardListModelsForAdmission_SinglePageZeroOverhead(t *testing.T) {
	rawBody := `{"models":[{"name":"models/gemini-single","inputTokenLimit":4096}]}`
	upstream := &geminiAdmissionTestUpstream{
		handler: func(req *http.Request, _ int) (*http.Response, error) {
			require.Empty(t, req.URL.RawQuery)
			return newGeminiAdmissionJSONResponse(http.StatusOK, rawBody), nil
		},
	}
	svc := NewGeminiMessagesCompatService(nil, nil, nil, nil, nil, nil, upstream, nil, &config.Config{})
	account := newGeminiAdmissionTestAccount(102, "api-key-single")

	first, err := svc.ForwardListModelsForAdmission(context.Background(), account)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, first.StatusCode)
	require.Equal(t, rawBody, string(first.Body))
	require.Equal(t, 1, upstream.requestCount())

	second, err := svc.ForwardListModelsForAdmission(context.Background(), account)
	require.NoError(t, err)
	require.Equal(t, rawBody, string(second.Body))
	require.Equal(t, 1, upstream.requestCount())
}

func TestForwardListModelsForAdmission_Page1ErrorAndScopeFallbackPreserved(t *testing.T) {
	t.Run("page 1 scope insufficient is returned and cached", func(t *testing.T) {
		upstream := &geminiAdmissionTestUpstream{
			handler: func(*http.Request, int) (*http.Response, error) {
				return newGeminiAdmissionJSONResponse(http.StatusForbidden, `{"error":"insufficient authentication scopes"}`), nil
			},
		}
		svc := NewGeminiMessagesCompatService(nil, nil, nil, nil, nil, nil, upstream, nil, &config.Config{})
		account := newGeminiAdmissionTestAccount(103, "api-key-scope")

		res1, err := svc.ForwardListModelsForAdmission(context.Background(), account)
		require.NoError(t, err)
		require.Equal(t, http.StatusForbidden, res1.StatusCode)
		require.True(t, GeminiModelCatalogScopeInsufficient(res1))

		res2, err := svc.ForwardListModelsForAdmission(context.Background(), account)
		require.NoError(t, err)
		require.Equal(t, http.StatusForbidden, res2.StatusCode)
		require.Equal(t, 1, upstream.requestCount())
	})

	t.Run("page 1 non-200 non-scope is returned without caching", func(t *testing.T) {
		upstream := &geminiAdmissionTestUpstream{
			handler: func(*http.Request, int) (*http.Response, error) {
				return newGeminiAdmissionJSONResponse(http.StatusTooManyRequests, `{"error":"rate limited"}`), nil
			},
		}
		svc := NewGeminiMessagesCompatService(nil, nil, nil, nil, nil, nil, upstream, nil, &config.Config{})
		account := newGeminiAdmissionTestAccount(104, "api-key-429")

		res1, err := svc.ForwardListModelsForAdmission(context.Background(), account)
		require.NoError(t, err)
		require.Equal(t, http.StatusTooManyRequests, res1.StatusCode)

		res2, err := svc.ForwardListModelsForAdmission(context.Background(), account)
		require.NoError(t, err)
		require.Equal(t, http.StatusTooManyRequests, res2.StatusCode)
		require.Equal(t, 2, upstream.requestCount())
	})
}

func TestForwardListModelsForAdmission_RepeatedPageTokenCycleTerminatesCleanly(t *testing.T) {
	t.Run("self-looping token stops after visiting cycle once and does not cache", func(t *testing.T) {
		var mu sync.Mutex
		fixed := false
		upstream := &geminiAdmissionTestUpstream{
			handler: func(req *http.Request, _ int) (*http.Response, error) {
				mu.Lock()
				isFixed := fixed
				mu.Unlock()
				token := req.URL.Query().Get("pageToken")
				if isFixed {
					if token == "" {
						return newGeminiAdmissionJSONResponse(http.StatusOK, `{"models":[{"name":"models/gemini-1"}],"nextPageToken":"tok-2"}`), nil
					}
					return newGeminiAdmissionJSONResponse(http.StatusOK, `{"models":[{"name":"models/gemini-recovered"}]}`), nil
				}
				if token == "" {
					return newGeminiAdmissionJSONResponse(http.StatusOK, `{"models":[{"name":"models/gemini-1"}],"nextPageToken":"loop"}`), nil
				}
				return newGeminiAdmissionJSONResponse(http.StatusOK, `{"models":[{"name":"models/gemini-2"}],"nextPageToken":"loop"}`), nil
			},
		}
		svc := NewGeminiMessagesCompatService(nil, nil, nil, nil, nil, nil, upstream, nil, &config.Config{})
		account := newGeminiAdmissionTestAccount(105, "api-key-cycle-self")

		res, err := svc.ForwardListModelsForAdmission(context.Background(), account)
		require.NoError(t, err)
		require.Equal(t, http.StatusOK, res.StatusCode)
		require.NotContains(t, string(res.Body), "nextPageToken")
		require.Equal(t, []string{"", "loop"}, upstream.pageTokens())

		var parsed gemini.ModelsListResponse
		require.NoError(t, json.Unmarshal(res.Body, &parsed))
		require.Len(t, parsed.Models, 2)
		require.Equal(t, "models/gemini-1", parsed.Models[0].Name)
		require.Equal(t, "models/gemini-2", parsed.Models[1].Name)

		// Because pagination terminated due to a cycle, the cache must not be poisoned.
		mu.Lock()
		fixed = true
		mu.Unlock()
		recovered, err := svc.ForwardListModelsForAdmission(context.Background(), account)
		require.NoError(t, err)
		require.Contains(t, string(recovered.Body), "models/gemini-recovered")
		require.Equal(t, 4, upstream.requestCount())
	})

	t.Run("multi-step token cycle terminates cleanly", func(t *testing.T) {
		upstream := &geminiAdmissionTestUpstream{
			handler: func(req *http.Request, _ int) (*http.Response, error) {
				switch req.URL.Query().Get("pageToken") {
				case "":
					return newGeminiAdmissionJSONResponse(http.StatusOK, `{"models":[{"name":"models/gemini-a"}],"nextPageToken":"tok-a"}`), nil
				case "tok-a":
					return newGeminiAdmissionJSONResponse(http.StatusOK, `{"models":[{"name":"models/gemini-b"}],"nextPageToken":"tok-b"}`), nil
				case "tok-b":
					return newGeminiAdmissionJSONResponse(http.StatusOK, `{"models":[{"name":"models/gemini-c"}],"nextPageToken":"tok-a"}`), nil
				default:
					return nil, fmt.Errorf("unexpected token %q", req.URL.Query().Get("pageToken"))
				}
			},
		}
		svc := NewGeminiMessagesCompatService(nil, nil, nil, nil, nil, nil, upstream, nil, &config.Config{})
		account := newGeminiAdmissionTestAccount(106, "api-key-cycle-multi")

		res, err := svc.ForwardListModelsForAdmission(context.Background(), account)
		require.NoError(t, err)
		require.Equal(t, []string{"", "tok-a", "tok-b"}, upstream.pageTokens())

		var parsed gemini.ModelsListResponse
		require.NoError(t, json.Unmarshal(res.Body, &parsed))
		require.Len(t, parsed.Models, 3)
		require.Equal(t, "models/gemini-a", parsed.Models[0].Name)
		require.Equal(t, "models/gemini-b", parsed.Models[1].Name)
		require.Equal(t, "models/gemini-c", parsed.Models[2].Name)
	})
}

func TestForwardListModelsForAdmission_PageCapEnforcedWithoutPoisoningCache(t *testing.T) {
	t.Run("exceeding max pages fails closed and does not poison cache", func(t *testing.T) {
		var mu sync.Mutex
		bounded := false
		pageNum := 0
		upstream := &geminiAdmissionTestUpstream{
			handler: func(req *http.Request, _ int) (*http.Response, error) {
				mu.Lock()
				isBounded := bounded
				pageNum++
				n := pageNum
				mu.Unlock()

				if isBounded {
					if req.URL.Query().Get("pageToken") == "" {
						return newGeminiAdmissionJSONResponse(http.StatusOK, `{"models":[{"name":"models/gemini-ok-1"}],"nextPageToken":"final"}`), nil
					}
					return newGeminiAdmissionJSONResponse(http.StatusOK, `{"models":[{"name":"models/gemini-ok-2"}]}`), nil
				}
				return newGeminiAdmissionJSONResponse(http.StatusOK,
					fmt.Sprintf(`{"models":[{"name":"models/gemini-p-%d"}],"nextPageToken":"tok-%d"}`, n, n+1)), nil
			},
		}
		svc := NewGeminiMessagesCompatService(nil, nil, nil, nil, nil, nil, upstream, nil, &config.Config{})
		account := newGeminiAdmissionTestAccount(107, "api-key-cap")

		res, err := svc.ForwardListModelsForAdmission(context.Background(), account)
		require.Error(t, err)
		require.Nil(t, res)
		require.Contains(t, err.Error(), fmt.Sprintf("exceeded %d pages", geminiModelsAdmissionMaxPages))
		require.Equal(t, geminiModelsAdmissionMaxPages, upstream.requestCount())

		// Next request after upstream recovers must succeed cleanly and populate cache.
		mu.Lock()
		bounded = true
		mu.Unlock()
		recovered, err := svc.ForwardListModelsForAdmission(context.Background(), account)
		require.NoError(t, err)
		require.Equal(t, http.StatusOK, recovered.StatusCode)
		require.Contains(t, string(recovered.Body), "models/gemini-ok-1")
		require.Contains(t, string(recovered.Body), "models/gemini-ok-2")
		require.Equal(t, geminiModelsAdmissionMaxPages+2, upstream.requestCount())

		// Cached on subsequent read.
		cached, err := svc.ForwardListModelsForAdmission(context.Background(), account)
		require.NoError(t, err)
		require.Equal(t, string(recovered.Body), string(cached.Body))
		require.Equal(t, geminiModelsAdmissionMaxPages+2, upstream.requestCount())
	})

	t.Run("exact max pages ending with empty nextPageToken succeeds and caches", func(t *testing.T) {
		upstream := &geminiAdmissionTestUpstream{
			handler: func(_ *http.Request, callIndex int) (*http.Response, error) {
				if callIndex < geminiModelsAdmissionMaxPages {
					return newGeminiAdmissionJSONResponse(http.StatusOK,
						fmt.Sprintf(`{"models":[{"name":"models/gemini-exact-%d"}],"nextPageToken":"tok-%d"}`, callIndex, callIndex+1)), nil
				}
				return newGeminiAdmissionJSONResponse(http.StatusOK,
					fmt.Sprintf(`{"models":[{"name":"models/gemini-exact-%d"}]}`, callIndex)), nil
			},
		}
		svc := NewGeminiMessagesCompatService(nil, nil, nil, nil, nil, nil, upstream, nil, &config.Config{})
		account := newGeminiAdmissionTestAccount(108, "api-key-exact-cap")

		res, err := svc.ForwardListModelsForAdmission(context.Background(), account)
		require.NoError(t, err)
		require.Equal(t, http.StatusOK, res.StatusCode)
		require.Equal(t, geminiModelsAdmissionMaxPages, upstream.requestCount())

		var parsed gemini.ModelsListResponse
		require.NoError(t, json.Unmarshal(res.Body, &parsed))
		require.Len(t, parsed.Models, geminiModelsAdmissionMaxPages)
		require.Equal(t, "models/gemini-exact-1", parsed.Models[0].Name)
		require.Equal(t, fmt.Sprintf("models/gemini-exact-%d", geminiModelsAdmissionMaxPages), parsed.Models[geminiModelsAdmissionMaxPages-1].Name)

		_, err = svc.ForwardListModelsForAdmission(context.Background(), account)
		require.NoError(t, err)
		require.Equal(t, geminiModelsAdmissionMaxPages, upstream.requestCount())
	})
}

func TestForwardListModelsForAdmission_SubsequentPageFailureDoesNotPoisonCache(t *testing.T) {
	cases := []struct {
		name      string
		page1Body string
		page2Resp func() (*http.Response, error)
	}{
		{
			name:      "page 2 returns 503",
			page1Body: `{"models":[{"name":"models/gemini-page-1"}],"nextPageToken":"page-two"}`,
			page2Resp: func() (*http.Response, error) {
				return newGeminiAdmissionJSONResponse(http.StatusServiceUnavailable, `{"error":"unavailable"}`), nil
			},
		},
		{
			name:      "page 2 returns 403 insufficient scope",
			page1Body: `{"models":[{"name":"models/gemini-page-1"}],"nextPageToken":"page-two"}`,
			page2Resp: func() (*http.Response, error) {
				return newGeminiAdmissionJSONResponse(http.StatusForbidden, `{"error":"insufficient authentication scopes"}`), nil
			},
		},
		{
			name:      "page 2 returns transport error",
			page1Body: `{"models":[{"name":"models/gemini-page-1"}],"nextPageToken":"page-two"}`,
			page2Resp: func() (*http.Response, error) {
				return nil, errors.New("connection reset by peer")
			},
		},
		{
			name:      "page 2 returns invalid JSON",
			page1Body: `{"models":[{"name":"models/gemini-page-1"}],"nextPageToken":"page-two"}`,
			page2Resp: func() (*http.Response, error) {
				return newGeminiAdmissionJSONResponse(http.StatusOK, `not-json`), nil
			},
		},
		{
			name:      "page 2 returns null models field",
			page1Body: `{"models":[{"name":"models/gemini-page-1"}],"nextPageToken":"page-two"}`,
			page2Resp: func() (*http.Response, error) {
				return newGeminiAdmissionJSONResponse(http.StatusOK, `{"models":null}`), nil
			},
		},
		{
			name:      "page 1 returns unsafe nextPageToken",
			page1Body: `{"models":[{"name":"models/gemini-page-1"}],"nextPageToken":"bad\ntoken"}`,
			page2Resp: func() (*http.Response, error) {
				return nil, errors.New("should not be called")
			},
		},
	}

	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			healthy := false
			upstream := &geminiAdmissionTestUpstream{
				handler: func(req *http.Request, _ int) (*http.Response, error) {
					mu.Lock()
					isHealthy := healthy
					mu.Unlock()
					token := req.URL.Query().Get("pageToken")
					if isHealthy {
						if token == "" {
							return newGeminiAdmissionJSONResponse(http.StatusOK, `{"models":[{"name":"models/gemini-page-1"}],"nextPageToken":"page-two"}`), nil
						}
						return newGeminiAdmissionJSONResponse(http.StatusOK, `{"models":[{"name":"models/gemini-page-2"}]}`), nil
					}
					if token == "" {
						return newGeminiAdmissionJSONResponse(http.StatusOK, tc.page1Body), nil
					}
					return tc.page2Resp()
				},
			}
			svc := NewGeminiMessagesCompatService(nil, nil, nil, nil, nil, nil, upstream, nil, &config.Config{})
			account := newGeminiAdmissionTestAccount(int64(200+i), fmt.Sprintf("api-key-fail-%d", i))

			res, err := svc.ForwardListModelsForAdmission(context.Background(), account)
			require.Error(t, err)
			require.Nil(t, res)

			// Once upstream recovers, admission must refetch and return both pages (no cached truncated page 1).
			mu.Lock()
			healthy = true
			mu.Unlock()

			recovered, err := svc.ForwardListModelsForAdmission(context.Background(), account)
			require.NoError(t, err)
			require.Equal(t, http.StatusOK, recovered.StatusCode)
			require.Contains(t, string(recovered.Body), "models/gemini-page-1")
			require.Contains(t, string(recovered.Body), "models/gemini-page-2")
			require.NotContains(t, string(recovered.Body), "nextPageToken")

			callsAfterRecovery := upstream.requestCount()
			cached, err := svc.ForwardListModelsForAdmission(context.Background(), account)
			require.NoError(t, err)
			require.Equal(t, string(recovered.Body), string(cached.Body))
			require.Equal(t, callsAfterRecovery, upstream.requestCount())
		})
	}
}

func TestForwardListModelsForAdmission_EmptyFinalPageProto3(t *testing.T) {
	upstream := &geminiAdmissionTestUpstream{
		handler: func(req *http.Request, _ int) (*http.Response, error) {
			if req.URL.Query().Get("pageToken") == "" {
				return newGeminiAdmissionJSONResponse(http.StatusOK, `{"models":[{"name":"models/gemini-page-1"}],"nextPageToken":"tok-empty"}`), nil
			}
			return newGeminiAdmissionJSONResponse(http.StatusOK, `{}`), nil
		},
	}
	svc := NewGeminiMessagesCompatService(nil, nil, nil, nil, nil, nil, upstream, nil, &config.Config{})
	account := newGeminiAdmissionTestAccount(301, "api-key-proto3")

	res, err := svc.ForwardListModelsForAdmission(context.Background(), account)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, res.StatusCode)
	require.JSONEq(t, `{"models":[{"name":"models/gemini-page-1"}]}`, string(res.Body))
	require.Equal(t, 2, upstream.requestCount())

	// Complete catalog is cached.
	_, err = svc.ForwardListModelsForAdmission(context.Background(), account)
	require.NoError(t, err)
	require.Equal(t, 2, upstream.requestCount())
}
