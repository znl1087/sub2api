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

func (u *geminiAdmissionTestUpstream) rawQueries() []string {
	u.mu.Lock()
	defer u.mu.Unlock()
	queries := make([]string, 0, len(u.requests))
	for _, req := range u.requests {
		queries = append(queries, req.URL.RawQuery)
	}
	return queries
}

func newGeminiAdmissionJSONResponse(status int, body string) *http.Response {
	return &http.Response{
		StatusCode: status,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader(body)),
	}
}

type geminiAdmissionInterruptedReader struct {
	*strings.Reader
	err error
}

func (r geminiAdmissionInterruptedReader) Read(b []byte) (int, error) {
	n, _ := r.Reader.Read(b)
	return n, r.err
}

func newGeminiAdmissionInterruptedResponse(status int, prefix string, readErr error) *http.Response {
	return &http.Response{
		StatusCode: status,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(geminiAdmissionInterruptedReader{Reader: strings.NewReader(prefix), err: readErr}),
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
		handler: func(_ *http.Request, _ int) (*http.Response, error) {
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
	require.Equal(t, []string{""}, upstream.rawQueries())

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

func TestForwardListModelsForAdmission_RepeatedPageTokenCycleFailsClosedWithoutCaching(t *testing.T) {
	t.Run("self-looping token fails closed after visiting cycle once and does not cache", func(t *testing.T) {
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
		require.Error(t, err)
		require.Nil(t, res)
		require.Contains(t, err.Error(), "cyclic")
		require.Equal(t, []string{"", "loop"}, upstream.pageTokens())

		// Because pagination failed closed on a cycle, the cache must not be poisoned.
		mu.Lock()
		fixed = true
		mu.Unlock()
		recovered, err := svc.ForwardListModelsForAdmission(context.Background(), account)
		require.NoError(t, err)
		require.Equal(t, http.StatusOK, recovered.StatusCode)
		require.Contains(t, string(recovered.Body), "models/gemini-recovered")
		require.Equal(t, 4, upstream.requestCount())

		cached, err := svc.ForwardListModelsForAdmission(context.Background(), account)
		require.NoError(t, err)
		require.Equal(t, string(recovered.Body), string(cached.Body))
		require.Equal(t, 4, upstream.requestCount())
	})

	t.Run("multi-step token cycle fails closed after visiting cycle once", func(t *testing.T) {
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
		require.Error(t, err)
		require.Nil(t, res)
		require.Contains(t, err.Error(), "cyclic")
		require.Equal(t, []string{"", "tok-a", "tok-b"}, upstream.pageTokens())
	})

	t.Run("cycle on max page boundary reports cyclic error without caching", func(t *testing.T) {
		upstream := &geminiAdmissionTestUpstream{
			handler: func(_ *http.Request, callIndex int) (*http.Response, error) {
				if callIndex < geminiModelsAdmissionMaxPages {
					return newGeminiAdmissionJSONResponse(http.StatusOK,
						fmt.Sprintf(`{"models":[{"name":"models/gemini-c-%d"}],"nextPageToken":"tok-%d"}`, callIndex, callIndex+1)), nil
				}
				return newGeminiAdmissionJSONResponse(http.StatusOK,
					fmt.Sprintf(`{"models":[{"name":"models/gemini-c-%d"}],"nextPageToken":"tok-%d"}`, callIndex, callIndex)), nil
			},
		}
		svc := NewGeminiMessagesCompatService(nil, nil, nil, nil, nil, nil, upstream, nil, &config.Config{})
		account := newGeminiAdmissionTestAccount(109, "api-key-cycle-cap")

		res, err := svc.ForwardListModelsForAdmission(context.Background(), account)
		require.Error(t, err)
		require.Nil(t, res)
		require.Contains(t, err.Error(), "cyclic")
		require.Equal(t, geminiModelsAdmissionMaxPages, upstream.requestCount())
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
			name:      "page 2 returns null case variant invalidating models",
			page1Body: `{"models":[{"name":"models/gemini-page-1"}],"nextPageToken":"page-two"}`,
			page2Resp: func() (*http.Response, error) {
				return newGeminiAdmissionJSONResponse(http.StatusOK, `{"models":[{"name":"models/gemini-b"}],"Models":null}`), nil
			},
		},
		{
			name:      "page 2 returns malformed displayName field",
			page1Body: `{"models":[{"name":"models/gemini-page-1"}],"nextPageToken":"page-two"}`,
			page2Resp: func() (*http.Response, error) {
				return newGeminiAdmissionJSONResponse(http.StatusOK, `{"models":[{"name":"models/gemini-page-2","displayName":42}]}`), nil
			},
		},
		{
			name:      "page 2 returns malformed supportedGenerationMethods field",
			page1Body: `{"models":[{"name":"models/gemini-page-1"}],"nextPageToken":"page-two"}`,
			page2Resp: func() (*http.Response, error) {
				return newGeminiAdmissionJSONResponse(http.StatusOK, `{"models":[{"name":"models/gemini-page-2","supportedGenerationMethods":true}]}`), nil
			},
		},
		{
			name:      "page 2 returns empty model name",
			page1Body: `{"models":[{"name":"models/gemini-page-1"}],"nextPageToken":"page-two"}`,
			page2Resp: func() (*http.Response, error) {
				return newGeminiAdmissionJSONResponse(http.StatusOK, `{"models":[{"name":"models/"}]}`), nil
			},
		},
		{
			name:      "page 2 returns interrupted body with io.ErrUnexpectedEOF",
			page1Body: `{"models":[{"name":"models/gemini-page-1"}],"nextPageToken":"page-two"}`,
			page2Resp: func() (*http.Response, error) {
				return newGeminiAdmissionInterruptedResponse(http.StatusOK, `{}`, io.ErrUnexpectedEOF), nil
			},
		},
		{
			name:      "page 1 returns unsafe nextPageToken",
			page1Body: `{"models":[{"name":"models/gemini-page-1"}],"nextPageToken":"bad\ntoken"}`,
			page2Resp: func() (*http.Response, error) {
				return nil, errors.New("should not be called")
			},
		},
		{
			name:      "page 1 returns control whitespace nextPageToken",
			page1Body: `{"models":[{"name":"models/gemini-page-1"}],"nextPageToken":"\t"}`,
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

func TestForwardListModelsForAdmission_MalformedPage1FailsClosedWithoutCaching(t *testing.T) {
	cases := []struct {
		name      string
		page1Resp func() (*http.Response, error)
		wantErrIs error
	}{
		{
			name: "single page numeric displayName",
			page1Resp: func() (*http.Response, error) {
				return newGeminiAdmissionJSONResponse(http.StatusOK, `{"models":[{"name":"models/gemini-1","displayName":42}]}`), nil
			},
		},
		{
			name: "single page boolean supportedGenerationMethods",
			page1Resp: func() (*http.Response, error) {
				return newGeminiAdmissionJSONResponse(http.StatusOK, `{"models":[{"name":"models/gemini-1","supportedGenerationMethods":true}]}`), nil
			},
		},
		{
			name: "single page empty model name",
			page1Resp: func() (*http.Response, error) {
				return newGeminiAdmissionJSONResponse(http.StatusOK, `{"models":[{"name":"models/"}]}`), nil
			},
		},
		{
			name: "single page missing models field",
			page1Resp: func() (*http.Response, error) {
				return newGeminiAdmissionJSONResponse(http.StatusOK, `{}`), nil
			},
		},
		{
			name: "single page null case variant invalidates models",
			page1Resp: func() (*http.Response, error) {
				return newGeminiAdmissionJSONResponse(http.StatusOK, `{"models":[{"name":"models/gemini-target"}],"Models":null,"nextPageToken":""}`), nil
			},
		},
		{
			name: "multi-page page 1 null case variant fails before fetching page 2",
			page1Resp: func() (*http.Response, error) {
				return newGeminiAdmissionJSONResponse(http.StatusOK, `{"models":[{"name":"models/gemini-1"}],"Models":null,"nextPageToken":"page-two"}`), nil
			},
		},
		{
			name: "multi-page malformed page 1 fails before fetching page 2",
			page1Resp: func() (*http.Response, error) {
				return newGeminiAdmissionJSONResponse(http.StatusOK, `{"models":[{"name":"models/gemini-1","displayName":42}],"nextPageToken":"page-two"}`), nil
			},
		},
		{
			name: "page 1 interrupted body read",
			page1Resp: func() (*http.Response, error) {
				return newGeminiAdmissionInterruptedResponse(http.StatusOK, `{"models":[{"name":"models/gemini-1"}]}`, io.ErrUnexpectedEOF), nil
			},
			wantErrIs: io.ErrUnexpectedEOF,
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
					if isHealthy {
						return newGeminiAdmissionJSONResponse(http.StatusOK, `{"models":[{"name":"models/gemini-recovered"}]}`), nil
					}
					if token := req.URL.Query().Get("pageToken"); token != "" {
						return nil, fmt.Errorf("unexpected pageToken %q", token)
					}
					return tc.page1Resp()
				},
			}
			svc := NewGeminiMessagesCompatService(nil, nil, nil, nil, nil, nil, upstream, nil, &config.Config{})
			account := newGeminiAdmissionTestAccount(int64(400+i), fmt.Sprintf("api-key-bad-p1-%d", i))

			res, err := svc.ForwardListModelsForAdmission(context.Background(), account)
			require.Error(t, err)
			require.Nil(t, res)
			if tc.wantErrIs != nil {
				require.ErrorIs(t, err, tc.wantErrIs)
			}
			require.Equal(t, []string{""}, upstream.pageTokens())

			mu.Lock()
			healthy = true
			mu.Unlock()

			recovered, err := svc.ForwardListModelsForAdmission(context.Background(), account)
			require.NoError(t, err)
			require.Equal(t, http.StatusOK, recovered.StatusCode)
			require.Contains(t, string(recovered.Body), "models/gemini-recovered")
			require.Equal(t, []string{"", ""}, upstream.pageTokens())

			cached, err := svc.ForwardListModelsForAdmission(context.Background(), account)
			require.NoError(t, err)
			require.Equal(t, string(recovered.Body), string(cached.Body))
			require.Equal(t, 2, upstream.requestCount())
		})
	}
}

func TestForwardListModelsForAdmission_InterruptedPage2BodyPropagatesErrorAndRefetches(t *testing.T) {
	var mu sync.Mutex
	recovered := false
	upstream := &geminiAdmissionTestUpstream{
		handler: func(req *http.Request, _ int) (*http.Response, error) {
			if req.URL.Query().Get("pageToken") == "" {
				return newGeminiAdmissionJSONResponse(http.StatusOK, `{"models":[{"name":"models/gemini-a"}],"nextPageToken":"later"}`), nil
			}
			mu.Lock()
			isRecovered := recovered
			mu.Unlock()
			if isRecovered {
				return newGeminiAdmissionJSONResponse(http.StatusOK, `{"models":[{"name":"models/gemini-b"}]}`), nil
			}
			return newGeminiAdmissionInterruptedResponse(http.StatusOK, `{}`, io.ErrUnexpectedEOF), nil
		},
	}
	svc := NewGeminiMessagesCompatService(nil, nil, nil, nil, nil, nil, upstream, nil, &config.Config{})
	account := newGeminiAdmissionTestAccount(450, "api-key-eof-p2")

	partial, firstErr := svc.ForwardListModelsForAdmission(context.Background(), account)
	require.ErrorIs(t, firstErr, io.ErrUnexpectedEOF)
	require.Nil(t, partial)
	require.Equal(t, 2, upstream.requestCount())

	mu.Lock()
	recovered = true
	mu.Unlock()

	res, retryErr := svc.ForwardListModelsForAdmission(context.Background(), account)
	require.NoError(t, retryErr)
	require.Equal(t, http.StatusOK, res.StatusCode)
	require.JSONEq(t, `{"models":[{"name":"models/gemini-a"},{"name":"models/gemini-b"}]}`, string(res.Body))
	require.Equal(t, 4, upstream.requestCount())

	cached, err := svc.ForwardListModelsForAdmission(context.Background(), account)
	require.NoError(t, err)
	require.Equal(t, string(res.Body), string(cached.Body))
	require.Equal(t, 4, upstream.requestCount())
}

func TestForwardListModelsForAdmission_OpaqueSpacePageTokenFollowedAndCached(t *testing.T) {
	upstream := &geminiAdmissionTestUpstream{
		handler: func(req *http.Request, _ int) (*http.Response, error) {
			switch req.URL.Query().Get("pageToken") {
			case "":
				return newGeminiAdmissionJSONResponse(http.StatusOK, `{"models":[{"name":"models/gemini-a"}],"nextPageToken":" "}`), nil
			case " ":
				return newGeminiAdmissionJSONResponse(http.StatusOK, `{"models":[{"name":"models/gemini-target"}]}`), nil
			default:
				return nil, fmt.Errorf("unexpected pageToken %q", req.URL.Query().Get("pageToken"))
			}
		},
	}
	svc := NewGeminiMessagesCompatService(nil, nil, nil, nil, nil, nil, upstream, nil, &config.Config{})
	account := newGeminiAdmissionTestAccount(460, "api-key-space-token")

	first, err := svc.ForwardListModelsForAdmission(context.Background(), account)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, first.StatusCode)
	require.JSONEq(t, `{"models":[{"name":"models/gemini-a"},{"name":"models/gemini-target"}]}`, string(first.Body))
	require.Equal(t, []string{"", " "}, upstream.pageTokens())

	second, err := svc.ForwardListModelsForAdmission(context.Background(), account)
	require.NoError(t, err)
	require.Equal(t, string(first.Body), string(second.Body))
	require.Equal(t, 2, upstream.requestCount())
}

func TestForwardListModelsForAdmission_CaseFoldedModelsEnvelope(t *testing.T) {
	t.Run("single page case-folded Models preserves raw bytes and caches", func(t *testing.T) {
		rawBody := `{"Models":[{"name":"models/gemini-target"}],"nextPageToken":""}`
		upstream := &geminiAdmissionTestUpstream{
			handler: func(_ *http.Request, _ int) (*http.Response, error) {
				return newGeminiAdmissionJSONResponse(http.StatusOK, rawBody), nil
			},
		}
		svc := NewGeminiMessagesCompatService(nil, nil, nil, nil, nil, nil, upstream, nil, &config.Config{})
		account := newGeminiAdmissionTestAccount(470, "api-key-case-single")

		first, err := svc.ForwardListModelsForAdmission(context.Background(), account)
		require.NoError(t, err)
		require.Equal(t, http.StatusOK, first.StatusCode)
		require.Equal(t, rawBody, string(first.Body))
		require.Equal(t, []string{""}, upstream.rawQueries())

		second, err := svc.ForwardListModelsForAdmission(context.Background(), account)
		require.NoError(t, err)
		require.Equal(t, rawBody, string(second.Body))
		require.Equal(t, 1, upstream.requestCount())
	})

	t.Run("multi-page case-folded page 2 merges cleanly and caches", func(t *testing.T) {
		upstream := &geminiAdmissionTestUpstream{
			handler: func(req *http.Request, _ int) (*http.Response, error) {
				switch req.URL.Query().Get("pageToken") {
				case "":
					return newGeminiAdmissionJSONResponse(http.StatusOK, `{"models":[{"name":"models/gemini-a"}],"nextPageToken":"tok-2"}`), nil
				case "tok-2":
					return newGeminiAdmissionJSONResponse(http.StatusOK, `{"Models":[{"name":"models/gemini-b"}]}`), nil
				default:
					return nil, fmt.Errorf("unexpected pageToken %q", req.URL.Query().Get("pageToken"))
				}
			},
		}
		svc := NewGeminiMessagesCompatService(nil, nil, nil, nil, nil, nil, upstream, nil, &config.Config{})
		account := newGeminiAdmissionTestAccount(471, "api-key-case-p2")

		first, err := svc.ForwardListModelsForAdmission(context.Background(), account)
		require.NoError(t, err)
		require.Equal(t, http.StatusOK, first.StatusCode)
		require.JSONEq(t, `{"models":[{"name":"models/gemini-a"},{"name":"models/gemini-b"}]}`, string(first.Body))
		require.Equal(t, []string{"", "tok-2"}, upstream.pageTokens())

		second, err := svc.ForwardListModelsForAdmission(context.Background(), account)
		require.NoError(t, err)
		require.Equal(t, string(first.Body), string(second.Body))
		require.Equal(t, 2, upstream.requestCount())
	})

	t.Run("multi-page repeated case-variant models fields retain decoded name and metadata", func(t *testing.T) {
		upstream := &geminiAdmissionTestUpstream{
			handler: func(req *http.Request, _ int) (*http.Response, error) {
				switch req.URL.Query().Get("pageToken") {
				case "":
					return newGeminiAdmissionJSONResponse(http.StatusOK, `{"models":[{"name":"models/gemini-a","x-extension":42}],"nextPageToken":"tok-2"}`), nil
				case "tok-2":
					return newGeminiAdmissionJSONResponse(http.StatusOK, `{"models":[{"name":"models/gemini-target"}],"Models":[{"displayName":"Target"}]}`), nil
				default:
					return nil, fmt.Errorf("unexpected pageToken %q", req.URL.Query().Get("pageToken"))
				}
			},
		}
		svc := NewGeminiMessagesCompatService(nil, nil, nil, nil, nil, nil, upstream, nil, &config.Config{})
		account := newGeminiAdmissionTestAccount(472, "api-key-case-merged-p2")

		first, err := svc.ForwardListModelsForAdmission(context.Background(), account)
		require.NoError(t, err)
		require.Equal(t, http.StatusOK, first.StatusCode)
		require.JSONEq(t, `{"models":[{"name":"models/gemini-a","x-extension":42},{"name":"models/gemini-target","displayName":"Target"}]}`, string(first.Body))
		require.Equal(t, []string{"", "tok-2"}, upstream.pageTokens())

		second, err := svc.ForwardListModelsForAdmission(context.Background(), account)
		require.NoError(t, err)
		require.Equal(t, string(first.Body), string(second.Body))
		require.Equal(t, 2, upstream.requestCount())
	})

	t.Run("all-empty multi-page catalog marshals empty array instead of null", func(t *testing.T) {
		upstream := &geminiAdmissionTestUpstream{
			handler: func(req *http.Request, _ int) (*http.Response, error) {
				switch req.URL.Query().Get("pageToken") {
				case "":
					return newGeminiAdmissionJSONResponse(http.StatusOK, `{"models":[],"nextPageToken":"tok-2"}`), nil
				case "tok-2":
					return newGeminiAdmissionJSONResponse(http.StatusOK, `{}`), nil
				default:
					return nil, fmt.Errorf("unexpected pageToken %q", req.URL.Query().Get("pageToken"))
				}
			},
		}
		svc := NewGeminiMessagesCompatService(nil, nil, nil, nil, nil, nil, upstream, nil, &config.Config{})
		account := newGeminiAdmissionTestAccount(473, "api-key-empty-multi")

		first, err := svc.ForwardListModelsForAdmission(context.Background(), account)
		require.NoError(t, err)
		require.Equal(t, http.StatusOK, first.StatusCode)
		require.Equal(t, `{"models":[]}`, string(first.Body))
		require.Equal(t, "application/json; charset=utf-8", first.Headers.Get("Content-Type"))
		require.Equal(t, []string{"", "tok-2"}, upstream.pageTokens())

		var parsed gemini.ModelsListResponse
		require.NoError(t, json.Unmarshal(first.Body, &parsed))
		require.NotNil(t, parsed.Models)
		require.Empty(t, parsed.Models)
	})
}

func TestForwardListModelsForAdmission_NullCursorSemantics(t *testing.T) {
	t.Run("NextPageToken followed by canonical null terminates on page 1", func(t *testing.T) {
		const rawBody = `{"models":[{"name":"models/gemini-target"}],"NextPageToken":"old-cursor","nextPageToken":null}`
		upstream := &geminiAdmissionTestUpstream{
			handler: func(req *http.Request, _ int) (*http.Response, error) {
				if token := req.URL.Query().Get("pageToken"); token != "" {
					return nil, fmt.Errorf("unexpected pageToken %q", token)
				}
				return newGeminiAdmissionJSONResponse(http.StatusOK, rawBody), nil
			},
		}
		svc := NewGeminiMessagesCompatService(nil, nil, nil, nil, nil, nil, upstream, nil, &config.Config{})
		account := newGeminiAdmissionTestAccount(480, "api-key-null-cursor-1")

		first, err := svc.ForwardListModelsForAdmission(context.Background(), account)
		require.NoError(t, err)
		require.Equal(t, http.StatusOK, first.StatusCode)
		require.Equal(t, rawBody, string(first.Body))
		require.Equal(t, []string{""}, upstream.pageTokens())

		second, err := svc.ForwardListModelsForAdmission(context.Background(), account)
		require.NoError(t, err)
		require.Equal(t, rawBody, string(second.Body))
		require.Equal(t, 1, upstream.requestCount())
	})

	t.Run("nextPageToken followed by folded null terminates on page 1", func(t *testing.T) {
		const rawBody = `{"models":[{"name":"models/gemini-target"}],"nextPageToken":"old-cursor","NextPageToken":null}`
		upstream := &geminiAdmissionTestUpstream{
			handler: func(req *http.Request, _ int) (*http.Response, error) {
				if token := req.URL.Query().Get("pageToken"); token != "" {
					return nil, fmt.Errorf("unexpected pageToken %q", token)
				}
				return newGeminiAdmissionJSONResponse(http.StatusOK, rawBody), nil
			},
		}
		svc := NewGeminiMessagesCompatService(nil, nil, nil, nil, nil, nil, upstream, nil, &config.Config{})
		account := newGeminiAdmissionTestAccount(481, "api-key-null-cursor-2")

		first, err := svc.ForwardListModelsForAdmission(context.Background(), account)
		require.NoError(t, err)
		require.Equal(t, http.StatusOK, first.StatusCode)
		require.Equal(t, rawBody, string(first.Body))
		require.Equal(t, []string{""}, upstream.pageTokens())

		second, err := svc.ForwardListModelsForAdmission(context.Background(), account)
		require.NoError(t, err)
		require.Equal(t, rawBody, string(second.Body))
		require.Equal(t, 1, upstream.requestCount())
	})

	t.Run("null cursor followed by non-empty NextPageToken continues pagination", func(t *testing.T) {
		upstream := &geminiAdmissionTestUpstream{
			handler: func(req *http.Request, _ int) (*http.Response, error) {
				switch req.URL.Query().Get("pageToken") {
				case "":
					return newGeminiAdmissionJSONResponse(http.StatusOK, `{"models":[{"name":"models/gemini-a"}],"nextPageToken":null,"NextPageToken":"page-two"}`), nil
				case "page-two":
					return newGeminiAdmissionJSONResponse(http.StatusOK, `{"models":[{"name":"models/gemini-target"}]}`), nil
				default:
					return nil, fmt.Errorf("unexpected pageToken %q", req.URL.Query().Get("pageToken"))
				}
			},
		}
		svc := NewGeminiMessagesCompatService(nil, nil, nil, nil, nil, nil, upstream, nil, &config.Config{})
		account := newGeminiAdmissionTestAccount(482, "api-key-null-cursor-3")

		first, err := svc.ForwardListModelsForAdmission(context.Background(), account)
		require.NoError(t, err)
		require.Equal(t, http.StatusOK, first.StatusCode)
		require.JSONEq(t, `{"models":[{"name":"models/gemini-a"},{"name":"models/gemini-target"}]}`, string(first.Body))
		require.Equal(t, []string{"", "page-two"}, upstream.pageTokens())

		second, err := svc.ForwardListModelsForAdmission(context.Background(), account)
		require.NoError(t, err)
		require.Equal(t, string(first.Body), string(second.Body))
		require.Equal(t, 2, upstream.requestCount())
	})
}

func TestForwardListModelsForAdmission_RepeatedModelMetadataFidelity(t *testing.T) {
	fetchTwoPages := func(t *testing.T, accountID int64, secondPage string) []byte {
		t.Helper()
		const firstPage = `{"models":[{"name":"models/gemini-first","x-untouched":{"flag":true}}],"nextPageToken":"tok-2"}`
		upstream := &geminiAdmissionTestUpstream{
			handler: func(req *http.Request, _ int) (*http.Response, error) {
				switch token := req.URL.Query().Get("pageToken"); token {
				case "":
					return newGeminiAdmissionJSONResponse(http.StatusOK, firstPage), nil
				case "tok-2":
					return newGeminiAdmissionJSONResponse(http.StatusOK, secondPage), nil
				default:
					return nil, fmt.Errorf("unexpected pageToken %q", token)
				}
			},
		}
		svc := NewGeminiMessagesCompatService(nil, nil, nil, nil, nil, nil, upstream, nil, &config.Config{})
		account := newGeminiAdmissionTestAccount(accountID, fmt.Sprintf("api-key-merged-meta-%d", accountID))

		first, err := svc.ForwardListModelsForAdmission(context.Background(), account)
		require.NoError(t, err)
		require.Equal(t, http.StatusOK, first.StatusCode)

		cached, err := svc.ForwardListModelsForAdmission(context.Background(), account)
		require.NoError(t, err)
		require.Equal(t, http.StatusOK, cached.StatusCode)
		require.Equal(t, first.Body, cached.Body)
		require.Equal(t, 2, upstream.requestCount())
		return first.Body
	}

	for idx, tc := range []struct {
		name       string
		secondPage string
	}{
		{
			name:       "extension_on_last_object",
			secondPage: `{"models":[{"name":"models/gemini-target"}],"Models":[{"name":"models/gemini-target","displayName":"Target","x-extension":{"limits":[8192,null,{"flag":true}]}}]}`,
		},
		{
			name:       "extension_on_earlier_object",
			secondPage: `{"models":[{"name":"models/gemini-target","x-extension":{"limits":[8192,null,{"flag":true}]}}],"Models":[{"displayName":"Target"}]}`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := fetchTwoPages(t, int64(490+idx), tc.secondPage)
			var catalog struct {
				Models []map[string]json.RawMessage `json:"models"`
			}
			require.NoError(t, json.Unmarshal(body, &catalog))
			require.Len(t, catalog.Models, 2)
			require.JSONEq(t, `{"flag":true}`, string(catalog.Models[0]["x-untouched"]))
			require.JSONEq(t, `"models/gemini-target"`, string(catalog.Models[1]["name"]))
			require.JSONEq(t, `"Target"`, string(catalog.Models[1]["displayName"]))
			require.Contains(t, catalog.Models[1], "x-extension")
			require.JSONEq(t, `{"limits":[8192,null,{"flag":true}]}`, string(catalog.Models[1]["x-extension"]))
		})
	}

	t.Run("explicit_empty_known_field", func(t *testing.T) {
		const secondPage = `{"models":[{"name":"models/gemini-target","supportedGenerationMethods":["generateContent"]}],"Models":[{"name":"models/gemini-target","supportedGenerationMethods":[]}]}`
		var expected gemini.ModelsListResponse
		require.NoError(t, json.Unmarshal([]byte(secondPage), &expected))
		require.Len(t, expected.Models, 1)
		require.NotNil(t, expected.Models[0].SupportedGenerationMethods)
		require.Empty(t, expected.Models[0].SupportedGenerationMethods)

		var catalog gemini.ModelsListResponse
		require.NoError(t, json.Unmarshal(fetchTwoPages(t, 492, secondPage), &catalog))
		require.Len(t, catalog.Models, 2)
		require.Equal(t, expected.Models[0], catalog.Models[1])
	})

	t.Run("known_field_clear_and_null_parity_with_merged_extensions", func(t *testing.T) {
		const secondPage = `{"models":[{"name":"models/gemini-target","DisplayName":"Old","description":"Keep","supportedGenerationMethods":["generateContent"],"x-early":"preserved","x-override":"old"}],"Models":[{"displayName":"","description":null,"supportedGenerationMethods":null,"x-override":"new","x-late":123}]}`
		var expected gemini.ModelsListResponse
		require.NoError(t, json.Unmarshal([]byte(secondPage), &expected))
		require.Len(t, expected.Models, 1)
		require.Equal(t, "", expected.Models[0].DisplayName)
		require.Equal(t, "Keep", expected.Models[0].Description)
		require.Nil(t, expected.Models[0].SupportedGenerationMethods)

		body := fetchTwoPages(t, 493, secondPage)

		var typedCatalog gemini.ModelsListResponse
		require.NoError(t, json.Unmarshal(body, &typedCatalog))
		require.Len(t, typedCatalog.Models, 2)
		require.Equal(t, expected.Models[0], typedCatalog.Models[1])

		var rawCatalog struct {
			Models []map[string]json.RawMessage `json:"models"`
		}
		require.NoError(t, json.Unmarshal(body, &rawCatalog))
		require.Len(t, rawCatalog.Models, 2)
		require.NotContains(t, rawCatalog.Models[1], "DisplayName")
		require.NotContains(t, rawCatalog.Models[1], "displayName")
		require.NotContains(t, rawCatalog.Models[1], "supportedGenerationMethods")
		require.JSONEq(t, `"Keep"`, string(rawCatalog.Models[1]["description"]))
		require.JSONEq(t, `"preserved"`, string(rawCatalog.Models[1]["x-early"]))
		require.JSONEq(t, `"new"`, string(rawCatalog.Models[1]["x-override"]))
		require.JSONEq(t, `123`, string(rawCatalog.Models[1]["x-late"]))
	})
}

func TestForwardListModelsForAdmission_PreservesUntouchedModelRawBytes(t *testing.T) {
	const firstModel = `{
		"name" : "models/gemini-first",
		"x-label" : "<preview>&",
		"x-numbers" : [1e2, -0]
	}`
	const lastModel = `{ "name": "models/gemini-last", "x-details": { "display" : "stable" } }`
	const singlePage = `{ "models": [ ` + firstModel + ` ], "x-envelope": [] }`
	const firstPage = `{"models":[` + firstModel + `],"nextPageToken":"second"}`
	const secondPage = `{"models":[{"name":"models/gemini-merged","x-early":{"n":1}}],"Models":[{"displayName":"Merged","x-late":true},` + lastModel + `]}`

	fetch := func(t *testing.T, accountID int64, pageOne, pageTwo string, wantCalls int) *UpstreamHTTPResult {
		t.Helper()
		upstream := &geminiAdmissionTestUpstream{
			handler: func(req *http.Request, _ int) (*http.Response, error) {
				switch token := req.URL.Query().Get("pageToken"); {
				case token == "":
					return newGeminiAdmissionJSONResponse(http.StatusOK, pageOne), nil
				case token == "second" && pageTwo != "":
					return newGeminiAdmissionJSONResponse(http.StatusOK, pageTwo), nil
				default:
					return nil, fmt.Errorf("unexpected pageToken %q", token)
				}
			},
		}
		svc := NewGeminiMessagesCompatService(nil, nil, nil, nil, nil, nil, upstream, nil, &config.Config{})
		account := newGeminiAdmissionTestAccount(accountID, fmt.Sprintf("api-key-raw-bytes-%d", accountID))

		first, err := svc.ForwardListModelsForAdmission(context.Background(), account)
		require.NoError(t, err)
		require.Equal(t, http.StatusOK, first.StatusCode)

		cached, err := svc.ForwardListModelsForAdmission(context.Background(), account)
		require.NoError(t, err)
		require.Equal(t, http.StatusOK, cached.StatusCode)
		require.Equal(t, first.Body, cached.Body)
		require.Equal(t, wantCalls, upstream.requestCount())
		return first
	}

	t.Run("single_page_body", func(t *testing.T) {
		res := fetch(t, 500, singlePage, "", 1)
		require.Equal(t, singlePage, string(res.Body))
	})

	t.Run("single_decode_entries_in_aggregate", func(t *testing.T) {
		res := fetch(t, 501, firstPage, secondPage, 2)
		require.Equal(t, "application/json; charset=utf-8", res.Headers.Get("Content-Type"))

		var catalog struct {
			Models []json.RawMessage `json:"models"`
		}
		require.NoError(t, json.Unmarshal(res.Body, &catalog))
		require.Len(t, catalog.Models, 3)

		require.Equal(t, firstModel, string(catalog.Models[0]))
		require.Equal(t, lastModel, string(catalog.Models[2]))

		var merged map[string]json.RawMessage
		require.NoError(t, json.Unmarshal(catalog.Models[1], &merged))
		require.JSONEq(t, `"models/gemini-merged"`, string(merged["name"]))
		require.JSONEq(t, `"Merged"`, string(merged["displayName"]))
		require.JSONEq(t, `{"n":1}`, string(merged["x-early"]))
		require.JSONEq(t, `true`, string(merged["x-late"]))
	})

	t.Run("merged_entry_preserves_unescaped_html_and_explicit_empty_methods", func(t *testing.T) {
		const mergedPageTwo = `{"models":[{"name":"models/gemini-merged","supportedGenerationMethods":["generateContent"],"x-early":"<a>&"}],"Models":[{"displayName":"<Merged>&","supportedGenerationMethods":[],"x-late":"<b>&"},` + lastModel + `]}`
		res := fetch(t, 502, firstPage, mergedPageTwo, 2)
		require.Equal(t, "application/json; charset=utf-8", res.Headers.Get("Content-Type"))

		var catalog struct {
			Models []json.RawMessage `json:"models"`
		}
		require.NoError(t, json.Unmarshal(res.Body, &catalog))
		require.Len(t, catalog.Models, 3)

		require.Equal(t, firstModel, string(catalog.Models[0]))
		require.Equal(t, lastModel, string(catalog.Models[2]))

		mergedStr := string(catalog.Models[1])
		require.Contains(t, mergedStr, `"displayName":"<Merged>&"`)
		require.Contains(t, mergedStr, `"x-early":"<a>&"`)
		require.Contains(t, mergedStr, `"x-late":"<b>&"`)
		require.Contains(t, mergedStr, `"supportedGenerationMethods":[]`)
		require.NotContains(t, mergedStr, `\u003c`)
		require.NotContains(t, mergedStr, `\u003e`)
		require.NotContains(t, mergedStr, `\u0026`)
	})
}
