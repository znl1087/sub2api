package handler

import (
	"encoding/json"
	"github.com/Wei-Shaw/sub2api/internal/config"
	"github.com/Wei-Shaw/sub2api/internal/pkg/gemini"
	"github.com/Wei-Shaw/sub2api/internal/server/middleware"
	"github.com/Wei-Shaw/sub2api/internal/service"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

func TestGeminiNativeModelsUsesAccountMappings(t *testing.T) {
	for _, tt := range []struct {
		name                     string
		forced, mixed, allowlist bool
		status                   int
	}{
		{"mixed", false, true, false, 200},
		{"mixed allowlist", false, true, true, 200},
		{"disabled mixed", false, false, false, 503},
		{"forced without mixed opt-in", true, false, false, 200},
		{"forced allowlist", true, false, true, 200},
	} {
		t.Run(tt.name, func(t *testing.T) {
			groupID := int64(45)
			repo := &geminiAllowlistAccountRepoStub{gatewayModelsAccountRepoStub: gatewayModelsAccountRepoStub{byGroup: map[int64][]service.Account{
				groupID: {{ID: 1, Platform: service.PlatformAntigravity,
					Extra:       map[string]any{"mixed_scheduling": tt.mixed},
					Credentials: map[string]any{"model_mapping": map[string]any{"gemini-synced-custom": "gemini-3.8-flash-high", "claude-custom": "claude-sonnet-4-6"}}}},
			}}}
			h := &GatewayHandler{geminiCompatService: service.NewGeminiMessagesCompatService(repo, nil, nil, nil, nil, nil, nil, nil, nil)}
			rec := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(rec)
			c.Request = httptest.NewRequest(http.MethodGet, "/v1beta/models", nil)
			c.Set(string(middleware.ContextKeyAPIKey), &service.APIKey{GroupID: &groupID, Group: &service.Group{ID: groupID, Platform: service.PlatformGemini,
				ModelAllowlist: service.GroupModelAllowlist{Enabled: tt.allowlist, Models: []string{"gemini-synced-custom"}},
			}})
			if tt.forced {
				c.Set(string(middleware.ContextKeyForcePlatform), service.PlatformAntigravity)
			}
			h.GeminiV1BetaListModels(c)
			require.Equal(t, tt.status, rec.Code, rec.Body.String())
			if tt.status != 200 {
				return
			}
			var got gemini.ModelsListResponse
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
			names := []string{}
			for _, model := range got.Models {
				names = append(names, model.Name)
				require.Contains(t, model.SupportedGenerationMethods, "generateContent")
			}
			require.Contains(t, names, "models/gemini-synced-custom")
			require.NotContains(t, names, "models/claude-custom")
			require.NotContains(t, names, "models/gemini-2.0-flash")
			if tt.allowlist {
				require.Equal(t, []string{"models/gemini-synced-custom"}, names)
			}
		})
	}
}

func TestAppendUpstreamGeminiModelsPreservesMetadata(t *testing.T) {
	body := []byte(`{"models":[{"name":"models/gemini-native","inputTokenLimit":123,"custom":{"a":true}}],"nextPageToken":"next","other":42}`)
	extra := []gemini.Model{gemini.FallbackModel("gemini-native"), gemini.FallbackModel("gemini-synced-custom"), gemini.FallbackModel("gemini-synced-custom")}
	merged, ok := appendUpstreamGeminiModels(body, extra)
	require.True(t, ok)
	require.JSONEq(t, `{"models":[{"name":"models/gemini-native","inputTokenLimit":123,"custom":{"a":true}},{"name":"models/gemini-synced-custom","supportedGenerationMethods":["generateContent","streamGenerateContent"]}],"nextPageToken":"next","other":42}`, string(merged))
	filtered, dropped, ok := filterUpstreamGeminiModelsBody(merged, service.GroupModelAllowlist{Enabled: true, Models: []string{"gemini-synced-*"}})
	require.True(t, ok)
	require.True(t, dropped)
	require.NotContains(t, string(filtered), "gemini-native")
	require.Contains(t, string(filtered), "gemini-synced-custom")
	for _, invalid := range []string{`null`, `not-json`, `{"error":"bad"}`, `{"models":{}}`} {
		got, ok := appendUpstreamGeminiModels([]byte(invalid), extra)
		require.False(t, ok)
		require.Equal(t, invalid, string(got))
	}
}

// Exercise the real handler's native-upstream branch, including scope fallback.
type geminiMixedModelsUpstream struct {
	service.HTTPUpstream
	status  int
	body    string
	pages   map[string]string
	lastReq *http.Request
	calls   int
}

func (u *geminiMixedModelsUpstream) Do(req *http.Request, _ string, _ int64, _ int) (*http.Response, error) {
	u.lastReq = req
	u.calls++
	body := u.body
	if pageBody, ok := u.pages[req.URL.Query().Get("pageToken")]; ok {
		body = pageBody
	}
	return &http.Response{StatusCode: u.status, Header: http.Header{"Content-Type": {"application/json"}, "X-Request-Id": {"native-id"}}, Body: io.NopCloser(strings.NewReader(body))}, nil
}
func TestGeminiNativeModelsMergesNativeUpstream(t *testing.T) {
	for _, tt := range []struct {
		name           string
		status         int
		body           string
		pages          map[string]string
		expectedNative string
	}{
		{"native", 200, `{"models":[{"name":"models/gemini-native","inputTokenLimit":123}],"nextPageToken":"next"}`, map[string]string{"next": `{"models":[]}`}, "models/gemini-native"},
		{"scope fallback", 403, `{"error":"insufficient authentication scopes"}`, nil, "models/gemini-3.5-flash"},
		{"upstream error", 429, `{"error":"rate limited"}`, nil, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			id := int64(46)
			repo := &geminiAllowlistAccountRepoStub{gatewayModelsAccountRepoStub: gatewayModelsAccountRepoStub{byGroup: map[int64][]service.Account{id: {
				{ID: 1, Platform: service.PlatformGemini, Type: service.AccountTypeAPIKey, Credentials: map[string]any{"api_key": "test"}},
				{ID: 2, Platform: service.PlatformAntigravity, Extra: map[string]any{"mixed_scheduling": true}, Credentials: map[string]any{"model_mapping": map[string]any{"gemini-synced-custom": "gemini-3.8-flash-high"}}},
			}}}}
			upstream := &geminiMixedModelsUpstream{status: tt.status, body: tt.body, pages: tt.pages}
			h := &GatewayHandler{geminiCompatService: service.NewGeminiMessagesCompatService(repo, nil, nil, nil, nil, nil, upstream, nil, &config.Config{})}
			rec := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(rec)
			c.Request = httptest.NewRequest(http.MethodGet, "/v1beta/models", nil)
			c.Set(string(middleware.ContextKeyAPIKey), &service.APIKey{GroupID: &id, Group: &service.Group{ID: id, Platform: service.PlatformGemini}})
			h.GeminiV1BetaListModels(c)
			if tt.status == 429 {
				require.Equal(t, 429, rec.Code)
				require.JSONEq(t, tt.body, rec.Body.String())
				_, err := h.nativeGeminiCatalogIDs(c)
				require.Error(t, err)
				return
			}
			require.Equal(t, 200, rec.Code, rec.Body.String())
			require.Contains(t, rec.Body.String(), tt.expectedNative)
			require.Contains(t, rec.Body.String(), "models/gemini-synced-custom")
			admitted, err := h.nativeGeminiCatalogIDs(c)
			require.NoError(t, err)
			require.Contains(t, admitted, strings.TrimPrefix(tt.expectedNative, "models/"))
			require.Contains(t, admitted, "gemini-synced-custom")
			require.NotContains(t, admitted, "grok-3-mini")
			if tt.status == 200 {
				require.Contains(t, rec.Body.String(), `"inputTokenLimit":123`)
				require.Contains(t, rec.Body.String(), `"nextPageToken":"next"`)
				require.Equal(t, "native-id", rec.Header().Get("X-Request-Id"))
			}
		})
	}
}

func TestGeminiNativeModelCatalogCachesByCredential(t *testing.T) {
	credentials := map[string]any{"api_key": "test"}
	fixture := newGeminiDeclaredModelsFixture(t, []service.Account{{
		ID: 1, Platform: service.PlatformGemini, Type: service.AccountTypeAPIKey, Credentials: credentials,
	}})
	c, _ := fixture.context("/v1beta/models/gemini-4-argon-high:generateContent", "", service.GroupModelAllowlist{})
	for i := 0; i < 2; i++ {
		ids, err := fixture.handler.nativeGeminiCatalogIDs(c)
		require.NoError(t, err)
		require.Equal(t, []string{"gemini-4-argon-high"}, ids)
	}
	require.Equal(t, 1, fixture.upstream.calls)

	credentials["api_key"] = "rotated"
	_, err := fixture.handler.nativeGeminiCatalogIDs(c)
	require.NoError(t, err)
	require.Equal(t, 2, fixture.upstream.calls)
}

type geminiModelsUpstreamCounter struct {
	service.HTTPUpstream
	calls int
}

func (u *geminiModelsUpstreamCounter) Do(_ *http.Request, _ string, _ int64, _ int) (*http.Response, error) {
	u.calls++
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(`{"models":[{"name":"gemini-4-argon-high"}]}`))}, nil
}

type geminiDeclaredModelsFixture struct {
	t        *testing.T
	groupID  int64
	handler  *GatewayHandler
	upstream *geminiModelsUpstreamCounter
}

func newGeminiDeclaredModelsFixture(t *testing.T, accounts []service.Account) *geminiDeclaredModelsFixture {
	groupID := int64(47)
	repo := &geminiAllowlistAccountRepoStub{gatewayModelsAccountRepoStub: gatewayModelsAccountRepoStub{byGroup: map[int64][]service.Account{groupID: accounts}}}
	upstream := &geminiModelsUpstreamCounter{}
	return &geminiDeclaredModelsFixture{
		t:        t,
		groupID:  groupID,
		handler:  &GatewayHandler{geminiCompatService: service.NewGeminiMessagesCompatService(repo, nil, nil, nil, nil, nil, upstream, nil, &config.Config{})},
		upstream: upstream,
	}
}

func (f *geminiDeclaredModelsFixture) context(path, model string, allowlist service.GroupModelAllowlist) (*gin.Context, *httptest.ResponseRecorder) {
	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Request = httptest.NewRequest(http.MethodGet, path, nil)
	if model != "" {
		c.Params = gin.Params{{Key: "model", Value: model}}
	}
	c.Set(string(middleware.ContextKeyAPIKey), &service.APIKey{GroupID: &f.groupID, Group: &service.Group{ID: f.groupID, Platform: service.PlatformGemini, ModelAllowlist: allowlist}})
	return c, rec
}

func (f *geminiDeclaredModelsFixture) list(allowlist service.GroupModelAllowlist) []string {
	c, rec := f.context("/v1beta/models", "", allowlist)
	f.handler.GeminiV1BetaListModels(c)
	require.Equal(f.t, http.StatusOK, rec.Code, rec.Body.String())
	var got gemini.ModelsListResponse
	require.NoError(f.t, json.Unmarshal(rec.Body.Bytes(), &got))
	names := []string{}
	for _, model := range got.Models {
		names = append(names, model.Name)
	}
	return names
}

func (f *geminiDeclaredModelsFixture) get(model string) *httptest.ResponseRecorder {
	c, rec := f.context("/v1beta/models/"+model, model, service.GroupModelAllowlist{})
	f.handler.GeminiV1BetaGetModel(c)
	return rec
}

// 分组内 Gemini 账号都声明了 model_mapping 时，列表与详情都按声明的模型应答，不透传选中账号的上游列表。
func TestGeminiNativeModelsUsesDeclaredMappings(t *testing.T) {
	f := newGeminiDeclaredModelsFixture(t, []service.Account{
		{ID: 1, Platform: service.PlatformGemini, Type: service.AccountTypeAPIKey, Priority: 10, Credentials: map[string]any{"api_key": "a", "model_mapping": map[string]any{"gemini-4-argon": "gemini-4-argon"}}},
		{ID: 2, Platform: service.PlatformGemini, Type: service.AccountTypeAPIKey, Priority: 11, Credentials: map[string]any{"api_key": "b", "model_mapping": map[string]any{"gemini-2.5-flash": "gemini-2.5-flash", "gemini-3.1-pro-preview": "gemini-3.1-pro-preview", "gemini-3.8-*": "gemini-3.8-flash"}}},
		{ID: 3, Platform: service.PlatformAntigravity, Extra: map[string]any{"mixed_scheduling": true}, Credentials: map[string]any{"model_mapping": map[string]any{"gemini-synced-custom": "gemini-3.8-flash-high"}}},
	})

	names := f.list(service.GroupModelAllowlist{})
	require.Subset(t, names, []string{"models/gemini-2.5-flash", "models/gemini-3.1-pro-preview", "models/gemini-3.8-*", "models/gemini-4-argon", "models/gemini-synced-custom"})
	require.NotContains(t, names, "models/gemini-4-argon-high")

	// 白名单与 /v1/models 同口径：通配符映射键展开为白名单中的具体模型。
	require.Equal(t, []string{"models/gemini-2.5-flash", "models/gemini-3.8-flash", "models/gemini-synced-custom"},
		f.list(service.GroupModelAllowlist{Enabled: true, Models: []string{"gemini-2.5-flash", "gemini-3.8-flash", "gemini-synced-custom"}}))

	for model, status := range map[string]int{
		"gemini-4-argon":                     http.StatusOK,
		"gemini-3.8-flash":                   http.StatusOK,
		"gemini-3.1-pro-preview-customtools": http.StatusOK,
		"gemini-synced-custom":               http.StatusOK,
		"gemini-4-argon-high":                http.StatusNotFound,
	} {
		rec := f.get(model)
		require.Equal(t, status, rec.Code, model+": "+rec.Body.String())
		if status == http.StatusOK {
			require.JSONEq(t, `{"name":"models/`+model+`","supportedGenerationMethods":["generateContent","streamGenerateContent"]}`, rec.Body.String())
		} else {
			require.Contains(t, rec.Body.String(), "models/"+model+" is not found")
		}
	}
	require.Zero(t, f.upstream.calls)
}

// 分组内有 Gemini 账号未配置映射（接受任意模型）时，模型接口仍由选中账号的上游应答。
func TestGeminiNativeModelsUnmappedAccountKeepsUpstream(t *testing.T) {
	f := newGeminiDeclaredModelsFixture(t, []service.Account{
		{ID: 1, Platform: service.PlatformGemini, Type: service.AccountTypeAPIKey, Priority: 10, Credentials: map[string]any{"api_key": "a", "model_mapping": map[string]any{"gemini-4-argon": "gemini-4-argon"}}},
		{ID: 2, Platform: service.PlatformGemini, Type: service.AccountTypeAPIKey, Priority: 11, Credentials: map[string]any{"api_key": "b"}},
	})

	require.Equal(t, []string{"gemini-4-argon-high"}, f.list(service.GroupModelAllowlist{}))
	rec := f.get("gemini-2.5-pro")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.Equal(t, 2, f.upstream.calls)
}

func TestGeminiV1BetaListModels_PaginationQueryForwarding(t *testing.T) {
	newHandler := func(upstream *geminiMixedModelsUpstream, allowlist service.GroupModelAllowlist, includeMixedAG bool) (*GatewayHandler, *service.APIKey) {
		id := int64(48)
		accounts := []service.Account{
			{ID: 1, Platform: service.PlatformGemini, Type: service.AccountTypeAPIKey, Credentials: map[string]any{"api_key": "upstream-key"}},
		}
		if includeMixedAG {
			accounts = append(accounts, service.Account{
				ID:          2,
				Platform:    service.PlatformAntigravity,
				Extra:       map[string]any{"mixed_scheduling": true},
				Credentials: map[string]any{"model_mapping": map[string]any{"gemini-synced-custom": "gemini-3.8-flash-high"}},
			})
		}
		repo := &geminiAllowlistAccountRepoStub{gatewayModelsAccountRepoStub: gatewayModelsAccountRepoStub{byGroup: map[int64][]service.Account{id: accounts}}}
		h := &GatewayHandler{geminiCompatService: service.NewGeminiMessagesCompatService(repo, nil, nil, nil, nil, nil, upstream, nil, &config.Config{})}
		key := &service.APIKey{GroupID: &id, Group: &service.Group{ID: id, Platform: service.PlatformGemini, ModelAllowlist: allowlist}}
		return h, key
	}

	t.Run("allowlists pageSize and pageToken and drops key and unknown params", func(t *testing.T) {
		upstream := &geminiMixedModelsUpstream{
			status: http.StatusOK,
			body:   `{"models":[{"name":"models/gemini-page-2"}]}`,
		}
		h, key := newHandler(upstream, service.GroupModelAllowlist{}, true)
		rec := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(rec)
		c.Request = httptest.NewRequest(http.MethodGet, "/v1beta/models?pageSize=1000&pageToken=abc%2B%2F%3D%3D&key=sk-client-secret&alt=json&foo=bar", nil)
		c.Set(string(middleware.ContextKeyAPIKey), key)

		h.GeminiV1BetaListModels(c)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		require.NotNil(t, upstream.lastReq)
		gotQuery := upstream.lastReq.URL.Query()
		require.Equal(t, "1000", gotQuery.Get("pageSize"))
		require.Equal(t, "abc+/==", gotQuery.Get("pageToken"))
		require.Empty(t, gotQuery.Get("key"))
		require.Empty(t, gotQuery.Get("alt"))
		require.Empty(t, gotQuery.Get("foo"))
		require.Len(t, gotQuery, 2)
		// 后续分页不重复附加混合分组的 Antigravity 模型。
		require.Contains(t, rec.Body.String(), "models/gemini-page-2")
		require.NotContains(t, rec.Body.String(), "models/gemini-synced-custom")
	})

	t.Run("pageSize zero succeeds and omits pageSize upstream", func(t *testing.T) {
		upstream := &geminiMixedModelsUpstream{
			status: http.StatusOK,
			body:   `{"models":[{"name":"models/gemini-page-1"}],"nextPageToken":"tok-2"}`,
		}
		h, key := newHandler(upstream, service.GroupModelAllowlist{}, true)
		rec := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(rec)
		c.Request = httptest.NewRequest(http.MethodGet, "/v1beta/models?pageSize=0", nil)
		c.Set(string(middleware.ContextKeyAPIKey), key)

		h.GeminiV1BetaListModels(c)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		require.NotNil(t, upstream.lastReq)
		require.Empty(t, upstream.lastReq.URL.RawQuery)
		// 首页仍附加混合分组的 Antigravity 模型并保留 nextPageToken。
		require.Contains(t, rec.Body.String(), "models/gemini-synced-custom")
		require.Contains(t, rec.Body.String(), `"nextPageToken":"tok-2"`)
	})

	t.Run("invalid pagination params return 400 without hitting upstream", func(t *testing.T) {
		for _, target := range []string{
			"/v1beta/models?pageSize=-1",
			"/v1beta/models?pageSize=abc",
			"/v1beta/models?pageToken=bad%0Atoken",
			"/v1beta/models?pageToken=" + strings.Repeat("x", 4097),
		} {
			upstream := &geminiMixedModelsUpstream{status: http.StatusOK, body: `{"models":[]}`}
			h, key := newHandler(upstream, service.GroupModelAllowlist{}, false)
			rec := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(rec)
			c.Request = httptest.NewRequest(http.MethodGet, target, nil)
			c.Set(string(middleware.ContextKeyAPIKey), key)

			h.GeminiV1BetaListModels(c)
			require.Equal(t, http.StatusBadRequest, rec.Code, target)
			require.Zero(t, upstream.calls, target)
		}
	})

	t.Run("allowlist dropping all models on a page keeps empty array and nextPageToken", func(t *testing.T) {
		upstream := &geminiMixedModelsUpstream{
			status: http.StatusOK,
			body:   `{"models":[{"name":"models/gemini-blocked"}],"nextPageToken":"tok-2"}`,
		}
		h, key := newHandler(upstream, service.GroupModelAllowlist{Enabled: true, Models: []string{"gemini-allowed"}}, false)
		rec := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(rec)
		c.Request = httptest.NewRequest(http.MethodGet, "/v1beta/models?pageSize=1", nil)
		c.Set(string(middleware.ContextKeyAPIKey), key)

		h.GeminiV1BetaListModels(c)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		require.JSONEq(t, `{"models":[],"nextPageToken":"tok-2"}`, rec.Body.String())
	})

	t.Run("upstream error passes through untouched when allowlist is enabled", func(t *testing.T) {
		upstream := &geminiMixedModelsUpstream{
			status: http.StatusBadRequest,
			body:   `{"error":{"code":400,"message":"Invalid page token","status":"INVALID_ARGUMENT"}}`,
		}
		h, key := newHandler(upstream, service.GroupModelAllowlist{Enabled: true, Models: []string{"gemini-allowed"}}, false)
		rec := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(rec)
		c.Request = httptest.NewRequest(http.MethodGet, "/v1beta/models?pageToken=expired", nil)
		c.Set(string(middleware.ContextKeyAPIKey), key)

		h.GeminiV1BetaListModels(c)
		require.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
		require.JSONEq(t, upstream.body, rec.Body.String())
	})
}

type geminiPagedAdmissionUpstream struct {
	service.HTTPUpstream
	mu         sync.Mutex
	calls      int
	failPage2  bool
	page2Error int
}

func (u *geminiPagedAdmissionUpstream) Do(req *http.Request, _ string, _ int64, _ int) (*http.Response, error) {
	u.mu.Lock()
	u.calls++
	failPage2 := u.failPage2
	page2Err := u.page2Error
	u.mu.Unlock()

	if req.URL.Query().Get("pageToken") == "page-two" {
		if failPage2 {
			status := page2Err
			if status == 0 {
				status = http.StatusServiceUnavailable
			}
			return &http.Response{
				StatusCode: status,
				Header:     http.Header{"Content-Type": {"application/json"}},
				Body:       io.NopCloser(strings.NewReader(`{"error":{"code":503,"message":"unavailable"}}`)),
			}, nil
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": {"application/json"}},
			Body:       io.NopCloser(strings.NewReader(`{"models":[{"name":"models/gemini-page-2"}]}`)),
		}, nil
	}
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": {"application/json"}},
		Body:       io.NopCloser(strings.NewReader(`{"models":[{"name":"models/gemini-page-1"}],"nextPageToken":"page-two"}`)),
	}, nil
}

func (u *geminiPagedAdmissionUpstream) callCount() int {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.calls
}

func TestGeminiV1BetaAdvertisedPagedModelsPassAdmission(t *testing.T) {
	gin.SetMode(gin.TestMode)

	newRouter := func(upstream *geminiPagedAdmissionUpstream, allowlist service.GroupModelAllowlist) *gin.Engine {
		groupID := int64(48)
		account := service.Account{
			ID:          1,
			Platform:    service.PlatformGemini,
			Type:        service.AccountTypeAPIKey,
			Credentials: map[string]any{"api_key": "fixture-key"},
		}
		repo := &geminiAllowlistAccountRepoStub{
			gatewayModelsAccountRepoStub: gatewayModelsAccountRepoStub{
				byGroup: map[int64][]service.Account{groupID: {account}},
			},
		}
		h := &GatewayHandler{
			geminiCompatService: service.NewGeminiMessagesCompatService(repo, nil, nil, nil, nil, nil, upstream, nil, &config.Config{}),
		}
		key := &service.APIKey{
			GroupID: &groupID,
			Group: &service.Group{
				ID:             groupID,
				Platform:       service.PlatformGemini,
				ModelAllowlist: allowlist,
			},
		}
		r := gin.New()
		r.Use(func(c *gin.Context) { c.Set(string(middleware.ContextKeyAPIKey), key) })
		r.Use(middleware.GroupModelAllowlist(h.GroupModelCatalogIDs))
		r.GET("/v1beta/models", h.GeminiV1BetaListModels)
		r.POST("/v1beta/models/*modelAction", func(c *gin.Context) { c.Status(http.StatusNoContent) })
		return r
	}

	request := func(r *gin.Engine, method, path string) *httptest.ResponseRecorder {
		t.Helper()
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(method, path, nil))
		return w
	}

	t.Run("public listing preserves pagination while admission aggregates and caches all pages", func(t *testing.T) {
		upstream := &geminiPagedAdmissionUpstream{}
		r := newRouter(upstream, service.GroupModelAllowlist{
			Enabled: true,
			Models:  []string{"gemini-page-1", "gemini-page-2"},
		})

		first := request(r, http.MethodGet, "/v1beta/models")
		require.Equal(t, http.StatusOK, first.Code, first.Body.String())
		require.Contains(t, first.Body.String(), "models/gemini-page-1")
		require.Contains(t, first.Body.String(), `"nextPageToken":"page-two"`)
		require.NotContains(t, first.Body.String(), "models/gemini-page-2")

		second := request(r, http.MethodGet, "/v1beta/models?pageToken=page-two")
		require.Equal(t, http.StatusOK, second.Code, second.Body.String())
		require.Contains(t, second.Body.String(), "models/gemini-page-2")
		require.NotContains(t, second.Body.String(), "nextPageToken")

		callsBeforeAdmission := upstream.callCount()
		require.Equal(t, 2, callsBeforeAdmission)

		admitPage1 := request(r, http.MethodPost, "/v1beta/models/gemini-page-1:generateContent")
		require.Equal(t, http.StatusNoContent, admitPage1.Code, admitPage1.Body.String())
		require.Equal(t, callsBeforeAdmission+2, upstream.callCount())

		// Second admission check hits the credential-scoped admission cache (0 additional upstream calls).
		admitPage2 := request(r, http.MethodPost, "/v1beta/models/gemini-page-2:generateContent")
		require.Equal(t, http.StatusNoContent, admitPage2.Code, admitPage2.Body.String())
		require.Equal(t, callsBeforeAdmission+2, upstream.callCount())

		unlisted := request(r, http.MethodPost, "/v1beta/models/gemini-unlisted:generateContent")
		require.Equal(t, http.StatusNotFound, unlisted.Code, unlisted.Body.String())
	})

	t.Run("catalog admission without allowlist admits page 2 and rejects unlisted model with 404", func(t *testing.T) {
		upstream := &geminiPagedAdmissionUpstream{}
		r := newRouter(upstream, service.GroupModelAllowlist{})

		admitPage2 := request(r, http.MethodPost, "/v1beta/models/gemini-page-2:generateContent")
		require.Equal(t, http.StatusNoContent, admitPage2.Code, admitPage2.Body.String())

		unlisted := request(r, http.MethodPost, "/v1beta/models/gemini-unlisted:generateContent")
		require.Equal(t, http.StatusNotFound, unlisted.Code, unlisted.Body.String())
		require.Equal(t, 2, upstream.callCount())
	})

	t.Run("page 2 upstream failure returns 503 without poisoning admission cache", func(t *testing.T) {
		upstream := &geminiPagedAdmissionUpstream{failPage2: true, page2Error: http.StatusServiceUnavailable}
		r := newRouter(upstream, service.GroupModelAllowlist{
			Enabled: true,
			Models:  []string{"gemini-page-1", "gemini-page-2"},
		})

		failed := request(r, http.MethodPost, "/v1beta/models/gemini-page-2:generateContent")
		require.Equal(t, http.StatusServiceUnavailable, failed.Code, failed.Body.String())

		// Recover page 2 and verify subsequent admission refetches and succeeds for both pages.
		upstream.mu.Lock()
		upstream.failPage2 = false
		upstream.mu.Unlock()

		admitPage2 := request(r, http.MethodPost, "/v1beta/models/gemini-page-2:generateContent")
		require.Equal(t, http.StatusNoContent, admitPage2.Code, admitPage2.Body.String())

		callsAfterRecovery := upstream.callCount()
		admitPage1 := request(r, http.MethodPost, "/v1beta/models/gemini-page-1:generateContent")
		require.Equal(t, http.StatusNoContent, admitPage1.Code, admitPage1.Body.String())
		require.Equal(t, callsAfterRecovery, upstream.callCount())
	})
}

type geminiAdmissionFuncUpstream struct {
	service.HTTPUpstream
	calls atomic.Int32
	do    func(*http.Request) (*http.Response, error)
}

func (u *geminiAdmissionFuncUpstream) Do(req *http.Request, _ string, _ int64, _ int) (*http.Response, error) {
	u.calls.Add(1)
	return u.do(req)
}

type geminiAdmissionHandlerInterruptedReader struct {
	*strings.Reader
	err error
}

func (r geminiAdmissionHandlerInterruptedReader) Read(b []byte) (int, error) {
	n, _ := r.Reader.Read(b)
	return n, r.err
}

func newGeminiAdmissionTestRouter(upstream service.HTTPUpstream, allowlist service.GroupModelAllowlist) *gin.Engine {
	gin.SetMode(gin.TestMode)
	groupID := int64(48)
	account := service.Account{
		ID:          1,
		Platform:    service.PlatformGemini,
		Type:        service.AccountTypeAPIKey,
		Credentials: map[string]any{"api_key": "admission-edge-key"},
	}
	repo := &geminiAllowlistAccountRepoStub{
		gatewayModelsAccountRepoStub: gatewayModelsAccountRepoStub{
			byGroup: map[int64][]service.Account{groupID: {account}},
		},
	}
	h := &GatewayHandler{
		geminiCompatService: service.NewGeminiMessagesCompatService(repo, nil, nil, nil, nil, nil, upstream, nil, &config.Config{}),
	}
	key := &service.APIKey{
		GroupID: &groupID,
		Group: &service.Group{
			ID:             groupID,
			Platform:       service.PlatformGemini,
			ModelAllowlist: allowlist,
		},
	}
	r := gin.New()
	r.Use(func(c *gin.Context) { c.Set(string(middleware.ContextKeyAPIKey), key) })
	r.Use(middleware.GroupModelAllowlist(h.GroupModelCatalogIDs))
	r.GET("/v1beta/models", h.GeminiV1BetaListModels)
	r.POST("/v1beta/models/*modelAction", func(c *gin.Context) { c.Status(http.StatusNoContent) })
	return r
}

func performGeminiAdmissionRequest(r http.Handler, method, path string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(method, path, nil))
	return w
}

func geminiAdmissionOKResponse(body string) *http.Response {
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": {"application/json"}},
		Body:       io.NopCloser(strings.NewReader(body)),
	}
}

func TestGeminiV1BetaAdmission_MalformedPageFieldsReturn503WithoutCaching(t *testing.T) {
	allowlist := service.GroupModelAllowlist{
		Enabled: true,
		Models:  []string{"gemini-a", "gemini-target"},
	}
	const path = "/v1beta/models/gemini-target:generateContent"

	for name, badModel := range map[string]string{
		"numeric displayName":                `{"name":"models/gemini-target","displayName":42}`,
		"boolean supportedGenerationMethods": `{"name":"models/gemini-target","supportedGenerationMethods":true}`,
	} {
		t.Run("page 2 "+name, func(t *testing.T) {
			var healthy atomic.Bool
			upstream := &geminiAdmissionFuncUpstream{do: func(req *http.Request) (*http.Response, error) {
				if req.URL.Query().Get("pageToken") == "" {
					return geminiAdmissionOKResponse(`{"models":[{"name":"models/gemini-a"}],"nextPageToken":"later"}`), nil
				}
				if healthy.Load() {
					return geminiAdmissionOKResponse(`{"models":[{"name":"models/gemini-target","displayName":"Recovered"}]}`), nil
				}
				return geminiAdmissionOKResponse(`{"models":[` + badModel + `]}`), nil
			}}
			router := newGeminiAdmissionTestRouter(upstream, allowlist)

			first := performGeminiAdmissionRequest(router, http.MethodPost, path)
			require.Equal(t, http.StatusServiceUnavailable, first.Code, first.Body.String())
			require.EqualValues(t, 2, upstream.calls.Load())

			healthy.Store(true)
			retry := performGeminiAdmissionRequest(router, http.MethodPost, path)
			require.Equal(t, http.StatusNoContent, retry.Code, retry.Body.String())
			require.EqualValues(t, 4, upstream.calls.Load())

			repeat := performGeminiAdmissionRequest(router, http.MethodPost, path)
			require.Equal(t, http.StatusNoContent, repeat.Code, repeat.Body.String())
			require.EqualValues(t, 4, upstream.calls.Load())
		})

		t.Run("page 1 "+name, func(t *testing.T) {
			var healthy atomic.Bool
			upstream := &geminiAdmissionFuncUpstream{do: func(*http.Request) (*http.Response, error) {
				if healthy.Load() {
					return geminiAdmissionOKResponse(`{"models":[{"name":"models/gemini-target","displayName":"Recovered"}]}`), nil
				}
				return geminiAdmissionOKResponse(`{"models":[` + badModel + `]}`), nil
			}}
			router := newGeminiAdmissionTestRouter(upstream, allowlist)

			first := performGeminiAdmissionRequest(router, http.MethodPost, path)
			require.Equal(t, http.StatusServiceUnavailable, first.Code, first.Body.String())
			require.EqualValues(t, 1, upstream.calls.Load())

			healthy.Store(true)
			retry := performGeminiAdmissionRequest(router, http.MethodPost, path)
			require.Equal(t, http.StatusNoContent, retry.Code, retry.Body.String())
			require.EqualValues(t, 2, upstream.calls.Load())

			repeat := performGeminiAdmissionRequest(router, http.MethodPost, path)
			require.Equal(t, http.StatusNoContent, repeat.Code, repeat.Body.String())
			require.EqualValues(t, 2, upstream.calls.Load())
		})
	}
}

func TestGeminiV1BetaAdmission_InterruptedPage2BodyReturns503WithoutCaching(t *testing.T) {
	var healthy atomic.Bool
	upstream := &geminiAdmissionFuncUpstream{do: func(req *http.Request) (*http.Response, error) {
		if req.URL.Query().Get("pageToken") == "" {
			return geminiAdmissionOKResponse(`{"models":[{"name":"models/gemini-a"}],"nextPageToken":"later"}`), nil
		}
		if healthy.Load() {
			return geminiAdmissionOKResponse(`{"models":[{"name":"models/gemini-target"}]}`), nil
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": {"application/json"}},
			Body:       io.NopCloser(geminiAdmissionHandlerInterruptedReader{Reader: strings.NewReader("{}"), err: io.ErrUnexpectedEOF}),
		}, nil
	}}
	router := newGeminiAdmissionTestRouter(upstream, service.GroupModelAllowlist{
		Enabled: true,
		Models:  []string{"gemini-a", "gemini-target"},
	})
	const path = "/v1beta/models/gemini-target:generateContent"

	first := performGeminiAdmissionRequest(router, http.MethodPost, path)
	require.Equal(t, http.StatusServiceUnavailable, first.Code, first.Body.String())
	require.EqualValues(t, 2, upstream.calls.Load())

	healthy.Store(true)
	retry := performGeminiAdmissionRequest(router, http.MethodPost, path)
	require.Equal(t, http.StatusNoContent, retry.Code, retry.Body.String())
	require.EqualValues(t, 4, upstream.calls.Load())

	repeat := performGeminiAdmissionRequest(router, http.MethodPost, path)
	require.Equal(t, http.StatusNoContent, repeat.Code, repeat.Body.String())
	require.EqualValues(t, 4, upstream.calls.Load())
}

func TestGeminiV1BetaAdmission_CyclicPageTokenReturns503Not404(t *testing.T) {
	var healthy atomic.Bool
	upstream := &geminiAdmissionFuncUpstream{do: func(req *http.Request) (*http.Response, error) {
		q := req.URL.Query()
		if healthy.Load() || q.Get("pageSize") == "100" {
			return geminiAdmissionOKResponse(`{"models":[{"name":"models/gemini-target"}]}`), nil
		}
		if q.Get("pageToken") == "cycle" {
			return geminiAdmissionOKResponse(`{"models":[{"name":"models/gemini-b"}],"nextPageToken":"cycle"}`), nil
		}
		return geminiAdmissionOKResponse(`{"models":[{"name":"models/gemini-a"}],"nextPageToken":"cycle"}`), nil
	}}
	router := newGeminiAdmissionTestRouter(upstream, service.GroupModelAllowlist{
		Enabled: true,
		Models:  []string{"gemini-a", "gemini-b", "gemini-target"},
	})

	advertised := performGeminiAdmissionRequest(router, http.MethodGet, "/v1beta/models?pageSize=100")
	require.Equal(t, http.StatusOK, advertised.Code, advertised.Body.String())
	require.Contains(t, advertised.Body.String(), "models/gemini-target")

	const path = "/v1beta/models/gemini-target:generateContent"
	first := performGeminiAdmissionRequest(router, http.MethodPost, path)
	require.Equal(t, http.StatusServiceUnavailable, first.Code, first.Body.String())
	require.EqualValues(t, 3, upstream.calls.Load(), "repeated token must stop after two admission calls")

	healthy.Store(true)
	retry := performGeminiAdmissionRequest(router, http.MethodPost, path)
	require.Equal(t, http.StatusNoContent, retry.Code, retry.Body.String())
	require.EqualValues(t, 4, upstream.calls.Load(), "cyclic partial catalog must stay out of cache")
}

func TestGeminiV1BetaAdmission_OpaqueSpacePageTokenPassesAdmission(t *testing.T) {
	upstream := &geminiAdmissionFuncUpstream{do: func(req *http.Request) (*http.Response, error) {
		if req.URL.Query().Get("pageToken") == " " {
			return geminiAdmissionOKResponse(`{"models":[{"name":"models/gemini-target"}]}`), nil
		}
		return geminiAdmissionOKResponse(`{"models":[{"name":"models/gemini-a"}],"nextPageToken":" "}`), nil
	}}
	router := newGeminiAdmissionTestRouter(upstream, service.GroupModelAllowlist{
		Enabled: true,
		Models:  []string{"gemini-a", "gemini-target"},
	})

	firstPage := performGeminiAdmissionRequest(router, http.MethodGet, "/v1beta/models")
	require.Equal(t, http.StatusOK, firstPage.Code, firstPage.Body.String())
	require.Contains(t, firstPage.Body.String(), `"nextPageToken":" "`)

	secondPage := performGeminiAdmissionRequest(router, http.MethodGet, "/v1beta/models?pageToken=%20")
	require.Equal(t, http.StatusOK, secondPage.Code, secondPage.Body.String())
	require.Contains(t, secondPage.Body.String(), "models/gemini-target")

	const path = "/v1beta/models/gemini-target:generateContent"
	admit := performGeminiAdmissionRequest(router, http.MethodPost, path)
	repeat := performGeminiAdmissionRequest(router, http.MethodPost, path)
	require.Equal(t, http.StatusNoContent, admit.Code, admit.Body.String())
	require.Equal(t, http.StatusNoContent, repeat.Code, repeat.Body.String())
	require.EqualValues(t, 4, upstream.calls.Load())
}

func TestGeminiV1BetaAdmission_CaseFoldedAndNullVariantEnvelopes(t *testing.T) {
	allowlist := service.GroupModelAllowlist{
		Enabled: true,
		Models:  []string{"gemini-a", "gemini-b", "gemini-target"},
	}
	const targetPath = "/v1beta/models/gemini-target:generateContent"

	t.Run("single page case-folded Models serves public 200 unchanged and admits 204", func(t *testing.T) {
		const body = `{"Models":[{"name":"models/gemini-target"}],"nextPageToken":""}`
		upstream := &geminiAdmissionFuncUpstream{do: func(*http.Request) (*http.Response, error) {
			return geminiAdmissionOKResponse(body), nil
		}}
		router := newGeminiAdmissionTestRouter(upstream, allowlist)

		public := performGeminiAdmissionRequest(router, http.MethodGet, "/v1beta/models")
		require.Equal(t, http.StatusOK, public.Code, public.Body.String())
		require.Equal(t, body, public.Body.String())

		admit := performGeminiAdmissionRequest(router, http.MethodPost, targetPath)
		require.Equal(t, http.StatusNoContent, admit.Code, admit.Body.String())

		repeat := performGeminiAdmissionRequest(router, http.MethodPost, targetPath)
		require.Equal(t, http.StatusNoContent, repeat.Code, repeat.Body.String())
		require.EqualValues(t, 2, upstream.calls.Load())
	})

	t.Run("single page null case variant returns 503 without caching and recovers immediately", func(t *testing.T) {
		const invalidBody = `{"models":[{"name":"models/gemini-target"}],"Models":null,"nextPageToken":""}`
		const validBody = `{"models":[{"name":"models/gemini-target"}],"nextPageToken":""}`
		var healthy atomic.Bool
		upstream := &geminiAdmissionFuncUpstream{do: func(*http.Request) (*http.Response, error) {
			if healthy.Load() {
				return geminiAdmissionOKResponse(validBody), nil
			}
			return geminiAdmissionOKResponse(invalidBody), nil
		}}
		router := newGeminiAdmissionTestRouter(upstream, allowlist)

		first := performGeminiAdmissionRequest(router, http.MethodPost, targetPath)
		require.Equal(t, http.StatusServiceUnavailable, first.Code, first.Body.String())
		require.EqualValues(t, 1, upstream.calls.Load())

		healthy.Store(true)
		retry := performGeminiAdmissionRequest(router, http.MethodPost, targetPath)
		require.Equal(t, http.StatusNoContent, retry.Code, retry.Body.String())
		require.EqualValues(t, 2, upstream.calls.Load())

		repeat := performGeminiAdmissionRequest(router, http.MethodPost, targetPath)
		require.Equal(t, http.StatusNoContent, repeat.Code, repeat.Body.String())
		require.EqualValues(t, 2, upstream.calls.Load())
	})

	t.Run("multi-page case-folded page 2 merges cleanly and admits 204", func(t *testing.T) {
		upstream := &geminiAdmissionFuncUpstream{do: func(req *http.Request) (*http.Response, error) {
			if req.URL.Query().Get("pageToken") == "page-two" {
				return geminiAdmissionOKResponse(`{"Models":[{"name":"models/gemini-b"}]}`), nil
			}
			return geminiAdmissionOKResponse(`{"models":[{"name":"models/gemini-a"}],"nextPageToken":"page-two"}`), nil
		}}
		router := newGeminiAdmissionTestRouter(upstream, allowlist)
		const path = "/v1beta/models/gemini-b:generateContent"

		admit := performGeminiAdmissionRequest(router, http.MethodPost, path)
		require.Equal(t, http.StatusNoContent, admit.Code, admit.Body.String())
		require.EqualValues(t, 2, upstream.calls.Load())

		repeat := performGeminiAdmissionRequest(router, http.MethodPost, path)
		require.Equal(t, http.StatusNoContent, repeat.Code, repeat.Body.String())
		require.EqualValues(t, 2, upstream.calls.Load())
	})

	t.Run("multi-page page 2 null case variant returns 503 without caching and recovers", func(t *testing.T) {
		var healthy atomic.Bool
		upstream := &geminiAdmissionFuncUpstream{do: func(req *http.Request) (*http.Response, error) {
			if req.URL.Query().Get("pageToken") == "" {
				return geminiAdmissionOKResponse(`{"models":[{"name":"models/gemini-a"}],"nextPageToken":"page-two"}`), nil
			}
			if healthy.Load() {
				return geminiAdmissionOKResponse(`{"models":[{"name":"models/gemini-b"}]}`), nil
			}
			return geminiAdmissionOKResponse(`{"models":[{"name":"models/gemini-b"}],"Models":null}`), nil
		}}
		router := newGeminiAdmissionTestRouter(upstream, allowlist)
		const path = "/v1beta/models/gemini-b:generateContent"

		first := performGeminiAdmissionRequest(router, http.MethodPost, path)
		require.Equal(t, http.StatusServiceUnavailable, first.Code, first.Body.String())
		require.EqualValues(t, 2, upstream.calls.Load())

		healthy.Store(true)
		retry := performGeminiAdmissionRequest(router, http.MethodPost, path)
		require.Equal(t, http.StatusNoContent, retry.Code, retry.Body.String())
		require.EqualValues(t, 4, upstream.calls.Load())

		repeat := performGeminiAdmissionRequest(router, http.MethodPost, path)
		require.Equal(t, http.StatusNoContent, repeat.Code, repeat.Body.String())
		require.EqualValues(t, 4, upstream.calls.Load())
	})

	t.Run("multi-page repeated case-variant models fields retain decoded name and cache cleanly", func(t *testing.T) {
		upstream := &geminiAdmissionFuncUpstream{do: func(req *http.Request) (*http.Response, error) {
			switch req.URL.Query().Get("pageToken") {
			case "":
				return geminiAdmissionOKResponse(`{"models":[{"name":"models/gemini-a"}],"nextPageToken":"page-two"}`), nil
			case "page-two":
				return geminiAdmissionOKResponse(`{"models":[{"name":"models/gemini-target"}],"Models":[{"displayName":"Target"}]}`), nil
			default:
				return geminiAdmissionOKResponse(`{"models":null}`), nil
			}
		}}
		router := newGeminiAdmissionTestRouter(upstream, allowlist)

		admit := performGeminiAdmissionRequest(router, http.MethodPost, targetPath)
		require.Equal(t, http.StatusNoContent, admit.Code, admit.Body.String())
		require.EqualValues(t, 2, upstream.calls.Load())

		repeat := performGeminiAdmissionRequest(router, http.MethodPost, targetPath)
		require.Equal(t, http.StatusNoContent, repeat.Code, repeat.Body.String())
		require.EqualValues(t, 2, upstream.calls.Load())
	})

	t.Run("NextPageToken followed by canonical null terminates on page 1", func(t *testing.T) {
		upstream := &geminiAdmissionFuncUpstream{do: func(req *http.Request) (*http.Response, error) {
			if req.URL.Query().Get("pageToken") == "" {
				return geminiAdmissionOKResponse(`{"models":[{"name":"models/gemini-target"}],"NextPageToken":"old-cursor","nextPageToken":null}`), nil
			}
			return geminiAdmissionOKResponse(`{"models":null}`), nil
		}}
		router := newGeminiAdmissionTestRouter(upstream, allowlist)

		admit := performGeminiAdmissionRequest(router, http.MethodPost, targetPath)
		require.Equal(t, http.StatusNoContent, admit.Code, admit.Body.String())
		require.EqualValues(t, 1, upstream.calls.Load())

		repeat := performGeminiAdmissionRequest(router, http.MethodPost, targetPath)
		require.Equal(t, http.StatusNoContent, repeat.Code, repeat.Body.String())
		require.EqualValues(t, 1, upstream.calls.Load())
	})

	t.Run("nextPageToken followed by folded null terminates on page 1", func(t *testing.T) {
		upstream := &geminiAdmissionFuncUpstream{do: func(req *http.Request) (*http.Response, error) {
			if req.URL.Query().Get("pageToken") == "" {
				return geminiAdmissionOKResponse(`{"models":[{"name":"models/gemini-target"}],"nextPageToken":"old-cursor","NextPageToken":null}`), nil
			}
			return geminiAdmissionOKResponse(`{"models":null}`), nil
		}}
		router := newGeminiAdmissionTestRouter(upstream, allowlist)

		admit := performGeminiAdmissionRequest(router, http.MethodPost, targetPath)
		require.Equal(t, http.StatusNoContent, admit.Code, admit.Body.String())
		require.EqualValues(t, 1, upstream.calls.Load())

		repeat := performGeminiAdmissionRequest(router, http.MethodPost, targetPath)
		require.Equal(t, http.StatusNoContent, repeat.Code, repeat.Body.String())
		require.EqualValues(t, 1, upstream.calls.Load())
	})

	t.Run("null nextPageToken followed by NextPageToken follows page-two", func(t *testing.T) {
		upstream := &geminiAdmissionFuncUpstream{do: func(req *http.Request) (*http.Response, error) {
			switch req.URL.Query().Get("pageToken") {
			case "":
				return geminiAdmissionOKResponse(`{"models":[{"name":"models/gemini-a"}],"nextPageToken":null,"NextPageToken":"page-two"}`), nil
			case "page-two":
				return geminiAdmissionOKResponse(`{"models":[{"name":"models/gemini-target"}]}`), nil
			default:
				return geminiAdmissionOKResponse(`{"models":null}`), nil
			}
		}}
		router := newGeminiAdmissionTestRouter(upstream, allowlist)

		admit := performGeminiAdmissionRequest(router, http.MethodPost, targetPath)
		require.Equal(t, http.StatusNoContent, admit.Code, admit.Body.String())
		require.EqualValues(t, 2, upstream.calls.Load())

		repeat := performGeminiAdmissionRequest(router, http.MethodPost, targetPath)
		require.Equal(t, http.StatusNoContent, repeat.Code, repeat.Body.String())
		require.EqualValues(t, 2, upstream.calls.Load())
	})
}
