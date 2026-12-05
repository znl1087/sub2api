package service

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/pkg/gemini"
	"github.com/Wei-Shaw/sub2api/internal/pkg/geminicli"
	"github.com/Wei-Shaw/sub2api/internal/pkg/googleapi"
	"github.com/Wei-Shaw/sub2api/internal/util/responseheaders"
	"golang.org/x/sync/singleflight"
)

// Gemini 分组对外提供 AI Studio 兼容协议（GET /v1beta/models、/v1beta/models/{model}），
// 分组内的账号可以是 AI Studio 兼容上游（API Key / OAuth），也可以是 Agent Platform (Vertex)。
// 本文件把不同账号类型的模型接口统一成 AI Studio 格式的响应。

// errGeminiModelsUpstreamStatus 在 Vertex 分页读取遇到非 2xx 时中止分页，原始响应由调用方另行保存。
var errGeminiModelsUpstreamStatus = errors.New("upstream model list returned non-2xx status")

const (
	geminiModelsAdmissionTTL        = 30 * time.Second
	geminiModelsAdmissionMaxEntries = 64
	geminiModelsAdmissionBodyLimit  = 1 << 20
	geminiModelsAdmissionMaxPages   = 20
)

type geminiModelsAdmissionEntry struct {
	response  *UpstreamHTTPResult
	expiresAt time.Time
}

type geminiModelsAdmissionCache struct {
	mu      sync.Mutex
	entries map[string]geminiModelsAdmissionEntry
	refresh singleflight.Group
}

func (c *geminiModelsAdmissionCache) get(key string) *UpstreamHTTPResult {
	c.mu.Lock()
	defer c.mu.Unlock()
	entry, ok := c.entries[key]
	if !ok {
		return nil
	}
	if !time.Now().Before(entry.expiresAt) {
		delete(c.entries, key)
		return nil
	}
	return entry.response
}

func (c *geminiModelsAdmissionCache) set(key string, response *UpstreamHTTPResult) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entries == nil {
		c.entries = make(map[string]geminiModelsAdmissionEntry)
	}
	if len(c.entries) >= geminiModelsAdmissionMaxEntries {
		now := time.Now()
		for id, entry := range c.entries {
			if !now.Before(entry.expiresAt) {
				delete(c.entries, id)
			}
		}
		if len(c.entries) >= geminiModelsAdmissionMaxEntries {
			for id := range c.entries {
				delete(c.entries, id)
				break
			}
		}
	}
	c.entries[key] = geminiModelsAdmissionEntry{response: response, expiresAt: time.Now().Add(geminiModelsAdmissionTTL)}
}

// ForwardListModelsForAdmission coalesces complete catalog reads for the same
// account credentials, following bounded upstream pagination for AI Studio
// compatible accounts. Group mappings and policy are applied outside the cache.
func (s *GeminiMessagesCompatService) ForwardListModelsForAdmission(ctx context.Context, account *Account) (*UpstreamHTTPResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if account == nil {
		return nil, errors.New("account is nil")
	}
	var proxyURL string
	if account.ProxyID != nil && account.Proxy != nil {
		proxyURL = account.Proxy.URL()
	}
	credentialKey, err := json.Marshal([]any{
		account.ID, account.Type, account.Platform, proxyURL, account.VertexLocation(""),
		account.GetGeminiBaseURL(geminicli.AIStudioBaseURL),
		account.GetCredential("auth_mode"), account.GetCredential("oauth_type"), account.GetCredential("project_id"),
		account.GetCredential("api_key"), account.GetCredential("access_token"), account.GetCredential("refresh_token"),
		account.Credentials["service_account_json"], account.Credentials["service_account"],
	})
	if err != nil {
		res, _, fetchErr := s.fetchListModelsForAdmission(ctx, account)
		return res, fetchErr
	}
	key := fmt.Sprintf("%x", sha256.Sum256(credentialKey))
	cache := &s.modelsAdmissionCache
	if cached := cache.get(key); cached != nil {
		result := *cached
		return &result, nil
	}
	refresh := cache.refresh.DoChan(key, func() (any, error) {
		if cached := cache.get(key); cached != nil {
			return cached, nil
		}
		fetchCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
		defer cancel()
		result, cacheable, err := s.fetchListModelsForAdmission(fetchCtx, account)
		if err == nil && result != nil && cacheable && len(result.Body) <= geminiModelsAdmissionBodyLimit {
			cache.set(key, result)
		}
		return result, err
	})
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case fetched := <-refresh:
		result, _ := fetched.Val.(*UpstreamHTTPResult)
		if fetched.Err != nil || result == nil {
			return nil, fetched.Err
		}
		response := *result
		return &response, nil
	}
}

type geminiAdmissionModel struct {
	typed     gemini.Model
	raw       json.RawMessage
	rawFields map[string]json.RawMessage
	merged    bool
}

func isGeminiAdmissionKnownModelField(key string) bool {
	return strings.EqualFold(key, "name") ||
		strings.EqualFold(key, "displayName") ||
		strings.EqualFold(key, "description") ||
		strings.EqualFold(key, "supportedGenerationMethods")
}

func mergeGeminiAdmissionRawFields(dst *map[string]json.RawMessage, data []byte) error {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return err
	}
	if len(fields) == 0 {
		return nil
	}
	if *dst == nil {
		*dst = make(map[string]json.RawMessage, len(fields))
	}
	for k, v := range fields {
		(*dst)[k] = append(json.RawMessage(nil), v...)
	}
	return nil
}

func (m *geminiAdmissionModel) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	if err := json.Unmarshal(trimmed, &m.typed); err != nil {
		return err
	}
	if m.raw == nil {
		m.raw = append(json.RawMessage(nil), trimmed...)
		return nil
	}
	if !m.merged {
		if err := mergeGeminiAdmissionRawFields(&m.rawFields, m.raw); err != nil {
			return err
		}
		m.merged = true
	}
	return mergeGeminiAdmissionRawFields(&m.rawFields, trimmed)
}

func marshalJSONNoEscapeHTML(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

func (m geminiAdmissionModel) MarshalJSON() ([]byte, error) {
	if !m.merged {
		if raw := bytes.TrimSpace(m.raw); len(raw) > 0 {
			return raw, nil
		}
		return marshalJSONNoEscapeHTML(m.typed)
	}

	out := make(map[string]any, len(m.rawFields)+4)
	for k, v := range m.rawFields {
		if isGeminiAdmissionKnownModelField(k) {
			continue
		}
		out[k] = v
	}

	out["name"] = m.typed.Name
	if m.typed.DisplayName != "" {
		out["displayName"] = m.typed.DisplayName
	}
	if m.typed.Description != "" {
		out["description"] = m.typed.Description
	}
	if m.typed.SupportedGenerationMethods != nil {
		out["supportedGenerationMethods"] = m.typed.SupportedGenerationMethods
	}
	return marshalJSONNoEscapeHTML(out)
}

func marshalAggregatedGeminiAdmissionModels(models []geminiAdmissionModel) ([]byte, error) {
	var buf bytes.Buffer
	buf.WriteString(`{"models":[`)
	for i, model := range models {
		if i > 0 {
			buf.WriteByte(',')
		}
		if !model.merged {
			if raw := bytes.TrimSpace(model.raw); len(raw) > 0 {
				buf.Write(raw)
				continue
			}
		}
		entry, err := model.MarshalJSON()
		if err != nil {
			return nil, err
		}
		buf.Write(entry)
	}
	buf.WriteString(`]}`)
	return buf.Bytes(), nil
}

type geminiAdmissionModelList struct {
	items   []geminiAdmissionModel
	present bool
	isNull  bool
}

func (l *geminiAdmissionModelList) UnmarshalJSON(data []byte) error {
	l.present = true
	if bytes.Equal(bytes.TrimSpace(data), []byte("null")) {
		l.items = nil
		l.isNull = true
		return nil
	}
	l.isNull = false
	return json.Unmarshal(data, &l.items)
}

type geminiModelsAdmissionPage struct {
	models        []geminiAdmissionModel
	hasModels     bool
	nextPageToken string
}

func normalizeGeminiAdmissionModelName(name string) string {
	return strings.TrimPrefix(strings.TrimSpace(name), "models/")
}

func parseGeminiModelsAdmissionPage(body []byte) (geminiModelsAdmissionPage, error) {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return geminiModelsAdmissionPage{}, errors.New("invalid Gemini model list JSON")
	}

	var envelope struct {
		Models        geminiAdmissionModelList `json:"models"`
		NextPageToken *string                  `json:"nextPageToken"`
	}
	if err := json.Unmarshal(body, &envelope); err != nil {
		return geminiModelsAdmissionPage{}, errors.New("invalid Gemini model list payload")
	}
	if envelope.Models.isNull {
		return geminiModelsAdmissionPage{}, errors.New("invalid Gemini model list models field")
	}

	for _, model := range envelope.Models.items {
		if normalizeGeminiAdmissionModelName(model.typed.Name) == "" {
			return geminiModelsAdmissionPage{}, errors.New("invalid Gemini model name")
		}
	}

	var nextPageToken string
	if envelope.NextPageToken != nil {
		nextPageToken = *envelope.NextPageToken
	}

	return geminiModelsAdmissionPage{
		models:        envelope.Models.items,
		hasModels:     envelope.Models.present,
		nextPageToken: nextPageToken,
	}, nil
}

func appendUniqueGeminiAdmissionModels(dst []geminiAdmissionModel, seen map[string]struct{}, items []geminiAdmissionModel) []geminiAdmissionModel {
	for _, model := range items {
		key := normalizeGeminiAdmissionModelName(model.typed.Name)
		if key == "" {
			continue
		}
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		dst = append(dst, model)
	}
	return dst
}

// fetchListModelsForAdmission fetches the complete credential-scoped catalog for
// model admission. Single-page responses are returned untouched without extra
// upstream calls; multi-page AI Studio responses are merged with deduplication,
// cycle detection, and a bounded page cap. Partial failures and truncated
// results fail closed and never poison the admission cache.
func (s *GeminiMessagesCompatService) fetchListModelsForAdmission(ctx context.Context, account *Account) (*UpstreamHTTPResult, bool, error) {
	// Vertex accounts already aggregate all pages (or return the built-in list) in ForwardListModels.
	if account.IsVertexServiceAccount() {
		res, err := s.ForwardListModels(ctx, account)
		if err != nil || res == nil {
			return res, false, err
		}
		cacheable := res.StatusCode == http.StatusOK || GeminiModelCatalogScopeInsufficient(res)
		return res, cacheable, nil
	}

	first, err := s.ForwardListModelsWithQuery(ctx, account, GeminiListModelsQuery{})
	if err != nil || first == nil {
		return first, false, err
	}
	if first.StatusCode != http.StatusOK {
		return first, GeminiModelCatalogScopeInsufficient(first), nil
	}

	page, err := parseGeminiModelsAdmissionPage(first.Body)
	if err != nil {
		return nil, false, fmt.Errorf("upstream Gemini model list page 1 invalid: %w", err)
	}
	if page.nextPageToken == "" {
		if !page.hasModels {
			return nil, false, errors.New("upstream Gemini model list missing models field")
		}
		return first, true, nil
	}

	models := make([]geminiAdmissionModel, 0, len(page.models))
	seenModels := make(map[string]struct{}, len(page.models))
	models = appendUniqueGeminiAdmissionModels(models, seenModels, page.models)

	seenPageTokens := make(map[string]struct{}, geminiModelsAdmissionMaxPages)
	nextToken := page.nextPageToken
	complete := false

	for fetchedPages := 1; fetchedPages < geminiModelsAdmissionMaxPages; fetchedPages++ {
		seenPageTokens[nextToken] = struct{}{}

		res, err := s.ForwardListModelsWithQuery(ctx, account, GeminiListModelsQuery{PageToken: nextToken})
		if err != nil {
			return nil, false, err
		}
		if res == nil {
			return nil, false, errors.New("upstream Gemini model list returned empty response")
		}
		if res.StatusCode != http.StatusOK {
			return nil, false, fmt.Errorf("upstream Gemini model list page %d returned status %d", fetchedPages+1, res.StatusCode)
		}

		nextPage, err := parseGeminiModelsAdmissionPage(res.Body)
		if err != nil {
			return nil, false, fmt.Errorf("upstream Gemini model list page %d invalid JSON: %w", fetchedPages+1, err)
		}
		models = appendUniqueGeminiAdmissionModels(models, seenModels, nextPage.models)

		if nextPage.nextPageToken == "" {
			complete = true
			break
		}
		if _, repeated := seenPageTokens[nextPage.nextPageToken]; repeated {
			return nil, false, errors.New("upstream Gemini model list returned cyclic nextPageToken")
		}
		nextToken = nextPage.nextPageToken
	}

	if !complete {
		return nil, false, fmt.Errorf("upstream Gemini model list exceeded %d pages", geminiModelsAdmissionMaxPages)
	}

	body, err := marshalAggregatedGeminiAdmissionModels(models)
	if err != nil {
		return nil, false, err
	}
	return geminiModelsRawJSONResult(http.StatusOK, body), true, nil
}

// GeminiModelCatalogScopeInsufficient detects OAuth accounts whose access
// tokens cannot read the native model catalog but can still run inference.
func GeminiModelCatalogScopeInsufficient(res *UpstreamHTTPResult) bool {
	if res == nil || res.StatusCode != http.StatusUnauthorized && res.StatusCode != http.StatusForbidden {
		return false
	}
	if strings.Contains(strings.ToLower(res.Headers.Get("Www-Authenticate")), "insufficient_scope") {
		return true
	}
	body := strings.ToLower(string(res.Body))
	return strings.Contains(body, "insufficient authentication scopes") || strings.Contains(body, "access_token_scope_insufficient")
}

const maxGeminiListModelsPageTokenLen = 4096

// GeminiListModelsQuery 表示 GET /v1beta/models 允许透传到 AI Studio 兼容上游的分页查询参数。
// 仅白名单放行 pageSize 与 pageToken，避免把客户端鉴权用的 ?key= 或其他任意参数透传给上游。
type GeminiListModelsQuery struct {
	PageSize  int
	PageToken string
}

// ParseGeminiListModelsQuery 校验并解析客户端传入的 pageSize 与 pageToken 查询参数。
// pageSize 允许为空或非负整数（0 表示沿用上游默认值）；pageToken 作为不透明游标仅拒绝控制字符与超长输入。
func ParseGeminiListModelsQuery(rawPageSize, rawPageToken string) (GeminiListModelsQuery, error) {
	var q GeminiListModelsQuery
	if rawPageSize != "" {
		n, err := strconv.Atoi(rawPageSize)
		if err != nil || n < 0 {
			return GeminiListModelsQuery{}, errors.New("pageSize must be a non-negative integer")
		}
		q.PageSize = n
	}
	if rawPageToken != "" {
		if !isSafeOpaquePageToken(rawPageToken) {
			return GeminiListModelsQuery{}, errors.New("invalid pageToken")
		}
		q.PageToken = rawPageToken
	}
	return q, nil
}

func isSafeOpaquePageToken(token string) bool {
	if len(token) > maxGeminiListModelsPageTokenLen {
		return false
	}
	for i := 0; i < len(token); i++ {
		b := token[i]
		if b < 0x20 || b == 0x7f {
			return false
		}
	}
	return true
}

func (q GeminiListModelsQuery) toURLValues() (url.Values, error) {
	if q.PageSize < 0 {
		return nil, errors.New("pageSize must be a non-negative integer")
	}
	if q.PageToken != "" && !isSafeOpaquePageToken(q.PageToken) {
		return nil, errors.New("invalid pageToken")
	}
	if q.PageSize == 0 && q.PageToken == "" {
		return nil, nil
	}
	values := url.Values{}
	if q.PageSize > 0 {
		values.Set("pageSize", strconv.Itoa(q.PageSize))
	}
	if q.PageToken != "" {
		values.Set("pageToken", q.PageToken)
	}
	return values, nil
}

// DeclaredModelIDs 在分组内每个可调度 Gemini 账号都有生效的 model_mapping（含 Google One 的默认映射）时，
// 返回这些映射键的并集（去重排序，通配符键原样保留）。有账号未配置映射时该账号接受任意模型，返回空，
// 模型接口由选中账号的上游应答。
func (s *GeminiMessagesCompatService) DeclaredModelIDs(ctx context.Context, groupID *int64) ([]string, error) {
	accounts, err := s.listSchedulableAccountsOnce(ctx, groupID, PlatformGemini, true)
	if err != nil {
		return nil, fmt.Errorf("query accounts failed: %w", err)
	}
	seen := make(map[string]struct{})
	for i := range accounts {
		if accounts[i].Platform != PlatformGemini {
			continue
		}
		mapping := accounts[i].GetModelMapping()
		if len(mapping) == 0 {
			return nil, nil
		}
		for model := range mapping {
			seen[model] = struct{}{}
		}
	}
	models := make([]string, 0, len(seen))
	for model := range seen {
		models = append(models, model)
	}
	sort.Strings(models)
	return models, nil
}

// DeclaredModelsCover 判断声明的模型中是否有条目覆盖 model：键末尾的 * 按前缀匹配，
// 模型别名按请求路径查映射时的规则归一后再比较。
func DeclaredModelsCover(declared []string, model string) bool {
	normalized := normalizeRequestedModelForLookup(PlatformGemini, model)
	for _, pattern := range declared {
		if matchWildcard(pattern, model) || matchWildcard(pattern, normalized) {
			return true
		}
	}
	return false
}

// SelectAccountForModelsEndpoints 为模型列表与模型详情接口选择账号。
//
// 优先级：
//  1. 配置了 api_key 的 API Key 账号
//  2. 不带 project_id 的 OAuth 账号（AI Studio OAuth）
//  3. 显式标记为 ai_studio 的 OAuth 账号
//  4. Code Assist OAuth 账号（令牌常缺 AI Studio 权限范围，多半退回内置列表）
//  5. 其余类型的账号
//  6. Vertex 服务账号（服务账号 JSON 认证，读取 Google 发布方模型列表）
//  7. Vertex API Key 账号（列表接口不接受 API Key，只能返回内置列表）
//
// Vertex 账号排在所有 AI Studio 兼容账号之后，混合分组始终由 AI Studio 兼容账号应答。
// 同级账号按 priority、最近使用时间挑选。DeclaredModelIDs 非空时模型接口按声明的模型应答，不经过选号。
func (s *GeminiMessagesCompatService) SelectAccountForModelsEndpoints(ctx context.Context, groupID *int64) (*Account, error) {
	accounts, err := s.listSchedulableAccountsOnce(ctx, groupID, PlatformGemini, true)
	if err != nil {
		return nil, fmt.Errorf("query accounts failed: %w", err)
	}
	if len(accounts) == 0 {
		return nil, errors.New("no available Gemini accounts")
	}

	var selected *Account
	for i := range accounts {
		acc := &accounts[i]
		if selected == nil {
			selected = acc
			continue
		}

		r1, r2 := modelsEndpointAccountRank(acc), modelsEndpointAccountRank(selected)
		if r1 < r2 {
			selected = acc
			continue
		}
		if r1 > r2 {
			continue
		}

		if acc.Priority < selected.Priority {
			selected = acc
		} else if acc.Priority == selected.Priority {
			switch {
			case acc.LastUsedAt == nil && selected.LastUsedAt != nil:
				selected = acc
			case acc.LastUsedAt != nil && selected.LastUsedAt == nil:
				// keep selected
			case acc.LastUsedAt == nil && selected.LastUsedAt == nil:
				if acc.Type == AccountTypeOAuth && selected.Type != AccountTypeOAuth {
					selected = acc
				}
			default:
				if acc.LastUsedAt.Before(*selected.LastUsedAt) {
					selected = acc
				}
			}
		}
	}

	if selected == nil {
		return nil, errors.New("no available Gemini accounts")
	}
	return s.schedulerSnapshot.hydrateSelectedAccount(ctx, groupID, selected)
}

// modelsEndpointAccountRank 返回账号在模型接口选号中的优先级，数值越小越优先，顺序见 SelectAccountForModelsEndpoints。
func modelsEndpointAccountRank(a *Account) int {
	if a == nil {
		return 999
	}
	switch a.Type {
	case AccountTypeAPIKey:
		if strings.TrimSpace(a.GetCredential("api_key")) != "" {
			return 0
		}
		return 9
	case AccountTypeOAuth:
		if strings.TrimSpace(a.GetCredential("project_id")) == "" {
			return 1
		}
		if strings.TrimSpace(a.GetCredential("oauth_type")) == "ai_studio" {
			return 2
		}
		return 3
	case AccountTypeServiceAccount:
		if a.IsVertexAPIKey() {
			return 12
		}
		return 11
	default:
		return 10
	}
}

// ForwardListModels 读取账号上游的模型列表，返回 AI Studio 格式的响应（GET /v1beta/models）。
// AI Studio 兼容账号原样返回上游响应；Vertex 服务账号读取 Google 发布方模型列表后转换格式，
// 上游非 2xx 时原样返回该响应；Vertex API Key 账号返回内置列表。
func (s *GeminiMessagesCompatService) ForwardListModels(ctx context.Context, account *Account) (*UpstreamHTTPResult, error) {
	return s.ForwardListModelsWithQuery(ctx, account, GeminiListModelsQuery{})
}

// ForwardListModelsWithQuery 读取账号上游的模型列表，并将白名单分页查询参数（pageSize、pageToken）
// 透传给 AI Studio 兼容上游；Vertex 账号仍返回聚合后的完整列表或内置列表。
func (s *GeminiMessagesCompatService) ForwardListModelsWithQuery(ctx context.Context, account *Account, query GeminiListModelsQuery) (*UpstreamHTTPResult, error) {
	if account == nil {
		return nil, errors.New("account is nil")
	}
	if !account.IsVertexServiceAccount() {
		queryValues, err := query.toURLValues()
		if err != nil {
			return nil, err
		}
		return s.forwardGeminiModelsGET(ctx, account, "/v1beta/models", queryValues)
	}
	if account.IsVertexAPIKey() {
		return geminiModelsJSONResult(http.StatusOK, gemini.FallbackModelsList())
	}

	modelIDs, failure, err := s.listVertexGeminiModels(ctx, account, account.VertexLocation(""))
	if err != nil {
		return nil, err
	}
	if failure != nil {
		return failure, nil
	}
	models := make([]gemini.Model, 0, len(modelIDs))
	for _, modelID := range modelIDs {
		models = append(models, gemini.FallbackModel(modelID))
	}
	return geminiModelsJSONResult(http.StatusOK, gemini.ModelsListResponse{Models: models})
}

// ForwardGetModel 读取账号上游的单个模型信息，返回 AI Studio 格式的响应（GET /v1beta/models/{model}）。
// Vertex 服务账号在该模型生成请求所用区域的模型列表中查找，找不到时返回 404；该区域为多区域（us/eu）时
// 查 global 列表，多区域可用性以 vertexModelLocations 为准。Vertex API Key 账号返回内置信息。
func (s *GeminiMessagesCompatService) ForwardGetModel(ctx context.Context, account *Account, model string) (*UpstreamHTTPResult, error) {
	if account == nil {
		return nil, errors.New("account is nil")
	}
	if !account.IsVertexServiceAccount() {
		return s.forwardGeminiModelsGET(ctx, account, "/v1beta/models/"+model, nil)
	}
	if account.IsVertexAPIKey() {
		return geminiModelsJSONResult(http.StatusOK, gemini.FallbackModel(model))
	}

	location := account.VertexLocation(model)
	if isVertexMultiRegion(location) {
		location = vertexGlobalLocation
	}
	modelIDs, failure, err := s.listVertexGeminiModels(ctx, account, location)
	if err != nil {
		return nil, err
	}
	if failure != nil {
		return failure, nil
	}
	if slices.Contains(modelIDs, model) {
		return geminiModelsJSONResult(http.StatusOK, gemini.FallbackModel(model))
	}
	return geminiModelsJSONResult(http.StatusNotFound, map[string]any{
		"error": map[string]any{
			"code":    http.StatusNotFound,
			"message": fmt.Sprintf("models/%s is not found", model),
			"status":  googleapi.HTTPStatusToGoogleStatus(http.StatusNotFound),
		},
	})
}

// forwardGeminiModelsGET 向 AI Studio 兼容上游转发模型接口的 GET 请求。
// path 会被直接拼到上游 base URL 后面，因此按路径护栏逐片段校验，见 upstream_path_guard.go。
// query 仅接受白名单过滤后的查询参数，通过结构化 URL 合并写入，避免直接拼接原始查询串。
func (s *GeminiMessagesCompatService) forwardGeminiModelsGET(ctx context.Context, account *Account, path string, query url.Values) (*UpstreamHTTPResult, error) {
	sanitizedPath, ok := sanitizedUpstreamPathSuffix(path)
	if !ok || sanitizedPath == "" {
		return nil, errors.New("invalid path")
	}

	baseURL := account.GetGeminiBaseURL(geminicli.AIStudioBaseURL)
	normalizedBaseURL, err := s.validateUpstreamBaseURL(baseURL)
	if err != nil {
		return nil, err
	}
	fullURL, err := buildGeminiModelsEndpointURL(normalizedBaseURL, sanitizedPath, query)
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fullURL, nil)
	if err != nil {
		return nil, err
	}

	switch account.Type {
	case AccountTypeAPIKey:
		apiKey := strings.TrimSpace(account.GetCredential("api_key"))
		if apiKey == "" {
			return nil, errors.New("gemini api_key not configured")
		}
		req.Header.Set("x-goog-api-key", apiKey)
	case AccountTypeOAuth:
		if s.tokenProvider == nil {
			return nil, errors.New("gemini token provider not configured")
		}
		accessToken, err := s.tokenProvider.GetAccessToken(ctx, account)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", "Bearer "+accessToken)
	default:
		return nil, fmt.Errorf("unsupported account type: %s", account.Type)
	}

	return s.doGeminiModelsGET(req, account)
}

func buildGeminiModelsEndpointURL(normalizedBaseURL, sanitizedPath string, query url.Values) (string, error) {
	u, err := url.Parse(normalizedBaseURL)
	if err != nil {
		return "", fmt.Errorf("invalid base_url: %w", err)
	}
	u.Fragment = ""
	u.ForceQuery = false
	u.Path = strings.TrimRight(u.Path, "/") + sanitizedPath
	u.RawPath = ""
	if len(query) > 0 {
		q := u.Query()
		for k, vals := range query {
			if len(vals) == 0 {
				continue
			}
			q.Set(k, vals[0])
		}
		u.RawQuery = q.Encode()
	}
	return u.String(), nil
}

// listVertexGeminiModels 读取 Vertex 服务账号在指定区域可用的 Gemini 模型。
// 上游返回非 2xx 时 failure 为该页的原始响应，modelIDs 与 err 均为空。
func (s *GeminiMessagesCompatService) listVertexGeminiModels(ctx context.Context, account *Account, location string) (modelIDs []string, failure *UpstreamHTTPResult, err error) {
	if s.tokenProvider == nil {
		return nil, nil, errors.New("gemini token provider not configured")
	}
	accessToken, err := s.tokenProvider.GetAccessToken(ctx, account)
	if err != nil {
		return nil, nil, err
	}

	modelIDs, err = listVertexGeminiPublisherModels(location, func(_ int, listURL string) ([]byte, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, listURL, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Accept", "application/json")
		req.Header.Set("Authorization", "Bearer "+accessToken)

		res, err := s.doGeminiModelsGET(req, account)
		if err != nil {
			return nil, err
		}
		if res.StatusCode < http.StatusOK || res.StatusCode >= http.StatusMultipleChoices {
			failure = res
			return nil, errGeminiModelsUpstreamStatus
		}
		return res.Body, nil
	})
	if failure != nil {
		return nil, failure, nil
	}
	if err != nil {
		return nil, nil, err
	}
	return modelIDs, nil, nil
}

// doGeminiModelsGET 发送模型接口请求并读取响应。响应体上限取 gateway.models_list_read_max_bytes，超出时报错；响应头按配置过滤。
func (s *GeminiMessagesCompatService) doGeminiModelsGET(req *http.Request, account *Account) (*UpstreamHTTPResult, error) {
	var proxyURL string
	if account.ProxyID != nil && account.Proxy != nil {
		proxyURL = account.Proxy.URL()
	}

	resp, err := s.httpUpstream.Do(req, proxyURL, account.ID, account.Concurrency)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	bodyLimit := resolveModelsListReadLimit(s.cfg)
	body, err := io.ReadAll(io.LimitReader(resp.Body, bodyLimit+1))
	if err != nil {
		return nil, fmt.Errorf("read upstream model list response: %w", err)
	}
	if int64(len(body)) > bodyLimit {
		return nil, fmt.Errorf("upstream model list response exceeds %d bytes", bodyLimit)
	}
	wwwAuthenticate := resp.Header.Get("Www-Authenticate")
	filteredHeaders := responseheaders.FilterHeaders(resp.Header, s.responseHeaderFilter)
	if wwwAuthenticate != "" {
		filteredHeaders.Set("Www-Authenticate", wwwAuthenticate)
	}
	return &UpstreamHTTPResult{
		StatusCode: resp.StatusCode,
		Headers:    filteredHeaders,
		Body:       body,
	}, nil
}

// geminiModelsJSONResult 把网关生成的模型接口响应包装成 UpstreamHTTPResult，交给 handler 统一写出。
func geminiModelsJSONResult(status int, payload any) (*UpstreamHTTPResult, error) {
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	return geminiModelsRawJSONResult(status, body), nil
}

func geminiModelsRawJSONResult(status int, body []byte) *UpstreamHTTPResult {
	return &UpstreamHTTPResult{
		StatusCode: status,
		Headers:    http.Header{"Content-Type": []string{"application/json; charset=utf-8"}},
		Body:       body,
	}
}
