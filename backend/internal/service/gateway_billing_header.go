package service

import (
	"fmt"
	"net/http"
	"regexp"
	"strings"

	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

// ccVersionInBillingRe matches the semver part of cc_version (X.Y.Z).
var ccVersionInBillingRe = regexp.MustCompile(`cc_version=\d+\.\d+\.\d+`)

var ccVersionWithFingerprintInBillingRe = regexp.MustCompile(`cc_version=\d+\.\d+\.\d+\.[0-9a-fA-F]{3}\b`)

var ccEntrypointInBillingRe = regexp.MustCompile(`cc_entrypoint\s*=\s*([^;]*)`)

// normalizeClaudeBillingEntrypoint 将 cc_entrypoint 归一化到第一方白名单（仅 cli / sdk-cli）。
// 第三方 harness 取值（如 t3-code、orca、sdk-ts）一律归为 sdk-cli，禁止透传给 Anthropic OAuth。
func normalizeClaudeBillingEntrypoint(ep string) string {
	if strings.TrimSpace(ep) == EntrypointCLI {
		return EntrypointCLI
	}
	return EntrypointSDKCLI
}

// extractBillingHeaderEntrypoint 从 system 数组中的 x-anthropic-billing-header 块提取 cc_entrypoint 值。
func extractBillingHeaderEntrypoint(body []byte) (string, bool) {
	systemResult := gjson.GetBytes(body, "system")
	if !systemResult.Exists() || !systemResult.IsArray() {
		return "", false
	}
	var (
		entrypoint string
		found      bool
	)
	systemResult.ForEach(func(_, item gjson.Result) bool {
		text := item.Get("text")
		if !text.Exists() || text.Type != gjson.String ||
			!strings.HasPrefix(text.String(), "x-anthropic-billing-header") {
			return true
		}
		if m := ccEntrypointInBillingRe.FindStringSubmatch(text.String()); len(m) >= 2 {
			entrypoint = strings.TrimSpace(m[1])
			found = true
			return false
		}
		return true
	})
	return entrypoint, found
}

// resolveClaudeOAuthOutboundUAAndEntrypoint 为 Anthropic OAuth 出站请求统一决定
// User-Agent 与 cc_entrypoint，确保 HTTP 头括号形态与 system[0] 的 cc_entrypoint 严格一致：
//   - mimicClaudeCode=true：固定使用 accountProfile 的 sdk-cli UA 与 cc_entrypoint=sdk-cli；
//   - 真实交互式 CLI（入站为 (external, cli) 且无非 cli 的 cc_entrypoint）：头体统一为 cli，
//     不被同账号缓存里的 sdk-cli 或历史脏 UA 覆盖；
//   - sdk-cli 或第三方 agent-sdk / harness（如 t3-code、orca、sdk-ts）：头体统一归一化为 sdk-cli。
func resolveClaudeOAuthOutboundUAAndEntrypoint(
	mimicUserAgent string,
	mimicClaudeCode bool,
	fingerprint *Fingerprint,
	clientHeaders http.Header,
	body []byte,
) (outboundUA string, entrypoint string) {
	if mimicClaudeCode {
		return mimicUserAgent, EntrypointSDKCLI
	}

	clientUA := ""
	if clientHeaders != nil {
		clientUA = strings.TrimSpace(getHeaderRaw(clientHeaders, "User-Agent"))
	}
	clientEntrypoint, isClientClaudeCLI := parseClaudeCLIUAEntrypoint(clientUA)
	bodyEntrypoint, hasBodyEntrypoint := extractBillingHeaderEntrypoint(body)

	baseUA := ""
	if fingerprint != nil && strings.TrimSpace(fingerprint.UserAgent) != "" {
		baseUA = strings.TrimSpace(fingerprint.UserAgent)
	} else if clientUA != "" {
		baseUA = clientUA
	}

	switch {
	case isClientClaudeCLI:
		// 真交互式 CLI 只有在 UA 与 body（若带 billing 块）均声明 cli 时才保持 cli；
		// 其余（sdk-cli 或带第三方 harness / agent-sdk 后缀的客户端）一律归为 sdk-cli。
		if clientEntrypoint == EntrypointCLI && (!hasBodyEntrypoint || bodyEntrypoint == EntrypointCLI) {
			entrypoint = EntrypointCLI
		} else {
			entrypoint = EntrypointSDKCLI
		}
	case hasBodyEntrypoint:
		// 客户端 UA 非 claude-cli 或缺失（例如上游转发网关），以合法白名单 body entrypoint 为准。
		entrypoint = normalizeClaudeBillingEntrypoint(bodyEntrypoint)
	default:
		if fpEP, isFPCLI := parseClaudeCLIUAEntrypoint(baseUA); isFPCLI && fpEP == EntrypointCLI {
			entrypoint = EntrypointCLI
		} else {
			entrypoint = EntrypointSDKCLI
		}
	}

	if extractProduct(baseUA) == claudeCLIUserAgentProduct && claudeCLIUAVersionPrefixRegex.MatchString(baseUA) {
		if ver := ExtractCLIVersion(baseUA); ver != "" {
			return claudeCLIUserAgentProduct + "/" + ver + " (external, " + entrypoint + ")", entrypoint
		}
	}
	return baseUA, entrypoint
}

// effectiveBillingUserAgent 选择写进 x-anthropic-billing-header 的 User-Agent。
// OAuth mimicry 强制使用调用方传入的 mimicUserAgent（与出站 User-Agent 头同源、
// 同一次请求内取一次复用，保证 cc_version 与出站头版本严格一致），
// 其余情况使用账号指纹 UA。
func effectiveBillingUserAgent(mimicUserAgent, tokenType string, mimicClaudeCode bool, fingerprint *Fingerprint) string {
	if tokenType == "oauth" && mimicClaudeCode {
		return mimicUserAgent
	}
	if fingerprint == nil {
		return ""
	}
	return fingerprint.UserAgent
}

// syncBillingHeaderVersion rewrites cc_version in x-anthropic-billing-header
// system text blocks to match the version extracted from userAgent.
// Recompute any recognized fingerprint suffix because its input includes the version.
// Only touches system array blocks whose text starts with "x-anthropic-billing-header".
func syncBillingHeaderVersion(body []byte, userAgent string) []byte {
	return syncBillingHeaderVersionAndEntrypoint(body, userAgent, "")
}

// syncBillingHeaderVersionAndEntrypoint 同步改写 x-anthropic-billing-header 块中的
// cc_version（含按当前 body 重算的 3 位十六进制指纹）和 cc_entrypoint（非空时归一化到白名单值）。
func syncBillingHeaderVersionAndEntrypoint(body []byte, userAgent, entrypoint string) []byte {
	version := ExtractCLIVersion(userAgent)
	if entrypoint != "" {
		entrypoint = normalizeClaudeBillingEntrypoint(entrypoint)
	}
	if version == "" && entrypoint == "" {
		return body
	}

	systemResult := gjson.GetBytes(body, "system")
	if !systemResult.Exists() || !systemResult.IsArray() {
		return body
	}

	replacement := ""
	if version != "" {
		replacement = "cc_version=" + version
	}
	// The fingerprint depends only on the original messages and version, so it
	// is the same for every billing block. Compute it lazily, at most once.
	fingerprintedReplacement := ""
	idx := 0
	systemResult.ForEach(func(_, item gjson.Result) bool {
		text := item.Get("text")
		if text.Exists() && text.Type == gjson.String &&
			strings.HasPrefix(text.String(), "x-anthropic-billing-header") {
			newText := text.String()
			if version != "" {
				if fingerprintedReplacement == "" {
					fingerprintedReplacement = replacement + "." + computeClaudeCodeFingerprint(body, version)
				}
				newText = ccVersionWithFingerprintInBillingRe.ReplaceAllString(newText, fingerprintedReplacement)
				newText = ccVersionInBillingRe.ReplaceAllString(newText, replacement)
			}
			if entrypoint != "" && ccEntrypointInBillingRe.MatchString(newText) {
				newText = ccEntrypointInBillingRe.ReplaceAllString(newText, "cc_entrypoint="+entrypoint)
			}
			if newText != text.String() {
				if updated, err := sjson.SetBytes(body, fmt.Sprintf("system.%d.text", idx), newText); err == nil {
					body = updated
				}
			}
		}
		idx++
		return true
	})

	return body
}
