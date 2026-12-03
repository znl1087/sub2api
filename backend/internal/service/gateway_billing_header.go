package service

import (
	"context"
	"fmt"
	"net/http"
	"regexp"
	"strings"

	"github.com/Wei-Shaw/sub2api/internal/pkg/claude"
	"github.com/Wei-Shaw/sub2api/internal/pkg/claude/firstparty"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

var (
	// billingVersionValueRe 严格校验 cc_version 字段取值（纯 X.Y.Z 或 X.Y.Z.<3hex>）。
	billingVersionValueRe = regexp.MustCompile(`^(\d+\.\d+\.\d+)(?:\.([0-9a-fA-F]{3}))?$`)
	// billingVersionRewriteValueRe 用于改写 cc_version：3 位十六进制后缀重算指纹，其他非标准后缀保留原尾串。
	billingVersionRewriteValueRe = regexp.MustCompile(`^(\d+\.\d+\.\d+)(?:\.([0-9a-fA-F]{3})$|(.*)$)`)
	// billingCCHValueRe 严格校验 5 位十六进制 cch 字段取值。
	billingCCHValueRe = regexp.MustCompile(`^[0-9a-fA-F]{5}$`)
)

// normalizeClaudeBillingEntrypoint 将 cc_entrypoint 归一化到第一方白名单（仅 cli / sdk-cli）。
// 第三方 harness 取值（如 t3-code、orca、sdk-ts）一律归为 sdk-cli，禁止透传给 Anthropic OAuth。
func normalizeClaudeBillingEntrypoint(ep string) string {
	if strings.TrimSpace(ep) == EntrypointCLI {
		return EntrypointCLI
	}
	return EntrypointSDKCLI
}

// isFirstPartyClaudeEntrypoint 判断 cc_entrypoint 是否在受支持的第一方白名单内。
// 第三方 harness（t3-code、orca、sdk-ts、claude-desktop-3p 等）一律返回 false。
func isFirstPartyClaudeEntrypoint(ep string) bool {
	switch strings.TrimSpace(ep) {
	case EntrypointCLI, EntrypointSDKCLI, "claude-vscode", "claude-jetbrains", "jetbrains":
		return true
	default:
		return false
	}
}

func isOfficialIDEEntrypoint(ep string) bool {
	switch strings.TrimSpace(ep) {
	case "claude-vscode", "claude-jetbrains", "jetbrains":
		return true
	default:
		return false
	}
}

// parseFirstPartyClaudeCLIUAEntrypoint 校验 claude-cli UA 是否属于受支持的第一方形态，
// 并返回括号中声明的第一方入口名（裸版本/旧版平台注释返回 "", true；第三方 harness 或
// 非官方 IDE 的 agent-sdk 后缀一律返回 "", false）。
func parseFirstPartyClaudeCLIUAEntrypoint(ua string) (entrypoint string, ok bool) {
	trimmed := strings.TrimSpace(ua)
	if !claudeCodeUAPattern.MatchString(trimmed) {
		return "", false
	}
	loc := claudeCLIUAVersionPrefixRegex.FindStringIndex(trimmed)
	if loc == nil {
		return "", false
	}
	rest := trimmed[loc[1]:]
	if rest != "" && rest[0] != ' ' && rest[0] != '\t' {
		return "", false
	}
	suffix := strings.TrimSpace(rest)
	if suffix == "" {
		return "", true
	}
	if !strings.HasPrefix(suffix, "(") || !strings.HasSuffix(suffix, ")") {
		return "", false
	}
	inner := strings.TrimSpace(suffix[1 : len(suffix)-1])
	if inner == "" {
		return "", false
	}
	// 兼容历史官方 CLI 形态（如 "(Claude Code)" 或 "(darwin; arm64)"）。
	if strings.EqualFold(inner, "Claude Code") {
		return "", true
	}
	if strings.Contains(inner, ";") && !strings.Contains(inner, ",") && !strings.Contains(strings.ToLower(inner), "agent-sdk") {
		parts := strings.Split(inner, ";")
		if len(parts) == 2 {
			osPart := strings.ToLower(strings.TrimSpace(parts[0]))
			if osPart == "darwin" || osPart == "linux" || osPart == "win32" || osPart == "windows" {
				return "", true
			}
		}
		return "", false
	}

	rawTokens := strings.Split(inner, ",")
	tokens := make([]string, 0, len(rawTokens))
	for _, tok := range rawTokens {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			return "", false
		}
		tokens = append(tokens, tok)
	}
	if len(tokens) < 2 || tokens[0] != "external" {
		return "", false
	}
	ep := tokens[1]
	if !isFirstPartyClaudeEntrypoint(ep) {
		return "", false
	}
	if len(tokens) == 2 {
		return ep, true
	}
	if len(tokens) == 3 && isOfficialIDEEntrypoint(ep) && strings.HasPrefix(strings.ToLower(tokens[2]), "agent-sdk/") {
		return ep, true
	}
	return "", false
}

// isFirstPartyClaudeCLIUserAgent 报告入站 UA 是否属于受支持的第一方 Claude Code CLI。
func isFirstPartyClaudeCLIUserAgent(ua string) bool {
	_, ok := parseFirstPartyClaudeCLIUAEntrypoint(ua)
	return ok
}

// billingHeaderFieldSegment 描述分号分隔的单个 billing 字段及其规范化键名与取值。
type billingHeaderFieldSegment struct {
	raw       string
	leadingWS string
	prefix    string // 首段包含 "x-anthropic-billing-header:" 前缀时的原样前缀（含前缀后空白）
	key       string // 去掉前缀与两侧空白后的精确键名（如 "cc_version" / "cc_entrypoint" / "cch"）
	value     string // 等号右侧去空白后的取值
	hasEquals bool
}

// hasBillingHeaderPrefixBoundary 严格判定文本是否以 "x-anthropic-billing-header:"
// （允许冒号前存在水平空白）开头，防止普通 system 文本（如 "x-anthropic-billing-header-notes: ..."）
// 被误判为计费归因块并被误删或改写（N1）。
func hasBillingHeaderPrefixBoundary(text string) (int, bool) {
	if !strings.HasPrefix(text, claudeCodeBillingHeaderPrefix) {
		return -1, false
	}
	rest := text[len(claudeCodeBillingHeaderPrefix):]
	ws := len(rest) - len(strings.TrimLeft(rest, " \t"))
	if ws >= len(rest) || rest[ws] != ':' {
		return -1, false
	}
	return len(claudeCodeBillingHeaderPrefix) + ws, true
}

func parseBillingHeaderSegments(text string) ([]billingHeaderFieldSegment, bool) {
	colonIdx, ok := hasBillingHeaderPrefixBoundary(text)
	if !ok {
		return nil, false
	}
	parts := strings.Split(text, ";")
	segs := make([]billingHeaderFieldSegment, len(parts))
	for i, part := range parts {
		seg := billingHeaderFieldSegment{raw: part}
		if i == 0 {
			afterColonRaw := part[colonIdx+1:]
			afterColonWSLen := len(afterColonRaw) - len(strings.TrimLeft(afterColonRaw, " \t"))
			seg.prefix = part[:colonIdx+1+afterColonWSLen]
			rest := afterColonRaw[afterColonWSLen:]
			keyPart, valPart, hasEq := strings.Cut(rest, "=")
			seg.hasEquals = hasEq
			if hasEq {
				seg.key = strings.TrimSpace(keyPart)
				seg.value = strings.TrimSpace(valPart)
			}
			segs[i] = seg
			continue
		}

		wsLen := len(part) - len(strings.TrimLeft(part, " \t"))
		seg.leadingWS = part[:wsLen]
		trimmed := part[wsLen:]

		keyPart, valPart, hasEq := strings.Cut(trimmed, "=")
		seg.hasEquals = hasEq
		if hasEq {
			seg.key = strings.TrimSpace(keyPart)
			seg.value = strings.TrimSpace(valPart)
		}
		segs[i] = seg
	}
	return segs, true
}

// extractBillingHeaderFieldsFromText 按精确分号字段边界提取 cc_version（三段 semver）、
// cc_entrypoint 与 cch，兼容等号两侧空白，且绝不误配扩展键（如 x_cc_entrypoint / cc_entrypoint_extra / cc_version_min）。
// 同一归因块内若出现互相冲突的重复字段：
//   - cc_entrypoint 冲突时返回非白名单占位 "conflict"，使第一方分类与白名单校验统一拒收歧义输入；
//   - cc_version / cch 冲突时返回空串，避免透传歧义版本或签名。
func extractBillingHeaderFieldsFromText(text string) (version, entrypoint, cch string, isBilling bool) {
	segs, ok := parseBillingHeaderSegments(text)
	if !ok {
		return "", "", "", false
	}
	var (
		seenVersion, versionConflict       bool
		seenEntrypoint, entrypointConflict bool
		seenCCH, cchConflict               bool
	)
	for _, seg := range segs {
		if !seg.hasEquals {
			continue
		}
		switch seg.key {
		case "cc_version":
			if m := billingVersionValueRe.FindStringSubmatch(seg.value); len(m) >= 2 {
				if seenVersion && version != m[1] {
					versionConflict = true
				} else {
					version = m[1]
					seenVersion = true
				}
			}
		case "cc_entrypoint":
			if seg.value == "" {
				continue
			}
			if seenEntrypoint && entrypoint != seg.value {
				entrypointConflict = true
			} else {
				entrypoint = seg.value
				seenEntrypoint = true
			}
		case "cch":
			if billingCCHValueRe.MatchString(seg.value) {
				if seenCCH && cch != seg.value {
					cchConflict = true
				} else {
					cch = seg.value
					seenCCH = true
				}
			}
		}
	}
	if versionConflict {
		version = ""
	}
	if entrypointConflict {
		entrypoint = "conflict"
	}
	if cchConflict {
		cch = ""
	}
	return version, entrypoint, cch, true
}

// extractBillingHeaderFields 从 body.system 中全部严格边界的 x-anthropic-billing-header: 块提取
// 精确字段边界下的 cc_version、cc_entrypoint 与 cch；若多个归因块存在冲突字段则按冲突处理。
func extractBillingHeaderFields(body []byte) (version, entrypoint, cch string, found bool) {
	systemResult := gjson.GetBytes(body, "system")
	if !systemResult.Exists() || !systemResult.IsArray() {
		return "", "", "", false
	}
	var (
		versionConflict    bool
		entrypointConflict bool
		cchConflict        bool
	)
	systemResult.ForEach(func(_, item gjson.Result) bool {
		text := item.Get("text")
		if !text.Exists() || text.Type != gjson.String {
			return true
		}
		v, ep, c, ok := extractBillingHeaderFieldsFromText(text.String())
		if !ok {
			return true
		}
		found = true
		if v != "" {
			if version != "" && version != v {
				versionConflict = true
			} else {
				version = v
			}
		}
		if ep != "" {
			if ep == "conflict" || (entrypoint != "" && entrypoint != ep) {
				entrypointConflict = true
			} else {
				entrypoint = ep
			}
		}
		if c != "" {
			if cch != "" && cch != c {
				cchConflict = true
			} else {
				cch = c
			}
		}
		return true
	})
	if versionConflict {
		version = ""
	}
	if entrypointConflict {
		entrypoint = "conflict"
	}
	if cchConflict {
		cch = ""
	}
	return version, entrypoint, cch, found
}

// extractBillingHeaderEntrypoint 从 system 数组中的 x-anthropic-billing-header 块按精确键边界提取 cc_entrypoint 值。
func extractBillingHeaderEntrypoint(body []byte) (string, bool) {
	_, ep, _, found := extractBillingHeaderFields(body)
	if !found || ep == "" {
		return "", false
	}
	return ep, true
}

// systemHasFirstPartyBillingAttributionBlock 仅在 body.system 包含带合法第一方白名单
// cc_entrypoint 的 billing attribution block 时返回 true（拒收 t3-code / orca / sdk-ts 等第三方入口）。
func systemHasFirstPartyBillingAttributionBlock(body []byte) bool {
	_, ep, _, found := extractBillingHeaderFields(body)
	return found && isFirstPartyClaudeEntrypoint(ep)
}

// isVerifiedFirstPartyClaudeCodeRequest 在真实第一方 Claude Code 客户端分类处执行一致的白名单与一致性校验：
//   - 入站 UA 为 claude-cli/* 但含第三方 harness / 非官方 agent-sdk（t3-code、orca、claude-desktop-3p、sdk-ts 等）→ 恒为 false；
//   - body billing block 的 cc_entrypoint 不在第一方白名单 → 恒为 false；
//   - UA 声明的入口与 body billing block 声明的 cc_entrypoint 互相矛盾 → 恒为 false；
//   - 上述第三方请求绝不会被 systemHasBillingAttributionBlock 重新拉回 true；
//   - 上游代理转发的真实第一方 CLI（如 Go-http-client + 合法第一方 cc_entrypoint）仍可识别放行。
func isVerifiedFirstPartyClaudeCodeRequest(ctx context.Context, clientUA string, metadataUserID string, body []byte) bool {
	trimmedUA := strings.TrimSpace(clientUA)
	if extractProduct(trimmedUA) == claudeCLIUserAgentProduct && !isFirstPartyClaudeCLIUserAgent(trimmedUA) {
		return false
	}

	bodyEP, hasBodyEP := extractBillingHeaderEntrypoint(body)
	if hasBodyEP {
		if !isFirstPartyClaudeEntrypoint(bodyEP) {
			return false
		}
		if uaEP, ok := parseFirstPartyClaudeCLIUAEntrypoint(trimmedUA); ok && uaEP != "" && uaEP != bodyEP {
			return false
		}
	}

	if IsClaudeCodeClient(ctx) || isClaudeCodeClient(trimmedUA, metadataUserID) {
		return true
	}
	return systemHasFirstPartyBillingAttributionBlock(body)
}

// stripBillingAttributionBlocksFromSystem 在第三方 harness 进入 OAuth mimicry 路径前
// 剥离其自带的第三方 x-anthropic-billing-header 块，使第一方信封/旧信封重建干净的第一方 system 形态。
func stripBillingAttributionBlocksFromSystem(body []byte) []byte {
	if len(body) == 0 {
		return body
	}
	systemResult := gjson.GetBytes(body, "system")
	if !systemResult.Exists() || !systemResult.IsArray() {
		return body
	}
	items := make([][]byte, 0, len(systemResult.Array()))
	removed := false
	systemResult.ForEach(func(_, item gjson.Result) bool {
		text := item.Get("text")
		if text.Exists() && text.Type == gjson.String {
			if _, isBilling := hasBillingHeaderPrefixBoundary(text.String()); isBilling {
				removed = true
				return true
			}
		}
		items = append(items, []byte(item.Raw))
		return true
	})
	if !removed {
		return body
	}
	if len(items) == 0 {
		if updated, ok := deleteJSONPathBytes(body, "system"); ok {
			return updated
		}
		return body
	}
	if updated, ok := setJSONRawBytes(body, "system", buildJSONArrayRaw(items)); ok {
		return updated
	}
	return body
}

// resolveClaudeOAuthPassthroughClientVersion 为真实第一方 Claude Code 透传路径确定唯一客户端版本号：
//   - 优先取入站已校验的第一方 claude-cli/<clientVer> UA 版本；
//   - 其次（上游代理转发如 Go-http-client）取 body 已校验第一方 billing block 中的 cc_version。
func resolveClaudeOAuthPassthroughClientVersion(clientHeaders http.Header, body []byte) string {
	clientUA := ""
	if clientHeaders != nil {
		clientUA = strings.TrimSpace(getHeaderRaw(clientHeaders, "User-Agent"))
	}
	if isFirstPartyClaudeCLIUserAgent(clientUA) && isAcceptableFingerprintUserAgent(clientUA) {
		if ver := ExtractCLIVersion(clientUA); ver != "" {
			return ver
		}
	}
	if bodyVer, bodyEP, _, found := extractBillingHeaderFields(body); found && bodyVer != "" && isFirstPartyClaudeEntrypoint(bodyEP) {
		candidateUA := claudeCLIUserAgentProduct + "/" + bodyVer + " (external, " + normalizeClaudeBillingEntrypoint(bodyEP) + ")"
		if isAcceptableFingerprintUserAgent(candidateUA) {
			return bodyVer
		}
	}
	return ""
}

// resolveClaudeOAuthEffectiveProfileAndUA 为 Anthropic OAuth 出站请求建立「单一版本事实来源」：
//   - mimicClaudeCode=true：100% 单源来自账号绑定的 accountProfile（UA / cc_version / system / betas / TLS 五处一致）；
//   - mimicClaudeCode=false（真第一方 Claude Code 透传）：
//     1) 入站为合法第一方 claude-cli/<clientVer> → 以 clientVer 为唯一版本源（不被 Redis 中其他客户端留下的更高版本覆盖，
//     也不被账号旧 accountProfile 拉低或强抬导致与客户端自带 system 打架）；
//     2) 入站为上游转发代理 UA（如 Go-http-client）且 body 带合法第一方 billing block → 从 billing block 的
//     cc_version + 规范化 cc_entrypoint 派生标准 claude-cli/<ver> (external, <entrypoint>)，
//     即使关闭指纹统一也绝不把 Go-http-client 与 cc_entrypoint=cli 一起发给 Anthropic OAuth；
//     3) effectiveProfile 按 claude.BuildVersionProfile(resolvedVer) 解析，保证基础 betas 与 TLS profile 同源。
func resolveClaudeOAuthEffectiveProfileAndUA(
	account *Account,
	mimicClaudeCode bool,
	fingerprint *Fingerprint,
	clientHeaders http.Header,
	body []byte,
) (effectiveProfile claude.VersionProfile, outboundUA string, targetEntrypoint string) {
	accountProfile := account.ClaudeVersionProfile()
	if mimicClaudeCode {
		return accountProfile, accountProfile.UserAgent(), EntrypointSDKCLI
	}

	clientUA := ""
	if clientHeaders != nil {
		clientUA = strings.TrimSpace(getHeaderRaw(clientHeaders, "User-Agent"))
	}
	clientEP, isFirstPartyClientUA := parseFirstPartyClaudeCLIUAEntrypoint(clientUA)
	bodyVer, bodyEP, _, hasBodyBilling := extractBillingHeaderFields(body)
	hasFirstPartyBodyEP := hasBodyBilling && bodyEP != "" && isFirstPartyClaudeEntrypoint(bodyEP)

	// 1. 决定单一版本号（真客户端入站版本优先，绝不被 Redis 里其他客户端留下的版本覆盖）。
	resolvedVer := ""
	switch {
	case isFirstPartyClientUA && isAcceptableFingerprintUserAgent(clientUA):
		resolvedVer = ExtractCLIVersion(clientUA)
	case hasFirstPartyBodyEP && bodyVer != "":
		candidateUA := claudeCLIUserAgentProduct + "/" + bodyVer + " (external, " + normalizeClaudeBillingEntrypoint(bodyEP) + ")"
		if isAcceptableFingerprintUserAgent(candidateUA) {
			resolvedVer = bodyVer
		}
	}
	if resolvedVer == "" && extractProduct(clientUA) == claudeCLIUserAgentProduct && isAcceptableFingerprintUserAgent(clientUA) {
		resolvedVer = ExtractCLIVersion(clientUA)
	}
	if resolvedVer == "" && fingerprint != nil && extractProduct(fingerprint.UserAgent) == claudeCLIUserAgentProduct {
		resolvedVer = ExtractCLIVersion(fingerprint.UserAgent)
	}
	if resolvedVer == "" {
		resolvedVer = accountProfile.Version
	}

	// 2. 决定规范化第一方入口（cli vs sdk-cli），保证头体严格同源。
	switch {
	case isFirstPartyClientUA:
		if clientEP == EntrypointCLI && (!hasBodyBilling || bodyEP == "" || bodyEP == EntrypointCLI) {
			targetEntrypoint = EntrypointCLI
		} else {
			targetEntrypoint = EntrypointSDKCLI
		}
	case hasBodyBilling && bodyEP != "":
		targetEntrypoint = normalizeClaudeBillingEntrypoint(bodyEP)
	default:
		if fingerprint != nil {
			if fpEP, isFPCLI := parseClaudeCLIUAEntrypoint(fingerprint.UserAgent); isFPCLI && fpEP == EntrypointCLI {
				targetEntrypoint = EntrypointCLI
			} else {
				targetEntrypoint = EntrypointSDKCLI
			}
		} else {
			targetEntrypoint = EntrypointSDKCLI
		}
	}

	effectiveProfile = claude.BuildVersionProfile(resolvedVer)
	outboundUA = claudeCLIUserAgentProduct + "/" + resolvedVer + " (external, " + targetEntrypoint + ")"
	return effectiveProfile, outboundUA, targetEntrypoint
}

// resolveClaudeOAuthOutboundUAAndEntrypoint 保留供单测及调用方便捷使用，委托给单一事实来源解析器。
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
	fallbackVer := ExtractCLIVersion(mimicUserAgent)
	if fallbackVer == "" {
		fallbackVer = claude.EffectiveCLIVersion()
	}
	dummyAcc := &Account{}
	dummyAcc.SetClaudeVersionProfile(claude.BuildVersionProfile(fallbackVer))
	_, outboundUA, entrypoint = resolveClaudeOAuthEffectiveProfileAndUA(dummyAcc, false, fingerprint, clientHeaders, body)
	return outboundUA, entrypoint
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

// syncBillingHeaderVersionAndEntrypoint 按精确分号字段边界同步改写 x-anthropic-billing-header 块中的
// cc_version（兼容等号两侧空白，含按当前 body 重算的 3 位十六进制指纹）和 cc_entrypoint（非空时归一化到白名单值），
// 绝不误改扩展键（如 cc_version_min / x_cc_entrypoint / cc_entrypoint_extra）。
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

	// The fingerprint depends only on the original messages and version, so it
	// is the same for every billing block. Compute it lazily, at most once.
	computedFP := ""
	idx := 0
	systemResult.ForEach(func(_, item gjson.Result) bool {
		text := item.Get("text")
		if text.Exists() && text.Type == gjson.String {
			origText := text.String()
			segs, ok := parseBillingHeaderSegments(origText)
			if ok {
				changed := false
				rebuilt := make([]string, len(segs))
				for i, seg := range segs {
					rebuilt[i] = seg.raw
					if !seg.hasEquals {
						continue
					}
					switch seg.key {
					case "cc_version":
						if version == "" {
							continue
						}
						m := billingVersionRewriteValueRe.FindStringSubmatch(seg.value)
						if len(m) < 4 {
							continue
						}
						targetVal := version + m[3]
						if m[2] != "" {
							if computedFP == "" {
								computedFP = computeClaudeCodeFingerprint(body, version)
							}
							targetVal = version + "." + computedFP
						}
						candidate := seg.leadingWS + seg.prefix + "cc_version=" + targetVal
						if candidate != seg.raw {
							rebuilt[i] = candidate
							changed = true
						}
					case "cc_entrypoint":
						if entrypoint == "" {
							continue
						}
						candidate := seg.leadingWS + seg.prefix + "cc_entrypoint=" + entrypoint
						if candidate != seg.raw {
							rebuilt[i] = candidate
							changed = true
						}
					}
				}
				if changed {
					newText := strings.Join(rebuilt, ";")
					if updated, err := sjson.SetBytes(body, fmt.Sprintf("system.%d.text", idx), newText); err == nil {
						body = updated
					}
				}
			}
		}
		idx++
		return true
	})

	return body
}

// recomputeFinalBillingCCH 在所有出站 body 改写（metadata、billing、tools、beta sanitize 等）
// 最终敲定之后处理 billing 块中残留的 5 位十六进制 cch= 字段：
//   - 若命中第一方 cch 门控（"system":[ 窗口内），先归零为 cch=00000 再按最终字节重算写入准确 5 位 hex；
//   - 若无法满足门控（如非标准布局），显式剥离旧 cch= 字段，绝不把按改写前旧字节计算的失效 cch 发给上游。
func recomputeFinalBillingCCH(body []byte) []byte {
	if len(body) == 0 {
		return body
	}
	systemResult := gjson.GetBytes(body, "system")
	if !systemResult.Exists() || !systemResult.IsArray() {
		return body
	}

	hasCCH := false
	prepared := body
	idx := 0
	systemResult.ForEach(func(_, item gjson.Result) bool {
		text := item.Get("text")
		if text.Exists() && text.Type == gjson.String {
			origText := text.String()
			segs, ok := parseBillingHeaderSegments(origText)
			if ok {
				changed := false
				rebuilt := make([]string, len(segs))
				for i, seg := range segs {
					rebuilt[i] = seg.raw
					if seg.hasEquals && seg.key == "cch" && billingCCHValueRe.MatchString(seg.value) {
						hasCCH = true
						candidate := seg.leadingWS + seg.prefix + "cch=00000"
						if candidate != seg.raw {
							rebuilt[i] = candidate
							changed = true
						}
					}
				}
				if changed {
					newText := strings.Join(rebuilt, ";")
					if updated, err := sjson.SetBytes(prepared, fmt.Sprintf("system.%d.text", idx), newText); err == nil {
						prepared = updated
					}
				}
			}
		}
		idx++
		return true
	})

	if !hasCCH {
		return body
	}

	// 复制一份再原地写入 cch，避免与原切片共享底层数组。
	out := append([]byte(nil), prepared...)
	if _, ok := firstparty.ApplyCCH(out); ok {
		return out
	}

	// 未命中门控时显式剥离失效 cch 字段。
	stripped := prepared
	idx = 0
	gjson.GetBytes(stripped, "system").ForEach(func(_, item gjson.Result) bool {
		text := item.Get("text")
		if text.Exists() && text.Type == gjson.String {
			segs, ok := parseBillingHeaderSegments(text.String())
			if ok {
				kept := make([]string, 0, len(segs))
				removed := false
				for _, seg := range segs {
					if seg.hasEquals && seg.key == "cch" && billingCCHValueRe.MatchString(seg.value) {
						removed = true
						continue
					}
					kept = append(kept, seg.raw)
				}
				if removed {
					newText := strings.Join(kept, ";")
					if updated, err := sjson.SetBytes(stripped, fmt.Sprintf("system.%d.text", idx), newText); err == nil {
						stripped = updated
					}
				}
			}
		}
		idx++
		return true
	})
	return stripped
}
