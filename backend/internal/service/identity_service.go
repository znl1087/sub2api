package service

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/Wei-Shaw/sub2api/internal/pkg/claude"
	"github.com/Wei-Shaw/sub2api/internal/pkg/logger"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
	"golang.org/x/sync/singleflight"
)

// 预编译正则表达式（避免每次调用重新编译）
var (
	// 匹配 User-Agent 版本号: xxx/x.y.z
	userAgentVersionRegex = regexp.MustCompile(`/(\d+)\.(\d+)\.(\d+)`)

	// fingerprintUserAgentPattern 校验可写入账号级持久身份的 User-Agent 形态：
	// <product>/<major>.<minor>.<patch> 之后必须紧跟空白或字符串结束。
	// 版本号带 -local / -dev / +build 等后缀的本地构建一律不接受。
	fingerprintUserAgentPattern = regexp.MustCompile(`^[A-Za-z0-9._-]+/\d+\.\d+\.\d+(\s|$)`)

	// claudeCLIUAVersionPrefixRegex 匹配 claude-cli UA 开头的 "claude-cli/x.y.z" 版本号段，
	// 供版本下限抬升时就地替换版本号使用；UA 其余部分（括号内的真实客户端形态等）原样保留。
	claudeCLIUAVersionPrefixRegex = regexp.MustCompile(`(?i)^(claude-cli)/\d+\.\d+\.\d+`)
)

const (
	// claudeCLIUserAgentProduct 是官方 Claude Code CLI 的产品名（小写）。
	claudeCLIUserAgentProduct = "claude-cli"
	// maxFingerprintUserAgentLength 限制写入缓存的 User-Agent 长度。
	maxFingerprintUserAgentLength = 256
	// maxClaudeCLIMajorVersionSkew 是 claude-cli 主版本号相对 sub2api 自身伪装
	// 版本（claude.CLIVersion()）允许的最大超前量。给足两个大版本的升级
	// 窗口，同时挡掉 999 这类哨兵版本号。
	maxClaudeCLIMajorVersionSkew = 2
)

// isAcceptableFingerprintUserAgent 判断 User-Agent 是否可作为账号级持久身份写入缓存。
//
// 指纹是账号级、“只升不降”、活跃账号懒续期后近乎永不过期的持久状态，且系统内
// 没有重置入口。一旦写入畸形或哨兵版本（如 claude-cli/999.0.0-local），该账号
// 此后所有上游请求都会在 HTTP 头与请求体 cc_version 两处声称这个不存在的版本，
// 被上游判定为非正版客户端并持续返回不带限流重置头的 429；无重置头又会落到 5 秒
// 兜底冷却，账号池收缩后对外表现为 503 风暴。
//
// 校验必须放在创建与升级两条路径的共同入口：只在 isNewerVersion 处加校验是不够的，
// createFingerprintFromHeaders 首次创建时同样会原样保存畸形 UA，删键恢复后账号可被
// 同一客户端立即再次毒化。
func isAcceptableFingerprintUserAgent(ua string) bool {
	ua = strings.TrimSpace(ua)
	if ua == "" || len(ua) > maxFingerprintUserAgentLength {
		return false
	}
	if !fingerprintUserAgentPattern.MatchString(ua) {
		return false
	}
	// 非 claude-cli 产品不做版本区间约束：形态合法即可，避免误伤其他合法客户端。
	if extractProduct(ua) != claudeCLIUserAgentProduct {
		return true
	}
	major, _, _, ok := parseUserAgentVersion(ua)
	if !ok {
		return false
	}
	// 超前检查以运行期生效版本为基准（EffectiveCLIVersion）：同步跨大版本后，
	// 若仍与静态基线比较会误拒客户端上报的新版本。
	currentMajor, _, _, currentOK := parseUserAgentVersion(claudeCLIUserAgentProduct + "/" + claude.EffectiveCLIVersion())
	if !currentOK {
		return true
	}
	return major <= currentMajor+maxClaudeCLIMajorVersionSkew
}

// sanitizeClaudeCLIUserAgent 将 claude-cli UA 括号部分严格归一化为第一方白名单形态：
// 仅保留标准 "(external, cli)" 或 "(external, sdk-cli)"；任何第三方 harness / agent-sdk
// 后缀（如 t3-code、orca、agent-sdk/*、claude-desktop-3p、sdk-ts）或裸版本均归一化为
// "claude-cli/<ver> (external, sdk-cli)"，避免毒化账号级 Redis 指纹。
func sanitizeClaudeCLIUserAgent(ua string) (string, bool) {
	trimmed := strings.TrimSpace(ua)
	if extractProduct(trimmed) != claudeCLIUserAgentProduct {
		return ua, false
	}
	version := ExtractCLIVersion(trimmed)
	if version == "" || !claudeCLIUAVersionPrefixRegex.MatchString(trimmed) {
		return ua, false
	}
	entrypoint, _ := parseClaudeCLIUAEntrypoint(trimmed)
	if entrypoint != EntrypointCLI {
		entrypoint = EntrypointSDKCLI
	}
	canonical := claudeCLIUserAgentProduct + "/" + version + " (external, " + entrypoint + ")"
	return canonical, canonical != ua
}

// parseClaudeCLIUAEntrypoint 解析 claude-cli UA 的第一方入口形态。
// 仅当括号部分精确为 "(external, cli)" 或 "(external, sdk-cli)" 时返回对应入口名；
// 含第三方 harness / agent-sdk 后缀或其它形态时返回 entrypoint=""、isClaudeCLI=true。
func parseClaudeCLIUAEntrypoint(ua string) (entrypoint string, isClaudeCLI bool) {
	trimmed := strings.TrimSpace(ua)
	if extractProduct(trimmed) != claudeCLIUserAgentProduct {
		return "", false
	}
	loc := claudeCLIUAVersionPrefixRegex.FindStringIndex(trimmed)
	if loc == nil {
		return "", false
	}
	suffix := strings.TrimSpace(trimmed[loc[1]:])
	switch suffix {
	case "(external, cli)":
		return EntrypointCLI, true
	case "(external, sdk-cli)":
		return EntrypointSDKCLI, true
	default:
		return "", true
	}
}

// floorClaudeCLIUserAgentVersion 把 claude-cli UA 中的版本号抬升到运行期生效版本
// （claude.EffectiveCLIVersion()）下限，并同时清洗非第一方括号后缀。
func floorClaudeCLIUserAgentVersion(ua string) (string, bool) {
	if extractProduct(ua) != claudeCLIUserAgentProduct {
		return ua, false
	}
	sanitized, sanitizedChanged := sanitizeClaudeCLIUserAgent(ua)
	// 用 EffectiveCLIVersion()（面板/同步的运行期值，经 IsSupportedCLIVersion
	// 校验、恒 >= 内置基线）而非静态基线 CLICurrentVersion：
	// 运行期同步到更高版本后，存量低版本指纹才能被抬到新版本；"只升不降"语义不变。
	floor := claude.EffectiveCLIVersion()
	floorUA := claudeCLIUserAgentProduct + "/" + floor
	// isNewerVersion(floor, sanitized) 为 true 当且仅当下限版本严格高于 sanitized：
	// sanitized 等于或高于下限、产品名不一致、或版本无法解析时都不做版本抬升。
	if !isNewerVersion(floorUA, sanitized) {
		return sanitized, sanitizedChanged
	}
	floored := claudeCLIUAVersionPrefixRegex.ReplaceAllString(sanitized, "${1}/"+floor)
	if floored == ua {
		return ua, false
	}
	return floored, true
}

// pinUserAgentVersion 把 UA 的 claude-cli 版本段抬到至少 version（只升不降），
// 同时将 claude-cli 括号部分清洗为第一方白名单形态；UA 不是 claude-cli、或版本段
// 无法定位时整体换成该版本的标准形态。
//
// 为什么是"只升不降"而不是"必须正好是它"：
//   - 客户端版本低于账号绑定版本 → 抬到账号版本，否则与 billing cc_version 打脸；
//   - 客户端版本高于账号版本 → 保留客户端版本。客户端自动更新后确实跑在更新的版本上，
//     它带的 X-Stainless-* 也是那个版本的值，压回去反而制造"新客户端 + 旧 SDK"。
//
// 调用方据返回的 changed 判断是否需要连带覆盖 stainless：只有被抬升时
// stainless 才必须换成 profile 值（客户端的旧 SDK 值已不可信）。
func pinUserAgentVersion(ua, version string) (string, bool) {
	version = strings.TrimSpace(version)
	if version == "" {
		return sanitizeClaudeCLIUserAgent(ua)
	}
	if extractProduct(ua) != claudeCLIUserAgentProduct || !claudeCLIUAVersionPrefixRegex.MatchString(ua) {
		pinned := claudeCLIUserAgentProduct + "/" + version + " (external, sdk-cli)"
		return pinned, pinned != ua
	}
	sanitized, _ := sanitizeClaudeCLIUserAgent(ua)
	floorUA := claudeCLIUserAgentProduct + "/" + version
	if !isNewerVersion(floorUA, sanitized) {
		return sanitized, sanitized != ua // 客户端版本已不低于账号版本，保持清洗后的形态
	}
	pinned := claudeCLIUAVersionPrefixRegex.ReplaceAllString(sanitized, "${1}/"+version)
	return pinned, pinned != ua
}

// defaultFingerprint 返回全局生效版本下的默认指纹（无账号上下文时的兜底）。
func defaultFingerprint() Fingerprint {
	return defaultFingerprintFor(claude.BuildVersionProfile(claude.EffectiveCLIVersion()))
}

// defaultFingerprintFor 按版本特征返回默认指纹值（客户端未提供时使用）。
// UserAgent 不能在包 init 时固化：必须在每次使用时现取，否则运行期同步到新版本后，
// 新建账号会写入过期版本作为持久身份。
// OS/Arch 同样取自版本特征，避免与出站头 X-Stainless-OS 自相矛盾（真机抓包是什么就跟着是什么）。
func defaultFingerprintFor(profile claude.VersionProfile) Fingerprint {
	osName, arch := profile.StainlessOS, profile.StainlessArch
	if osName == "" {
		osName = "Windows"
	}
	if arch == "" {
		arch = "x64"
	}
	return Fingerprint{
		UserAgent:               profile.UserAgent(),
		StainlessLang:           "js",
		StainlessPackageVersion: profile.StainlessPackageVersion,
		StainlessOS:             osName,
		StainlessArch:           arch,
		StainlessRuntime:        "node",
		StainlessRuntimeVersion: profile.StainlessRuntimeVersion,
	}
}

// Fingerprint represents account fingerprint data
type Fingerprint struct {
	ClientID                string
	UserAgent               string
	StainlessLang           string
	StainlessPackageVersion string
	StainlessOS             string
	StainlessArch           string
	StainlessRuntime        string
	StainlessRuntimeVersion string
	UpdatedAt               int64 `json:",omitempty"`                    // Unix timestamp，用于判断是否需要续期TTL
	DeviceIDPersisted       bool  `json:"device_id_persisted,omitempty"` // 标记 ClientID 已回填/持久化到 DB accounts.extra['claude_device_id']
}

func cloneFingerprint(fp *Fingerprint) *Fingerprint {
	if fp == nil {
		return nil
	}
	clone := *fp
	return &clone
}

// OutboundSessionBinding 记录单个客户端会话当前绑定的上游账号、出站 Claude session UUID、
// 单调代次、跨重建唯一版本令牌（version_token）以及上一次切换来源（prev_account_id / prev_gen / prev_version_token）。
// JSON 序列化时所有整型字段均以精确十进制字符串保存，彻底避免 Redis Lua IEEE-754 double 精度丢失；
// 反序列化兼容旧版安全整数格式及缺失 gen / version_token 的旧记录。
type OutboundSessionBinding struct {
	AccountID        int64  `json:"account_id"`
	SessionID        string `json:"session_id"`
	Gen              int64  `json:"gen,omitempty"`
	VersionToken     string `json:"version_token,omitempty"`
	PrevAccountID    int64  `json:"prev_account_id,omitempty"`
	PrevGen          int64  `json:"prev_gen,omitempty"`
	PrevVersionToken string `json:"prev_version_token,omitempty"`
}

const (
	maxOutboundASCIITokenLength          = 128
	maxOutboundSessionJSONContainerDepth = 64
	maxOutboundInt64Str                  = "9223372036854775807"
	maxLegacySafeJSONInt64Str            = "9007199254740991" // 2^53 - 1，与 Lua 精确整数范围严格等价
)

func isValidOutboundASCIIToken(s string) bool {
	if len(s) == 0 || len(s) > maxOutboundASCIITokenLength {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x21 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

// IsValidOutboundSessionID 校验出站 session_id 为长度 1..128 的纯可打印非空白 ASCII（0x21..0x7e），
// 与 Redis Lua 脚本保持字节级一致，拒绝所有 ASCII/Unicode 空白（含 U+00A0）及控制字符（R3-3）。
func IsValidOutboundSessionID(s string) bool {
	return isValidOutboundASCIIToken(s)
}

// IsValidOutboundVersionToken 校验跨重建唯一 version_token 为长度 1..128 的纯可打印非空白 ASCII（0x21..0x7e）。
func IsValidOutboundVersionToken(s string) bool {
	return isValidOutboundASCIIToken(s)
}

func isValidPositiveInt64DecimalStr(s string, maxStr string) bool {
	n := len(s)
	if n == 0 || n > len(maxStr) || s[0] < '1' || s[0] > '9' {
		return false
	}
	for i := 1; i < n; i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	if n == len(maxStr) && s > maxStr {
		return false
	}
	return true
}

type outboundJSONFieldKind uint8

const (
	outboundJSONFieldOther outboundJSONFieldKind = iota
	outboundJSONFieldString
	outboundJSONFieldNumber
)

type outboundJSONField struct {
	kind outboundJSONFieldKind
	str  string
	raw  string
}

func isOutboundSessionCanonicalKey(k string) bool {
	switch k {
	case "account_id", "session_id", "gen", "version_token", "prev_account_id", "prev_gen", "prev_version_token":
		return true
	default:
		return false
	}
}

func skipStrictJSONWS(data []byte, i int) int {
	n := len(data)
	for i < n {
		switch data[i] {
		case ' ', '\t', '\n', '\r':
			i++
		default:
			return i
		}
	}
	return i
}

func parseStrictJSONHex4(data []byte, i int) (uint32, bool) {
	if i+4 > len(data) {
		return 0, false
	}
	var val uint32
	for k := 0; k < 4; k++ {
		b := data[i+k]
		var d uint32
		switch {
		case b >= '0' && b <= '9':
			d = uint32(b - '0')
		case b >= 'A' && b <= 'F':
			d = uint32(b - 'A' + 10)
		case b >= 'a' && b <= 'f':
			d = uint32(b - 'a' + 10)
		default:
			return 0, false
		}
		val = (val << 4) | d
	}
	return val, true
}

// parseStrictJSONString enforces the shared Go/Redis-Lua strict RFC 8259 string policy (R3-3):
//   - rejects unescaped control characters (< 0x20) and unknown escapes;
//   - rejects unpaired UTF-16 surrogate escapes (\uD800..\uDBFF without immediately following \uDC00..\uDFFF,
//     or lone \uDC00..\uDFFF) at every nesting level (keys and values);
//   - accepts valid surrogate pairs and decodes them to UTF-8;
//   - rejects invalid raw UTF-8 byte sequences (including overlong encodings, > U+10FFFF, and raw UTF-8 surrogates).
func parseStrictJSONString(data []byte, i int, needDecode bool) (int, string, bool) {
	n := len(data)
	if i >= n || data[i] != '"' {
		return 0, "", false
	}
	i++
	segStart := i
	var buf []byte
	for i < n {
		b := data[i]
		if b == '"' {
			if !needDecode {
				return i + 1, "", true
			}
			if len(buf) == 0 {
				return i + 1, string(data[segStart:i]), true
			}
			buf = append(buf, data[segStart:i]...)
			return i + 1, string(buf), true
		}
		if b < 0x20 {
			return 0, "", false
		}
		if b == '\\' {
			if needDecode && i > segStart {
				buf = append(buf, data[segStart:i]...)
			}
			if i+1 >= n {
				return 0, "", false
			}
			switch data[i+1] {
			case '"':
				if needDecode {
					buf = append(buf, '"')
				}
				i += 2
			case '\\':
				if needDecode {
					buf = append(buf, '\\')
				}
				i += 2
			case '/':
				if needDecode {
					buf = append(buf, '/')
				}
				i += 2
			case 'b':
				if needDecode {
					buf = append(buf, '\b')
				}
				i += 2
			case 'f':
				if needDecode {
					buf = append(buf, '\f')
				}
				i += 2
			case 'n':
				if needDecode {
					buf = append(buf, '\n')
				}
				i += 2
			case 'r':
				if needDecode {
					buf = append(buf, '\r')
				}
				i += 2
			case 't':
				if needDecode {
					buf = append(buf, '\t')
				}
				i += 2
			case 'u':
				u1, ok := parseStrictJSONHex4(data, i+2)
				if !ok {
					return 0, "", false
				}
				if u1 >= 0xDC00 && u1 <= 0xDFFF {
					return 0, "", false
				}
				cp := rune(u1)
				i += 6
				if u1 >= 0xD800 && u1 <= 0xDBFF {
					if i+6 > n || data[i] != '\\' || data[i+1] != 'u' {
						return 0, "", false
					}
					u2, ok := parseStrictJSONHex4(data, i+2)
					if !ok || u2 < 0xDC00 || u2 > 0xDFFF {
						return 0, "", false
					}
					cp = rune(0x10000 + ((u1 - 0xD800) << 10) + (u2 - 0xDC00))
					i += 6
				}
				if needDecode {
					buf = utf8.AppendRune(buf, cp)
				}
			default:
				return 0, "", false
			}
			if needDecode {
				segStart = i
			}
			continue
		}
		if b < 0x80 {
			i++
			continue
		}
		// Strict RFC 3629 UTF-8 validation for raw non-ASCII bytes
		switch {
		case b >= 0xC2 && b <= 0xDF:
			if i+1 >= n {
				return 0, "", false
			}
			b2 := data[i+1]
			if b2 < 0x80 || b2 > 0xBF {
				return 0, "", false
			}
			i += 2
		case b >= 0xE0 && b <= 0xEF:
			if i+2 >= n {
				return 0, "", false
			}
			b2, b3 := data[i+1], data[i+2]
			if b3 < 0x80 || b3 > 0xBF {
				return 0, "", false
			}
			if b == 0xE0 {
				if b2 < 0xA0 || b2 > 0xBF {
					return 0, "", false
				}
			} else if b == 0xED {
				if b2 < 0x80 || b2 > 0x9F {
					return 0, "", false
				}
			} else if b2 < 0x80 || b2 > 0xBF {
				return 0, "", false
			}
			i += 3
		case b >= 0xF0 && b <= 0xF4:
			if i+3 >= n {
				return 0, "", false
			}
			b2, b3, b4 := data[i+1], data[i+2], data[i+3]
			if b3 < 0x80 || b3 > 0xBF || b4 < 0x80 || b4 > 0xBF {
				return 0, "", false
			}
			if b == 0xF0 {
				if b2 < 0x90 || b2 > 0xBF {
					return 0, "", false
				}
			} else if b == 0xF4 {
				if b2 < 0x80 || b2 > 0x8F {
					return 0, "", false
				}
			} else if b2 < 0x80 || b2 > 0xBF {
				return 0, "", false
			}
			i += 4
		default:
			return 0, "", false
		}
	}
	return 0, "", false
}

func validateStrictJSONNumber(data []byte, i int) (int, bool) {
	n := len(data)
	if i >= n {
		return 0, false
	}
	if data[i] == '-' {
		i++
		if i >= n {
			return 0, false
		}
	}
	if data[i] == '0' {
		i++
		if i < n && data[i] >= '0' && data[i] <= '9' {
			return 0, false
		}
	} else if data[i] >= '1' && data[i] <= '9' {
		i++
		for i < n && data[i] >= '0' && data[i] <= '9' {
			i++
		}
	} else {
		return 0, false
	}
	if i < n && data[i] == '.' {
		i++
		if i >= n || data[i] < '0' || data[i] > '9' {
			return 0, false
		}
		for i < n && data[i] >= '0' && data[i] <= '9' {
			i++
		}
	}
	if i < n && (data[i] == 'e' || data[i] == 'E') {
		i++
		if i < n && (data[i] == '+' || data[i] == '-') {
			i++
		}
		if i >= n || data[i] < '0' || data[i] > '9' {
			return 0, false
		}
		for i < n && data[i] >= '0' && data[i] <= '9' {
			i++
		}
	}
	return i, true
}

// parseStrictOutboundSessionJSON parses and validates a top-level JSON object using the exact same
// iterative RFC 8259 grammar, container nesting limit (maxOutboundSessionJSONContainerDepth = 64,
// counting containers '{' and '[' only), UTF-16 surrogate pair / UTF-8 rules, case-sensitive canonical
// key matching, and last-wins duplicate key semantics as Redis Lua (R3-3).
func parseStrictOutboundSessionJSON(data []byte) (map[string]outboundJSONField, error) {
	const (
		frameObjStart uint8 = 1
		frameObjAfter uint8 = 2
		frameArrStart uint8 = 3
		frameArrAfter uint8 = 4
	)
	n := len(data)
	i := skipStrictJSONWS(data, 0)
	if i >= n || data[i] != '{' {
		return nil, errors.New("outbound session binding must be an object")
	}
	i++

	var stack [maxOutboundSessionJSONContainerDepth]uint8
	depth := 1
	stack[0] = frameObjStart
	expectValue := false
	topKey := ""
	fields := make(map[string]outboundJSONField, 7)

	for depth > 0 {
		i = skipStrictJSONWS(data, i)
		if i >= n {
			return nil, errors.New("unexpected end of outbound session JSON")
		}

		if expectValue {
			isTopField := depth == 1 && topKey != ""
			b := data[i]
			switch {
			case b == '{':
				if isTopField {
					fields[topKey] = outboundJSONField{kind: outboundJSONFieldOther}
					topKey = ""
				}
				if depth >= maxOutboundSessionJSONContainerDepth {
					return nil, errors.New("outbound session JSON exceeds max container nesting depth")
				}
				stack[depth] = frameObjStart
				depth++
				expectValue = false
				i++
			case b == '[':
				if isTopField {
					fields[topKey] = outboundJSONField{kind: outboundJSONFieldOther}
					topKey = ""
				}
				if depth >= maxOutboundSessionJSONContainerDepth {
					return nil, errors.New("outbound session JSON exceeds max container nesting depth")
				}
				stack[depth] = frameArrStart
				depth++
				expectValue = false
				i++
			case b == '"':
				nextI, decoded, ok := parseStrictJSONString(data, i, isTopField)
				if !ok {
					return nil, errors.New("invalid JSON string in outbound session binding")
				}
				if isTopField {
					fields[topKey] = outboundJSONField{kind: outboundJSONFieldString, str: decoded}
					topKey = ""
				}
				i = nextI
				expectValue = false
			case b == '-' || (b >= '0' && b <= '9'):
				nextI, ok := validateStrictJSONNumber(data, i)
				if !ok {
					return nil, errors.New("invalid JSON number in outbound session binding")
				}
				if isTopField {
					fields[topKey] = outboundJSONField{kind: outboundJSONFieldNumber, raw: string(data[i:nextI])}
					topKey = ""
				}
				i = nextI
				expectValue = false
			case b == 't':
				if i+4 > n || string(data[i:i+4]) != "true" {
					return nil, errors.New("invalid JSON literal in outbound session binding")
				}
				if isTopField {
					fields[topKey] = outboundJSONField{kind: outboundJSONFieldOther}
					topKey = ""
				}
				i += 4
				expectValue = false
			case b == 'f':
				if i+5 > n || string(data[i:i+5]) != "false" {
					return nil, errors.New("invalid JSON literal in outbound session binding")
				}
				if isTopField {
					fields[topKey] = outboundJSONField{kind: outboundJSONFieldOther}
					topKey = ""
				}
				i += 5
				expectValue = false
			case b == 'n':
				if i+4 > n || string(data[i:i+4]) != "null" {
					return nil, errors.New("invalid JSON literal in outbound session binding")
				}
				if isTopField {
					fields[topKey] = outboundJSONField{kind: outboundJSONFieldOther}
					topKey = ""
				}
				i += 4
				expectValue = false
			default:
				return nil, errors.New("unexpected token in outbound session JSON value")
			}
			continue
		}

		frame := stack[depth-1]
		b := data[i]
		switch frame {
		case frameObjStart:
			if b == '}' {
				i++
				depth--
			} else if b == '"' {
				nextI, keyStr, ok := parseStrictJSONString(data, i, depth == 1)
				if !ok {
					return nil, errors.New("invalid JSON object key in outbound session binding")
				}
				i = skipStrictJSONWS(data, nextI)
				if i >= n || data[i] != ':' {
					return nil, errors.New("expected ':' after object key in outbound session binding")
				}
				i++
				stack[depth-1] = frameObjAfter
				if depth == 1 {
					if isOutboundSessionCanonicalKey(keyStr) {
						topKey = keyStr
					} else {
						topKey = ""
					}
				}
				expectValue = true
			} else {
				return nil, errors.New("expected object key or '}' in outbound session binding")
			}
		case frameObjAfter:
			if b == '}' {
				i++
				depth--
			} else if b == ',' {
				i = skipStrictJSONWS(data, i+1)
				if i >= n || data[i] != '"' {
					return nil, errors.New("expected object key after ',' in outbound session binding")
				}
				nextI, keyStr, ok := parseStrictJSONString(data, i, depth == 1)
				if !ok {
					return nil, errors.New("invalid JSON object key in outbound session binding")
				}
				i = skipStrictJSONWS(data, nextI)
				if i >= n || data[i] != ':' {
					return nil, errors.New("expected ':' after object key in outbound session binding")
				}
				i++
				if depth == 1 {
					if isOutboundSessionCanonicalKey(keyStr) {
						topKey = keyStr
					} else {
						topKey = ""
					}
				}
				expectValue = true
			} else {
				return nil, errors.New("expected ',' or '}' in outbound session binding")
			}
		case frameArrStart:
			if b == ']' {
				i++
				depth--
			} else {
				stack[depth-1] = frameArrAfter
				expectValue = true
			}
		case frameArrAfter:
			if b == ']' {
				i++
				depth--
			} else if b == ',' {
				i++
				expectValue = true
			} else {
				return nil, errors.New("expected ',' or ']' in outbound session binding")
			}
		}
	}

	if skipStrictJSONWS(data, i) != n {
		return nil, errors.New("trailing characters after outbound session JSON object")
	}
	return fields, nil
}

func parseStrictPositiveInt64Field(f outboundJSONField) (int64, error) {
	switch f.kind {
	case outboundJSONFieldString:
		if !isValidPositiveInt64DecimalStr(f.str, maxOutboundInt64Str) {
			return 0, fmt.Errorf("invalid positive int64 string %q", f.str)
		}
		val, err := strconv.ParseInt(f.str, 10, 64)
		if err != nil || val <= 0 {
			return 0, fmt.Errorf("out-of-range int64 %q", f.str)
		}
		return val, nil
	case outboundJSONFieldNumber:
		if !isValidPositiveInt64DecimalStr(f.raw, maxLegacySafeJSONInt64Str) {
			return 0, fmt.Errorf("unsafe or non-integer legacy number %q", f.raw)
		}
		val, err := strconv.ParseInt(f.raw, 10, 64)
		if err != nil || val <= 0 {
			return 0, fmt.Errorf("out-of-range legacy int64 %q", f.raw)
		}
		return val, nil
	default:
		return 0, errors.New("expected positive integer string or safe integer literal")
	}
}

// MarshalJSON 将所有整型标识以精确十进制字符串编码，保证全宽 int64 在 Redis Lua 中无损比较。
func (b OutboundSessionBinding) MarshalJSON() ([]byte, error) {
	type wire struct {
		AccountID        string `json:"account_id"`
		SessionID        string `json:"session_id"`
		Gen              string `json:"gen,omitempty"`
		VersionToken     string `json:"version_token,omitempty"`
		PrevAccountID    string `json:"prev_account_id,omitempty"`
		PrevGen          string `json:"prev_gen,omitempty"`
		PrevVersionToken string `json:"prev_version_token,omitempty"`
	}
	w := wire{
		AccountID:        strconv.FormatInt(b.AccountID, 10),
		SessionID:        b.SessionID,
		VersionToken:     b.VersionToken,
		PrevVersionToken: b.PrevVersionToken,
	}
	if b.Gen > 0 {
		w.Gen = strconv.FormatInt(b.Gen, 10)
	}
	if b.PrevAccountID > 0 {
		w.PrevAccountID = strconv.FormatInt(b.PrevAccountID, 10)
	}
	if b.PrevGen > 0 {
		w.PrevGen = strconv.FormatInt(b.PrevGen, 10)
	}
	return json.Marshal(w)
}

// UnmarshalJSON 与 Redis Lua 共用同一套严格 RFC 8259 接收策略（最大容器嵌套深度 64、严格 UTF-16 代理对与 UTF-8、
// 大小写敏感顶层规范键、后出现覆盖先出现、全宽十进制正整数字符串或安全旧数值、纯可打印非空白 ASCII 令牌）。
func (b *OutboundSessionBinding) UnmarshalJSON(data []byte) error {
	fields, err := parseStrictOutboundSessionJSON(data)
	if err != nil {
		return err
	}
	accField, ok := fields["account_id"]
	if !ok {
		return errors.New("missing account_id")
	}
	accID, err := parseStrictPositiveInt64Field(accField)
	if err != nil {
		return fmt.Errorf("invalid account_id: %w", err)
	}
	sidField, ok := fields["session_id"]
	if !ok || sidField.kind != outboundJSONFieldString || !IsValidOutboundSessionID(sidField.str) {
		return errors.New("invalid session_id")
	}
	var gen int64 = 1
	if genField, exists := fields["gen"]; exists {
		gen, err = parseStrictPositiveInt64Field(genField)
		if err != nil {
			return fmt.Errorf("invalid gen: %w", err)
		}
	}
	var verToken string
	if verField, exists := fields["version_token"]; exists {
		if verField.kind != outboundJSONFieldString || !IsValidOutboundVersionToken(verField.str) {
			return errors.New("invalid version_token")
		}
		verToken = verField.str
	}
	var prevAccID int64
	if prevAccField, exists := fields["prev_account_id"]; exists {
		prevAccID, err = parseStrictPositiveInt64Field(prevAccField)
		if err != nil {
			return fmt.Errorf("invalid prev_account_id: %w", err)
		}
	}
	var prevGen int64
	if prevGenField, exists := fields["prev_gen"]; exists {
		prevGen, err = parseStrictPositiveInt64Field(prevGenField)
		if err != nil {
			return fmt.Errorf("invalid prev_gen: %w", err)
		}
	}
	var prevVerToken string
	if prevVerField, exists := fields["prev_version_token"]; exists {
		if prevVerField.kind != outboundJSONFieldString || !IsValidOutboundVersionToken(prevVerField.str) {
			return errors.New("invalid prev_version_token")
		}
		prevVerToken = prevVerField.str
	}
	b.AccountID = accID
	b.SessionID = sidField.str
	b.Gen = gen
	b.VersionToken = verToken
	b.PrevAccountID = prevAccID
	b.PrevGen = prevGen
	b.PrevVersionToken = prevVerToken
	return nil
}

// OutboundSessionResolveOptions 描述原子代次 CAS 状态机的输入选项。
type OutboundSessionResolveOptions struct {
	ForceRotate bool
	// ExpectedAbsent 显式声明调用方在观察阶段观测到共享键缺失（与未做观察严格区分，R3-2）。
	// 键已被其他并发冷启动请求写入不同账号或已发生轮换时，必须拒绝覆盖并返回 ErrOutboundSessionConflict。
	ExpectedAbsent       bool
	ExpectedAccountID    int64
	ExpectedGen          int64
	ExpectedVersionToken string
	// InitialGen 指定冷启动新建绑定时的起始代次（默认 1；直通模式绑定丢失且请求非全新单轮或为 CountTokens 时为 2，
	// 强制生成新随机 UUID v4 并进入已轮换非直通状态）。
	InitialGen int64
}

// OutboundSessionResolution 表示本次出站 session_id 解析结果。
type OutboundSessionResolution struct {
	SessionID       string
	Gen             int64
	VersionToken    string
	AccountSwitched bool
}

// ErrOutboundSessionUnavailable 表示共享出站会话绑定存储（Redis）不可用，
// 调用方必须 fail-closed（返回可重试错误，绝不静默复用旧确定性 UUID 或发出未落库漂移 UUID）。
var ErrOutboundSessionUnavailable = errors.New("outbound session binding store unavailable")

// ErrOutboundSessionConflict 表示原子代次 CAS 校验失败（如迟到请求试图覆盖已生效的新账号绑定，
// 或同号重试期望的代次已被外部并发请求推进），调用方必须走可重试 503 终止路径，绝不覆盖或发送过时代次。
var ErrOutboundSessionConflict = errors.New("outbound session binding conflict")

// IsOutboundSessionRetryableError 报告错误是否属于出站会话绑定相关的可重试 503 终止错误。
func IsOutboundSessionRetryableError(err error) bool {
	return errors.Is(err, ErrOutboundSessionUnavailable) || errors.Is(err, ErrOutboundSessionConflict)
}

const outboundSessionBindingTTL = 24 * time.Hour

// IdentityCache defines cache operations for identity service
type IdentityCache interface {
	GetFingerprint(ctx context.Context, accountID int64) (*Fingerprint, error)
	SetFingerprint(ctx context.Context, accountID int64, fp *Fingerprint) error
	// GetMaskedSessionID 获取固定的会话ID（旧账号级接口，已由按会话隔离的 OutboundSessionBinding 取代）
	GetMaskedSessionID(ctx context.Context, accountID int64) (string, error)
	// SetMaskedSessionID 设置固定的会话ID（旧账号级接口，已由按会话隔离的 OutboundSessionBinding 取代）
	SetMaskedSessionID(ctx context.Context, accountID int64, sessionID string) error
	// GetOutboundSessionBinding 观察当前共享绑定（选路/开局阶段读取 expectedAccountID / expectedGen）。
	// 键不存在或已过期时返回 (nil, nil)；真实存储故障时返回 error。
	GetOutboundSessionBinding(ctx context.Context, sessionKey string) (*OutboundSessionBinding, error)
	// ResolveAndBindOutboundSession 用单条原子操作（生产环境为单条 Redis Lua 脚本）执行代次 CAS 状态机：
	//   - 不存在 → expectedGen>0 返回 ErrOutboundSessionConflict；否则写入 {account_id, session_id, gen: initialGen} + EX ttl；
	//   - 坏绑定（语法错、小数 gen、空白/控制字符 sid、越界数值）→ 绝不 EXPIRE，原子 DEL 后按有界失效重建或返回冲突；
	//   - 同号续聊 → 校验 expectedGen（允许同一并发切换 prev_account_id/prev_gen 收敛返回 switched=true），仅 EXPIRE 续期；
	//     若代次已被外部推进则返回 ErrOutboundSessionConflict；
	//   - 换号或 forceRotate → 仅当 expectedGen==0 或匹配 stored.gen/account_id 时原子递增 gen 并记录 prev_account_id/prev_gen；
	//     迟到请求不匹配时拒绝覆盖并返回 ErrOutboundSessionConflict。
	ResolveAndBindOutboundSession(
		ctx context.Context,
		sessionKey string,
		accountID int64,
		initialUUID string,
		rotatedUUID string,
		opts OutboundSessionResolveOptions,
		ttl time.Duration,
	) (*OutboundSessionResolution, error)
	// SetOutboundMessageAccount 记录某 Anthropic OAuth 响应产出的 assistant msg_... 归属账号。
	SetOutboundMessageAccount(ctx context.Context, messageKey string, accountID int64, ttl time.Duration) error
	// GetOutboundMessageAccount 查询 assistant msg_... 的归属账号；不存在返回 (0, false, nil)。
	GetOutboundMessageAccount(ctx context.Context, messageKey string) (int64, bool, error)
	// SetResponsesSessionAnchor 记录 Responses 响应 ID 到根会话键的映射（受 API Key 范围隔离）。
	SetResponsesSessionAnchor(ctx context.Context, anchorKey string, rootSessionKey string, ttl time.Duration) error
	// GetResponsesSessionAnchor 反查 Responses previous_response_id 对应的根会话键。
	GetResponsesSessionAnchor(ctx context.Context, anchorKey string) (string, bool, error)
}

// ResolveAndBindOutboundSessionInMemory 实现与 Redis Lua 严格等价的互斥原子 CAS 状态机，
// 供 s.cache == nil（纯内存单测场景）及内存测试 mock 共用。
func ResolveAndBindOutboundSessionInMemory(
	mu *sync.Mutex,
	store map[string]*OutboundSessionBinding,
	sessionKey string,
	accountID int64,
	initialUUID string,
	rotatedUUID string,
	opts OutboundSessionResolveOptions,
) (*OutboundSessionResolution, error) {
	if accountID <= 0 {
		return nil, fmt.Errorf("invalid target account_id: %d", accountID)
	}
	if opts.ExpectedAccountID < 0 || opts.ExpectedGen < 0 {
		return nil, fmt.Errorf("invalid outbound session CAS expectation: account=%d gen=%d", opts.ExpectedAccountID, opts.ExpectedGen)
	}
	if opts.ExpectedVersionToken != "" && !IsValidOutboundVersionToken(opts.ExpectedVersionToken) {
		return nil, fmt.Errorf("invalid outbound session expected version_token")
	}
	if opts.ExpectedAbsent && (opts.ExpectedAccountID > 0 || opts.ExpectedGen > 0 || opts.ExpectedVersionToken != "") {
		return nil, errors.New("conflicting outbound session CAS expectation: expected_absent with present expectation")
	}
	initialGen := opts.InitialGen
	if initialGen <= 0 {
		initialGen = 1
	}
	newVersionToken := generateRandomUUID()
	if mu != nil {
		mu.Lock()
		defer mu.Unlock()
	}

	hasPresentExpectation := opts.ExpectedAccountID > 0 || opts.ExpectedGen > 0 || opts.ExpectedVersionToken != ""

	coldStart := func(fromCorrupt bool) (*OutboundSessionResolution, error) {
		if hasPresentExpectation {
			return nil, ErrOutboundSessionConflict
		}
		sid := initialUUID
		switched := false
		if opts.ForceRotate || initialGen > 1 || fromCorrupt {
			sid = rotatedUUID
			if !IsValidOutboundSessionID(sid) {
				sid = generateRandomUUID()
			}
			switched = true
		} else if !IsValidOutboundSessionID(sid) {
			sid = generateRandomUUID()
		}
		store[sessionKey] = &OutboundSessionBinding{
			AccountID:    accountID,
			SessionID:    sid,
			Gen:          initialGen,
			VersionToken: newVersionToken,
		}
		return &OutboundSessionResolution{
			SessionID:       sid,
			Gen:             initialGen,
			VersionToken:    newVersionToken,
			AccountSwitched: switched,
		}, nil
	}

	existing := store[sessionKey]
	if existing == nil {
		return coldStart(false)
	}

	// 校验已存绑定完整性（与 Redis Lua 先校验后续期语义严格等价）
	storedGen := existing.Gen
	if storedGen == 0 {
		storedGen = 1 // 兼容内存测试未显式填 Gen 的旧夹具
	}
	if existing.AccountID <= 0 || storedGen <= 0 || !IsValidOutboundSessionID(existing.SessionID) ||
		(existing.VersionToken != "" && !IsValidOutboundVersionToken(existing.VersionToken)) ||
		(existing.PrevVersionToken != "" && !IsValidOutboundVersionToken(existing.PrevVersionToken)) ||
		existing.PrevAccountID < 0 || existing.PrevGen < 0 {
		delete(store, sessionKey)
		return coldStart(true)
	}

	ensureVersionToken := func() string {
		if existing.Gen == 0 {
			existing.Gen = storedGen
		}
		if existing.VersionToken == "" {
			existing.VersionToken = newVersionToken
		}
		return existing.VersionToken
	}

	storedSID := existing.SessionID
	storedVer := existing.VersionToken

	// 显式观察到键缺失（ExpectedAbsent=true），但此刻键已被其他并发冷启动请求写入（R3-2）：
	//   - 若已写入同账号的初始冷启动绑定且未发生过轮换（prev 为空）且不降低 initialGen 保护，可安全收敛复用；
	//   - 否则（不同账号如迟到 A 撞上 B/gen1、forceRotate、或已轮换）必须拒绝覆盖返回 ErrOutboundSessionConflict！
	if opts.ExpectedAbsent {
		if existing.AccountID == accountID && !opts.ForceRotate &&
			existing.PrevAccountID == 0 && existing.PrevGen == 0 &&
			(initialGen == 1 || storedGen == initialGen) {
			finalVer := ensureVersionToken()
			return &OutboundSessionResolution{
				SessionID:       storedSID,
				Gen:             storedGen,
				VersionToken:    finalVer,
				AccountSwitched: storedGen > 1,
			}, nil
		}
		return nil, ErrOutboundSessionConflict
	}

	if existing.AccountID == accountID && !opts.ForceRotate {
		genMatch := opts.ExpectedGen == 0 || storedGen == opts.ExpectedGen
		accMatch := opts.ExpectedAccountID == 0 || existing.AccountID == opts.ExpectedAccountID
		verMatch := storedVer == opts.ExpectedVersionToken
		if !hasPresentExpectation || (genMatch && accMatch && verMatch) {
			finalVer := ensureVersionToken()
			return &OutboundSessionResolution{
				SessionID:       storedSID,
				Gen:             storedGen,
				VersionToken:    finalVer,
				AccountSwitched: false,
			}, nil
		}
		// 并发双请求同时执行跨账号切换 expectedAccount/expectedGen/expectedVer -> target 的收敛分支（R3-2）：
		// 严格要求 prev_account_id != account_id、expectedVersionToken 与 prev_version_token 均非空且精确相等，
		// 禁止同账号强制 B->B 轮换后过时重试、旧无版本前驱记录或空 expectedVer 通配误命中收敛分支！
		if existing.PrevAccountID > 0 && existing.PrevGen > 0 &&
			existing.PrevAccountID != existing.AccountID &&
			opts.ExpectedAccountID > 0 && opts.ExpectedGen > 0 &&
			opts.ExpectedVersionToken != "" && existing.PrevVersionToken != "" &&
			existing.PrevAccountID == opts.ExpectedAccountID &&
			existing.PrevGen == opts.ExpectedGen &&
			existing.PrevVersionToken == opts.ExpectedVersionToken {
			finalVer := ensureVersionToken()
			return &OutboundSessionResolution{
				SessionID:       storedSID,
				Gen:             storedGen,
				VersionToken:    finalVer,
				AccountSwitched: true,
			}, nil
		}
		return nil, ErrOutboundSessionConflict
	}

	// 换号或显式 forceRotate：校验期望代次、账号与跨重建 version_token，严禁空 expectedVer 通配匹配带版本记录
	if hasPresentExpectation {
		genMatch := opts.ExpectedGen == 0 || storedGen == opts.ExpectedGen
		accMatch := opts.ExpectedAccountID == 0 || existing.AccountID == opts.ExpectedAccountID
		verMatch := storedVer == opts.ExpectedVersionToken
		if !genMatch || !accMatch || !verMatch {
			return nil, ErrOutboundSessionConflict
		}
	}
	if storedGen == math.MaxInt64 {
		return nil, errors.New("outbound session generation overflow")
	}

	nextGen := storedGen + 1
	nextSID := rotatedUUID
	if !IsValidOutboundSessionID(nextSID) || nextSID == storedSID {
		if IsValidOutboundSessionID(initialUUID) && initialUUID != storedSID {
			nextSID = initialUUID
		} else {
			nextSID = generateRandomUUID()
		}
	}
	if newVersionToken == storedVer {
		newVersionToken = generateRandomUUID()
	}
	store[sessionKey] = &OutboundSessionBinding{
		AccountID:        accountID,
		SessionID:        nextSID,
		Gen:              nextGen,
		VersionToken:     newVersionToken,
		PrevAccountID:    existing.AccountID,
		PrevGen:          storedGen,
		PrevVersionToken: storedVer,
	}
	return &OutboundSessionResolution{
		SessionID:       nextSID,
		Gen:             nextGen,
		VersionToken:    newVersionToken,
		AccountSwitched: true,
	}, nil
}

// GetOutboundSessionBindingInMemory 从内存 map 读取绑定副本（与 Redis 观察 Lua 脚本语义等价）：
// 若命中合法但缺少 version_token 的旧版记录，就地原子补齐 gen 与 version_token 并保持原 session_id 不变。
func GetOutboundSessionBindingInMemory(mu *sync.Mutex, store map[string]*OutboundSessionBinding, sessionKey string) *OutboundSessionBinding {
	if mu != nil {
		mu.Lock()
		defer mu.Unlock()
	}
	b := store[sessionKey]
	if b == nil {
		return nil
	}
	gen := b.Gen
	if gen == 0 {
		gen = 1
	}
	if b.AccountID <= 0 || gen <= 0 || !IsValidOutboundSessionID(b.SessionID) ||
		(b.VersionToken != "" && !IsValidOutboundVersionToken(b.VersionToken)) ||
		(b.PrevVersionToken != "" && !IsValidOutboundVersionToken(b.PrevVersionToken)) ||
		b.PrevAccountID < 0 || b.PrevGen < 0 {
		return nil
	}
	if b.Gen == 0 {
		b.Gen = gen
	}
	if b.VersionToken == "" {
		b.VersionToken = generateRandomUUID()
	}
	clone := *b
	return &clone
}

// fingerprintNXCache is an optional extension implemented by Redis IdentityCache
// to support atomic cold-start SET NX across multiple instances.
type fingerprintNXCache interface {
	SetFingerprintNX(ctx context.Context, accountID int64, fp *Fingerprint) (bool, error)
}

// ClaudeDeviceIDStore persists and reads the canonical per-account Claude device_id
// in Postgres accounts.extra['claude_device_id'].
type ClaudeDeviceIDStore interface {
	GetClaudeDeviceID(ctx context.Context, accountID int64) (string, error)
	EnsureClaudeDeviceID(ctx context.Context, accountID int64, candidate string) (string, error)
}

const identityFlightTimeout = 10 * time.Second

// IdentityService 管理OAuth账号的请求身份指纹
type IdentityService struct {
	cache             IdentityCache
	deviceIDStore     ClaudeDeviceIDStore
	fpFlight          singleflight.Group
	localSessionsMu   sync.Mutex
	localSessions     map[string]*OutboundSessionBinding
	localMessageOwner map[string]int64
	localRespAnchors  map[string]string
}

// NewIdentityService 创建新的IdentityService
func NewIdentityService(cache IdentityCache) *IdentityService {
	return &IdentityService{
		cache:             cache,
		localSessions:     make(map[string]*OutboundSessionBinding),
		localMessageOwner: make(map[string]int64),
		localRespAnchors:  make(map[string]string),
	}
}

// SetDeviceIDStore injects the durable Postgres store for per-account Claude device_id.
func (s *IdentityService) SetDeviceIDStore(store ClaudeDeviceIDStore) {
	if s != nil {
		s.deviceIDStore = store
	}
}

// deriveDeterministicClaudeDeviceID derives a stable 64-char lowercase hex device_id
// from accountID as a fault-tolerance fallback when Redis/DB are unavailable, preventing
// per-request random device_id drift during outages.
func deriveDeterministicClaudeDeviceID(accountID int64) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("sub2api:claude-device-id:v1:%d", accountID)))
	return hex.EncodeToString(sum[:])
}

// resolveAccountClaudeDeviceID returns the single canonical device_id for a Claude
// OAuth/SetupToken account across Stage A (metadata injection), Stage B (metadata rewrite),
// and admin connectivity tests.
//
// Priority:
//  1. Account persisted canonical claude_device_id (accounts.extra['claude_device_id'])
//  2. Legacy explicit claude_user_id / anthropic_user_id
//  3. Fingerprint ClientID (from IdentityService DB/Redis)
//  4. Deterministic sha256 fallback derived from account.ID (when accountID > 0)
func resolveAccountClaudeDeviceID(account *Account, fp *Fingerprint) string {
	if account != nil {
		if id := account.GetPersistedClaudeDeviceID(); id != "" {
			return id
		}
	}
	if fp != nil {
		if id := strings.TrimSpace(fp.ClientID); id != "" {
			if canonical, ok := CanonicalClaudeDeviceID(id); ok {
				return canonical
			}
			return id
		}
	}
	if account != nil && account.ID > 0 {
		return deriveDeterministicClaudeDeviceID(account.ID)
	}
	return generateClientID()
}

// GetOrCreateFingerprint 获取或创建账号的指纹（全局生效版本）。
// 无账号上下文时走这里；生产热路径用 GetOrCreateFingerprintForAccount。
func (s *IdentityService) GetOrCreateFingerprint(ctx context.Context, accountID int64, headers http.Header) (*Fingerprint, error) {
	return s.getOrCreateFingerprint(ctx, nil, accountID, claude.BuildVersionProfile(claude.EffectiveCLIVersion()), headers)
}

// GetOrCreateFingerprintForAccount 按账号绑定的客户端版本维护指纹。
//
// 指纹的 UA 版本段、X-Stainless-* 一律钉在账号版本上：同一个请求的 UA、billing
// cc_version、beta 集合、TLS 握手必须同源，四处版本号只要有一处不同就是拼接痕迹。
func (s *IdentityService) GetOrCreateFingerprintForAccount(ctx context.Context, account *Account, headers http.Header) (*Fingerprint, error) {
	if account == nil {
		return s.GetOrCreateFingerprint(ctx, 0, headers)
	}
	return s.getOrCreateFingerprint(ctx, account, account.ID, account.ClaudeVersionProfile(), headers)
}

// ErrIdentityCacheMiss signals that no fingerprint entry exists in IdentityCache
// (e.g. Redis redis.Nil), distinct from transient cache/network failures.
var ErrIdentityCacheMiss = errors.New("identity cache miss")

func isIdentityCacheMiss(cached *Fingerprint, err error) bool {
	if err == nil {
		return cached == nil
	}
	return errors.Is(err, ErrIdentityCacheMiss) || err.Error() == "redis: nil"
}

// getOrCreateFingerprint 获取或创建账号的指纹：
//   - 优先使用 DB accounts.extra['claude_device_id'] 与兼容字段作为唯一事实来源；
//   - 存量账号 DB 无持久化值但 Redis 已有合法 64 位 hex ClientID 时，沿用并原子回填到 DB（零漂移）；
//   - 冷启动或需回填时按 accountID 走 singleflight + DB 条件写入 + Redis SET NX，杜绝并发漂移；
//   - Redis 读故障（非 redis.Nil）时绝不随机生成，优先读 DB，退化为按 accountID 确定性派生。
func (s *IdentityService) getOrCreateFingerprint(ctx context.Context, account *Account, accountID int64, profile claude.VersionProfile, headers http.Header) (*Fingerprint, error) {
	persistedID := ""
	hasPersistedDBKey := false
	if account != nil {
		if dbID := account.GetClaudeDeviceID(); dbID != "" {
			persistedID = dbID
			hasPersistedDBKey = true
		} else if legacyID := account.GetClaudeUserID(); legacyID != "" {
			if canonical, ok := CanonicalClaudeDeviceID(legacyID); ok {
				persistedID = canonical
			} else {
				persistedID = legacyID
			}
		}
	}

	needsBackfillForCacheHit := func(cached *Fingerprint) bool {
		if s.deviceIDStore == nil || accountID <= 0 || cached == nil {
			return false
		}
		if hasPersistedDBKey || cached.DeviceIDPersisted {
			return false
		}
		if persistedID != "" {
			_, isCanonical := CanonicalClaudeDeviceID(persistedID)
			return isCanonical
		}
		return true
	}

	// 快速路径：Redis 命中、无需 DB 回填且 ClientID 非空时直接完成校验与返回，不进入 singleflight。
	if s.cache != nil {
		cached, err := s.cache.GetFingerprint(ctx, accountID)
		if err == nil && cached != nil && !needsBackfillForCacheHit(cached) && strings.TrimSpace(cached.ClientID) != "" {
			needWrite := false
			if persistedID != "" && cached.ClientID != persistedID {
				cached.ClientID = persistedID
				needWrite = true
			} else if persistedID == "" {
				if canonical, ok := CanonicalClaudeDeviceID(cached.ClientID); ok && cached.ClientID != canonical {
					cached.ClientID = canonical
					needWrite = true
				}
			}
			return s.finalizeCachedFingerprint(ctx, accountID, cached, profile, headers, needWrite), nil
		}
	}

	// 慢路径（冷启动、DB 回填、Redis 故障）：按 accountID 走 singleflight 合并并发操作。
	flightKey := strconv.FormatInt(accountID, 10)
	res, err, _ := s.fpFlight.Do(flightKey, func() (any, error) {
		sfCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), identityFlightTimeout)
		defer cancel()
		return s.getOrCreateFingerprintSlow(sfCtx, accountID, persistedID, hasPersistedDBKey, profile, headers)
	})
	if err != nil {
		return nil, err
	}
	fp, ok := res.(*Fingerprint)
	if !ok {
		return nil, errors.New("unexpected fingerprint flight result type")
	}
	return cloneFingerprint(fp), nil
}

func (s *IdentityService) getOrCreateFingerprintSlow(
	ctx context.Context,
	accountID int64,
	persistedID string,
	hasPersistedDBKey bool,
	profile claude.VersionProfile,
	headers http.Header,
) (*Fingerprint, error) {
	var (
		cached *Fingerprint
		err    error
	)
	if s.cache != nil {
		cached, err = s.cache.GetFingerprint(ctx, accountID)
	} else {
		err = errors.New("identity cache is nil")
	}

	// 分支 A：Redis 命中（含需要 DB 回填或 ClientID 修复的场景）
	if err == nil && cached != nil {
		needWrite := false
		if persistedID != "" {
			targetID := persistedID
			if !hasPersistedDBKey && !cached.DeviceIDPersisted && s.deviceIDStore != nil && accountID > 0 {
				if canonical, ok := CanonicalClaudeDeviceID(persistedID); ok {
					if ensured, dbErr := s.deviceIDStore.EnsureClaudeDeviceID(ctx, accountID, canonical); dbErr == nil && ensured != "" {
						targetID = ensured
						cached.DeviceIDPersisted = true
						needWrite = true
					} else if dbErr != nil {
						logger.LegacyPrintf("service.identity", "Warning: failed to backfill legacy device_id to DB for account %d: %v", accountID, dbErr)
					}
				}
			}
			if cached.ClientID != targetID {
				cached.ClientID = targetID
				needWrite = true
			}
		} else {
			if canonical, ok := CanonicalClaudeDeviceID(cached.ClientID); ok {
				if cached.ClientID != canonical {
					cached.ClientID = canonical
					needWrite = true
				}
				// 存量线上零漂移回填：沿用 Redis 中已有的合法 64 位 hex ClientID 并原子回填到 DB。
				if s.deviceIDStore != nil && accountID > 0 && !cached.DeviceIDPersisted {
					if ensured, dbErr := s.deviceIDStore.EnsureClaudeDeviceID(ctx, accountID, canonical); dbErr == nil && ensured != "" {
						if cached.ClientID != ensured {
							cached.ClientID = ensured
						}
						cached.DeviceIDPersisted = true
						needWrite = true
						logger.LegacyPrintf("service.identity", "Backfilled claude_device_id to DB for account %d: %s", accountID, ensured)
					} else if dbErr != nil {
						logger.LegacyPrintf("service.identity", "Warning: failed to backfill claude_device_id to DB for account %d: %v", accountID, dbErr)
					}
				}
			} else if strings.TrimSpace(cached.ClientID) == "" || (s.deviceIDStore != nil && accountID > 0) {
				// Redis 中 ClientID 为空或非 64 位 hex（且启用了 DB 持久化）时，通过 DB 原子补齐标准值。
				candidate := generateClientID()
				if s.deviceIDStore != nil && accountID > 0 {
					if ensured, dbErr := s.deviceIDStore.EnsureClaudeDeviceID(ctx, accountID, candidate); dbErr == nil && ensured != "" {
						cached.ClientID = ensured
						cached.DeviceIDPersisted = true
						needWrite = true
					} else {
						logger.LegacyPrintf("service.identity", "Warning: failed to ensure claude_device_id in DB for account %d: %v", accountID, dbErr)
						cached.ClientID = deriveDeterministicClaudeDeviceID(accountID)
						return s.finalizeCachedFingerprintWithoutCacheWrite(accountID, cached, profile, headers), nil
					}
				} else {
					cached.ClientID = candidate
					needWrite = true
				}
			}
		}
		return s.finalizeCachedFingerprint(ctx, accountID, cached, profile, headers, needWrite), nil
	}

	// 分支 C：Redis 真实错误（非 redis.Nil）—— 严禁随机生成 ClientID，也严禁把降级值写库或写脏缓存。
	if !isIdentityCacheMiss(cached, err) {
		logger.LegacyPrintf("service.identity", "Warning: failed to get fingerprint from cache for account %d: %v", accountID, err)
		fp := s.createFingerprintFromHeaders(headers, profile)
		switch {
		case persistedID != "":
			fp.ClientID = persistedID
		case s.deviceIDStore != nil && accountID > 0:
			if dbID, dbErr := s.deviceIDStore.GetClaudeDeviceID(ctx, accountID); dbErr == nil && dbID != "" {
				fp.ClientID = dbID
			} else {
				if dbErr != nil {
					logger.LegacyPrintf("service.identity", "Warning: failed to read claude_device_id from DB during cache outage for account %d: %v", accountID, dbErr)
				}
				fp.ClientID = deriveDeterministicClaudeDeviceID(accountID)
			}
		default:
			fp.ClientID = deriveDeterministicClaudeDeviceID(accountID)
		}
		fp.UpdatedAt = time.Now().Unix()
		return fp, nil
	}

	// 分支 B：Redis 未命中（redis.Nil / 空），创建新指纹并持久化 device_id。
	clientUA := strings.TrimSpace(headers.Get("User-Agent"))
	if !isAcceptableFingerprintUserAgent(clientUA) && clientUA != "" {
		logger.LegacyPrintf("service.identity",
			"Rejected fingerprint user-agent for account %d: %q (malformed or implausible version)",
			accountID, clientUA)
	}
	fp := s.createFingerprintFromHeaders(headers, profile)

	dbFallbackDegraded := false
	switch {
	case persistedID != "":
		fp.ClientID = persistedID
		if hasPersistedDBKey {
			fp.DeviceIDPersisted = true
		} else if s.deviceIDStore != nil && accountID > 0 {
			if canonical, ok := CanonicalClaudeDeviceID(persistedID); ok {
				if ensured, dbErr := s.deviceIDStore.EnsureClaudeDeviceID(ctx, accountID, canonical); dbErr == nil && ensured != "" {
					fp.ClientID = ensured
					fp.DeviceIDPersisted = true
				} else if dbErr != nil {
					logger.LegacyPrintf("service.identity", "Warning: failed to backfill legacy device_id on cache miss for account %d: %v", accountID, dbErr)
				}
			}
		}
	case s.deviceIDStore != nil && accountID > 0:
		candidate := generateClientID()
		if ensured, dbErr := s.deviceIDStore.EnsureClaudeDeviceID(ctx, accountID, candidate); dbErr == nil && ensured != "" {
			fp.ClientID = ensured
			fp.DeviceIDPersisted = true
		} else {
			logger.LegacyPrintf("service.identity", "Warning: failed to persist claude_device_id for account %d: %v (falling back to deterministic device_id)", accountID, dbErr)
			fp.ClientID = deriveDeterministicClaudeDeviceID(accountID)
			dbFallbackDegraded = true
		}
	default:
		fp.ClientID = generateClientID()
	}
	fp.UpdatedAt = time.Now().Unix()

	// DB 写入失败触发确定性降级时不写入 Redis，避免将未落库降级值固化 7 天；待 DB 恢复后自动落库。
	if dbFallbackDegraded || s.cache == nil {
		return fp, nil
	}

	// 保存到缓存（7天TTL，每24小时自动续期）；优先用 SET NX 防止多实例冷启动互相覆盖。
	if nxCache, ok := s.cache.(fingerprintNXCache); ok {
		created, setErr := nxCache.SetFingerprintNX(ctx, accountID, fp)
		if setErr != nil {
			logger.LegacyPrintf("service.identity", "Warning: failed to cache fingerprint (SET NX) for account %d: %v", accountID, setErr)
		} else if !created {
			if winner, getErr := s.cache.GetFingerprint(ctx, accountID); getErr == nil && winner != nil {
				if (persistedID != "" || fp.DeviceIDPersisted) && winner.ClientID != fp.ClientID {
					// DB 持久化的 device_id 为唯一权威，纠正竞态落入 Redis 的非权威值。
					if err := s.cache.SetFingerprint(ctx, accountID, fp); err != nil {
						logger.LegacyPrintf("service.identity", "Warning: failed to reconcile fingerprint cache for account %d: %v", accountID, err)
					}
				} else {
					return winner, nil
				}
			}
		}
	} else {
		if setErr := s.cache.SetFingerprint(ctx, accountID, fp); setErr != nil {
			logger.LegacyPrintf("service.identity", "Warning: failed to cache fingerprint for account %d: %v", accountID, setErr)
		}
	}

	logger.LegacyPrintf("service.identity", "Created new fingerprint for account %d with client_id: %s", accountID, fp.ClientID)
	return fp, nil
}

func (s *IdentityService) finalizeCachedFingerprint(
	ctx context.Context,
	accountID int64,
	cached *Fingerprint,
	profile claude.VersionProfile,
	headers http.Header,
	needWrite bool,
) *Fingerprint {
	needWrite = s.applyCachedFingerprintMutations(accountID, cached, profile, headers, needWrite)
	if !needWrite && time.Since(time.Unix(cached.UpdatedAt, 0)) > 24*time.Hour {
		// 距上次写入超过24小时，续期TTL
		needWrite = true
	}
	if needWrite && s.cache != nil {
		cached.UpdatedAt = time.Now().Unix()
		if err := s.cache.SetFingerprint(ctx, accountID, cached); err != nil {
			logger.LegacyPrintf("service.identity", "Warning: failed to refresh fingerprint for account %d: %v", accountID, err)
		}
	}
	return cached
}

func (s *IdentityService) finalizeCachedFingerprintWithoutCacheWrite(
	accountID int64,
	cached *Fingerprint,
	profile claude.VersionProfile,
	headers http.Header,
) *Fingerprint {
	_ = s.applyCachedFingerprintMutations(accountID, cached, profile, headers, false)
	return cached
}

func (s *IdentityService) applyCachedFingerprintMutations(
	accountID int64,
	cached *Fingerprint,
	profile claude.VersionProfile,
	headers http.Header,
	needWrite bool,
) bool {
	clientUA := strings.TrimSpace(headers.Get("User-Agent"))
	uaAcceptable := isAcceptableFingerprintUserAgent(clientUA)
	sanitizedClientUA := clientUA
	if uaAcceptable {
		sanitizedClientUA, _ = sanitizeClaudeCLIUserAgent(clientUA)
	}

	// 只在真正阻止了一次写入时记录，便于定位污染源，同时避免被毒化客户端的
	// 高频重试刷屏（无重置头的 429 会落到 5 秒兜底冷却，重试相当密集）。
	if !uaAcceptable && clientUA != "" && isNewerVersion(clientUA, cached.UserAgent) {
		logger.LegacyPrintf("service.identity",
			"Rejected fingerprint user-agent for account %d: %q (malformed or implausible version)",
			accountID, clientUA)
	}

	if !isAcceptableFingerprintUserAgent(cached.UserAgent) {
		// 自愈：缓存中已是畸形/哨兵 UA（本次加固之前写入的）。指纹在活跃账号上
		// 懒续期后近乎永不过期，且系统内没有重置入口——不在读取时纠正，存量被
		// 毒化的账号就只能靠手工删 Redis 键恢复。
		poisoned := cached.UserAgent
		if uaAcceptable {
			mergeHeadersIntoFingerprint(cached, headers)
		} else {
			cached.UserAgent = profile.UserAgent()
		}
		needWrite = true
		logger.LegacyPrintf("service.identity",
			"Replaced malformed cached fingerprint for account %d: %q -> %q",
			accountID, poisoned, cached.UserAgent)
	} else {
		// 存量自愈：清洗 Redis 中已被第三方 harness / agent-sdk 后缀毒化的 claude-cli UA
		//（如 "claude-cli/2.1.334 (external, t3-code, agent-sdk/0.3.321)"），立即写回标准形态。
		if sanitizedCached, healed := sanitizeClaudeCLIUserAgent(cached.UserAgent); healed {
			poisoned := cached.UserAgent
			cached.UserAgent = sanitizedCached
			needWrite = true
			logger.LegacyPrintf("service.identity",
				"Sanitized poisoned cached fingerprint for account %d: %q -> %q",
				accountID, poisoned, cached.UserAgent)
		}

		if uaAcceptable && isClaudeCLIUserAgent(sanitizedClientUA) && !isClaudeCLIUserAgent(cached.UserAgent) {
			// 缓存里的身份不是 claude-cli（首次请求来自 curl / SDK 探针，形态合法所以
			// 不会被上面的自愈逻辑拦下），而当前客户端是真 CLI：整体换成客户端的。
			// 否则账号会永久用 curl/x.y 的 UA 和 SDK 默认 stainless 值出站。
			oldUA := cached.UserAgent
			mergeHeadersIntoFingerprint(cached, headers)
			needWrite = true
			logger.LegacyPrintf("service.identity",
				"Replaced non-CLI cached fingerprint for account %d: %q -> %q", accountID, oldUA, cached.UserAgent)
		} else if uaAcceptable && isNewerVersion(sanitizedClientUA, cached.UserAgent) {
			// 客户端送来更新版本时的常规升级：merge 语义 — 仅更新请求中实际携带的字段，
			// 保留缓存值，避免缺失的头被硬编码默认值覆盖（如新 CLI 版本 + 旧 SDK 默认值的不一致）
			mergeHeadersIntoFingerprint(cached, headers)
			needWrite = true
			logger.LegacyPrintf("service.identity", "Updated fingerprint for account %d: %s (merge update)", accountID, cached.UserAgent)
		}
	}

	// 版本钉住（pin）：heal 与 healthy 两条缓存命中路径共同的后置条件，作用在
	// 上面的客户端常规升级之后。此处 cached.UserAgent 已经过形态清洗，因此 changed
	// 仅在版本段被抬升（或非 claude-cli 被替换）时为 true，对应连带同步 stainless。
	if pinnedUA, changed := pinUserAgentVersion(cached.UserAgent, profile.Version); changed {
		logger.LegacyPrintf("service.identity",
			"Pinned cached fingerprint claude-cli version for account %d: %s -> %s", accountID, cached.UserAgent, pinnedUA)
		cached.UserAgent = pinnedUA
		needWrite = true
		if profile.StainlessPackageVersion != "" && cached.StainlessPackageVersion != profile.StainlessPackageVersion {
			cached.StainlessPackageVersion = profile.StainlessPackageVersion
		}
		if profile.StainlessRuntimeVersion != "" && cached.StainlessRuntimeVersion != profile.StainlessRuntimeVersion {
			cached.StainlessRuntimeVersion = profile.StainlessRuntimeVersion
		}
	}

	return needWrite
}

// isClaudeCLIUserAgent 判断 UA 是否来自 Claude Code CLI 本体。
func isClaudeCLIUserAgent(ua string) bool {
	return strings.HasPrefix(strings.TrimSpace(ua), "claude-cli/")
}

// createFingerprintFromHeaders 从请求头创建指纹
func (s *IdentityService) createFingerprintFromHeaders(headers http.Header, profile claude.VersionProfile) *Fingerprint {
	fp := &Fingerprint{}

	// 获取User-Agent：只接受形态合法且版本合理的值，否则回退默认指纹。
	// 首次创建同样是持久化写入，必须清洗第三方 harness / agent-sdk 后缀后再钉住版本。
	if ua := strings.TrimSpace(headers.Get("User-Agent")); isAcceptableFingerprintUserAgent(ua) {
		ua, _ = sanitizeClaudeCLIUserAgent(ua)
		fp.UserAgent, _ = pinUserAgentVersion(ua, profile.Version)
	} else {
		fp.UserAgent = profile.UserAgent()
	}

	// 获取x-stainless-*头，如果没有则使用默认值。
	// Lang / OS / Arch 是机器属性，客户端的更真实，保留；
	// Package / Runtime 版本是客户端版本属性，必须跟着 profile 走。
	df := defaultFingerprintFor(profile)
	fp.StainlessLang = getHeaderOrDefault(headers, "X-Stainless-Lang", df.StainlessLang)
	fp.StainlessOS = getHeaderOrDefault(headers, "X-Stainless-OS", df.StainlessOS)
	fp.StainlessArch = getHeaderOrDefault(headers, "X-Stainless-Arch", df.StainlessArch)
	fp.StainlessRuntime = getHeaderOrDefault(headers, "X-Stainless-Runtime", df.StainlessRuntime)
	fp.StainlessPackageVersion = df.StainlessPackageVersion
	fp.StainlessRuntimeVersion = df.StainlessRuntimeVersion

	return fp
}

// mergeHeadersIntoFingerprint 将请求头中实际存在的字段合并到现有指纹中（用于版本升级场景）
// 关键语义：请求中有的字段 → 用新值覆盖；缺失的头 → 保留缓存中的已有值
// 与 createFingerprintFromHeaders 的区别：后者用于首次创建，缺失头回退到 defaultFingerprint；
// 本函数用于升级更新，缺失头保留缓存值，避免将已知的真实值退化为硬编码默认值
func mergeHeadersIntoFingerprint(fp *Fingerprint, headers http.Header) {
	// User-Agent：版本升级的触发条件，写入前必须清洗第三方 harness / agent-sdk 后缀
	if ua := strings.TrimSpace(headers.Get("User-Agent")); ua != "" {
		ua, _ = sanitizeClaudeCLIUserAgent(ua)
		fp.UserAgent = ua
	}
	// X-Stainless-* 头：仅在请求中实际携带时才更新，否则保留缓存值
	mergeHeader(headers, "X-Stainless-Lang", &fp.StainlessLang)
	mergeHeader(headers, "X-Stainless-Package-Version", &fp.StainlessPackageVersion)
	mergeHeader(headers, "X-Stainless-OS", &fp.StainlessOS)
	mergeHeader(headers, "X-Stainless-Arch", &fp.StainlessArch)
	mergeHeader(headers, "X-Stainless-Runtime", &fp.StainlessRuntime)
	mergeHeader(headers, "X-Stainless-Runtime-Version", &fp.StainlessRuntimeVersion)
}

// mergeHeader 如果请求头中存在该字段则更新目标值，否则保留原值
func mergeHeader(headers http.Header, key string, target *string) {
	if v := headers.Get(key); v != "" {
		*target = v
	}
}

// getHeaderOrDefault 获取header值，如果不存在则返回默认值
func getHeaderOrDefault(headers http.Header, key, defaultValue string) string {
	if v := headers.Get(key); v != "" {
		return v
	}
	return defaultValue
}

// ApplyFingerprint 将指纹应用到请求头（覆盖原有的x-stainless-*头）
// 使用 setHeaderRaw 保持原始大小写（如 X-Stainless-OS 而非 X-Stainless-Os）
func (s *IdentityService) ApplyFingerprint(req *http.Request, fp *Fingerprint) {
	if fp == nil {
		return
	}

	// 设置user-agent（纵深防御：即使调用方直接传入未清洗的 Fingerprint，也禁止透传第三方 harness 后缀）
	if fp.UserAgent != "" {
		ua, _ := sanitizeClaudeCLIUserAgent(fp.UserAgent)
		setHeaderRaw(req.Header, "User-Agent", ua)
	}

	// 设置x-stainless-*头（保持与 claude.DefaultHeaders() 一致的大小写）
	if fp.StainlessLang != "" {
		setHeaderRaw(req.Header, "X-Stainless-Lang", fp.StainlessLang)
	}
	if fp.StainlessPackageVersion != "" {
		setHeaderRaw(req.Header, "X-Stainless-Package-Version", fp.StainlessPackageVersion)
	}
	if fp.StainlessOS != "" {
		setHeaderRaw(req.Header, "X-Stainless-OS", fp.StainlessOS)
	}
	if fp.StainlessArch != "" {
		setHeaderRaw(req.Header, "X-Stainless-Arch", fp.StainlessArch)
	}
	if fp.StainlessRuntime != "" {
		setHeaderRaw(req.Header, "X-Stainless-Runtime", fp.StainlessRuntime)
	}
	if fp.StainlessRuntimeVersion != "" {
		setHeaderRaw(req.Header, "X-Stainless-Runtime-Version", fp.StainlessRuntimeVersion)
	}
}

// RewriteUserID 重写body中的metadata.user_id
// 支持旧拼接格式和新 JSON 格式的 user_id 解析，也支持对非标准 metadata.user_id（如 "user-123"）
// 做强制归一化，不再原样透传给 OAuth 上游。
// 当 accountUUID 为空时，输出中的 account_uuid 写 ""，不跳过 device_id 统一与 session_id 重写。
//
// 重要：此函数使用 sjson.SetBytes 保留其他字段的原始字节，
// 避免重新序列化导致 thinking 块等内容被修改。
func (s *IdentityService) RewriteUserID(body []byte, accountID int64, accountUUID, cachedClientID, fingerprintUA string) ([]byte, error) {
	if len(body) == 0 || cachedClientID == "" {
		return body, nil
	}
	accountUUID = strings.TrimSpace(accountUUID)

	metadata := gjson.GetBytes(body, "metadata")
	if !metadata.Exists() || metadata.Type == gjson.Null {
		return body, nil
	}
	if !strings.HasPrefix(strings.TrimSpace(metadata.Raw), "{") {
		return body, nil
	}

	userIDResult := metadata.Get("user_id")
	if !userIDResult.Exists() || userIDResult.Type == gjson.Null {
		return body, nil
	}
	var (
		rawUserID string
		parsed    *ParsedUserID
	)
	if userIDResult.Type == gjson.String {
		rawUserID = userIDResult.String()
		if strings.TrimSpace(rawUserID) == "" {
			return body, nil
		}
		parsed = ParseMetadataUserID(rawUserID)
	} else {
		rawUserID = strings.TrimSpace(userIDResult.Raw)
		if rawUserID == "" {
			return body, nil
		}
	}

	// 生成新的session hash:
	// - 标准格式：SHA256(accountID::sessionTail) -> UUID格式
	// - 非标准格式（如 "user-123"）：SHA256(accountID::raw::<rawUserID>) -> UUID格式，强制归一化
	var seed string
	if parsed != nil {
		seed = fmt.Sprintf("%d::%s", accountID, parsed.SessionID)
	} else {
		seed = fmt.Sprintf("%d::raw::%s", accountID, rawUserID)
	}
	newSessionHash := generateUUIDFromSeed(seed)

	// 根据客户端版本选择输出格式
	version := ExtractCLIVersion(fingerprintUA)
	newUserID := FormatMetadataUserID(cachedClientID, accountUUID, newSessionHash, version)
	if userIDResult.Type == gjson.String && newUserID == rawUserID {
		return body, nil
	}

	newBody, err := sjson.SetBytes(body, "metadata.user_id", newUserID)
	if err != nil {
		return body, nil
	}
	return newBody, nil
}

// hashOutboundSessionKey 将逻辑客户端会话键规范化为固定长度的 64 位小写 hex 缓存键。
func hashOutboundSessionKey(clientSessionKey string) string {
	sum := sha256.Sum256([]byte("sub2api:claude-outbound-session:v1:" + clientSessionKey))
	return hex.EncodeToString(sum[:])
}

func hashOutboundMessageOwnerKey(apiKeyID int64, messageID string) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("sub2api:claude-outbound-msg-owner:v1:ak:%d|msg:%s", apiKeyID, strings.TrimSpace(messageID))))
	return hex.EncodeToString(sum[:])
}

func hashResponsesSessionAnchorKey(apiKeyID int64, responseID string) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("sub2api:claude-responses-anchor:v1:ak:%d|resp:%s", apiKeyID, strings.TrimSpace(responseID))))
	return hex.EncodeToString(sum[:])
}

// ObserveOutboundSession 在选路/开局阶段读取当前客户端会话的共享绑定（expectedAccountID / expectedGen）。
func (s *IdentityService) ObserveOutboundSession(ctx context.Context, clientSessionKey string) (*OutboundSessionBinding, error) {
	if s == nil {
		return nil, nil
	}
	clientSessionKey = strings.TrimSpace(clientSessionKey)
	if clientSessionKey == "" {
		return nil, nil
	}
	cacheKey := hashOutboundSessionKey(clientSessionKey)
	if s.cache == nil {
		return GetOutboundSessionBindingInMemory(&s.localSessionsMu, s.localSessions, cacheKey), nil
	}
	return s.cache.GetOutboundSessionBinding(ctx, cacheKey)
}

// RecordOutboundMessageOwner 记录某 Anthropic OAuth 上游响应产出的 assistant msg_... 归属账号，
// 供后续 messages / count_tokens / chat / responses 请求校验 previous_message_id 归属（R2-5）。
func (s *IdentityService) RecordOutboundMessageOwner(ctx context.Context, apiKeyID int64, messageID string, accountID int64) {
	if s == nil || accountID <= 0 {
		return
	}
	messageID = strings.TrimSpace(messageID)
	if messageID == "" {
		return
	}
	msgKey := hashOutboundMessageOwnerKey(apiKeyID, messageID)
	if s.cache == nil {
		s.localSessionsMu.Lock()
		if s.localMessageOwner == nil {
			s.localMessageOwner = make(map[string]int64)
		}
		s.localMessageOwner[msgKey] = accountID
		s.localSessionsMu.Unlock()
		return
	}
	if err := s.cache.SetOutboundMessageAccount(ctx, msgKey, accountID, outboundSessionBindingTTL); err != nil {
		logger.LegacyPrintf("service.identity", "Warning: failed to record outbound message owner for account %d: %v", accountID, err)
	}
}

// GetOutboundMessageOwner 查询 assistant msg_... 在当前 API Key 下的归属账号。
func (s *IdentityService) GetOutboundMessageOwner(ctx context.Context, apiKeyID int64, messageID string) (int64, bool, error) {
	if s == nil {
		return 0, false, nil
	}
	messageID = strings.TrimSpace(messageID)
	if messageID == "" {
		return 0, false, nil
	}
	msgKey := hashOutboundMessageOwnerKey(apiKeyID, messageID)
	if s.cache == nil {
		s.localSessionsMu.Lock()
		defer s.localSessionsMu.Unlock()
		accID, ok := s.localMessageOwner[msgKey]
		return accID, ok, nil
	}
	return s.cache.GetOutboundMessageAccount(ctx, msgKey)
}

// RecordResponsesSessionAnchor 记录 Responses 响应 ID 到根会话键的映射（受 API Key 范围隔离，R2-6 / R3-6）。
// 共享缓存写入失败时返回包裹 ErrOutboundSessionUnavailable 的错误，由调用方在暴露 response.id 前 fail-closed。
func (s *IdentityService) RecordResponsesSessionAnchor(ctx context.Context, apiKeyID int64, responseID, rootSessionKey string) error {
	if s == nil {
		return nil
	}
	responseID = strings.TrimSpace(responseID)
	rootSessionKey = strings.TrimSpace(rootSessionKey)
	if responseID == "" || rootSessionKey == "" {
		return nil
	}
	anchorKey := hashResponsesSessionAnchorKey(apiKeyID, responseID)
	if s.cache == nil {
		s.localSessionsMu.Lock()
		if s.localRespAnchors == nil {
			s.localRespAnchors = make(map[string]string)
		}
		s.localRespAnchors[anchorKey] = rootSessionKey
		s.localSessionsMu.Unlock()
		return nil
	}
	if err := s.cache.SetResponsesSessionAnchor(ctx, anchorKey, rootSessionKey, outboundSessionBindingTTL); err != nil {
		logger.LegacyPrintf("service.identity", "Error: failed to record responses session anchor: %v", err)
		return fmt.Errorf("%w: record responses session anchor: %w", ErrOutboundSessionUnavailable, err)
	}
	return nil
}

// LookupResponsesSessionAnchor 按当前 API Key 范围反查 previous_response_id 对应的根会话键（R2-6）。
func (s *IdentityService) LookupResponsesSessionAnchor(ctx context.Context, apiKeyID int64, responseID string) (string, bool, error) {
	if s == nil {
		return "", false, nil
	}
	responseID = strings.TrimSpace(responseID)
	if responseID == "" {
		return "", false, nil
	}
	anchorKey := hashResponsesSessionAnchorKey(apiKeyID, responseID)
	if s.cache == nil {
		s.localSessionsMu.Lock()
		defer s.localSessionsMu.Unlock()
		rootKey, ok := s.localRespAnchors[anchorKey]
		return rootKey, ok, nil
	}
	return s.cache.GetResponsesSessionAnchor(ctx, anchorKey)
}

// ResolveOutboundSessionID 按客户端会话边界原子解析并持久化当前账号对应的出站 session_id：
//   - 同账号下不同客户端会话各自独立，绝不合流为同一个全局 UUID；
//   - 冷启动及绑定过期重连一律生成全新随机 UUID v4（不依赖静态哈希作为主绑定值），
//     从根源杜绝绑定过期回切 A 复活旧确定性 UUID；
//   - 同客户端会话在同一账号上连续多轮仅 EXPIRE 续期，绝不覆写 JSON 绑定；
//   - 只要发生账号切换（stored.account_id != currentAccountID，含 A->B 与 A->B->A）
//     或显式 forceRotate=true，单条原子操作递增代次并写入全新随机 UUID v4；
//   - Redis 共享存储发生真实故障时 fail-closed 返回 ErrOutboundSessionUnavailable，
//     绝不静默退回旧确定性 UUID 或发出未落库漂移 UUID。
func (s *IdentityService) ResolveOutboundSessionID(
	ctx context.Context,
	account *Account,
	clientSessionKey string,
	forceRotate bool,
) (OutboundSessionResolution, error) {
	return s.ResolveOutboundSessionIDWithOptions(ctx, account, clientSessionKey, OutboundSessionResolveOptions{
		ForceRotate: forceRotate,
	})
}

// ResolveOutboundSessionIDWithOptions 支持代次 CAS 校验（ExpectedAccountID / ExpectedGen）与冷启动起始代次（InitialGen）。
func (s *IdentityService) ResolveOutboundSessionIDWithOptions(
	ctx context.Context,
	account *Account,
	clientSessionKey string,
	opts OutboundSessionResolveOptions,
) (OutboundSessionResolution, error) {
	initialGen := opts.InitialGen
	if initialGen <= 0 {
		initialGen = 1
	}
	if account == nil || account.ID <= 0 {
		return OutboundSessionResolution{
			SessionID:       generateRandomUUID(),
			Gen:             initialGen,
			VersionToken:    generateRandomUUID(),
			AccountSwitched: opts.ForceRotate || initialGen > 1,
		}, nil
	}
	clientSessionKey = strings.TrimSpace(clientSessionKey)
	if clientSessionKey == "" {
		// 无显式会话标识的匿名请求按请求隔离：每次分配一次性随机 UUID v4，不与其他无 SID 请求合流。
		return OutboundSessionResolution{
			SessionID:       generateRandomUUID(),
			Gen:             initialGen,
			VersionToken:    generateRandomUUID(),
			AccountSwitched: opts.ForceRotate || initialGen > 1,
		}, nil
	}

	initialUUID := generateRandomUUID()
	rotatedUUID := generateRandomUUID()
	if rotatedUUID == initialUUID {
		rotatedUUID = generateRandomUUID()
	}
	cacheKey := hashOutboundSessionKey(clientSessionKey)

	// 纯内存单测路径（未注入缓存实现）：使用进程内 mutex 维持与 Redis Lua 完全等价的原子绑定语义。
	if s.cache == nil {
		s.localSessionsMu.Lock()
		if s.localSessions == nil {
			s.localSessions = make(map[string]*OutboundSessionBinding)
		}
		res, err := ResolveAndBindOutboundSessionInMemory(nil, s.localSessions, cacheKey, account.ID, initialUUID, rotatedUUID, opts)
		s.localSessionsMu.Unlock()
		if err != nil {
			return OutboundSessionResolution{}, err
		}
		return *res, nil
	}

	res, err := s.cache.ResolveAndBindOutboundSession(ctx, cacheKey, account.ID, initialUUID, rotatedUUID, opts, outboundSessionBindingTTL)
	if err != nil {
		if errors.Is(err, ErrOutboundSessionConflict) {
			slog.Debug("outbound_session_cas_conflict",
				"account_id", account.ID,
				"expected_account_id", opts.ExpectedAccountID,
				"expected_gen", opts.ExpectedGen,
				"error", err,
			)
			return OutboundSessionResolution{}, err
		}
		logger.LegacyPrintf("service.identity", "Error: failed to atomically resolve outbound session binding for account %d: %v", account.ID, err)
		return OutboundSessionResolution{}, fmt.Errorf("%w: %w", ErrOutboundSessionUnavailable, err)
	}
	if res == nil || !IsValidOutboundSessionID(res.SessionID) || !IsValidOutboundVersionToken(res.VersionToken) {
		return OutboundSessionResolution{}, fmt.Errorf("%w: empty or invalid outbound session resolution", ErrOutboundSessionUnavailable)
	}
	if res.AccountSwitched {
		slog.Debug("outbound_session_rotated_on_account_switch",
			"account_id", account.ID,
			"force_rotate", opts.ForceRotate,
			"gen", res.Gen,
			"new_session_id", res.SessionID,
		)
	}
	return *res, nil
}

// RewriteUserIDWithSession 使用调用方已解析好的出站 sessionID 写入或补齐 body.metadata.user_id，
// 无论入站 body 缺失 metadata、metadata 为 null/非对象、user_id 为空/null 或非标准格式，
// 均统一写入标准 FormatMetadataUserID(cachedClientID, accountUUID, sessionID, version)，
// 同时保持顶层字段顺序与 thinking 块字节不被破坏。
func (s *IdentityService) RewriteUserIDWithSession(body []byte, accountUUID, cachedClientID, fingerprintUA, sessionID string) ([]byte, error) {
	sessionID = strings.TrimSpace(sessionID)
	if len(body) == 0 || cachedClientID == "" || sessionID == "" {
		return body, nil
	}
	accountUUID = strings.TrimSpace(accountUUID)

	version := ExtractCLIVersion(fingerprintUA)
	newUserID := FormatMetadataUserID(cachedClientID, accountUUID, sessionID, version)

	metadata := gjson.GetBytes(body, "metadata")
	if !metadata.Exists() || metadata.Type == gjson.Null || !strings.HasPrefix(strings.TrimSpace(metadata.Raw), "{") {
		raw, err := marshalAnthropicMetadata(newUserID)
		if err != nil {
			return body, nil
		}
		newBody, err := sjson.SetRawBytes(body, "metadata", raw)
		if err != nil {
			return body, nil
		}
		return newBody, nil
	}

	userIDResult := metadata.Get("user_id")
	if userIDResult.Exists() && userIDResult.Type == gjson.String && userIDResult.String() == newUserID {
		return body, nil
	}

	newBody, err := sjson.SetBytes(body, "metadata.user_id", newUserID)
	if err != nil {
		return body, nil
	}
	return newBody, nil
}

// RewriteUserIDWithMasking 重写 body 中的 metadata.user_id，并按客户端会话边界隔离出站 session_id：
//   - 同一账号下不同客户端会话各自获得独立的出站 UUID，不再合流为单个账号级全局 UUID；
//   - 同一客户端会话在同一账号上连续多轮稳定复用同一 UUID；
//   - 一旦发生账号切换（跨请求 A->B / A->B->A 或同请求 failover），立即生成全新随机 UUID v4。
//
// 重要：此函数使用 sjson.SetBytes 保留其他字段的原始字节，
// 避免重新序列化导致 thinking 块等内容被修改。
func (s *IdentityService) RewriteUserIDWithMasking(ctx context.Context, body []byte, account *Account, accountUUID, cachedClientID, fingerprintUA string) ([]byte, error) {
	if account == nil || len(body) == 0 || cachedClientID == "" {
		return body, nil
	}
	accountUUID = strings.TrimSpace(accountUUID)

	metadata := gjson.GetBytes(body, "metadata")
	if !metadata.Exists() || metadata.Type == gjson.Null {
		return body, nil
	}
	if !strings.HasPrefix(strings.TrimSpace(metadata.Raw), "{") {
		return body, nil
	}

	userIDResult := metadata.Get("user_id")
	if !userIDResult.Exists() || userIDResult.Type == gjson.Null {
		return body, nil
	}
	var (
		rawUserID string
		parsed    *ParsedUserID
	)
	if userIDResult.Type == gjson.String {
		rawUserID = userIDResult.String()
		if strings.TrimSpace(rawUserID) == "" {
			return body, nil
		}
		parsed = ParseMetadataUserID(rawUserID)
	} else {
		rawUserID = strings.TrimSpace(userIDResult.Raw)
		if rawUserID == "" {
			return body, nil
		}
	}

	var clientSessionKey string
	if parsed != nil && strings.TrimSpace(parsed.SessionID) != "" {
		clientSessionKey = "sess:" + strings.TrimSpace(parsed.SessionID)
	} else {
		clientSessionKey = "uid_raw:" + rawUserID
	}

	forceRotate := false
	if prevAcc, ok := PrevAttemptedAccountIDFromContext(ctx); ok {
		forceRotate = prevAcc != 0 && prevAcc != account.ID
	} else if sw, ok := AccountSwitchCountFromContext(ctx); ok && sw > 0 {
		forceRotate = true
	}
	resolution, err := s.ResolveOutboundSessionID(ctx, account, clientSessionKey, forceRotate)
	if err != nil {
		return nil, err
	}

	version := ExtractCLIVersion(fingerprintUA)
	newUserID := FormatMetadataUserID(cachedClientID, accountUUID, resolution.SessionID, version)
	slog.Debug("session_id_masking_applied",
		"account_id", account.ID,
		"account_switched", resolution.AccountSwitched,
		"before", rawUserID,
		"after", newUserID,
	)
	if userIDResult.Type == gjson.String && newUserID == rawUserID {
		return body, nil
	}

	newBody, setErr := sjson.SetBytes(body, "metadata.user_id", newUserID)
	if setErr != nil {
		return body, nil
	}
	return newBody, nil
}

// generateRandomUUID 生成随机 UUID v4 格式字符串
func generateRandomUUID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		// fallback: 使用时间戳生成
		h := sha256.Sum256([]byte(fmt.Sprintf("%d", time.Now().UnixNano())))
		b = h[:16]
	}

	// 设置 UUID v4 版本和变体位
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80

	return fmt.Sprintf("%x-%x-%x-%x-%x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// generateClientID 生成64位十六进制客户端ID（32字节随机数）
func generateClientID() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		// 极罕见的情况，使用时间戳+固定值作为fallback
		logger.LegacyPrintf("service.identity", "Warning: crypto/rand.Read failed: %v, using fallback", err)
		// 使用SHA256(当前纳秒时间)作为fallback
		h := sha256.Sum256([]byte(fmt.Sprintf("%d", time.Now().UnixNano())))
		return hex.EncodeToString(h[:])
	}
	return hex.EncodeToString(b)
}

// generateUUIDFromSeed 从种子生成确定性UUID v4格式字符串
func generateUUIDFromSeed(seed string) string {
	hash := sha256.Sum256([]byte(seed))
	bytes := hash[:16]

	// 设置UUID v4版本和变体位
	bytes[6] = (bytes[6] & 0x0f) | 0x40
	bytes[8] = (bytes[8] & 0x3f) | 0x80

	return fmt.Sprintf("%x-%x-%x-%x-%x",
		bytes[0:4], bytes[4:6], bytes[6:8], bytes[8:10], bytes[10:16])
}

// parseUserAgentVersion 解析user-agent版本号
// 例如：claude-cli/2.1.2 -> (2, 1, 2)
func parseUserAgentVersion(ua string) (major, minor, patch int, ok bool) {
	// 匹配 xxx/x.y.z 格式
	matches := userAgentVersionRegex.FindStringSubmatch(ua)
	if len(matches) != 4 {
		return 0, 0, 0, false
	}
	major, _ = strconv.Atoi(matches[1])
	minor, _ = strconv.Atoi(matches[2])
	patch, _ = strconv.Atoi(matches[3])
	return major, minor, patch, true
}

// extractProduct 提取 User-Agent 中 "/" 前的产品名
// 例如：claude-cli/2.1.22 (external, cli) -> "claude-cli"
func extractProduct(ua string) string {
	if idx := strings.Index(ua, "/"); idx > 0 {
		return strings.ToLower(ua[:idx])
	}
	return ""
}

// isNewerVersion 比较版本号，判断newUA是否比cachedUA更新
// 要求产品名一致（防止浏览器 UA 如 Mozilla/5.0 误判为更新版本）
func isNewerVersion(newUA, cachedUA string) bool {
	// 校验产品名一致性
	newProduct := extractProduct(newUA)
	cachedProduct := extractProduct(cachedUA)
	if newProduct == "" || cachedProduct == "" || newProduct != cachedProduct {
		return false
	}

	newMajor, newMinor, newPatch, newOk := parseUserAgentVersion(newUA)
	cachedMajor, cachedMinor, cachedPatch, cachedOk := parseUserAgentVersion(cachedUA)

	if !newOk || !cachedOk {
		return false
	}

	// 比较版本号
	if newMajor > cachedMajor {
		return true
	}
	if newMajor < cachedMajor {
		return false
	}

	if newMinor > cachedMinor {
		return true
	}
	if newMinor < cachedMinor {
		return false
	}

	return newPatch > cachedPatch
}
