package service

import (
	"encoding/json"
	"regexp"
	"strings"
)

// NewMetadataFormatMinVersion is the minimum Claude Code version that uses
// JSON-formatted metadata.user_id instead of the legacy concatenated string.
const NewMetadataFormatMinVersion = "2.1.78"

// ParsedUserID represents the components extracted from a metadata.user_id value.
type ParsedUserID struct {
	DeviceID    string // 64-char hex (or arbitrary client id)
	AccountUUID string // may be empty
	SessionID   string // UUID
	IsNewFormat bool   // true if the original was JSON format
}

// legacyUserIDRegex matches the legacy user_id format:
//
//	user_{64hex}_account_{optional_uuid}_session_{uuid}
var legacyUserIDRegex = regexp.MustCompile(`^user_([a-fA-F0-9]{64})_account_([a-fA-F0-9-]*)_session_([a-fA-F0-9-]{36})$`)

// partialLegacyUserIDWithAccountRegex matches partial legacy metadata.user_id values that carry
// an explicit Claude session_id even when the user_<64hex> device_id prefix is missing or invalid.
var partialLegacyUserIDWithAccountRegex = regexp.MustCompile(`^(?:user_(.*?)_)?_?account_([a-fA-F0-9-]*)_session_([^\s]+)$`)

// partialLegacyUserIDSessionSuffixRegex matches partial legacy metadata.user_id values carrying
// a Claude UUID session suffix (e.g. "user_bad_session_<uuid>", "_session_<uuid>", "session_<uuid>")
// while keeping genuine opaque user IDs (e.g. "custom-opaque-user-42", "alice_session_1") distinct.
var partialLegacyUserIDSessionSuffixRegex = regexp.MustCompile(`^(?:user_.*)?_?session_([a-fA-F0-9-]{36})$`)

// jsonUserID is the JSON structure for the new metadata.user_id format.
type jsonUserID struct {
	DeviceID    string `json:"device_id"`
	AccountUUID string `json:"account_uuid"`
	SessionID   string `json:"session_id"`
}

// ParseMetadataUserID parses a metadata.user_id string in either format.
// Returns nil if the input cannot be parsed.
func ParseMetadataUserID(raw string) *ParsedUserID {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}

	// Try JSON format first (starts with '{')
	if raw[0] == '{' {
		var j jsonUserID
		if err := json.Unmarshal([]byte(raw), &j); err != nil {
			return nil
		}
		if strings.TrimSpace(j.DeviceID) == "" || strings.TrimSpace(j.SessionID) == "" {
			return nil
		}
		return &ParsedUserID{
			DeviceID:    j.DeviceID,
			AccountUUID: j.AccountUUID,
			SessionID:   j.SessionID,
			IsNewFormat: true,
		}
	}

	// Try legacy format
	matches := legacyUserIDRegex.FindStringSubmatch(raw)
	if matches == nil {
		return nil
	}
	return &ParsedUserID{
		DeviceID:    matches[1],
		AccountUUID: matches[2],
		SessionID:   matches[3],
		IsNewFormat: false,
	}
}

// ParseStructuredMetadataSession detects structured Claude metadata.user_id payloads carrying a
// non-empty session_id even when device_id is missing/invalid or the embedded JSON object is
// malformed/truncated (R3-4), while returning nil for genuine opaque user IDs (plain strings or
// JSON objects without a top-level non-empty string session_id).
func ParseStructuredMetadataSession(raw string) *ParsedUserID {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	if parsed := ParseMetadataUserID(raw); parsed != nil {
		return parsed
	}
	if raw[0] == '{' {
		var obj map[string]any
		if err := json.Unmarshal([]byte(raw), &obj); err == nil && obj != nil {
			if sidVal, ok := obj["session_id"].(string); ok {
				if sid := sanitizeSessionID(sidVal); sid != "" {
					dev, _ := obj["device_id"].(string)
					acc, _ := obj["account_uuid"].(string)
					return &ParsedUserID{
						DeviceID:    strings.TrimSpace(dev),
						AccountUUID: strings.TrimSpace(acc),
						SessionID:   sid,
						IsNewFormat: true,
					}
				}
			}
			return nil
		}
		return extractMalformedJSONMetadataSession(raw)
	}
	if m := partialLegacyUserIDWithAccountRegex.FindStringSubmatch(raw); m != nil {
		if sid := sanitizeSessionID(m[3]); sid != "" {
			return &ParsedUserID{
				DeviceID:    strings.TrimSpace(m[1]),
				AccountUUID: strings.TrimSpace(m[2]),
				SessionID:   sid,
				IsNewFormat: false,
			}
		}
	}
	if m := partialLegacyUserIDSessionSuffixRegex.FindStringSubmatch(raw); m != nil {
		if sid := sanitizeSessionID(m[1]); sid != "" {
			return &ParsedUserID{
				SessionID:   sid,
				IsNewFormat: false,
			}
		}
	}
	return nil
}

func scanJSONStringLiteral(s string, start int) (int, bool) {
	if start >= len(s) || s[start] != '"' {
		return start, false
	}
	for i := start + 1; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
			if i >= len(s) {
				return len(s), false
			}
		case '"':
			return i + 1, true
		}
	}
	return len(s), false
}

func skipJSONSpaces(s string, i int) int {
	for i < len(s) {
		switch s[i] {
		case ' ', '\t', '\r', '\n':
			i++
		default:
			return i
		}
	}
	return i
}

// extractMalformedJSONMetadataSession scans a malformed/truncated JSON object string starting with '{'
// for a complete top-level string "session_id" field (while respecting JSON string literals and nesting
// depth so string contents and nested objects are never misclassified as top-level metadata keys).
func extractMalformedJSONMetadataSession(raw string) *ParsedUserID {
	if len(raw) == 0 || raw[0] != '{' {
		return nil
	}
	var (
		sid   string
		dev   string
		acc   string
		depth int
	)
	for i := 1; i < len(raw); {
		switch raw[i] {
		case '"':
			end, ok := scanJSONStringLiteral(raw, i)
			if !ok {
				i = len(raw)
				break
			}
			var key string
			keyValid := json.Unmarshal([]byte(raw[i:end]), &key) == nil
			j := skipJSONSpaces(raw, end)
			if j < len(raw) && raw[j] == ':' {
				v := skipJSONSpaces(raw, j+1)
				if v < len(raw) && raw[v] == '"' {
					vend, vok := scanJSONStringLiteral(raw, v)
					if !vok {
						i = len(raw)
						break
					}
					if depth == 0 && keyValid {
						var val string
						if json.Unmarshal([]byte(raw[v:vend]), &val) == nil {
							switch key {
							case "session_id":
								if cleaned := sanitizeSessionID(val); cleaned != "" {
									sid = cleaned
								}
							case "device_id":
								dev = strings.TrimSpace(val)
							case "account_uuid":
								acc = strings.TrimSpace(val)
							}
						}
					}
					i = vend
					continue
				}
				i = j + 1
				continue
			}
			i = end
		case '{', '[':
			depth++
			i++
		case '}', ']':
			if depth > 0 {
				depth--
			}
			i++
		default:
			i++
		}
	}
	if sid == "" {
		return nil
	}
	return &ParsedUserID{
		DeviceID:    dev,
		AccountUUID: acc,
		SessionID:   sid,
		IsNewFormat: true,
	}
}

// FormatMetadataUserID builds a metadata.user_id string in the format
// appropriate for the given CLI version. Components are the rewritten values
// (not necessarily the originals).
func FormatMetadataUserID(deviceID, accountUUID, sessionID, uaVersion string) string {
	if IsNewMetadataFormatVersion(uaVersion) {
		b, _ := json.Marshal(jsonUserID{
			DeviceID:    deviceID,
			AccountUUID: accountUUID,
			SessionID:   sessionID,
		})
		return string(b)
	}
	// Legacy format
	return "user_" + deviceID + "_account_" + accountUUID + "_session_" + sessionID
}

// IsNewMetadataFormatVersion returns true if the given CLI version uses the
// new JSON metadata.user_id format (>= 2.1.78).
//
// 空版本按新格式处理：所有仍受支持的客户端（>= 2.1.7x）都用 JSON 形状，
// 而旧拼接格式只在更老的版本上出现。伪装路径取不到版本时用旧格式，会与
// User-Agent 里声明的新版本自相矛盾。
func IsNewMetadataFormatVersion(version string) bool {
	if version == "" {
		return true
	}
	return CompareVersions(version, NewMetadataFormatMinVersion) >= 0
}

// ExtractCLIVersion extracts the Claude Code version from a User-Agent string.
// Returns "" if the UA doesn't match the expected pattern.
func ExtractCLIVersion(ua string) string {
	matches := claudeCodeUAVersionPattern.FindStringSubmatch(ua)
	if len(matches) >= 2 {
		return matches[1]
	}
	return ""
}
