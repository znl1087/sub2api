package service

import (
	"bytes"
	"encoding/json"
	"io"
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
	IsCanonical bool   // true when all recognized fields are unambiguous and use exact canonical form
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

// jsonMetadataStringField tracks sequential top-level member occurrences for one
// Claude metadata field using strict last-wins semantics (so a later null or
// non-string clears any earlier string value) while recording duplicate or
// non-canonical case occurrences.
type jsonMetadataStringField struct {
	count         int
	nonExactCount int
	lastIsString  bool
	lastIsNull    bool
	lastValue     string
}

func (f *jsonMetadataStringField) record(key, canonicalName string, isString, isNull bool, strVal string) {
	f.count++
	if key != canonicalName {
		f.nonExactCount++
	}
	f.lastIsString = isString
	f.lastIsNull = isNull
	if isString {
		f.lastValue = strVal
	} else {
		f.lastValue = ""
	}
}

func (f *jsonMetadataStringField) isExactSingleString() bool {
	return f.count == 1 && f.nonExactCount == 0 && f.lastIsString
}

type jsonMetadataFields struct {
	device  jsonMetadataStringField
	account jsonMetadataStringField
	session jsonMetadataStringField
}

func (f *jsonMetadataFields) record(key string, isString, isNull bool, strVal string) {
	switch {
	case strings.EqualFold(key, "device_id"):
		f.device.record(key, "device_id", isString, isNull, strVal)
	case strings.EqualFold(key, "account_uuid"):
		f.account.record(key, "account_uuid", isString, isNull, strVal)
	case strings.EqualFold(key, "session_id"):
		f.session.record(key, "session_id", isString, isNull, strVal)
	}
}

func (f *jsonMetadataFields) isCanonical() bool {
	return f.device.isExactSingleString() &&
		f.session.isExactSingleString() &&
		(f.account.count == 0 || f.account.isExactSingleString())
}

func (f *jsonMetadataFields) hasAnyKnownKey() bool {
	return f.device.count > 0 || f.account.count > 0 || f.session.count > 0
}

func (f *jsonMetadataFields) toPartialParsedUserID() *ParsedUserID {
	if f == nil || !f.session.lastIsString {
		return nil
	}
	sid := sanitizeSessionID(f.session.lastValue)
	if sid == "" {
		return nil
	}
	dev := ""
	if f.device.lastIsString {
		dev = strings.TrimSpace(f.device.lastValue)
	}
	acc := ""
	if f.account.lastIsString {
		acc = strings.TrimSpace(f.account.lastValue)
	}
	return &ParsedUserID{
		DeviceID:    dev,
		AccountUUID: acc,
		SessionID:   sid,
		IsNewFormat: true,
		IsCanonical: false,
	}
}

// parseJSONMetadataObject decodes a complete top-level JSON object member-by-member
// in wire order with strict last-wins semantics and zero trailing tokens.
func parseJSONMetadataObject(raw string) (*jsonMetadataFields, bool) {
	if raw == "" || raw[0] != '{' || !json.Valid([]byte(raw)) {
		return nil, false
	}
	dec := json.NewDecoder(strings.NewReader(raw))
	tok, err := dec.Token()
	if err != nil {
		return nil, false
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return nil, false
	}

	var fields jsonMetadataFields
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return nil, false
		}
		key, ok := keyTok.(string)
		if !ok {
			return nil, false
		}
		var rawVal json.RawMessage
		if err := dec.Decode(&rawVal); err != nil {
			return nil, false
		}
		trimmedVal := bytes.TrimSpace(rawVal)
		var (
			isString bool
			isNull   bool
			strVal   string
		)
		if len(trimmedVal) > 0 && trimmedVal[0] == '"' {
			if err := json.Unmarshal(trimmedVal, &strVal); err != nil {
				return nil, false
			}
			isString = true
		} else if bytes.Equal(trimmedVal, []byte("null")) {
			isNull = true
		}
		fields.record(key, isString, isNull, strVal)
	}

	endTok, err := dec.Token()
	if err != nil {
		return nil, false
	}
	endDelim, ok := endTok.(json.Delim)
	if !ok || endDelim != '}' {
		return nil, false
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, false
	}
	return &fields, true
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
		fields, ok := parseJSONMetadataObject(raw)
		if !ok {
			return nil
		}
		if !fields.device.lastIsString || strings.TrimSpace(fields.device.lastValue) == "" {
			return nil
		}
		if !fields.session.lastIsString || strings.TrimSpace(fields.session.lastValue) == "" {
			return nil
		}
		// Optional account_uuid may be omitted, a JSON string, or JSON null
		// (matching encoding/json decoding into a string field while clearing
		// any earlier value on duplicate account_uuid: null); explicit null
		// remains non-canonical (IsCanonical == false) so cold-start
		// passthrough is still rejected. Non-null non-string values fail.
		if fields.account.count > 0 && !fields.account.lastIsString && !fields.account.lastIsNull {
			return nil
		}
		return &ParsedUserID{
			DeviceID:    fields.device.lastValue,
			AccountUUID: fields.account.lastValue,
			SessionID:   fields.session.lastValue,
			IsNewFormat: true,
			IsCanonical: fields.isCanonical(),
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
		IsCanonical: true,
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
		fields, ok := parseJSONMetadataObject(raw)
		if !ok {
			fields = scanMalformedJSONMetadataObject(raw)
		}
		return fields.toPartialParsedUserID()
	}
	if m := partialLegacyUserIDWithAccountRegex.FindStringSubmatch(raw); m != nil {
		if sid := sanitizeSessionID(m[3]); sid != "" {
			return &ParsedUserID{
				DeviceID:    strings.TrimSpace(m[1]),
				AccountUUID: strings.TrimSpace(m[2]),
				SessionID:   sid,
				IsNewFormat: false,
				IsCanonical: false,
			}
		}
	}
	if m := partialLegacyUserIDSessionSuffixRegex.FindStringSubmatch(raw); m != nil {
		if sid := sanitizeSessionID(m[1]); sid != "" {
			return &ParsedUserID{
				SessionID:   sid,
				IsNewFormat: false,
				IsCanonical: false,
			}
		}
	}
	return nil
}

// hasStructuredClaudeMetadataJSON reports whether raw starts like a JSON object
// and contains at least one top-level Claude metadata field (device_id, account_uuid,
// or session_id, matched case-insensitively) within the root object.
func hasStructuredClaudeMetadataJSON(raw string) bool {
	raw = strings.TrimSpace(raw)
	if raw == "" || raw[0] != '{' {
		return false
	}
	fields, ok := parseJSONMetadataObject(raw)
	if !ok {
		fields = scanMalformedJSONMetadataObject(raw)
	}
	return fields != nil && fields.hasAnyKnownKey()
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

// scanMalformedJSONMetadataObject scans a malformed or truncated JSON object string starting
// with '{' strictly within the root object boundary, tracking container nesting depth and
// respecting JSON string literals/escapes so string contents and nested objects are never
// misclassified as top-level metadata keys and trailing text after the root '}' is never read.
func scanMalformedJSONMetadataObject(raw string) *jsonMetadataFields {
	if len(raw) == 0 || raw[0] != '{' {
		return nil
	}
	var fields jsonMetadataFields
	stack := []byte{'{'}

	for i := 1; i < len(raw) && len(stack) > 0; {
		switch raw[i] {
		case '"':
			end, ok := scanJSONStringLiteral(raw, i)
			if !ok {
				return &fields
			}
			// Only inspect top-level object members (depth == 1 inside root '{').
			if len(stack) != 1 || stack[0] != '{' {
				i = end
				continue
			}
			j := skipJSONSpaces(raw, end)
			if j >= len(raw) || raw[j] != ':' {
				i = end
				continue
			}
			var key string
			keyValid := json.Unmarshal([]byte(raw[i:end]), &key) == nil
			v := skipJSONSpaces(raw, j+1)
			if v < len(raw) && raw[v] == '"' {
				vend, vok := scanJSONStringLiteral(raw, v)
				if !vok {
					if keyValid {
						fields.record(key, false, false, "")
					}
					return &fields
				}
				if keyValid {
					var val string
					if json.Unmarshal([]byte(raw[v:vend]), &val) == nil {
						fields.record(key, true, false, val)
					} else {
						fields.record(key, false, false, "")
					}
				}
				i = vend
				continue
			}
			if keyValid {
				fields.record(key, false, false, "")
			}
			i = v
		case '{', '[':
			stack = append(stack, raw[i])
			i++
		case ']':
			if len(stack) > 1 && stack[len(stack)-1] == '[' {
				stack = stack[:len(stack)-1]
			}
			i++
		case '}':
			// Unwind any unclosed '[' inside the current '{' and close the enclosing '{'.
			for len(stack) > 0 {
				top := stack[len(stack)-1]
				stack = stack[:len(stack)-1]
				if top == '{' {
					break
				}
			}
			i++
		default:
			i++
		}
	}
	return &fields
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
