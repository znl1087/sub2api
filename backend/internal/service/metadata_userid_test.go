//go:build unit

package service

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

// ============ ParseMetadataUserID Tests ============

func TestParseMetadataUserID_LegacyFormat_WithoutAccountUUID(t *testing.T) {
	raw := "user_a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2_account__session_123e4567-e89b-12d3-a456-426614174000"
	parsed := ParseMetadataUserID(raw)
	require.NotNil(t, parsed)
	require.Equal(t, "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2", parsed.DeviceID)
	require.Equal(t, "", parsed.AccountUUID)
	require.Equal(t, "123e4567-e89b-12d3-a456-426614174000", parsed.SessionID)
	require.False(t, parsed.IsNewFormat)
}

func TestParseMetadataUserID_LegacyFormat_WithAccountUUID(t *testing.T) {
	raw := "user_a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2_account_550e8400-e29b-41d4-a716-446655440000_session_123e4567-e89b-12d3-a456-426614174000"
	parsed := ParseMetadataUserID(raw)
	require.NotNil(t, parsed)
	require.Equal(t, "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2", parsed.DeviceID)
	require.Equal(t, "550e8400-e29b-41d4-a716-446655440000", parsed.AccountUUID)
	require.Equal(t, "123e4567-e89b-12d3-a456-426614174000", parsed.SessionID)
	require.False(t, parsed.IsNewFormat)
}

func TestParseMetadataUserID_JSONFormat_WithoutAccountUUID(t *testing.T) {
	raw := `{"device_id":"d61f76d0aabbccdd00112233445566778899aabbccddeeff0011223344556677","account_uuid":"","session_id":"c72554f2-1234-5678-abcd-123456789abc"}`
	parsed := ParseMetadataUserID(raw)
	require.NotNil(t, parsed)
	require.Equal(t, "d61f76d0aabbccdd00112233445566778899aabbccddeeff0011223344556677", parsed.DeviceID)
	require.Equal(t, "", parsed.AccountUUID)
	require.Equal(t, "c72554f2-1234-5678-abcd-123456789abc", parsed.SessionID)
	require.True(t, parsed.IsNewFormat)
}

func TestParseMetadataUserID_JSONFormat_WithAccountUUID(t *testing.T) {
	raw := `{"device_id":"d61f76d0aabbccdd00112233445566778899aabbccddeeff0011223344556677","account_uuid":"550e8400-e29b-41d4-a716-446655440000","session_id":"c72554f2-1234-5678-abcd-123456789abc"}`
	parsed := ParseMetadataUserID(raw)
	require.NotNil(t, parsed)
	require.Equal(t, "d61f76d0aabbccdd00112233445566778899aabbccddeeff0011223344556677", parsed.DeviceID)
	require.Equal(t, "550e8400-e29b-41d4-a716-446655440000", parsed.AccountUUID)
	require.Equal(t, "c72554f2-1234-5678-abcd-123456789abc", parsed.SessionID)
	require.True(t, parsed.IsNewFormat)
}

func TestParseMetadataUserID_InvalidInputs(t *testing.T) {
	tests := []struct {
		name string
		raw  string
	}{
		{"empty string", ""},
		{"whitespace only", "   "},
		{"random text", "not-a-valid-user-id"},
		{"partial legacy format", "session_123e4567-e89b-12d3-a456-426614174000"},
		{"invalid JSON", `{"device_id":}`},
		{"JSON missing device_id", `{"account_uuid":"","session_id":"c72554f2-1234-5678-abcd-123456789abc"}`},
		{"JSON missing session_id", `{"device_id":"d61f76d0aabbccdd00112233445566778899aabbccddeeff0011223344556677","account_uuid":""}`},
		{"JSON empty device_id", `{"device_id":"","account_uuid":"","session_id":"c72554f2-1234-5678-abcd-123456789abc"}`},
		{"JSON whitespace device_id", `{"device_id":"   ","account_uuid":"","session_id":"c72554f2-1234-5678-abcd-123456789abc"}`},
		{"JSON empty session_id", `{"device_id":"d61f76d0aabbccdd00112233445566778899aabbccddeeff0011223344556677","account_uuid":"","session_id":""}`},
		{"JSON whitespace session_id", `{"device_id":"d61f76d0aabbccdd00112233445566778899aabbccddeeff0011223344556677","account_uuid":"","session_id":"  "}`},
		{"legacy format short hex", "user_a1b2c3d4_account__session_123e4567-e89b-12d3-a456-426614174000"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Nil(t, ParseMetadataUserID(tt.raw), "should return nil for: %s", tt.raw)
		})
	}
}

func TestParseStructuredMetadataSession(t *testing.T) {
	const sid = "c72554f2-1234-5678-abcd-123456789abc"

	structuredCases := []struct {
		name    string
		raw     string
		wantSID string
		wantAcc string
	}{
		{"json_missing_device", `{"account_uuid":"","session_id":"` + sid + `"}`, sid, ""},
		{"json_session_only", `{"session_id":"` + sid + `"}`, sid, ""},
		{"json_empty_device_with_acc", `{"device_id":"","account_uuid":"acc-1","session_id":"` + sid + `"}`, sid, "acc-1"},
		{"json_escaped_session_key", `{"account_uuid":"","ses\u0073ion_id":"` + sid + `"}`, sid, ""},
		{"json_malformed_missing_brace", `{"account_uuid":"","session_id":"` + sid + `"`, sid, ""},
		{"json_malformed_with_uuid_missing_brace", `{"account_uuid":"40f94a1d-8f5a-42fa-bb33-b86cf6ec722b","session_id":"` + sid + `"`, sid, "40f94a1d-8f5a-42fa-bb33-b86cf6ec722b"},
		{"json_malformed_nonstring_device_missing_brace", `{"device_id":123,"session_id":"` + sid + `"`, sid, ""},
		{"json_malformed_escaped_key_missing_brace", `{"ses\u0073ion_id":"` + sid + `"`, sid, ""},
		{"json_malformed_trailing_truncated_field", `{"account_uuid":"acc-3","session_id":"` + sid + `","extra":`, sid, "acc-3"},
		{"legacy_short_device", "user_a1b2c3d4_account__session_" + sid, sid, ""},
		{"legacy_empty_device", "user__account_acc-2_session_" + sid, sid, "acc-2"},
		{"legacy_leading_account", "_account__session_" + sid, sid, ""},
		{"legacy_session_suffix", "_session_" + sid, sid, ""},
		{"legacy_bare_session_uuid", "session_" + sid, sid, ""},
	}
	for _, tc := range structuredCases {
		t.Run("structured/"+tc.name, func(t *testing.T) {
			require.Nil(t, ParseMetadataUserID(tc.raw), "partial structured metadata must not satisfy strict ParseMetadataUserID")
			got := ParseStructuredMetadataSession(tc.raw)
			require.NotNil(t, got)
			require.Equal(t, tc.wantSID, got.SessionID)
			require.Equal(t, tc.wantAcc, got.AccountUUID)
		})
	}

	opaqueCases := []string{
		"",
		"   ",
		"custom-opaque-user-42",
		"user-fixed",
		"tenant-a:user-99",
		"alice_session_1",
		`{"user":"opaque-42"}`,
		`{"account_uuid":"","session_id":"   "}`,
		`{"account_uuid":"","session_id":12345}`,
		`{"broken":`,
		`{"account_uuid":"","session_id":"unterminated`,
		`{"account_uuid":"","session_id":12345`,
		`{"account_uuid":"","session_id":"   "`,
		`{"note":"contains \"session_id\":\"` + sid + `\""`,
		`{"nested":{"session_id":"` + sid + `"}`,
	}
	for _, raw := range opaqueCases {
		t.Run("opaque/"+raw, func(t *testing.T) {
			require.Nil(t, ParseStructuredMetadataSession(raw), "genuine opaque or non-session user_id must return nil: %q", raw)
		})
	}
}

func TestParseMetadataUserID_HexCaseInsensitive(t *testing.T) {
	// Legacy format should accept both upper and lower case hex
	rawUpper := "user_A1B2C3D4E5F6A1B2C3D4E5F6A1B2C3D4E5F6A1B2C3D4E5F6A1B2C3D4E5F6A1B2_account__session_123e4567-e89b-12d3-a456-426614174000"
	parsed := ParseMetadataUserID(rawUpper)
	require.NotNil(t, parsed, "legacy format should accept uppercase hex")
	require.Equal(t, "A1B2C3D4E5F6A1B2C3D4E5F6A1B2C3D4E5F6A1B2C3D4E5F6A1B2C3D4E5F6A1B2", parsed.DeviceID)
}

// ============ FormatMetadataUserID Tests ============

func TestFormatMetadataUserID_LegacyVersion(t *testing.T) {
	result := FormatMetadataUserID("deadbeef"+"00112233445566778899aabbccddeeff0011223344556677", "acc-uuid", "sess-uuid", "2.1.77")
	require.Equal(t, "user_deadbeef00112233445566778899aabbccddeeff0011223344556677_account_acc-uuid_session_sess-uuid", result)
}

func TestFormatMetadataUserID_NewVersion(t *testing.T) {
	result := FormatMetadataUserID("deadbeef"+"00112233445566778899aabbccddeeff0011223344556677", "acc-uuid", "sess-uuid", "2.1.78")
	require.Equal(t, `{"device_id":"deadbeef00112233445566778899aabbccddeeff0011223344556677","account_uuid":"acc-uuid","session_id":"sess-uuid"}`, result)
}

func TestFormatMetadataUserID_EmptyVersion_UsesJSON(t *testing.T) {
	// The fork treats an unknown version as the JSON shape: every supported
	// client sends JSON, and the legacy form only appears on older builds.
	result := FormatMetadataUserID("deadbeef"+"00112233445566778899aabbccddeeff0011223344556677", "", "sess-uuid", "")
	require.Equal(t, `{"device_id":"deadbeef00112233445566778899aabbccddeeff0011223344556677","account_uuid":"","session_id":"sess-uuid"}`, result)
}

func TestFormatMetadataUserID_EmptyAccountUUID(t *testing.T) {
	// Legacy format with empty account UUID → double underscore
	result := FormatMetadataUserID("deadbeef"+"00112233445566778899aabbccddeeff0011223344556677", "", "sess-uuid", "2.1.22")
	require.Contains(t, result, "_account__session_")

	// New format with empty account UUID → empty string in JSON
	result = FormatMetadataUserID("deadbeef"+"00112233445566778899aabbccddeeff0011223344556677", "", "sess-uuid", "2.1.78")
	require.Contains(t, result, `"account_uuid":""`)
}

// ============ IsNewMetadataFormatVersion Tests ============

func TestIsNewMetadataFormatVersion(t *testing.T) {
	tests := []struct {
		version string
		want    bool
	}{
		{"", true}, // unknown version means JSON (fork: see IsNewMetadataFormatVersion)
		{"2.1.77", false},
		{"2.1.78", true},
		{"2.1.79", true},
		{"2.2.0", true},
		{"3.0.0", true},
		{"2.0.100", false},
		{"1.9.99", false},
	}
	for _, tt := range tests {
		t.Run(tt.version, func(t *testing.T) {
			require.Equal(t, tt.want, IsNewMetadataFormatVersion(tt.version))
		})
	}
}

// ============ Round-trip Tests ============

func TestParseFormat_RoundTrip_Legacy(t *testing.T) {
	deviceID := "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2"
	accountUUID := "550e8400-e29b-41d4-a716-446655440000"
	sessionID := "123e4567-e89b-12d3-a456-426614174000"

	formatted := FormatMetadataUserID(deviceID, accountUUID, sessionID, "2.1.22")
	parsed := ParseMetadataUserID(formatted)
	require.NotNil(t, parsed)
	require.Equal(t, deviceID, parsed.DeviceID)
	require.Equal(t, accountUUID, parsed.AccountUUID)
	require.Equal(t, sessionID, parsed.SessionID)
	require.False(t, parsed.IsNewFormat)
}

func TestParseFormat_RoundTrip_JSON(t *testing.T) {
	deviceID := "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2"
	accountUUID := "550e8400-e29b-41d4-a716-446655440000"
	sessionID := "123e4567-e89b-12d3-a456-426614174000"

	formatted := FormatMetadataUserID(deviceID, accountUUID, sessionID, "2.1.78")
	parsed := ParseMetadataUserID(formatted)
	require.NotNil(t, parsed)
	require.Equal(t, deviceID, parsed.DeviceID)
	require.Equal(t, accountUUID, parsed.AccountUUID)
	require.Equal(t, sessionID, parsed.SessionID)
	require.True(t, parsed.IsNewFormat)
}

func TestParseFormat_RoundTrip_EmptyAccountUUID(t *testing.T) {
	deviceID := "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2"
	sessionID := "123e4567-e89b-12d3-a456-426614174000"

	// Legacy round-trip with empty account UUID
	formatted := FormatMetadataUserID(deviceID, "", sessionID, "2.1.22")
	parsed := ParseMetadataUserID(formatted)
	require.NotNil(t, parsed)
	require.Equal(t, deviceID, parsed.DeviceID)
	require.Equal(t, "", parsed.AccountUUID)
	require.Equal(t, sessionID, parsed.SessionID)

	// JSON round-trip with empty account UUID
	formatted = FormatMetadataUserID(deviceID, "", sessionID, "2.1.78")
	parsed = ParseMetadataUserID(formatted)
	require.NotNil(t, parsed)
	require.Equal(t, deviceID, parsed.DeviceID)
	require.Equal(t, "", parsed.AccountUUID)
	require.Equal(t, sessionID, parsed.SessionID)
	require.True(t, parsed.IsCanonical)
}

func extractTestRawMetadataSession(t *testing.T, metadata string) *claudeOAuthRawSessionIdentity {
	t.Helper()
	body, err := json.Marshal(map[string]any{
		"metadata": map[string]string{"user_id": metadata},
		"messages": []map[string]string{{"role": "user", "content": "first turn"}},
	})
	require.NoError(t, err)
	return ExtractRawOAuthSessionIdentity(nil, body, nil)
}

func TestParseMetadataUserID_Round7ColdProofUnambiguity(t *testing.T) {
	device := strings.Repeat("a", 64)
	const accountUUID = "4a87cb11-3db6-4fdf-8222-ff28740bf19a"
	const otherUUID = "99999999-3db6-4fdf-8222-ff28740bf19a"
	const sid = "review-device-field-session"
	const sid2 = "review-device-field-session-2"

	account := &Account{ID: 1, Extra: map[string]any{
		"account_uuid":         accountUUID,
		ClaudeDeviceIDExtraKey: device,
	}}

	tests := []struct {
		name          string
		raw           string
		wantParsed    bool
		wantCanonical bool
		wantKey       string
		wantDevice    string
		wantStandard  bool
		wantColdAllow bool
	}{
		{
			name:          "canonical",
			raw:           fmt.Sprintf(`{"device_id":%q,"account_uuid":%q,"session_id":%q}`, device, accountUUID, sid),
			wantParsed:    true,
			wantCanonical: true,
			wantKey:       "ak:0|sess:" + sid,
			wantDevice:    device,
			wantStandard:  true,
			wantColdAllow: true,
		},
		{
			name:          "short_field",
			raw:           fmt.Sprintf(`{"device_id":"bad","account_uuid":%q,"session_id":%q}`, accountUUID, sid),
			wantParsed:    true,
			wantCanonical: true,
			wantKey:       "ak:0|sess:" + sid,
			wantDevice:    "",
			wantStandard:  false,
			wantColdAllow: false,
		},
		{
			name:          "null_field",
			raw:           fmt.Sprintf(`{"device_id":null,"account_uuid":%q,"session_id":%q}`, accountUUID, sid),
			wantParsed:    false,
			wantCanonical: false,
			wantKey:       "ak:0|sess:" + sid,
			wantDevice:    "",
			wantStandard:  false,
			wantColdAllow: false,
		},
		{
			name:          "final_duplicate_is_null",
			raw:           fmt.Sprintf(`{"device_id":%q,"account_uuid":%q,"session_id":%q,"device_id":null}`, device, accountUUID, sid),
			wantParsed:    false,
			wantCanonical: false,
			wantKey:       "ak:0|sess:" + sid,
			wantDevice:    "",
			wantStandard:  false,
			wantColdAllow: false,
		},
		{
			name:          "duplicate_device_bad_then_valid",
			raw:           fmt.Sprintf(`{"device_id":"bad","device_id":%q,"account_uuid":%q,"session_id":%q}`, device, accountUUID, sid),
			wantParsed:    true,
			wantCanonical: false,
			wantKey:       "ak:0|sess:" + sid,
			wantDevice:    "",
			wantStandard:  false,
			wantColdAllow: false,
		},
		{
			name:          "duplicate_case_folded_device_null",
			raw:           fmt.Sprintf(`{"device_id":%q,"Device_ID":null,"account_uuid":%q,"session_id":%q}`, device, accountUUID, sid),
			wantParsed:    false,
			wantCanonical: false,
			wantKey:       "ak:0|sess:" + sid,
			wantDevice:    "",
			wantStandard:  false,
			wantColdAllow: false,
		},
		{
			name:          "single_account_uuid_null",
			raw:           fmt.Sprintf(`{"device_id":%q,"account_uuid":null,"session_id":%q}`, device, sid),
			wantParsed:    true,
			wantCanonical: false,
			wantKey:       "ak:0|sess:" + sid,
			wantDevice:    "",
			wantStandard:  false,
			wantColdAllow: false,
		},
		{
			name:          "duplicate_account_uuid_null",
			raw:           fmt.Sprintf(`{"device_id":%q,"account_uuid":%q,"account_uuid":null,"session_id":%q}`, device, accountUUID, sid),
			wantParsed:    true,
			wantCanonical: false,
			wantKey:       "ak:0|sess:" + sid,
			wantDevice:    "",
			wantStandard:  false,
			wantColdAllow: false,
		},
		{
			name:          "duplicate_account_uuid_two_values",
			raw:           fmt.Sprintf(`{"device_id":%q,"account_uuid":%q,"account_uuid":%q,"session_id":%q}`, device, otherUUID, accountUUID, sid),
			wantParsed:    true,
			wantCanonical: false,
			wantKey:       "ak:0|sess:" + sid,
			wantDevice:    "",
			wantStandard:  false,
			wantColdAllow: false,
		},
		{
			name:          "duplicate_session_id",
			raw:           fmt.Sprintf(`{"device_id":%q,"account_uuid":%q,"session_id":%q,"session_id":%q}`, device, accountUUID, sid, sid2),
			wantParsed:    true,
			wantCanonical: false,
			wantKey:       "ak:0|sess:" + sid2,
			wantDevice:    "",
			wantStandard:  false,
			wantColdAllow: false,
		},
		{
			name:          "valid_case_folded_session_key",
			raw:           fmt.Sprintf(`{"device_id":%q,"account_uuid":%q,"Session_ID":%q}`, device, accountUUID, sid),
			wantParsed:    true,
			wantCanonical: false,
			wantKey:       "ak:0|sess:" + sid,
			wantDevice:    "",
			wantStandard:  false,
			wantColdAllow: false,
		},
		{
			name:          "valid_case_folded_device_key",
			raw:           fmt.Sprintf(`{"Device_ID":%q,"account_uuid":%q,"session_id":%q}`, device, accountUUID, sid),
			wantParsed:    true,
			wantCanonical: false,
			wantKey:       "ak:0|sess:" + sid,
			wantDevice:    "",
			wantStandard:  false,
			wantColdAllow: false,
		},
		{
			name:          "valid_case_folded_account_key",
			raw:           fmt.Sprintf(`{"device_id":%q,"Account_UUID":%q,"session_id":%q}`, device, accountUUID, sid),
			wantParsed:    true,
			wantCanonical: false,
			wantKey:       "ak:0|sess:" + sid,
			wantDevice:    "",
			wantStandard:  false,
			wantColdAllow: false,
		},
		{
			name:          "valid_missing_device_case_folded_session",
			raw:           fmt.Sprintf(`{"account_uuid":%q,"Session_ID":%q}`, accountUUID, sid),
			wantParsed:    false,
			wantCanonical: false,
			wantKey:       "ak:0|sess:" + sid,
			wantDevice:    "",
			wantStandard:  false,
			wantColdAllow: false,
		},
		{
			name:          "duplicate_session_ending_in_null",
			raw:           fmt.Sprintf(`{"device_id":%q,"account_uuid":%q,"session_id":%q,"session_id":null}`, device, accountUUID, sid),
			wantParsed:    false,
			wantCanonical: false,
			wantKey:       fmt.Sprintf(`ak:0|uid_raw:{"device_id":%q,"account_uuid":%q,"session_id":%q,"session_id":null}`, device, accountUUID, sid),
			wantDevice:    "",
			wantStandard:  false,
			wantColdAllow: false,
		},
		{
			name:          "genuine_opaque_string",
			raw:           "alice_session_1",
			wantParsed:    false,
			wantCanonical: false,
			wantKey:       "ak:0|uid_raw:alice_session_1",
			wantDevice:    "",
			wantStandard:  false,
			wantColdAllow: true,
		},
		{
			name:          "genuine_opaque_json",
			raw:           `{"user":"opaque-42"}`,
			wantParsed:    false,
			wantCanonical: false,
			wantKey:       `ak:0|uid_raw:{"user":"opaque-42"}`,
			wantDevice:    "",
			wantStandard:  false,
			wantColdAllow: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			parsed := ParseMetadataUserID(tc.raw)
			if tc.wantParsed {
				require.NotNil(t, parsed)
				require.Equal(t, tc.wantCanonical, parsed.IsCanonical)
			} else {
				require.Nil(t, parsed)
			}

			ident := extractTestRawMetadataSession(t, tc.raw)
			require.Equal(t, tc.wantKey, ident.ClientSessionKey)
			require.Equal(t, tc.wantDevice, ident.InboundDeviceID)
			require.Equal(t, tc.wantStandard, ident.HasStandardMetadataUserID)
			require.Equal(t, tc.wantColdAllow, isEligibleForColdStartPassthrough(ident, account, nil, false))
		})
	}
}

func TestParseStructuredMetadataSession_Round7MalformedRootBoundary(t *testing.T) {
	device := strings.Repeat("a", 64)
	const accountUUID = "4a87cb11-3db6-4fdf-8222-ff28740bf19a"
	const rootSID = "review-root-session"

	account := &Account{ID: 1, Extra: map[string]any{
		"account_uuid":         accountUUID,
		ClaudeDeviceIDExtraKey: device,
	}}

	validCaseFolded := fmt.Sprintf(`{"device_id":%q,"account_uuid":%q,"Session_ID":%q}`, device, accountUUID, rootSID)
	parsed := ParseMetadataUserID(validCaseFolded)
	require.NotNil(t, parsed)
	require.Equal(t, rootSID, parsed.SessionID)
	require.False(t, parsed.IsCanonical)

	rootSessionCases := []struct {
		name string
		raw  string
	}{
		{"missing_final_brace", fmt.Sprintf(`{"session_id":%q`, rootSID)},
		{"escaped_exact_key", fmt.Sprintf(`{"\u0073ession_id":%q`, rootSID)},
		{"escaped_case_folded_key", fmt.Sprintf(`{"\u0053ession_ID":%q`, rootSID)},
		{"missing_final_brace_case_folded", strings.TrimSuffix(validCaseFolded, "}")},
		{"valid_root_then_trailing_field_like_text", fmt.Sprintf(`{"session_id":%q} "session_id":"review-trailing-text"`, rootSID)},
		{"valid_root_then_second_json_object", fmt.Sprintf(`{"session_id":%q} {"session_id":"review-second-object"}`, rootSID)},
		{"complete_canonical_root_then_trailing_text", fmt.Sprintf(`{"device_id":%q,"account_uuid":%q,"session_id":%q} "session_id":"trailing"`, device, accountUUID, rootSID)},
		{"nested_session_id_ignored_before_root", fmt.Sprintf(`{"nested":{"session_id":"inner"},"session_id":%q`, rootSID)},
		{"nested_session_id_ignored_after_root", fmt.Sprintf(`{"session_id":%q,"nested":{"session_id":"inner"}`, rootSID)},
		{"braces_inside_string_do_not_close_root", fmt.Sprintf(`{"note":"} still root","session_id":%q`, rootSID)},
		{"nested_braces_in_string_and_trailing_text", fmt.Sprintf(`{"nested":{"text":"}}}","session_id":"inner"},"Session_ID":%q} "session_id":"trailing"`, rootSID)},
	}

	for _, tc := range rootSessionCases {
		t.Run(tc.name, func(t *testing.T) {
			require.False(t, json.Valid([]byte(tc.raw)))
			require.Nil(t, ParseMetadataUserID(tc.raw))

			recovered := ParseStructuredMetadataSession(tc.raw)
			require.NotNil(t, recovered)
			require.Equal(t, rootSID, recovered.SessionID)
			require.False(t, recovered.IsCanonical)

			ident := extractTestRawMetadataSession(t, tc.raw)
			require.Equal(t, "ak:0|sess:"+rootSID, ident.ClientSessionKey)
			require.False(t, ident.HasStandardMetadataUserID)
			require.False(t, isEligibleForColdStartPassthrough(ident, account, nil, false))
		})
	}

	t.Run("nested_session_id_only_ignored", func(t *testing.T) {
		raw := `{"nested":{"session_id":"inner"}}`
		require.Nil(t, ParseMetadataUserID(raw))
		require.Nil(t, ParseStructuredMetadataSession(raw))
		ident := extractTestRawMetadataSession(t, raw)
		require.Equal(t, "ak:0|uid_raw:"+raw, ident.ClientSessionKey)
		require.True(t, isEligibleForColdStartPassthrough(ident, account, nil, false))
	})

	t.Run("truncated_session_id_overwritten_by_null_disallows_cold_passthrough", func(t *testing.T) {
		raw := fmt.Sprintf(`{"session_id":%q,"session_id":null`, rootSID)
		require.Nil(t, ParseMetadataUserID(raw))
		require.Nil(t, ParseStructuredMetadataSession(raw))
		ident := extractTestRawMetadataSession(t, raw)
		require.False(t, ident.HasStandardMetadataUserID)
		require.False(t, isEligibleForColdStartPassthrough(ident, account, nil, false))
	})
}

func TestParseMetadataUserID_Round8OptionalNullAccountCompat(t *testing.T) {
	const sid = "11111111-1111-4111-8111-111111111111"
	const priorAccountUUID = "4a87cb11-3db6-4fdf-8222-ff28740bf19a"
	device := strings.Repeat("a", 64)

	accountEmptyUUIDMatchingDevice := &Account{
		ID:    1,
		Extra: map[string]any{ClaudeDeviceIDExtraKey: device},
	}
	accountMatchingUUIDAndDevice := &Account{
		ID: 2,
		Extra: map[string]any{
			"account_uuid":         priorAccountUUID,
			ClaudeDeviceIDExtraKey: device,
		},
	}

	compatCases := []struct {
		name          string
		raw           string
		wantCanonical bool
		wantColdAllow bool
	}{
		{
			name:          "omitted_account_uuid",
			raw:           fmt.Sprintf(`{"device_id":%q,"session_id":%q}`, device, sid),
			wantCanonical: true,
			wantColdAllow: true,
		},
		{
			name:          "null_account_uuid",
			raw:           fmt.Sprintf(`{"device_id":%q,"session_id":%q,"account_uuid":null}`, device, sid),
			wantCanonical: false,
			wantColdAllow: false,
		},
		{
			name:          "duplicate_account_uuid_cleared_by_null",
			raw:           fmt.Sprintf(`{"device_id":%q,"account_uuid":%q,"account_uuid":null,"session_id":%q}`, device, priorAccountUUID, sid),
			wantCanonical: false,
			wantColdAllow: false,
		},
	}

	for _, tc := range compatCases {
		t.Run(tc.name, func(t *testing.T) {
			parsed := ParseMetadataUserID(tc.raw)
			require.NotNil(t, parsed)
			require.Equal(t, device, parsed.DeviceID)
			require.Equal(t, "", parsed.AccountUUID)
			require.Equal(t, sid, parsed.SessionID)
			require.True(t, parsed.IsNewFormat)
			require.Equal(t, tc.wantCanonical, parsed.IsCanonical)

			singleTurnBody := chatMetaRequestBody(chatMetaQuote(t, tc.raw))

			t.Run("oauth_session_key_precedence_and_cold_gate", func(t *testing.T) {
				c := chatMetaContext(singleTurnBody)
				c.Request.Header.Set("X-Claude-Code-Session-Id", "differing-header-session")
				identity := ExtractRawOAuthSessionIdentity(c, singleTurnBody, nil)
				require.Equal(t, "ak:0|sess:"+sid, identity.ClientSessionKey)
				require.Equal(t, "", identity.InboundAccountUUID)
				require.Equal(t, tc.wantColdAllow, identity.HasStandardMetadataUserID)
				require.Equal(t, tc.wantColdAllow, isEligibleForColdStartPassthrough(identity, accountEmptyUUIDMatchingDevice, nil, false))
				require.False(t, isEligibleForColdStartPassthrough(identity, accountMatchingUUIDAndDevice, nil, false))
			})

			t.Run("sticky_hash_across_turns", func(t *testing.T) {
				svc := &GatewayService{}
				messageLists := []string{
					`[{"role":"user","content":"first turn"}]`,
					`[{"role":"user","content":"first turn"},{"role":"assistant","content":"reply"},{"role":"user","content":"next turn"}]`,
				}
				var hashes []string
				for _, messages := range messageLists {
					body := []byte(fmt.Sprintf(`{"model":"claude-sonnet-4-5","metadata":{"user_id":%q},"messages":%s}`, tc.raw, messages))
					request, err := ParseGatewayRequest(NewRequestBodyRef(body), PlatformAnthropic)
					require.NoError(t, err)
					request.SessionContext = &SessionContext{ClientIP: "192.0.2.10", APIKeyID: 42}
					hashes = append(hashes, svc.GenerateSessionHash(request))
				}
				require.Equal(t, []string{sid, sid}, hashes)
			})

			t.Run("api_key_chat_completions_preserves_metadata", func(t *testing.T) {
				upstream := chatMetaStreamUpstream()
				svc := &GatewayService{cfg: rawChatCompletionsTestConfig(), httpUpstream: upstream}
				apiKeyAccount := &Account{
					ID:          1,
					Platform:    PlatformAnthropic,
					Type:        AccountTypeAPIKey,
					Credentials: map[string]any{"api_key": "sk-test"},
				}
				_, err := svc.ForwardAsChatCompletions(context.Background(), chatMetaContext(singleTurnBody), apiKeyAccount, singleTurnBody, nil)
				require.NoError(t, err)
				require.Equal(t, tc.raw, gjson.GetBytes(upstream.lastBody, "metadata.user_id").String())
			})
		})
	}

	t.Run("invalid_account_uuid_types_and_required_null_fields_return_nil", func(t *testing.T) {
		invalidCases := []struct {
			name string
			raw  string
		}{
			{"account_uuid_number", fmt.Sprintf(`{"device_id":%q,"account_uuid":123,"session_id":%q}`, device, sid)},
			{"account_uuid_bool", fmt.Sprintf(`{"device_id":%q,"account_uuid":true,"session_id":%q}`, device, sid)},
			{"account_uuid_array", fmt.Sprintf(`{"device_id":%q,"account_uuid":[],"session_id":%q}`, device, sid)},
			{"account_uuid_object", fmt.Sprintf(`{"device_id":%q,"account_uuid":{},"session_id":%q}`, device, sid)},
			{"device_id_null", fmt.Sprintf(`{"device_id":null,"session_id":%q}`, sid)},
			{"session_id_null", fmt.Sprintf(`{"device_id":%q,"session_id":null}`, device)},
		}
		for _, tc := range invalidCases {
			t.Run(tc.name, func(t *testing.T) {
				require.Nil(t, ParseMetadataUserID(tc.raw))
				ident := extractTestRawMetadataSession(t, tc.raw)
				require.False(t, ident.HasStandardMetadataUserID)
				require.False(t, isEligibleForColdStartPassthrough(ident, accountEmptyUUIDMatchingDevice, nil, false))
			})
		}
	})
}
