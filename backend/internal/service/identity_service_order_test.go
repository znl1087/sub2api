package service

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

type identityCacheStub struct {
	mu               sync.Mutex
	maskedSessionID  string
	sessionBindings  map[string]*OutboundSessionBinding
	messageOwners    map[string]int64
	responsesAnchors map[string]string
}

func (s *identityCacheStub) GetFingerprint(_ context.Context, _ int64) (*Fingerprint, error) {
	return nil, nil
}
func (s *identityCacheStub) SetFingerprint(_ context.Context, _ int64, _ *Fingerprint) error {
	return nil
}
func (s *identityCacheStub) GetMaskedSessionID(_ context.Context, _ int64) (string, error) {
	return s.maskedSessionID, nil
}
func (s *identityCacheStub) SetMaskedSessionID(_ context.Context, _ int64, sessionID string) error {
	s.maskedSessionID = sessionID
	return nil
}
func (s *identityCacheStub) GetOutboundSessionBinding(_ context.Context, sessionKey string) (*OutboundSessionBinding, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return GetOutboundSessionBindingInMemory(nil, s.sessionBindings, sessionKey), nil
}
func (s *identityCacheStub) ResolveAndBindOutboundSession(
	_ context.Context,
	sessionKey string,
	accountID int64,
	initialUUID string,
	rotatedUUID string,
	opts OutboundSessionResolveOptions,
	_ time.Duration,
) (*OutboundSessionResolution, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.sessionBindings == nil {
		s.sessionBindings = make(map[string]*OutboundSessionBinding)
	}
	return ResolveAndBindOutboundSessionInMemory(nil, s.sessionBindings, sessionKey, accountID, initialUUID, rotatedUUID, opts)
}
func (s *identityCacheStub) SetOutboundMessageAccount(_ context.Context, messageKey string, accountID int64, _ time.Duration) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.messageOwners == nil {
		s.messageOwners = make(map[string]int64)
	}
	s.messageOwners[messageKey] = accountID
	return nil
}
func (s *identityCacheStub) GetOutboundMessageAccount(_ context.Context, messageKey string) (int64, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	accID, ok := s.messageOwners[messageKey]
	return accID, ok, nil
}
func (s *identityCacheStub) SetResponsesSessionAnchor(_ context.Context, anchorKey string, rootSessionKey string, _ time.Duration) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.responsesAnchors == nil {
		s.responsesAnchors = make(map[string]string)
	}
	s.responsesAnchors[anchorKey] = rootSessionKey
	return nil
}
func (s *identityCacheStub) GetResponsesSessionAnchor(_ context.Context, anchorKey string) (string, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	val, ok := s.responsesAnchors[anchorKey]
	return val, ok, nil
}

func TestIdentityService_RewriteUserID_PreservesTopLevelFieldOrder(t *testing.T) {
	cache := &identityCacheStub{}
	svc := NewIdentityService(cache)

	originalUserID := FormatMetadataUserID(
		"d61f76d0730d2b920763648949bad5c79742155c27037fc77ac3f9805cb90169",
		"",
		"7578cf37-aaca-46e4-a45c-71285d9dbb83",
		"2.1.78",
	)
	body := []byte(`{"alpha":1,"messages":[],"metadata":{"user_id":` + strconvQuote(originalUserID) + `},"max_tokens":64000,"thinking":{"type":"adaptive"},"output_config":{"effort":"high"},"stream":true}`)

	result, err := svc.RewriteUserID(body, 123, "acc-uuid", "client-xyz", "claude-cli/2.1.78 (external, cli)")
	require.NoError(t, err)
	resultStr := string(result)

	assertJSONTokenOrder(t, resultStr, `"alpha"`, `"messages"`, `"metadata"`, `"max_tokens"`, `"thinking"`, `"output_config"`, `"stream"`)
	require.NotContains(t, resultStr, originalUserID)
	require.Contains(t, resultStr, `"metadata":{"user_id":"`)
}

func TestIdentityService_RewriteUserIDWithMasking_PreservesTopLevelFieldOrder(t *testing.T) {
	const clientSess = "7578cf37-aaca-46e4-a45c-71285d9dbb83"
	const boundSess = "11111111-2222-4333-8444-555555555555"
	cache := &identityCacheStub{
		sessionBindings: map[string]*OutboundSessionBinding{
			hashOutboundSessionKey("sess:" + clientSess): {
				AccountID: 123,
				SessionID: boundSess,
			},
		},
	}
	svc := NewIdentityService(cache)

	originalUserID := FormatMetadataUserID(
		"d61f76d0730d2b920763648949bad5c79742155c27037fc77ac3f9805cb90169",
		"",
		clientSess,
		"2.1.78",
	)
	body := []byte(`{"alpha":1,"messages":[],"metadata":{"user_id":` + strconvQuote(originalUserID) + `},"max_tokens":64000,"thinking":{"type":"adaptive"},"output_config":{"effort":"high"},"stream":true}`)

	account := &Account{
		ID:       123,
		Platform: PlatformAnthropic,
		Type:     AccountTypeOAuth,
		Extra: map[string]any{
			"session_id_masking_enabled": true,
		},
	}

	result, err := svc.RewriteUserIDWithMasking(context.Background(), body, account, "acc-uuid", "client-xyz", "claude-cli/2.1.78 (external, cli)")
	require.NoError(t, err)
	resultStr := string(result)

	assertJSONTokenOrder(t, resultStr, `"alpha"`, `"messages"`, `"metadata"`, `"max_tokens"`, `"thinking"`, `"output_config"`, `"stream"`)
	require.Contains(t, resultStr, boundSess)
	require.True(t, strings.Contains(resultStr, `"metadata":{"user_id":"`))
}

func strconvQuote(v string) string {
	return `"` + strings.ReplaceAll(strings.ReplaceAll(v, `\`, `\\`), `"`, `\"`) + `"`
}
