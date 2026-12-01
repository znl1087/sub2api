package repository

import (
	"context"
	"encoding/json"
	"regexp"
	"strings"
	"testing"

	"github.com/DATA-DOG/go-sqlmock"
	dbent "github.com/Wei-Shaw/sub2api/ent"
	"github.com/Wei-Shaw/sub2api/internal/service"
	"github.com/stretchr/testify/require"

	"entgo.io/ent/dialect"
	entsql "entgo.io/ent/dialect/sql"
)

func TestAccountRepo_GetClaudeDeviceID(t *testing.T) {
	validUpper := strings.Repeat("AB", 32)
	validLower := strings.ToLower(validUpper)

	t.Run("returns canonical lowercase 64-hex", func(t *testing.T) {
		db, mock, err := sqlmock.New()
		require.NoError(t, err)
		t.Cleanup(func() { _ = db.Close() })

		mock.ExpectQuery(regexp.QuoteMeta("SELECT COALESCE(extra ->> 'claude_device_id', '') FROM accounts WHERE id = $1 AND deleted_at IS NULL")).
			WithArgs(int64(10)).
			WillReturnRows(sqlmock.NewRows([]string{"device_id"}).AddRow(validUpper))

		repo := newAccountRepositoryWithSQL(nil, db, nil)
		got, err := repo.GetClaudeDeviceID(context.Background(), 10)
		require.NoError(t, err)
		require.Equal(t, validLower, got)
		require.NoError(t, mock.ExpectationsWereMet())
	})

	t.Run("returns empty string for invalid value", func(t *testing.T) {
		db, mock, err := sqlmock.New()
		require.NoError(t, err)
		t.Cleanup(func() { _ = db.Close() })

		mock.ExpectQuery(regexp.QuoteMeta("SELECT COALESCE(extra ->> 'claude_device_id', '') FROM accounts WHERE id = $1 AND deleted_at IS NULL")).
			WithArgs(int64(11)).
			WillReturnRows(sqlmock.NewRows([]string{"device_id"}).AddRow("not-a-valid-hex"))

		repo := newAccountRepositoryWithSQL(nil, db, nil)
		got, err := repo.GetClaudeDeviceID(context.Background(), 11)
		require.NoError(t, err)
		require.Empty(t, got)
		require.NoError(t, mock.ExpectationsWereMet())
	})
}

func TestAccountRepo_EnsureClaudeDeviceID_ConditionalWriteAndReturning(t *testing.T) {
	candidate := strings.Repeat("a1", 32)
	existingWinner := strings.Repeat("b2", 32)

	t.Run("writes when absent and returns winning value", func(t *testing.T) {
		db, mock, err := sqlmock.New()
		require.NoError(t, err)
		t.Cleanup(func() { _ = db.Close() })

		mock.ExpectQuery(`(?s)UPDATE accounts\s+SET extra = CASE.*claude_device_id.*jsonb_set.*WHERE id = \$2 AND deleted_at IS NULL\s+RETURNING COALESCE\(extra ->> 'claude_device_id', ''\)`).
			WithArgs(candidate, int64(21)).
			WillReturnRows(sqlmock.NewRows([]string{"device_id"}).AddRow(existingWinner))

		repo := newAccountRepositoryWithSQL(nil, db, nil)
		got, err := repo.EnsureClaudeDeviceID(context.Background(), 21, strings.ToUpper(candidate))
		require.NoError(t, err)
		require.Equal(t, existingWinner, got)
		require.NoError(t, mock.ExpectationsWereMet())
	})

	t.Run("rejects malformed candidate", func(t *testing.T) {
		repo := newAccountRepositoryWithSQL(nil, nil, nil)
		_, err := repo.EnsureClaudeDeviceID(context.Background(), 21, "short")
		require.Error(t, err)
	})
}

func TestAccountRepo_UpdateExtraAndBulkUpdate_StripClaudeDeviceID(t *testing.T) {
	t.Run("UpdateExtra strips claude_device_id and skips query if empty", func(t *testing.T) {
		db, mock, err := sqlmock.New()
		require.NoError(t, err)
		t.Cleanup(func() { _ = db.Close() })
		client := dbent.NewClient(dbent.Driver(entsql.OpenDB(dialect.Postgres, db)))
		t.Cleanup(func() { _ = client.Close() })

		repo := newAccountRepositoryWithSQL(client, db, nil)
		err = repo.UpdateExtra(context.Background(), 30, map[string]any{
			service.ClaudeDeviceIDExtraKey: strings.Repeat("c3", 32),
		})
		require.NoError(t, err)
		require.NoError(t, mock.ExpectationsWereMet())
	})

	t.Run("BulkUpdate strips claude_device_id from extra payload", func(t *testing.T) {
		exec := &recordingSQLExecutor{result: rowsAffectedResult(1)}
		repo := newAccountRepositoryWithSQL(nil, exec, nil)

		_, err := repo.BulkUpdate(context.Background(), []int64{31, 32}, service.AccountBulkUpdate{
			Extra: map[string]any{
				service.ClaudeDeviceIDExtraKey: strings.Repeat("d4", 32),
				"account_uuid":                 "acc-uuid-1",
			},
		})
		require.NoError(t, err)
		require.NotEmpty(t, exec.execArgs)
		payload, ok := exec.execArgs[0][0].([]byte)
		require.True(t, ok)
		require.Equal(t, `{"account_uuid":"acc-uuid-1"}`, string(payload))
		require.NotContains(t, string(payload), service.ClaudeDeviceIDExtraKey)
	})
}

func TestLockAndMergeAccountProbeExtra_PreservesClaudeDeviceID(t *testing.T) {
	dbDeviceID := strings.Repeat("e5", 32)
	forgedDeviceID := strings.Repeat("f6", 32)

	t.Run("preserves persisted DB claude_device_id against overwrite or omission", func(t *testing.T) {
		db, mock, err := sqlmock.New()
		require.NoError(t, err)
		t.Cleanup(func() { _ = db.Close() })
		client := dbent.NewClient(dbent.Driver(entsql.OpenDB(dialect.Postgres, db)))
		t.Cleanup(func() { _ = client.Close() })

		dbJSON, err := json.Marshal(dbDeviceID)
		require.NoError(t, err)

		mock.ExpectQuery(`(?s)`+regexp.QuoteMeta("SELECT")+`.*`+regexp.QuoteMeta("FOR NO KEY UPDATE")).
			WithArgs(int64(44), service.PlatformAnthropic, service.AccountTypeOAuth, `{"access_token":"tok"}`, nil).
			WillReturnRows(sqlmock.NewRows([]string{
				"identity_unchanged", "ollama_group_unchanged", "ollama_proxy_unchanged",
				"enabled", "rate_sync_enabled", "snapshot",
				"ollama_session", "ollama_auto", "ollama_snapshot",
				"opencode_group_unchanged", "opencode_auto", "opencode_snapshot",
				"grok_observed_models", "upstream_model_metadata", "group_sync_enabled", "claude_device_id",
			}).AddRow(true, false, true, nil, nil, nil, nil, nil, nil, false, nil, nil, nil, nil, nil, dbJSON))

		account := &service.Account{
			ID:          44,
			Platform:    service.PlatformAnthropic,
			Type:        service.AccountTypeOAuth,
			Credentials: map[string]any{"access_token": "tok"},
			Extra: map[string]any{
				service.ClaudeDeviceIDExtraKey: forgedDeviceID,
				"account_uuid":                 "acc-1",
			},
		}
		got, err := lockAndMergeAccountProbeExtra(context.Background(), client, account, service.AccountBillingSettingsUpdate{})
		require.NoError(t, err)
		require.Equal(t, dbDeviceID, got[service.ClaudeDeviceIDExtraKey])
		require.Equal(t, "acc-1", got["account_uuid"])
		require.NoError(t, mock.ExpectationsWereMet())
	})

	t.Run("strips invalid incoming claude_device_id when DB has none", func(t *testing.T) {
		db, mock, err := sqlmock.New()
		require.NoError(t, err)
		t.Cleanup(func() { _ = db.Close() })
		client := dbent.NewClient(dbent.Driver(entsql.OpenDB(dialect.Postgres, db)))
		t.Cleanup(func() { _ = client.Close() })

		mock.ExpectQuery(`(?s)`+regexp.QuoteMeta("SELECT")+`.*`+regexp.QuoteMeta("FOR NO KEY UPDATE")).
			WithArgs(int64(45), service.PlatformAnthropic, service.AccountTypeOAuth, `{"access_token":"tok"}`, nil).
			WillReturnRows(sqlmock.NewRows([]string{
				"identity_unchanged", "ollama_group_unchanged", "ollama_proxy_unchanged",
				"enabled", "rate_sync_enabled", "snapshot",
				"ollama_session", "ollama_auto", "ollama_snapshot",
				"opencode_group_unchanged", "opencode_auto", "opencode_snapshot",
				"grok_observed_models", "upstream_model_metadata", "group_sync_enabled", "claude_device_id",
			}).AddRow(true, false, true, nil, nil, nil, nil, nil, nil, false, nil, nil, nil, nil, nil, nil))

		account := &service.Account{
			ID:          45,
			Platform:    service.PlatformAnthropic,
			Type:        service.AccountTypeOAuth,
			Credentials: map[string]any{"access_token": "tok"},
			Extra: map[string]any{
				service.ClaudeDeviceIDExtraKey: "invalid-not-64-hex",
			},
		}
		got, err := lockAndMergeAccountProbeExtra(context.Background(), client, account, service.AccountBillingSettingsUpdate{})
		require.NoError(t, err)
		require.NotContains(t, got, service.ClaudeDeviceIDExtraKey)
		require.NoError(t, mock.ExpectationsWereMet())
	})
}
