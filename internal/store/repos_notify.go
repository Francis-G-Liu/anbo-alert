package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"

	"anbo-alert/internal/crypto"
	"anbo-alert/internal/domain"
)

// NotificationLogFilter optionally filters ListNotificationLogs.
type NotificationLogFilter struct {
	OwnerID    string
	ChannelID  string
	IncidentID string
	MonitorID  string
	Status     domain.NotificationStatus
	Limit      int
	Offset     int
}

// AuditLogFilter optionally filters ListAuditLogs.
type AuditLogFilter struct {
	UserID       string
	Action       string
	ResourceType string
	ResourceID   string
	Limit        int
	Offset       int
}

// --- Bark Channels ---

const barkSelectCols = `
	id, owner_id, name, server_url, device_keys_enc, device_keys_masked_json,
	is_self_hosted, batch_size, auth_headers_enc, auth_header_keys_json,
	tls_skip_verify, enc_enabled, enc_algorithm, enc_key_enc, enc_key_masked,
	enc_iv_mode, enc_fixed_iv_enc, enc_fixed_iv_masked, defaults_json,
	timeout_ms, enabled, last_test_at, last_test_status, last_test_error,
	created_at, updated_at`

func populateBarkMasks(ch *domain.BarkChannel) {
	ch.MaskedKeys = make([]string, 0, len(ch.DeviceKeys))
	for _, k := range ch.DeviceKeys {
		ch.MaskedKeys = append(ch.MaskedKeys, crypto.MaskSecret(k))
	}
	ch.AuthHeaderKeys = make([]string, 0, len(ch.AuthHeaders))
	for k := range ch.AuthHeaders {
		ch.AuthHeaderKeys = append(ch.AuthHeaderKeys, k)
	}
	sort.Strings(ch.AuthHeaderKeys)
	ch.EncKeyMasked = crypto.MaskSecret(ch.EncKey)
	ch.EncFixedIVMask = crypto.MaskSecret(ch.EncFixedIV)
}

func (s *Store) scanBarkChannel(scanner interface{ Scan(dest ...any) error }) (*domain.BarkChannel, error) {
	var (
		ch             domain.BarkChannel
		keysEnc        string
		keysMaskedJSON string
		selfHostedInt  int
		headersEnc     string
		headerKeysJSON string
		tlsSkipInt     int
		encEnabledInt  int
		encKeyEnc      string
		fixedIVEnc     string
		defaultsJSON   string
		enabledInt     int
		lastTestStr    sql.NullString
		createdStr     string
		updatedStr     string
	)
	if err := scanner.Scan(
		&ch.ID, &ch.OwnerID, &ch.Name, &ch.ServerURL, &keysEnc, &keysMaskedJSON,
		&selfHostedInt, &ch.BatchSize, &headersEnc, &headerKeysJSON,
		&tlsSkipInt, &encEnabledInt, &ch.EncAlgorithm, &encKeyEnc, &ch.EncKeyMasked,
		&ch.EncIVMode, &fixedIVEnc, &ch.EncFixedIVMask, &defaultsJSON,
		&ch.TimeoutMS, &enabledInt, &lastTestStr, &ch.LastTestStatus, &ch.LastTestError,
		&createdStr, &updatedStr,
	); err != nil {
		return nil, err
	}
	ch.IsSelfHosted = selfHostedInt != 0
	ch.TLSSkipVerify = tlsSkipInt != 0
	ch.EncEnabled = encEnabledInt != 0
	ch.Enabled = enabledInt != 0

	if keysEnc != "" {
		pt, err := s.box.Decrypt(keysEnc)
		if err != nil {
			return nil, fmt.Errorf("decrypt bark device keys: %w", err)
		}
		if err := unmarshalJSON(pt, &ch.DeviceKeys); err != nil {
			return nil, fmt.Errorf("decode bark device keys: %w", err)
		}
	}
	if headersEnc != "" {
		pt, err := s.box.Decrypt(headersEnc)
		if err != nil {
			return nil, fmt.Errorf("decrypt bark auth headers: %w", err)
		}
		if err := unmarshalJSON(pt, &ch.AuthHeaders); err != nil {
			return nil, fmt.Errorf("decode bark auth headers: %w", err)
		}
	}
	var err error
	if ch.EncKey, err = s.decryptOptional(encKeyEnc); err != nil {
		return nil, fmt.Errorf("decrypt bark enc_key: %w", err)
	}
	if ch.EncFixedIV, err = s.decryptOptional(fixedIVEnc); err != nil {
		return nil, fmt.Errorf("decrypt bark enc_fixed_iv: %w", err)
	}
	if err := unmarshalJSON(defaultsJSON, &ch.Defaults); err != nil {
		return nil, fmt.Errorf("decode bark defaults: %w", err)
	}
	populateBarkMasks(&ch)
	ch.LastTestAt = parseTimePtr(lastTestStr)
	if ch.CreatedAt, err = parseTime(createdStr); err != nil {
		return nil, err
	}
	if ch.UpdatedAt, err = parseTime(updatedStr); err != nil {
		return nil, err
	}
	return &ch, nil
}

func (s *Store) encryptBarkSecrets(ch *domain.BarkChannel) (keysEnc, headersEnc, encKeyEnc, fixedIVEnc string, err error) {
	if len(ch.DeviceKeys) > 0 {
		keysEnc, err = s.box.Encrypt(marshalJSON(ch.DeviceKeys, "[]"))
		if err != nil {
			return "", "", "", "", fmt.Errorf("encrypt bark device keys: %w", err)
		}
	}
	if len(ch.AuthHeaders) > 0 {
		headersEnc, err = s.box.Encrypt(marshalJSON(ch.AuthHeaders, "{}"))
		if err != nil {
			return "", "", "", "", fmt.Errorf("encrypt bark auth headers: %w", err)
		}
	}
	encKeyEnc, err = s.encryptOptional(ch.EncKey)
	if err != nil {
		return "", "", "", "", fmt.Errorf("encrypt bark enc_key: %w", err)
	}
	fixedIVEnc, err = s.encryptOptional(ch.EncFixedIV)
	if err != nil {
		return "", "", "", "", fmt.Errorf("encrypt bark enc_fixed_iv: %w", err)
	}
	populateBarkMasks(ch)
	return keysEnc, headersEnc, encKeyEnc, fixedIVEnc, nil
}

// CreateBarkChannel inserts a Bark notification channel with all secrets encrypted at rest.
func (s *Store) CreateBarkChannel(ctx context.Context, ch *domain.BarkChannel) error {
	if ch == nil || ch.OwnerID == "" || strings.TrimSpace(ch.Name) == "" || strings.TrimSpace(ch.ServerURL) == "" {
		return domain.ErrInvalidInput
	}
	if ch.ID == "" {
		ch.ID = uuid.NewString()
	}
	if ch.BatchSize <= 0 {
		ch.BatchSize = 50
	}
	if ch.TimeoutMS <= 0 {
		ch.TimeoutMS = 10000
	}
	if ch.EncIVMode == "" {
		ch.EncIVMode = "random"
	}
	keysEnc, headersEnc, encKeyEnc, fixedIVEnc, err := s.encryptBarkSecrets(ch)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	if ch.CreatedAt.IsZero() {
		ch.CreatedAt = now
	}
	ch.UpdatedAt = ch.CreatedAt

	_, err = s.db.ExecContext(ctx, `
		INSERT INTO bark_channels (
			id, owner_id, name, server_url, device_keys_enc, device_keys_masked_json,
			is_self_hosted, batch_size, auth_headers_enc, auth_header_keys_json,
			tls_skip_verify, enc_enabled, enc_algorithm, enc_key_enc, enc_key_masked,
			enc_iv_mode, enc_fixed_iv_enc, enc_fixed_iv_masked, defaults_json,
			timeout_ms, enabled, last_test_at, last_test_status, last_test_error,
			created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		ch.ID, ch.OwnerID, strings.TrimSpace(ch.Name), strings.TrimRight(strings.TrimSpace(ch.ServerURL), "/"),
		keysEnc, marshalJSON(ch.MaskedKeys, "[]"), boolToInt(ch.IsSelfHosted), ch.BatchSize,
		headersEnc, marshalJSON(ch.AuthHeaderKeys, "[]"), boolToInt(ch.TLSSkipVerify),
		boolToInt(ch.EncEnabled), ch.EncAlgorithm, encKeyEnc, ch.EncKeyMasked,
		ch.EncIVMode, fixedIVEnc, ch.EncFixedIVMask, marshalJSON(ch.Defaults, "{}"),
		ch.TimeoutMS, boolToInt(ch.Enabled), formatTimePtr(ch.LastTestAt),
		ch.LastTestStatus, ch.LastTestError, formatTime(ch.CreatedAt), formatTime(ch.UpdatedAt),
	)
	return err
}

// GetBarkChannel fetches a Bark channel by ID with decrypted secrets (for internal delivery)
// and populated masked preview fields.
func (s *Store) GetBarkChannel(ctx context.Context, id string) (*domain.BarkChannel, error) {
	ch, err := s.scanBarkChannel(s.db.QueryRowContext(ctx, "SELECT "+barkSelectCols+" FROM bark_channels WHERE id = ?", id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, domain.ErrNotFound
	}
	return ch, err
}

// ListBarkChannels lists Bark channels. When ownerID is empty, all channels are returned (admin view).
func (s *Store) ListBarkChannels(ctx context.Context, ownerID string) ([]*domain.BarkChannel, error) {
	q := "SELECT " + barkSelectCols + " FROM bark_channels"
	var args []any
	if ownerID != "" {
		q += " WHERE owner_id = ?"
		args = append(args, ownerID)
	}
	q += " ORDER BY created_at ASC"
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]*domain.BarkChannel, 0)
	for rows.Next() {
		ch, err := s.scanBarkChannel(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, ch)
	}
	return out, rows.Err()
}

// UpdateBarkChannel updates a Bark channel and re-encrypts all secret fields.
// Callers preserving unchanged masked secrets should copy them from GetBarkChannel first.
func (s *Store) UpdateBarkChannel(ctx context.Context, ch *domain.BarkChannel) error {
	if ch == nil || ch.ID == "" || strings.TrimSpace(ch.Name) == "" || strings.TrimSpace(ch.ServerURL) == "" {
		return domain.ErrInvalidInput
	}
	if ch.BatchSize <= 0 {
		ch.BatchSize = 50
	}
	if ch.TimeoutMS <= 0 {
		ch.TimeoutMS = 10000
	}
	if ch.EncIVMode == "" {
		ch.EncIVMode = "random"
	}
	keysEnc, headersEnc, encKeyEnc, fixedIVEnc, err := s.encryptBarkSecrets(ch)
	if err != nil {
		return err
	}
	ch.UpdatedAt = time.Now().UTC()
	res, err := s.db.ExecContext(ctx, `
		UPDATE bark_channels SET
			name = ?, server_url = ?, device_keys_enc = ?, device_keys_masked_json = ?,
			is_self_hosted = ?, batch_size = ?, auth_headers_enc = ?, auth_header_keys_json = ?,
			tls_skip_verify = ?, enc_enabled = ?, enc_algorithm = ?, enc_key_enc = ?, enc_key_masked = ?,
			enc_iv_mode = ?, enc_fixed_iv_enc = ?, enc_fixed_iv_masked = ?, defaults_json = ?,
			timeout_ms = ?, enabled = ?, updated_at = ?
		WHERE id = ?`,
		strings.TrimSpace(ch.Name), strings.TrimRight(strings.TrimSpace(ch.ServerURL), "/"),
		keysEnc, marshalJSON(ch.MaskedKeys, "[]"), boolToInt(ch.IsSelfHosted), ch.BatchSize,
		headersEnc, marshalJSON(ch.AuthHeaderKeys, "[]"), boolToInt(ch.TLSSkipVerify),
		boolToInt(ch.EncEnabled), ch.EncAlgorithm, encKeyEnc, ch.EncKeyMasked,
		ch.EncIVMode, fixedIVEnc, ch.EncFixedIVMask, marshalJSON(ch.Defaults, "{}"),
		ch.TimeoutMS, boolToInt(ch.Enabled), formatTime(ch.UpdatedAt), ch.ID,
	)
	if err != nil {
		return err
	}
	return requireRowsAffected(res)
}

// DeleteBarkChannel removes a Bark channel by ID.
func (s *Store) DeleteBarkChannel(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, "DELETE FROM bark_channels WHERE id = ?", id)
	if err != nil {
		return err
	}
	return requireRowsAffected(res)
}

// UpdateBarkTestResult records the outcome of a test notification sent on a Bark channel.
func (s *Store) UpdateBarkTestResult(ctx context.Context, id, status, errMsg string, at time.Time) error {
	if at.IsZero() {
		at = time.Now().UTC()
	}
	res, err := s.db.ExecContext(ctx, `
		UPDATE bark_channels SET last_test_at = ?, last_test_status = ?, last_test_error = ?, updated_at = ?
		WHERE id = ?`,
		formatTime(at), status, errMsg, formatTime(at), id,
	)
	if err != nil {
		return err
	}
	return requireRowsAffected(res)
}

// --- Alert Rules ---

const alertRuleSelectCols = `
	id, owner_id, name, scope_type, scope_id, events_json, channel_ids_json,
	event_overrides_json, templates_json, cooldown_sec, repeat_interval_sec,
	max_repeats, escalate_after_sec, escalate_params_json, quiet_hours_json,
	enabled, created_at, updated_at`

func scanAlertRule(scanner interface{ Scan(dest ...any) error }) (*domain.AlertRule, error) {
	var (
		r             domain.AlertRule
		scopeStr      string
		eventsJSON    string
		channelsJSON  string
		overridesJSON string
		templatesJSON string
		escParamsJSON sql.NullString
		quietJSON     sql.NullString
		enabledInt    int
		createdStr    string
		updatedStr    string
	)
	if err := scanner.Scan(
		&r.ID, &r.OwnerID, &r.Name, &scopeStr, &r.ScopeID, &eventsJSON, &channelsJSON,
		&overridesJSON, &templatesJSON, &r.CooldownSec, &r.RepeatIntervalSec,
		&r.MaxRepeats, &r.EscalateAfterSec, &escParamsJSON, &quietJSON,
		&enabledInt, &createdStr, &updatedStr,
	); err != nil {
		return nil, err
	}
	r.ScopeType = domain.ResourceType(scopeStr)
	r.Enabled = enabledInt != 0
	if err := unmarshalJSON(eventsJSON, &r.Events); err != nil {
		return nil, fmt.Errorf("decode rule events: %w", err)
	}
	if err := unmarshalJSON(channelsJSON, &r.ChannelIDs); err != nil {
		return nil, fmt.Errorf("decode rule channel_ids: %w", err)
	}
	if err := unmarshalJSON(overridesJSON, &r.EventOverrides); err != nil {
		return nil, fmt.Errorf("decode rule event_overrides: %w", err)
	}
	if err := unmarshalJSON(templatesJSON, &r.Templates); err != nil {
		return nil, fmt.Errorf("decode rule templates: %w", err)
	}
	if escParamsJSON.Valid && escParamsJSON.String != "" && escParamsJSON.String != "null" {
		var ep domain.BarkDefaults
		if err := unmarshalJSON(escParamsJSON.String, &ep); err != nil {
			return nil, fmt.Errorf("decode rule escalate_params: %w", err)
		}
		r.EscalateParams = &ep
	}
	if quietJSON.Valid && quietJSON.String != "" && quietJSON.String != "null" {
		var qh domain.QuietHours
		if err := unmarshalJSON(quietJSON.String, &qh); err != nil {
			return nil, fmt.Errorf("decode rule quiet_hours: %w", err)
		}
		r.QuietHours = &qh
	}
	var err error
	if r.CreatedAt, err = parseTime(createdStr); err != nil {
		return nil, err
	}
	if r.UpdatedAt, err = parseTime(updatedStr); err != nil {
		return nil, err
	}
	return &r, nil
}

func nullableJSON(v any) sql.NullString {
	if v == nil {
		return sql.NullString{}
	}
	raw, err := json.Marshal(v)
	if err != nil || string(raw) == "null" {
		return sql.NullString{}
	}
	return sql.NullString{String: string(raw), Valid: true}
}

// CreateAlertRule inserts a new alert rule.
func (s *Store) CreateAlertRule(ctx context.Context, r *domain.AlertRule) error {
	if r == nil || r.OwnerID == "" || strings.TrimSpace(r.Name) == "" {
		return domain.ErrInvalidInput
	}
	if r.ScopeType != domain.ResourceGlobal && !r.ScopeType.Valid() {
		return domain.ErrInvalidInput
	}
	if r.ID == "" {
		r.ID = uuid.NewString()
	}
	now := time.Now().UTC()
	if r.CreatedAt.IsZero() {
		r.CreatedAt = now
	}
	r.UpdatedAt = r.CreatedAt

	var escNull, quietNull sql.NullString
	if r.EscalateParams != nil {
		escNull = nullableJSON(r.EscalateParams)
	}
	if r.QuietHours != nil {
		quietNull = nullableJSON(r.QuietHours)
	}

	_, err := s.db.ExecContext(ctx, `
		INSERT INTO alert_rules (
			id, owner_id, name, scope_type, scope_id, events_json, channel_ids_json,
			event_overrides_json, templates_json, cooldown_sec, repeat_interval_sec,
			max_repeats, escalate_after_sec, escalate_params_json, quiet_hours_json,
			enabled, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		r.ID, r.OwnerID, strings.TrimSpace(r.Name), string(r.ScopeType), r.ScopeID,
		marshalJSON(r.Events, "[]"), marshalJSON(r.ChannelIDs, "[]"),
		marshalJSON(r.EventOverrides, "{}"), marshalJSON(r.Templates, "{}"),
		r.CooldownSec, r.RepeatIntervalSec, r.MaxRepeats, r.EscalateAfterSec,
		escNull, quietNull, boolToInt(r.Enabled), formatTime(r.CreatedAt), formatTime(r.UpdatedAt),
	)
	return err
}

// GetAlertRule fetches an alert rule by ID.
func (s *Store) GetAlertRule(ctx context.Context, id string) (*domain.AlertRule, error) {
	r, err := scanAlertRule(s.db.QueryRowContext(ctx, "SELECT "+alertRuleSelectCols+" FROM alert_rules WHERE id = ?", id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, domain.ErrNotFound
	}
	return r, err
}

// ListAlertRules lists alert rules, optionally scoped to ownerID.
func (s *Store) ListAlertRules(ctx context.Context, ownerID string) ([]*domain.AlertRule, error) {
	q := "SELECT " + alertRuleSelectCols + " FROM alert_rules"
	var args []any
	if ownerID != "" {
		q += " WHERE owner_id = ?"
		args = append(args, ownerID)
	}
	q += " ORDER BY created_at ASC"
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]*domain.AlertRule, 0)
	for rows.Next() {
		r, err := scanAlertRule(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// UpdateAlertRule updates an alert rule's configuration.
func (s *Store) UpdateAlertRule(ctx context.Context, r *domain.AlertRule) error {
	if r == nil || r.ID == "" || strings.TrimSpace(r.Name) == "" {
		return domain.ErrInvalidInput
	}
	if r.ScopeType != domain.ResourceGlobal && !r.ScopeType.Valid() {
		return domain.ErrInvalidInput
	}
	var escNull, quietNull sql.NullString
	if r.EscalateParams != nil {
		escNull = nullableJSON(r.EscalateParams)
	}
	if r.QuietHours != nil {
		quietNull = nullableJSON(r.QuietHours)
	}
	r.UpdatedAt = time.Now().UTC()
	res, err := s.db.ExecContext(ctx, `
		UPDATE alert_rules SET
			name = ?, scope_type = ?, scope_id = ?, events_json = ?, channel_ids_json = ?,
			event_overrides_json = ?, templates_json = ?, cooldown_sec = ?, repeat_interval_sec = ?,
			max_repeats = ?, escalate_after_sec = ?, escalate_params_json = ?, quiet_hours_json = ?,
			enabled = ?, updated_at = ?
		WHERE id = ?`,
		strings.TrimSpace(r.Name), string(r.ScopeType), r.ScopeID,
		marshalJSON(r.Events, "[]"), marshalJSON(r.ChannelIDs, "[]"),
		marshalJSON(r.EventOverrides, "{}"), marshalJSON(r.Templates, "{}"),
		r.CooldownSec, r.RepeatIntervalSec, r.MaxRepeats, r.EscalateAfterSec,
		escNull, quietNull, boolToInt(r.Enabled), formatTime(r.UpdatedAt), r.ID,
	)
	if err != nil {
		return err
	}
	return requireRowsAffected(res)
}

// DeleteAlertRule deletes an alert rule by ID.
func (s *Store) DeleteAlertRule(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, "DELETE FROM alert_rules WHERE id = ?", id)
	if err != nil {
		return err
	}
	return requireRowsAffected(res)
}

// ListAlertRulesForMonitor returns enabled alert rules matching monitor m's global, group,
// node, or monitor scope whose owners are active and hold at least AccessView on m.
func (s *Store) ListAlertRulesForMonitor(ctx context.Context, m *domain.Monitor) ([]*domain.AlertRule, error) {
	if m == nil || m.ID == "" {
		return nil, domain.ErrInvalidInput
	}
	groupIDs := make(map[string]struct{})
	if m.GroupID != "" {
		groupIDs[m.GroupID] = struct{}{}
	}
	if m.NodeID != "" {
		var nodeGroupID sql.NullString
		if err := s.db.QueryRowContext(ctx, "SELECT group_id FROM nodes WHERE id = ?", m.NodeID).Scan(&nodeGroupID); err == nil {
			if nodeGroupID.Valid && nodeGroupID.String != "" {
				groupIDs[nodeGroupID.String] = struct{}{}
			}
		}
	}

	clauses := []string{"scope_type = 'global'", "(scope_type = 'monitor' AND scope_id = ?)"}
	args := []any{m.ID}
	if m.NodeID != "" {
		clauses = append(clauses, "(scope_type = 'node' AND scope_id = ?)")
		args = append(args, m.NodeID)
	}
	for gid := range groupIDs {
		clauses = append(clauses, "(scope_type = 'group' AND scope_id = ?)")
		args = append(args, gid)
	}

	rows, err := s.db.QueryContext(ctx,
		"SELECT "+alertRuleSelectCols+" FROM alert_rules WHERE enabled = 1 AND ("+strings.Join(clauses, " OR ")+")",
		args...,
	)
	if err != nil {
		return nil, err
	}
	candidates := make([]*domain.AlertRule, 0)
	for rows.Next() {
		r, err := scanAlertRule(rows)
		if err != nil {
			_ = rows.Close()
			return nil, err
		}
		candidates = append(candidates, r)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, err
	}
	_ = rows.Close()

	ownerCache := make(map[string]bool)
	now := time.Now().UTC()
	out := make([]*domain.AlertRule, 0, len(candidates))
	for _, r := range candidates {
		allowed, cached := ownerCache[r.OwnerID]
		if !cached {
			owner, err := s.GetUserByID(ctx, r.OwnerID)
			if err == nil && owner.Active {
				lvl, accErr := s.effectiveAccess(ctx, s.db, owner, domain.ResourceMonitor, m.ID, now)
				if accErr == nil && lvl.Satisfies(domain.AccessView) {
					allowed = true
				}
			}
			ownerCache[r.OwnerID] = allowed
		}
		if allowed {
			out = append(out, r)
		}
	}
	return out, nil
}

// --- Notification Logs ---

const notifySelectCols = `
	id, owner_id, rule_id, channel_id, incident_id, monitor_id, event_type,
	bark_message_id, request_summary_json, encrypted, status, attempts,
	max_attempts, next_retry_at, http_status, response_body, error_msg,
	created_at, sent_at`

func scanNotificationLog(scanner interface{ Scan(dest ...any) error }) (*domain.NotificationLog, error) {
	var (
		nl          domain.NotificationLog
		evtStr      string
		summaryJSON string
		encInt      int
		statusStr   string
		retryStr    sql.NullString
		createdStr  string
		sentStr     sql.NullString
	)
	if err := scanner.Scan(
		&nl.ID, &nl.OwnerID, &nl.RuleID, &nl.ChannelID, &nl.IncidentID, &nl.MonitorID,
		&evtStr, &nl.BarkMessageID, &summaryJSON, &encInt, &statusStr, &nl.Attempts,
		&nl.MaxAttempts, &retryStr, &nl.HTTPStatus, &nl.ResponseBody, &nl.ErrorMsg,
		&createdStr, &sentStr,
	); err != nil {
		return nil, err
	}
	nl.EventType = domain.AlertEventType(evtStr)
	nl.Status = domain.NotificationStatus(statusStr)
	nl.Encrypted = encInt != 0
	if summaryJSON != "" {
		nl.RequestSummary = json.RawMessage(summaryJSON)
	}
	nl.NextRetryAt = parseTimePtr(retryStr)
	var err error
	if nl.CreatedAt, err = parseTime(createdStr); err != nil {
		return nil, err
	}
	nl.SentAt = parseTimePtr(sentStr)
	return &nl, nil
}

// CreateNotificationLog inserts a new notification delivery log / queued job.
func (s *Store) CreateNotificationLog(ctx context.Context, nl *domain.NotificationLog) error {
	if nl == nil || nl.OwnerID == "" || nl.ChannelID == "" {
		return domain.ErrInvalidInput
	}
	if nl.ID == "" {
		nl.ID = uuid.NewString()
	}
	if nl.Status == "" {
		nl.Status = domain.NotifyPending
	}
	if nl.MaxAttempts <= 0 {
		nl.MaxAttempts = 5
	}
	if nl.CreatedAt.IsZero() {
		nl.CreatedAt = time.Now().UTC()
	}
	summary := "{}"
	if len(nl.RequestSummary) > 0 {
		summary = string(nl.RequestSummary)
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO notification_logs (
			id, owner_id, rule_id, channel_id, incident_id, monitor_id, event_type,
			bark_message_id, request_summary_json, encrypted, status, attempts,
			max_attempts, next_retry_at, http_status, response_body, error_msg,
			created_at, sent_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		nl.ID, nl.OwnerID, nl.RuleID, nl.ChannelID, nl.IncidentID, nl.MonitorID,
		string(nl.EventType), nl.BarkMessageID, summary, boolToInt(nl.Encrypted),
		string(nl.Status), nl.Attempts, nl.MaxAttempts, formatTimePtr(nl.NextRetryAt),
		nl.HTTPStatus, nl.ResponseBody, nl.ErrorMsg, formatTime(nl.CreatedAt), formatTimePtr(nl.SentAt),
	)
	return err
}

// GetNotificationLog fetches a notification log by ID.
func (s *Store) GetNotificationLog(ctx context.Context, id string) (*domain.NotificationLog, error) {
	nl, err := scanNotificationLog(s.db.QueryRowContext(ctx, "SELECT "+notifySelectCols+" FROM notification_logs WHERE id = ?", id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, domain.ErrNotFound
	}
	return nl, err
}

// ListNotificationLogs lists notification logs matching optional filters, newest first.
func (s *Store) ListNotificationLogs(ctx context.Context, f NotificationLogFilter) ([]*domain.NotificationLog, error) {
	if f.Limit <= 0 || f.Limit > 500 {
		f.Limit = 100
	}
	var (
		clauses []string
		args    []any
	)
	if f.OwnerID != "" {
		clauses = append(clauses, "owner_id = ?")
		args = append(args, f.OwnerID)
	}
	if f.ChannelID != "" {
		clauses = append(clauses, "channel_id = ?")
		args = append(args, f.ChannelID)
	}
	if f.IncidentID != "" {
		clauses = append(clauses, "incident_id = ?")
		args = append(args, f.IncidentID)
	}
	if f.MonitorID != "" {
		clauses = append(clauses, "monitor_id = ?")
		args = append(args, f.MonitorID)
	}
	if f.Status != "" {
		clauses = append(clauses, "status = ?")
		args = append(args, string(f.Status))
	}
	q := "SELECT " + notifySelectCols + " FROM notification_logs"
	if len(clauses) > 0 {
		q += " WHERE " + strings.Join(clauses, " AND ")
	}
	q += " ORDER BY created_at DESC LIMIT ? OFFSET ?"
	args = append(args, f.Limit, f.Offset)

	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]*domain.NotificationLog, 0)
	for rows.Next() {
		nl, err := scanNotificationLog(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, nl)
	}
	return out, rows.Err()
}

// ListDuePendingNotifications returns pending notifications ready for delivery or retry at now.
func (s *Store) ListDuePendingNotifications(ctx context.Context, now time.Time, limit int) ([]*domain.NotificationLog, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT `+notifySelectCols+`
		FROM notification_logs
		WHERE status = 'pending' AND (next_retry_at IS NULL OR next_retry_at <= ?)
		ORDER BY COALESCE(next_retry_at, created_at) ASC
		LIMIT ?`,
		formatTime(now), limit,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]*domain.NotificationLog, 0)
	for rows.Next() {
		nl, err := scanNotificationLog(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, nl)
	}
	return out, rows.Err()
}

// UpdateNotificationLog updates delivery state, attempts, response metadata, and retry schedule.
func (s *Store) UpdateNotificationLog(ctx context.Context, nl *domain.NotificationLog) error {
	if nl == nil || nl.ID == "" {
		return domain.ErrInvalidInput
	}
	summary := "{}"
	if len(nl.RequestSummary) > 0 {
		summary = string(nl.RequestSummary)
	}
	res, err := s.db.ExecContext(ctx, `
		UPDATE notification_logs SET
			bark_message_id = ?, request_summary_json = ?, encrypted = ?,
			status = ?, attempts = ?, max_attempts = ?, next_retry_at = ?,
			http_status = ?, response_body = ?, error_msg = ?, sent_at = ?
		WHERE id = ?`,
		nl.BarkMessageID, summary, boolToInt(nl.Encrypted),
		string(nl.Status), nl.Attempts, nl.MaxAttempts, formatTimePtr(nl.NextRetryAt),
		nl.HTTPStatus, nl.ResponseBody, nl.ErrorMsg, formatTimePtr(nl.SentAt), nl.ID,
	)
	if err != nil {
		return err
	}
	return requireRowsAffected(res)
}

// ResetNotificationForRetry puts a failed notification back into the pending queue immediately.
func (s *Store) ResetNotificationForRetry(ctx context.Context, id string, nextRetryAt time.Time) error {
	if nextRetryAt.IsZero() {
		nextRetryAt = time.Now().UTC()
	}
	res, err := s.db.ExecContext(ctx, `
		UPDATE notification_logs SET
			status = 'pending', next_retry_at = ?, error_msg = ''
		WHERE id = ?`,
		formatTime(nextRetryAt), id,
	)
	if err != nil {
		return err
	}
	return requireRowsAffected(res)
}

// --- Settings ---

// GetSetting fetches a setting value by key.
func (s *Store) GetSetting(ctx context.Context, key string) (string, error) {
	var val string
	err := s.db.QueryRowContext(ctx, "SELECT value FROM settings WHERE key = ?", key).Scan(&val)
	if errors.Is(err, sql.ErrNoRows) {
		return "", domain.ErrNotFound
	}
	return val, err
}

// SetSetting inserts or updates a key-value setting.
func (s *Store) SetSetting(ctx context.Context, key, value string) error {
	if strings.TrimSpace(key) == "" {
		return domain.ErrInvalidInput
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?)
		ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
		key, value, formatTime(time.Now()),
	)
	return err
}

// ListSettings returns all persisted settings as a key-value map.
func (s *Store) ListSettings(ctx context.Context) (map[string]string, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT key, value FROM settings ORDER BY key ASC")
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make(map[string]string)
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return nil, err
		}
		out[k] = v
	}
	return out, rows.Err()
}

// --- Audit Logs ---

// InsertAuditLog appends a security audit entry.
func (s *Store) InsertAuditLog(ctx context.Context, a *domain.AuditLog) error {
	if a == nil || strings.TrimSpace(a.Action) == "" {
		return domain.ErrInvalidInput
	}
	if a.CreatedAt.IsZero() {
		a.CreatedAt = time.Now().UTC()
	}
	res, err := s.db.ExecContext(ctx, `
		INSERT INTO audit_logs (user_id, username, action, resource_type, resource_id, meta_json, ip, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		a.UserID, a.Username, a.Action, a.ResourceType, a.ResourceID,
		marshalJSON(a.Meta, "{}"), a.IP, formatTime(a.CreatedAt),
	)
	if err != nil {
		return err
	}
	if id, err := res.LastInsertId(); err == nil {
		a.ID = id
	}
	return nil
}

// ListAuditLogs lists audit log entries matching optional filters, newest first.
func (s *Store) ListAuditLogs(ctx context.Context, f AuditLogFilter) ([]*domain.AuditLog, error) {
	if f.Limit <= 0 || f.Limit > 500 {
		f.Limit = 100
	}
	var (
		clauses []string
		args    []any
	)
	if f.UserID != "" {
		clauses = append(clauses, "user_id = ?")
		args = append(args, f.UserID)
	}
	if f.Action != "" {
		clauses = append(clauses, "action = ?")
		args = append(args, f.Action)
	}
	if f.ResourceType != "" {
		clauses = append(clauses, "resource_type = ?")
		args = append(args, f.ResourceType)
	}
	if f.ResourceID != "" {
		clauses = append(clauses, "resource_id = ?")
		args = append(args, f.ResourceID)
	}
	q := "SELECT id, user_id, username, action, resource_type, resource_id, meta_json, ip, created_at FROM audit_logs"
	if len(clauses) > 0 {
		q += " WHERE " + strings.Join(clauses, " AND ")
	}
	q += " ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?"
	args = append(args, f.Limit, f.Offset)

	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]*domain.AuditLog, 0)
	for rows.Next() {
		var (
			a          domain.AuditLog
			metaJSON   string
			createdStr string
		)
		if err := rows.Scan(&a.ID, &a.UserID, &a.Username, &a.Action, &a.ResourceType, &a.ResourceID, &metaJSON, &a.IP, &createdStr); err != nil {
			return nil, err
		}
		_ = unmarshalJSON(metaJSON, &a.Meta)
		if a.CreatedAt, err = parseTime(createdStr); err != nil {
			return nil, err
		}
		out = append(out, &a)
	}
	return out, rows.Err()
}

// --- Dashboard Summary ---

// GetDashboardSummaryForUser computes status counters strictly scoped to resources accessible to user.
func (s *Store) GetDashboardSummaryForUser(ctx context.Context, user *domain.User) (*domain.DashboardSummary, error) {
	now := time.Now().UTC()
	sum := &domain.DashboardSummary{UpdatedAt: now}
	if user == nil || !user.Active {
		return sum, nil
	}

	groups, err := s.ListGroupsForUser(ctx, user)
	if err != nil {
		return nil, err
	}
	sum.TotalGroups = len(groups)

	nodes, err := s.ListNodesForUser(ctx, user, "")
	if err != nil {
		return nil, err
	}
	sum.TotalNodes = len(nodes)

	monitors, err := s.ListMonitorsForUser(ctx, user, MonitorFilter{})
	if err != nil {
		return nil, err
	}
	sum.TotalMonitors = len(monitors)

	monitorIDs := make([]string, 0, len(monitors))
	for _, m := range monitors {
		monitorIDs = append(monitorIDs, m.ID)
		switch m.Status {
		case domain.StatusUp:
			sum.Up++
		case domain.StatusDegraded:
			sum.Degraded++
		case domain.StatusDown:
			sum.Down++
		case domain.StatusPaused:
			sum.Paused++
		case domain.StatusMaintenance:
			sum.Maintenance++
		default:
			sum.Pending++
		}
		if m.TLSDaysLeft != nil && *m.TLSDaysLeft <= m.TLSWarnDays {
			sum.TLSExpiring++
		}
	}

	if len(monitorIDs) == 0 {
		return sum, nil
	}

	placeholders := make([]string, len(monitorIDs))
	args := make([]any, len(monitorIDs))
	for i, id := range monitorIDs {
		placeholders[i] = "?"
		args[i] = id
	}
	inList := strings.Join(placeholders, ",")

	if err := s.db.QueryRowContext(ctx,
		"SELECT COUNT(*) FROM incidents WHERE state IN ('open', 'acknowledged') AND monitor_id IN ("+inList+")",
		args...,
	).Scan(&sum.OpenIncidents); err != nil {
		return nil, err
	}

	since24h := formatTime(now.Add(-24 * time.Hour))
	var totalChecks, okChecks int
	checkArgs := append([]any{since24h}, args...)
	if err := s.db.QueryRowContext(ctx, `
		SELECT
			COALESCE(SUM(CASE WHEN status IN ('up', 'degraded', 'down') THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN status IN ('up', 'degraded') THEN 1 ELSE 0 END), 0)
		FROM check_results
		WHERE checked_at >= ? AND monitor_id IN (`+inList+`)`,
		checkArgs...,
	).Scan(&totalChecks, &okChecks); err != nil {
		return nil, err
	}
	if totalChecks > 0 {
		sum.Uptime24h = float64(okChecks) / float64(totalChecks) * 100.0
	} else {
		// Fall back to hourly rollups when raw checks aren't present.
		var rTotal, rOk int
		if err := s.db.QueryRowContext(ctx, `
			SELECT
				COALESCE(SUM(up_count + degraded_count + down_count), 0),
				COALESCE(SUM(up_count + degraded_count), 0)
			FROM check_rollups
			WHERE bucket_type = 'hour' AND bucket_start >= ? AND monitor_id IN (`+inList+`)`,
			checkArgs...,
		).Scan(&rTotal, &rOk); err != nil {
			return nil, err
		}
		if rTotal > 0 {
			sum.Uptime24h = float64(rOk) / float64(rTotal) * 100.0
		}
	}
	return sum, nil
}
