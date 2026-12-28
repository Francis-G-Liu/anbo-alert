package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"

	"anbo-alert/internal/crypto"
	"anbo-alert/internal/domain"
)

const (
	defaultClashUserAgent        = "clash.meta/1.19"
	defaultClashTestURL          = "https://www.gstatic.com/generate_204"
	defaultClashSpeedTestURL     = "https://speed.cloudflare.com/__down?bytes=10000000"
	defaultClashSpeedMaxBytes    = int64(10485760)
	defaultClashSpeedMaxDuration = 10
)

// ClashNodeFilter optionally filters ListClashNodes.
type ClashNodeFilter struct {
	SubscriptionID string
	OwnerID        string
	Protocol       string
	Query          string
	Available      *bool
	IncludeRemoved bool
}

// --- Clash Subscriptions ---

const clashSubSelectCols = `
	id, owner_id, name, source_type, url_enc, url_masked, headers_enc, header_keys_json,
	user_agent, sync_interval_min, enabled, test_url, speed_test_url, speed_max_bytes,
	speed_max_duration_sec, upload_bytes, download_bytes, total_bytes, expire_at,
	(SELECT COUNT(*) FROM clash_nodes n WHERE n.subscription_id = clash_subscriptions.id AND n.removed = 0) AS node_count,
	(SELECT COUNT(*) FROM clash_nodes n WHERE n.subscription_id = clash_subscriptions.id AND n.removed = 0 AND n.available = 1) AS available_count,
	last_sync_at, last_sync_status, last_sync_error, created_at, updated_at`

func validClashSourceType(st string) bool {
	switch st {
	case "url", "yaml", "uri_list":
		return true
	default:
		return false
	}
}

func maskSubscriptionURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err == nil && u.Scheme != "" && u.Host != "" {
		if u.Path == "" && u.RawQuery == "" && u.Fragment == "" && u.User == nil {
			return u.Scheme + "://" + u.Host
		}
		return u.Scheme + "://" + u.Host + "/****"
	}
	return crypto.MaskSecret(raw)
}

func populateClashSubMasks(sub *domain.ClashSubscription) {
	sub.URLMasked = maskSubscriptionURL(sub.URL)
	sub.HeaderKeys = make([]string, 0, len(sub.Headers))
	for k := range sub.Headers {
		sub.HeaderKeys = append(sub.HeaderKeys, k)
	}
	sort.Strings(sub.HeaderKeys)
}

func normalizeClashSubDefaults(sub *domain.ClashSubscription) error {
	sub.Name = strings.TrimSpace(sub.Name)
	sub.SourceType = strings.TrimSpace(sub.SourceType)
	if sub.SourceType == "" {
		sub.SourceType = "url"
	}
	if !validClashSourceType(sub.SourceType) {
		return fmt.Errorf("%w: invalid source_type %q", domain.ErrInvalidInput, sub.SourceType)
	}
	sub.URL = strings.TrimSpace(sub.URL)
	sub.UserAgent = strings.TrimSpace(sub.UserAgent)
	if sub.UserAgent == "" {
		sub.UserAgent = defaultClashUserAgent
	}
	if sub.SyncIntervalMin < 0 {
		sub.SyncIntervalMin = 0
	}
	sub.TestURL = strings.TrimSpace(sub.TestURL)
	if sub.TestURL == "" {
		sub.TestURL = defaultClashTestURL
	}
	sub.SpeedTestURL = strings.TrimSpace(sub.SpeedTestURL)
	if sub.SpeedTestURL == "" {
		sub.SpeedTestURL = defaultClashSpeedTestURL
	}
	if sub.SpeedMaxBytes <= 0 {
		sub.SpeedMaxBytes = defaultClashSpeedMaxBytes
	}
	if sub.SpeedMaxDurationS <= 0 {
		sub.SpeedMaxDurationS = defaultClashSpeedMaxDuration
	}
	return nil
}

func (s *Store) encryptClashSubSecrets(sub *domain.ClashSubscription) (urlEnc, headersEnc string, err error) {
	urlEnc, err = s.encryptOptional(sub.URL)
	if err != nil {
		return "", "", fmt.Errorf("encrypt clash subscription url: %w", err)
	}
	if len(sub.Headers) > 0 {
		headersEnc, err = s.box.Encrypt(marshalJSON(sub.Headers, "{}"))
		if err != nil {
			return "", "", fmt.Errorf("encrypt clash subscription headers: %w", err)
		}
	}
	populateClashSubMasks(sub)
	return urlEnc, headersEnc, nil
}

func (s *Store) scanClashSubscription(scanner interface{ Scan(dest ...any) error }) (*domain.ClashSubscription, error) {
	var (
		sub            domain.ClashSubscription
		urlEnc         string
		headersEnc     string
		headerKeysJSON string
		enabledInt     int
		expireStr      sql.NullString
		lastSyncStr    sql.NullString
		createdStr     string
		updatedStr     string
	)
	if err := scanner.Scan(
		&sub.ID, &sub.OwnerID, &sub.Name, &sub.SourceType, &urlEnc, &sub.URLMasked,
		&headersEnc, &headerKeysJSON, &sub.UserAgent, &sub.SyncIntervalMin, &enabledInt,
		&sub.TestURL, &sub.SpeedTestURL, &sub.SpeedMaxBytes, &sub.SpeedMaxDurationS,
		&sub.UploadBytes, &sub.DownloadBytes, &sub.TotalBytes, &expireStr,
		&sub.NodeCount, &sub.AvailableCount, &lastSyncStr, &sub.LastSyncStatus,
		&sub.LastSyncError, &createdStr, &updatedStr,
	); err != nil {
		return nil, err
	}
	sub.Enabled = enabledInt != 0

	var err error
	if sub.URL, err = s.decryptOptional(urlEnc); err != nil {
		return nil, fmt.Errorf("decrypt clash subscription url: %w", err)
	}
	if headersEnc != "" {
		pt, err := s.box.Decrypt(headersEnc)
		if err != nil {
			return nil, fmt.Errorf("decrypt clash subscription headers: %w", err)
		}
		if err := unmarshalJSON(pt, &sub.Headers); err != nil {
			return nil, fmt.Errorf("decode clash subscription headers: %w", err)
		}
	}
	populateClashSubMasks(&sub)
	sub.ExpireAt = parseTimePtr(expireStr)
	sub.LastSyncAt = parseTimePtr(lastSyncStr)
	if sub.CreatedAt, err = parseTime(createdStr); err != nil {
		return nil, err
	}
	if sub.UpdatedAt, err = parseTime(updatedStr); err != nil {
		return nil, err
	}
	return &sub, nil
}

// CreateClashSubscription inserts a Clash subscription with URL and headers encrypted at rest.
func (s *Store) CreateClashSubscription(ctx context.Context, sub *domain.ClashSubscription) error {
	if sub == nil || sub.OwnerID == "" || strings.TrimSpace(sub.Name) == "" {
		return domain.ErrInvalidInput
	}
	if err := normalizeClashSubDefaults(sub); err != nil {
		return err
	}
	if sub.ID == "" {
		sub.ID = uuid.NewString()
	}
	urlEnc, headersEnc, err := s.encryptClashSubSecrets(sub)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	if sub.CreatedAt.IsZero() {
		sub.CreatedAt = now
	}
	sub.UpdatedAt = sub.CreatedAt

	_, err = s.db.ExecContext(ctx, `
		INSERT INTO clash_subscriptions (
			id, owner_id, name, source_type, url_enc, url_masked, headers_enc, header_keys_json,
			user_agent, sync_interval_min, enabled, test_url, speed_test_url, speed_max_bytes,
			speed_max_duration_sec, upload_bytes, download_bytes, total_bytes, expire_at,
			last_sync_at, last_sync_status, last_sync_error, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		sub.ID, sub.OwnerID, sub.Name, sub.SourceType, urlEnc, sub.URLMasked,
		headersEnc, marshalJSON(sub.HeaderKeys, "[]"), sub.UserAgent, sub.SyncIntervalMin,
		boolToInt(sub.Enabled), sub.TestURL, sub.SpeedTestURL, sub.SpeedMaxBytes,
		sub.SpeedMaxDurationS, sub.UploadBytes, sub.DownloadBytes, sub.TotalBytes,
		formatTimePtr(sub.ExpireAt), formatTimePtr(sub.LastSyncAt), sub.LastSyncStatus,
		sub.LastSyncError, formatTime(sub.CreatedAt), formatTime(sub.UpdatedAt),
	)
	if err != nil {
		if isForeignKeyErr(err) {
			return fmt.Errorf("%w: owner user not found", domain.ErrNotFound)
		}
		return err
	}
	return nil
}

// GetClashSubscription fetches a Clash subscription by ID with live active node counts
// and decrypted URL/headers for internal sync use.
func (s *Store) GetClashSubscription(ctx context.Context, id string) (*domain.ClashSubscription, error) {
	sub, err := s.scanClashSubscription(s.db.QueryRowContext(
		ctx,
		"SELECT "+clashSubSelectCols+" FROM clash_subscriptions WHERE id = ?",
		id,
	))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, domain.ErrNotFound
	}
	return sub, err
}

// ListClashSubscriptions lists Clash subscriptions. An empty ownerID returns all subscriptions (admin view).
func (s *Store) ListClashSubscriptions(ctx context.Context, ownerID string) ([]*domain.ClashSubscription, error) {
	q := "SELECT " + clashSubSelectCols + " FROM clash_subscriptions"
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

	out := make([]*domain.ClashSubscription, 0)
	for rows.Next() {
		sub, err := s.scanClashSubscription(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, sub)
	}
	return out, rows.Err()
}

// ListDueAutoSyncSubscriptions returns enabled URL subscriptions with sync_interval_min > 0
// that have never synced or whose last_sync_at is at least sync_interval_min minutes before now.
func (s *Store) ListDueAutoSyncSubscriptions(ctx context.Context, now time.Time) ([]*domain.ClashSubscription, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT `+clashSubSelectCols+`
		FROM clash_subscriptions
		WHERE enabled = 1 AND source_type = 'url' AND sync_interval_min > 0
		ORDER BY COALESCE(last_sync_at, '') ASC, created_at ASC`,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]*domain.ClashSubscription, 0)
	for rows.Next() {
		sub, err := s.scanClashSubscription(rows)
		if err != nil {
			return nil, err
		}
		interval := time.Duration(sub.SyncIntervalMin) * time.Minute
		if sub.LastSyncAt == nil || !sub.LastSyncAt.Add(interval).After(now) {
			out = append(out, sub)
		}
	}
	return out, rows.Err()
}

// UpdateClashSubscription updates mutable configuration fields and re-encrypts URL and headers.
// Runtime sync metadata is preserved and updated separately via UpdateClashSubscriptionSyncMeta.
func (s *Store) UpdateClashSubscription(ctx context.Context, sub *domain.ClashSubscription) error {
	if sub == nil || sub.ID == "" || strings.TrimSpace(sub.Name) == "" {
		return domain.ErrInvalidInput
	}
	if err := normalizeClashSubDefaults(sub); err != nil {
		return err
	}
	urlEnc, headersEnc, err := s.encryptClashSubSecrets(sub)
	if err != nil {
		return err
	}
	sub.UpdatedAt = time.Now().UTC()
	res, err := s.db.ExecContext(ctx, `
		UPDATE clash_subscriptions SET
			name = ?, source_type = ?, url_enc = ?, url_masked = ?,
			headers_enc = ?, header_keys_json = ?, user_agent = ?, sync_interval_min = ?,
			enabled = ?, test_url = ?, speed_test_url = ?, speed_max_bytes = ?,
			speed_max_duration_sec = ?, updated_at = ?
		WHERE id = ?`,
		sub.Name, sub.SourceType, urlEnc, sub.URLMasked,
		headersEnc, marshalJSON(sub.HeaderKeys, "[]"), sub.UserAgent, sub.SyncIntervalMin,
		boolToInt(sub.Enabled), sub.TestURL, sub.SpeedTestURL, sub.SpeedMaxBytes,
		sub.SpeedMaxDurationS, formatTime(sub.UpdatedAt), sub.ID,
	)
	if err != nil {
		return err
	}
	return requireRowsAffected(res)
}

// UpdateClashSubscriptionSyncMeta records traffic quota, expiration, status, and timestamp from a sync attempt.
func (s *Store) UpdateClashSubscriptionSyncMeta(
	ctx context.Context,
	id string,
	upload, download, total int64,
	expireAt *time.Time,
	status, errMsg string,
	syncedAt time.Time,
) error {
	if id == "" {
		return domain.ErrInvalidInput
	}
	if syncedAt.IsZero() {
		syncedAt = time.Now().UTC()
	} else {
		syncedAt = syncedAt.UTC()
	}
	res, err := s.db.ExecContext(ctx, `
		UPDATE clash_subscriptions SET
			upload_bytes = ?, download_bytes = ?, total_bytes = ?, expire_at = ?,
			last_sync_at = ?, last_sync_status = ?, last_sync_error = ?, updated_at = ?
		WHERE id = ?`,
		upload, download, total, formatTimePtr(expireAt),
		formatTime(syncedAt), status, errMsg, formatTime(syncedAt), id,
	)
	if err != nil {
		return err
	}
	return requireRowsAffected(res)
}

// DeleteClashSubscription deletes a Clash subscription and cascades to its nodes.
func (s *Store) DeleteClashSubscription(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, "DELETE FROM clash_subscriptions WHERE id = ?", id)
	if err != nil {
		return err
	}
	return requireRowsAffected(res)
}

// --- Clash Nodes ---

const clashNodeSelectCols = `
	id, owner_id, subscription_id, stable_key, name, protocol, server, port, udp,
	config_enc, available, latency_ms, status_code, speed_mbps, speed_bytes,
	speed_duration_sec, exit_ip, last_error, last_test_at, last_speed_at,
	monitor_id, removed, created_at, updated_at`

func (s *Store) scanClashNode(scanner interface{ Scan(dest ...any) error }) (*domain.ClashNode, error) {
	var (
		n            domain.ClashNode
		udpInt       int
		configEnc    string
		availNull    sql.NullInt64
		lastTestStr  sql.NullString
		lastSpeedStr sql.NullString
		monitorID    sql.NullString
		removedInt   int
		createdStr   string
		updatedStr   string
	)
	if err := scanner.Scan(
		&n.ID, &n.OwnerID, &n.SubscriptionID, &n.StableKey, &n.Name, &n.Protocol,
		&n.Server, &n.Port, &udpInt, &configEnc, &availNull, &n.LatencyMS,
		&n.StatusCode, &n.SpeedMbps, &n.SpeedBytes, &n.SpeedDurationS, &n.ExitIP,
		&n.LastError, &lastTestStr, &lastSpeedStr, &monitorID, &removedInt,
		&createdStr, &updatedStr,
	); err != nil {
		return nil, err
	}
	n.UDP = udpInt != 0
	n.Removed = removedInt != 0
	if availNull.Valid {
		v := availNull.Int64 != 0
		n.Available = &v
	}
	if monitorID.Valid {
		n.MonitorID = monitorID.String
	}
	if configEnc != "" {
		pt, err := s.box.Decrypt(configEnc)
		if err != nil {
			return nil, fmt.Errorf("decrypt clash node config: %w", err)
		}
		n.Config = json.RawMessage(pt)
	}
	n.LastTestAt = parseTimePtr(lastTestStr)
	n.LastSpeedAt = parseTimePtr(lastSpeedStr)
	var err error
	if n.CreatedAt, err = parseTime(createdStr); err != nil {
		return nil, err
	}
	if n.UpdatedAt, err = parseTime(updatedStr); err != nil {
		return nil, err
	}
	return &n, nil
}

// SyncClashNodes reconciles a subscription's nodes inside a single transaction.
// Existing nodes matched by stable_key keep their ID, monitor link, and prior test metrics
// while clearing removed=0 and refreshing connection config. Previously active nodes omitted
// from nodes are marked removed=1 so linked monitors remain visible.
func (s *Store) SyncClashNodes(ctx context.Context, subID, ownerID string, nodes []*domain.ClashNode) (added, updated, removed int, err error) {
	if subID == "" || ownerID == "" {
		return 0, 0, 0, domain.ErrInvalidInput
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, 0, 0, err
	}
	defer func() { _ = tx.Rollback() }()

	var exists int
	if err := tx.QueryRowContext(ctx, "SELECT 1 FROM clash_subscriptions WHERE id = ?", subID).Scan(&exists); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return 0, 0, 0, domain.ErrNotFound
		}
		return 0, 0, 0, err
	}

	type existingNode struct {
		id      string
		removed bool
	}
	existing := make(map[string]existingNode)
	rows, err := tx.QueryContext(ctx, "SELECT id, stable_key, removed FROM clash_nodes WHERE subscription_id = ?", subID)
	if err != nil {
		return 0, 0, 0, err
	}
	for rows.Next() {
		var (
			id         string
			stableKey  string
			removedInt int
		)
		if err := rows.Scan(&id, &stableKey, &removedInt); err != nil {
			_ = rows.Close()
			return 0, 0, 0, err
		}
		existing[stableKey] = existingNode{id: id, removed: removedInt != 0}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return 0, 0, 0, err
	}
	_ = rows.Close()

	now := time.Now().UTC()
	nowStr := formatTime(now)
	seen := make(map[string]bool, len(nodes))

	for _, n := range nodes {
		if n == nil || strings.TrimSpace(n.StableKey) == "" {
			return 0, 0, 0, domain.ErrInvalidInput
		}
		key := strings.TrimSpace(n.StableKey)
		if seen[key] {
			continue
		}
		seen[key] = true

		cfgRaw := strings.TrimSpace(string(n.Config))
		if cfgRaw == "" {
			cfgRaw = "{}"
		}
		cfgEnc, err := s.box.Encrypt(cfgRaw)
		if err != nil {
			return 0, 0, 0, fmt.Errorf("encrypt clash node config: %w", err)
		}

		n.StableKey = key
		n.OwnerID = ownerID
		n.SubscriptionID = subID
		n.Name = strings.TrimSpace(n.Name)
		n.Protocol = strings.ToLower(strings.TrimSpace(n.Protocol))
		n.Server = strings.TrimSpace(n.Server)
		n.Removed = false
		n.UpdatedAt = now

		if ex, ok := existing[key]; ok {
			if _, err := tx.ExecContext(ctx, `
				UPDATE clash_nodes SET
					name = ?, protocol = ?, server = ?, port = ?, udp = ?,
					config_enc = ?, removed = 0, updated_at = ?
				WHERE id = ?`,
				n.Name, n.Protocol, n.Server, n.Port, boolToInt(n.UDP),
				cfgEnc, nowStr, ex.id,
			); err != nil {
				return 0, 0, 0, err
			}
			n.ID = ex.id
			updated++
			continue
		}

		if n.ID == "" {
			n.ID = uuid.NewString()
		}
		if n.CreatedAt.IsZero() {
			n.CreatedAt = now
		}
		var avail any
		if n.Available != nil {
			avail = boolToInt(*n.Available)
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO clash_nodes (
				id, owner_id, subscription_id, stable_key, name, protocol, server, port, udp,
				config_enc, available, latency_ms, status_code, speed_mbps, speed_bytes,
				speed_duration_sec, exit_ip, last_error, last_test_at, last_speed_at,
				monitor_id, removed, created_at, updated_at
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)`,
			n.ID, n.OwnerID, n.SubscriptionID, n.StableKey, n.Name, n.Protocol,
			n.Server, n.Port, boolToInt(n.UDP), cfgEnc, avail, n.LatencyMS,
			n.StatusCode, n.SpeedMbps, n.SpeedBytes, n.SpeedDurationS, n.ExitIP,
			n.LastError, formatTimePtr(n.LastTestAt), formatTimePtr(n.LastSpeedAt),
			nullStr(n.MonitorID), formatTime(n.CreatedAt), nowStr,
		); err != nil {
			return 0, 0, 0, err
		}
		added++
	}

	for key, ex := range existing {
		if ex.removed || seen[key] {
			continue
		}
		if _, err := tx.ExecContext(ctx,
			"UPDATE clash_nodes SET removed = 1, updated_at = ? WHERE id = ?",
			nowStr, ex.id,
		); err != nil {
			return 0, 0, 0, err
		}
		removed++
	}

	if err := tx.Commit(); err != nil {
		return 0, 0, 0, err
	}
	return added, updated, removed, nil
}

// GetClashNode fetches a Clash node by ID with decrypted proxy configuration.
func (s *Store) GetClashNode(ctx context.Context, id string) (*domain.ClashNode, error) {
	n, err := s.scanClashNode(s.db.QueryRowContext(
		ctx,
		"SELECT "+clashNodeSelectCols+" FROM clash_nodes WHERE id = ?",
		id,
	))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, domain.ErrNotFound
	}
	return n, err
}

func escapeLike(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s)
}

// ListClashNodes lists Clash nodes matching the supplied filter criteria.
func (s *Store) ListClashNodes(ctx context.Context, f ClashNodeFilter) ([]*domain.ClashNode, error) {
	var (
		clauses []string
		args    []any
	)
	if f.SubscriptionID != "" {
		clauses = append(clauses, "subscription_id = ?")
		args = append(args, f.SubscriptionID)
	}
	if f.OwnerID != "" {
		clauses = append(clauses, "owner_id = ?")
		args = append(args, f.OwnerID)
	}
	if proto := strings.ToLower(strings.TrimSpace(f.Protocol)); proto != "" {
		clauses = append(clauses, "LOWER(protocol) = ?")
		args = append(args, proto)
	}
	if q := strings.ToLower(strings.TrimSpace(f.Query)); q != "" {
		pat := "%" + escapeLike(q) + "%"
		clauses = append(clauses, `(LOWER(name) LIKE ? ESCAPE '\' OR LOWER(server) LIKE ? ESCAPE '\' OR LOWER(protocol) LIKE ? ESCAPE '\')`)
		args = append(args, pat, pat, pat)
	}
	if f.Available != nil {
		clauses = append(clauses, "available = ?")
		args = append(args, boolToInt(*f.Available))
	}
	if !f.IncludeRemoved {
		clauses = append(clauses, "removed = 0")
	}

	query := "SELECT " + clashNodeSelectCols + " FROM clash_nodes"
	if len(clauses) > 0 {
		query += " WHERE " + strings.Join(clauses, " AND ")
	}
	query += " ORDER BY removed ASC, name ASC, created_at ASC"

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]*domain.ClashNode, 0)
	for rows.Next() {
		n, err := s.scanClashNode(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// UpdateClashNodeTestResult updates availability and latency fields for nodeID.
// Speed fields and last_speed_at are updated only when res.SpeedDurationS > 0 or res.SpeedBytes > 0.
func (s *Store) UpdateClashNodeTestResult(ctx context.Context, nodeID string, res domain.ClashNodeTestResult) error {
	if nodeID == "" {
		return domain.ErrInvalidInput
	}
	testedAt := res.TestedAt.UTC()
	if testedAt.IsZero() {
		testedAt = time.Now().UTC()
	}
	testedStr := formatTime(testedAt)

	var (
		sqlRes sql.Result
		err    error
	)
	if res.SpeedDurationS > 0 || res.SpeedBytes > 0 {
		sqlRes, err = s.db.ExecContext(ctx, `
			UPDATE clash_nodes SET
				available = ?, latency_ms = ?, status_code = ?, exit_ip = ?, last_error = ?,
				last_test_at = ?, speed_mbps = ?, speed_bytes = ?, speed_duration_sec = ?,
				last_speed_at = ?, updated_at = ?
			WHERE id = ?`,
			boolToInt(res.Available), res.LatencyMS, res.StatusCode, res.ExitIP, res.ErrorMsg,
			testedStr, res.SpeedMbps, res.SpeedBytes, res.SpeedDurationS,
			testedStr, testedStr, nodeID,
		)
	} else {
		sqlRes, err = s.db.ExecContext(ctx, `
			UPDATE clash_nodes SET
				available = ?, latency_ms = ?, status_code = ?, exit_ip = ?, last_error = ?,
				last_test_at = ?, updated_at = ?
			WHERE id = ?`,
			boolToInt(res.Available), res.LatencyMS, res.StatusCode, res.ExitIP, res.ErrorMsg,
			testedStr, testedStr, nodeID,
		)
	}
	if err != nil {
		return err
	}
	return requireRowsAffected(sqlRes)
}

// LinkClashNodeMonitor associates a Clash node with a continuous monitor (or clears it when monitorID is empty).
func (s *Store) LinkClashNodeMonitor(ctx context.Context, nodeID, monitorID string) error {
	if nodeID == "" {
		return domain.ErrInvalidInput
	}
	res, err := s.db.ExecContext(ctx,
		"UPDATE clash_nodes SET monitor_id = ?, updated_at = ? WHERE id = ?",
		nullStr(monitorID), formatTime(time.Now().UTC()), nodeID,
	)
	if err != nil {
		if isForeignKeyErr(err) {
			return fmt.Errorf("%w: monitor not found", domain.ErrNotFound)
		}
		return err
	}
	return requireRowsAffected(res)
}

// DeleteClashNode deletes a Clash node by ID.
func (s *Store) DeleteClashNode(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, "DELETE FROM clash_nodes WHERE id = ?", id)
	if err != nil {
		return err
	}
	return requireRowsAffected(res)
}
