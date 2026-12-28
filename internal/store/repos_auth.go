package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"

	"anbo-alert/internal/crypto"
	"anbo-alert/internal/domain"
)

// UserResourceCounts summarizes resources owned by a user before deletion or transfer.
type UserResourceCounts struct {
	Groups      int `json:"groups"`
	Nodes       int `json:"nodes"`
	Monitors    int `json:"monitors"`
	Incidents   int `json:"incidents"`
	Maintenance int `json:"maintenance"`
}

func (c *UserResourceCounts) Total() int {
	return c.Groups + c.Nodes + c.Monitors + c.Incidents + c.Maintenance
}

const userSelectCols = `
	id, username, display_name, email, password_hash, role, permissions_json,
	active, must_change_password, timezone, quota_json, last_login_at,
	created_by, created_at, updated_at`

func scanUser(scanner interface{ Scan(dest ...any) error }) (*domain.User, error) {
	var (
		u            domain.User
		roleStr      string
		permsJSON    string
		activeInt    int
		mustChgInt   int
		quotaJSON    string
		lastLoginStr sql.NullString
		createdStr   string
		updatedStr   string
	)
	if err := scanner.Scan(
		&u.ID, &u.Username, &u.DisplayName, &u.Email, &u.PasswordHash, &roleStr, &permsJSON,
		&activeInt, &mustChgInt, &u.Timezone, &quotaJSON, &lastLoginStr,
		&u.CreatedBy, &createdStr, &updatedStr,
	); err != nil {
		return nil, err
	}
	u.Role = domain.Role(roleStr)
	u.Active = activeInt != 0
	u.MustChangePassword = mustChgInt != 0
	if err := unmarshalJSON(permsJSON, &u.Permissions); err != nil {
		return nil, fmt.Errorf("decode user permissions: %w", err)
	}
	if u.Permissions == nil {
		u.Permissions = []string{}
	}
	if err := unmarshalJSON(quotaJSON, &u.Quota); err != nil {
		return nil, fmt.Errorf("decode user quota: %w", err)
	}
	u.LastLoginAt = parseTimePtr(lastLoginStr)
	var err error
	if u.CreatedAt, err = parseTime(createdStr); err != nil {
		return nil, fmt.Errorf("parse user created_at: %w", err)
	}
	if u.UpdatedAt, err = parseTime(updatedStr); err != nil {
		return nil, fmt.Errorf("parse user updated_at: %w", err)
	}
	return &u, nil
}

// CreateUser inserts a new user account.
func (s *Store) CreateUser(ctx context.Context, u *domain.User) error {
	if u == nil {
		return domain.ErrInvalidInput
	}
	u.Username = strings.TrimSpace(u.Username)
	if u.Username == "" || u.PasswordHash == "" || !u.Role.Valid() {
		return domain.ErrInvalidInput
	}
	if u.ID == "" {
		u.ID = uuid.NewString()
	}
	if u.Timezone == "" {
		u.Timezone = "UTC"
	}
	if u.Permissions == nil {
		u.Permissions = domain.DefaultPermissionsForRole(u.Role)
	}
	now := time.Now().UTC()
	if u.CreatedAt.IsZero() {
		u.CreatedAt = now
	}
	u.UpdatedAt = u.CreatedAt

	_, err := s.db.ExecContext(ctx, `
		INSERT INTO users (
			id, username, display_name, email, password_hash, role, permissions_json,
			active, must_change_password, timezone, quota_json, last_login_at,
			created_by, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		u.ID, u.Username, u.DisplayName, u.Email, u.PasswordHash, string(u.Role),
		marshalJSON(u.Permissions, "[]"), boolToInt(u.Active), boolToInt(u.MustChangePassword),
		u.Timezone, marshalJSON(u.Quota, "{}"), formatTimePtr(u.LastLoginAt),
		u.CreatedBy, formatTime(u.CreatedAt), formatTime(u.UpdatedAt),
	)
	if err != nil {
		if isUniqueConstraintErr(err) {
			return fmt.Errorf("%w: username already exists", domain.ErrConflict)
		}
		return err
	}
	return nil
}

// GetUserByID fetches a user by ID.
func (s *Store) GetUserByID(ctx context.Context, id string) (*domain.User, error) {
	u, err := scanUser(s.db.QueryRowContext(ctx, "SELECT "+userSelectCols+" FROM users WHERE id = ?", id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, domain.ErrNotFound
	}
	return u, err
}

// GetUserByUsername fetches a user by username (case-insensitive).
func (s *Store) GetUserByUsername(ctx context.Context, username string) (*domain.User, error) {
	u, err := scanUser(s.db.QueryRowContext(ctx, "SELECT "+userSelectCols+" FROM users WHERE username = ?", strings.TrimSpace(username)))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, domain.ErrNotFound
	}
	return u, err
}

// ListUsers returns all users ordered by creation time.
func (s *Store) ListUsers(ctx context.Context) ([]*domain.User, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT "+userSelectCols+" FROM users ORDER BY created_at ASC")
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]*domain.User, 0)
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// UpdateUser updates mutable profile, role, permission, and quota fields (excluding password hash).
func (s *Store) UpdateUser(ctx context.Context, u *domain.User) error {
	if u == nil || u.ID == "" || !u.Role.Valid() {
		return domain.ErrInvalidInput
	}
	if u.Timezone == "" {
		u.Timezone = "UTC"
	}
	u.UpdatedAt = time.Now().UTC()
	res, err := s.db.ExecContext(ctx, `
		UPDATE users SET
			display_name = ?, email = ?, role = ?, permissions_json = ?,
			active = ?, must_change_password = ?, timezone = ?, quota_json = ?,
			updated_at = ?
		WHERE id = ?`,
		u.DisplayName, u.Email, string(u.Role), marshalJSON(u.Permissions, "[]"),
		boolToInt(u.Active), boolToInt(u.MustChangePassword), u.Timezone,
		marshalJSON(u.Quota, "{}"), formatTime(u.UpdatedAt), u.ID,
	)
	if err != nil {
		return err
	}
	return requireRowsAffected(res)
}

// UpdateUserPassword updates a user's password hash and must_change_password flag.
func (s *Store) UpdateUserPassword(ctx context.Context, userID, passwordHash string, mustChange bool) error {
	if userID == "" || passwordHash == "" {
		return domain.ErrInvalidInput
	}
	res, err := s.db.ExecContext(ctx, `
		UPDATE users SET password_hash = ?, must_change_password = ?, updated_at = ?
		WHERE id = ?`,
		passwordHash, boolToInt(mustChange), formatTime(time.Now()), userID,
	)
	if err != nil {
		return err
	}
	return requireRowsAffected(res)
}

// DeleteUser removes a user account. Fails with domain.ErrConflict if restricted resources remain.
func (s *Store) DeleteUser(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, "DELETE FROM users WHERE id = ?", id)
	if err != nil {
		if isForeignKeyErr(err) {
			return fmt.Errorf("%w: user still owns resources", domain.ErrConflict)
		}
		return err
	}
	return requireRowsAffected(res)
}

// CountUsers returns the total number of user rows.
func (s *Store) CountUsers(ctx context.Context) (int, error) {
	var n int
	if err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM users").Scan(&n); err != nil {
		return 0, err
	}
	return n, nil
}

// TouchLastLogin records a user's most recent successful login timestamp.
func (s *Store) TouchLastLogin(ctx context.Context, userID string, at time.Time) error {
	_, err := s.db.ExecContext(ctx, "UPDATE users SET last_login_at = ?, updated_at = ? WHERE id = ?",
		formatTime(at), formatTime(at), userID)
	return err
}

// CountUserResources counts all owned resources for a user.
func (s *Store) CountUserResources(ctx context.Context, userID string) (*UserResourceCounts, error) {
	var c UserResourceCounts
	err := s.db.QueryRowContext(ctx, `
		SELECT
			(SELECT COUNT(*) FROM groups WHERE owner_id = ?),
			(SELECT COUNT(*) FROM nodes WHERE owner_id = ?),
			(SELECT COUNT(*) FROM monitors WHERE owner_id = ?),
			(SELECT COUNT(*) FROM incidents WHERE owner_id = ?),
			(SELECT COUNT(*) FROM maintenance_windows WHERE owner_id = ?)`,
		userID, userID, userID, userID, userID,
	).Scan(&c.Groups, &c.Nodes, &c.Monitors, &c.Incidents, &c.Maintenance)
	if err != nil {
		return nil, err
	}
	return &c, nil
}

// --- Sessions ---

const sessionSelectCols = `
	id, user_id, refresh_token_hash, device_name, platform, client_version,
	ip, user_agent, expires_at, revoked_at, last_seen_at, created_at`

func scanSession(scanner interface{ Scan(dest ...any) error }) (*domain.Session, error) {
	var (
		sess       domain.Session
		expiresStr string
		revokedStr sql.NullString
		seenStr    string
		createdStr string
	)
	if err := scanner.Scan(
		&sess.ID, &sess.UserID, &sess.RefreshTokenHash, &sess.DeviceName, &sess.Platform,
		&sess.ClientVersion, &sess.IP, &sess.UserAgent, &expiresStr, &revokedStr,
		&seenStr, &createdStr,
	); err != nil {
		return nil, err
	}
	var err error
	if sess.ExpiresAt, err = parseTime(expiresStr); err != nil {
		return nil, fmt.Errorf("parse session expires_at: %w", err)
	}
	sess.RevokedAt = parseTimePtr(revokedStr)
	if sess.LastSeenAt, err = parseTime(seenStr); err != nil {
		return nil, fmt.Errorf("parse session last_seen_at: %w", err)
	}
	if sess.CreatedAt, err = parseTime(createdStr); err != nil {
		return nil, fmt.Errorf("parse session created_at: %w", err)
	}
	return &sess, nil
}

// CreateSession inserts a new refresh session.
func (s *Store) CreateSession(ctx context.Context, sess *domain.Session) error {
	if sess == nil || sess.UserID == "" || sess.RefreshTokenHash == "" {
		return domain.ErrInvalidInput
	}
	if sess.ID == "" {
		sess.ID = uuid.NewString()
	}
	if sess.Platform == "" {
		sess.Platform = "web"
	}
	now := time.Now().UTC()
	if sess.CreatedAt.IsZero() {
		sess.CreatedAt = now
	}
	if sess.LastSeenAt.IsZero() {
		sess.LastSeenAt = sess.CreatedAt
	}

	_, err := s.db.ExecContext(ctx, `
		INSERT INTO sessions (
			id, user_id, refresh_token_hash, device_name, platform, client_version,
			ip, user_agent, expires_at, revoked_at, last_seen_at, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		sess.ID, sess.UserID, sess.RefreshTokenHash, sess.DeviceName, sess.Platform,
		sess.ClientVersion, sess.IP, sess.UserAgent, formatTime(sess.ExpiresAt),
		formatTimePtr(sess.RevokedAt), formatTime(sess.LastSeenAt), formatTime(sess.CreatedAt),
	)
	if err != nil {
		if isUniqueConstraintErr(err) {
			return domain.ErrConflict
		}
		return err
	}
	return nil
}

// GetSessionByID retrieves a session by its primary key.
func (s *Store) GetSessionByID(ctx context.Context, id string) (*domain.Session, error) {
	sess, err := scanSession(s.db.QueryRowContext(ctx, "SELECT "+sessionSelectCols+" FROM sessions WHERE id = ?", id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, domain.ErrNotFound
	}
	return sess, err
}

// GetSessionByTokenHash retrieves a session by its refresh token SHA-256 hash.
func (s *Store) GetSessionByTokenHash(ctx context.Context, tokenHash string) (*domain.Session, error) {
	sess, err := scanSession(s.db.QueryRowContext(ctx, "SELECT "+sessionSelectCols+" FROM sessions WHERE refresh_token_hash = ?", tokenHash))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, domain.ErrNotFound
	}
	return sess, err
}

// ListUserSessions lists sessions owned by userID.
func (s *Store) ListUserSessions(ctx context.Context, userID string, includeRevoked bool) ([]*domain.Session, error) {
	q := "SELECT " + sessionSelectCols + " FROM sessions WHERE user_id = ?"
	if !includeRevoked {
		q += " AND revoked_at IS NULL"
	}
	q += " ORDER BY last_seen_at DESC"
	rows, err := s.db.QueryContext(ctx, q, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]*domain.Session, 0)
	for rows.Next() {
		sess, err := scanSession(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, sess)
	}
	return out, rows.Err()
}

// RevokeSession marks a single session as revoked.
func (s *Store) RevokeSession(ctx context.Context, sessionID string) error {
	now := formatTime(time.Now())
	res, err := s.db.ExecContext(ctx, "UPDATE sessions SET revoked_at = COALESCE(revoked_at, ?) WHERE id = ?", now, sessionID)
	if err != nil {
		return err
	}
	return requireRowsAffected(res)
}

// RevokeAllUserSessions revokes every active session belonging to userID.
func (s *Store) RevokeAllUserSessions(ctx context.Context, userID string) (int64, error) {
	res, err := s.db.ExecContext(ctx, "UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL",
		formatTime(time.Now()), userID)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// TouchSession updates last_seen_at and optionally the client IP for a session.
func (s *Store) TouchSession(ctx context.Context, sessionID string, at time.Time, ip string) error {
	if ip != "" {
		_, err := s.db.ExecContext(ctx, "UPDATE sessions SET last_seen_at = ?, ip = ? WHERE id = ?",
			formatTime(at), ip, sessionID)
		return err
	}
	_, err := s.db.ExecContext(ctx, "UPDATE sessions SET last_seen_at = ? WHERE id = ?", formatTime(at), sessionID)
	return err
}

// DeleteExpiredSessions deletes sessions whose expires_at is strictly before before.
func (s *Store) DeleteExpiredSessions(ctx context.Context, before time.Time) (int64, error) {
	res, err := s.db.ExecContext(ctx, "DELETE FROM sessions WHERE expires_at < ?", formatTime(before))
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// --- API Keys ---

const apiKeySelectCols = `
	id, user_id, name, key_prefix, key_hash, scopes_json, last_used_at,
	expires_at, revoked_at, created_at`

func scanAPIKey(scanner interface{ Scan(dest ...any) error }) (*domain.APIKey, error) {
	var (
		k          domain.APIKey
		scopesJSON string
		lastUsed   sql.NullString
		expiresStr sql.NullString
		revokedStr sql.NullString
		createdStr string
	)
	if err := scanner.Scan(
		&k.ID, &k.UserID, &k.Name, &k.KeyPrefix, &k.KeyHash, &scopesJSON,
		&lastUsed, &expiresStr, &revokedStr, &createdStr,
	); err != nil {
		return nil, err
	}
	if err := unmarshalJSON(scopesJSON, &k.Scopes); err != nil {
		return nil, fmt.Errorf("decode api key scopes: %w", err)
	}
	if k.Scopes == nil {
		k.Scopes = []string{}
	}
	k.LastUsedAt = parseTimePtr(lastUsed)
	k.ExpiresAt = parseTimePtr(expiresStr)
	k.RevokedAt = parseTimePtr(revokedStr)
	var err error
	if k.CreatedAt, err = parseTime(createdStr); err != nil {
		return nil, fmt.Errorf("parse api key created_at: %w", err)
	}
	return &k, nil
}

// CreateAPIKey inserts a new personal API key record.
func (s *Store) CreateAPIKey(ctx context.Context, k *domain.APIKey) error {
	if k == nil || k.UserID == "" || k.Name == "" || k.KeyHash == "" {
		return domain.ErrInvalidInput
	}
	if k.ID == "" {
		k.ID = uuid.NewString()
	}
	if k.CreatedAt.IsZero() {
		k.CreatedAt = time.Now().UTC()
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO api_keys (
			id, user_id, name, key_prefix, key_hash, scopes_json,
			last_used_at, expires_at, revoked_at, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		k.ID, k.UserID, k.Name, k.KeyPrefix, k.KeyHash, marshalJSON(k.Scopes, "[]"),
		formatTimePtr(k.LastUsedAt), formatTimePtr(k.ExpiresAt), formatTimePtr(k.RevokedAt),
		formatTime(k.CreatedAt),
	)
	if err != nil {
		if isUniqueConstraintErr(err) {
			return domain.ErrConflict
		}
		return err
	}
	return nil
}

// GetAPIKeyByHash fetches an API key record by SHA-256 hash.
func (s *Store) GetAPIKeyByHash(ctx context.Context, keyHash string) (*domain.APIKey, error) {
	k, err := scanAPIKey(s.db.QueryRowContext(ctx, "SELECT "+apiKeySelectCols+" FROM api_keys WHERE key_hash = ?", keyHash))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, domain.ErrNotFound
	}
	return k, err
}

// ListUserAPIKeys returns all API keys belonging to userID.
func (s *Store) ListUserAPIKeys(ctx context.Context, userID string) ([]*domain.APIKey, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT "+apiKeySelectCols+" FROM api_keys WHERE user_id = ? ORDER BY created_at DESC", userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]*domain.APIKey, 0)
	for rows.Next() {
		k, err := scanAPIKey(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

// RevokeAPIKey revokes an API key. When userID is non-empty, revocation is scoped to that owner.
func (s *Store) RevokeAPIKey(ctx context.Context, id, userID string) error {
	now := formatTime(time.Now())
	var (
		res sql.Result
		err error
	)
	if userID != "" {
		res, err = s.db.ExecContext(ctx, "UPDATE api_keys SET revoked_at = COALESCE(revoked_at, ?) WHERE id = ? AND user_id = ?", now, id, userID)
	} else {
		res, err = s.db.ExecContext(ctx, "UPDATE api_keys SET revoked_at = COALESCE(revoked_at, ?) WHERE id = ?", now, id)
	}
	if err != nil {
		return err
	}
	return requireRowsAffected(res)
}

// TouchAPIKey records the last_used_at timestamp for an API key.
func (s *Store) TouchAPIKey(ctx context.Context, id string, at time.Time) error {
	_, err := s.db.ExecContext(ctx, "UPDATE api_keys SET last_used_at = ? WHERE id = ?", formatTime(at), id)
	return err
}

// --- Device Registrations ---

// UpsertDeviceRegistration inserts or updates a mobile push device registration.
// The raw DeviceToken is encrypted at rest and keyed by SHA-256 hash per user.
func (s *Store) UpsertDeviceRegistration(ctx context.Context, d *domain.DeviceRegistration) error {
	if d == nil || d.UserID == "" || strings.TrimSpace(d.DeviceToken) == "" {
		return domain.ErrInvalidInput
	}
	if d.ID == "" {
		d.ID = uuid.NewString()
	}
	if d.Platform == "" {
		d.Platform = "ios"
	}
	now := time.Now().UTC()
	if d.CreatedAt.IsZero() {
		d.CreatedAt = now
	}
	d.UpdatedAt = now
	tokenEnc, err := s.box.Encrypt(d.DeviceToken)
	if err != nil {
		return fmt.Errorf("encrypt device token: %w", err)
	}
	tokenHash := crypto.SHA256Hex(d.DeviceToken)
	d.MaskedToken = crypto.MaskSecret(d.DeviceToken)

	_, err = s.db.ExecContext(ctx, `
		INSERT INTO device_registrations (
			id, user_id, platform, device_token_enc, device_token_hash,
			device_token_masked, device_name, app_version, updated_at, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(user_id, device_token_hash) DO UPDATE SET
			platform = excluded.platform,
			device_token_enc = excluded.device_token_enc,
			device_token_masked = excluded.device_token_masked,
			device_name = excluded.device_name,
			app_version = excluded.app_version,
			updated_at = excluded.updated_at`,
		d.ID, d.UserID, d.Platform, tokenEnc, tokenHash,
		d.MaskedToken, d.DeviceName, d.AppVersion, formatTime(d.UpdatedAt), formatTime(d.CreatedAt),
	)
	if err != nil {
		return err
	}
	// Ensure caller gets the persisted row ID on conflict update.
	return s.db.QueryRowContext(ctx,
		"SELECT id, created_at FROM device_registrations WHERE user_id = ? AND device_token_hash = ?",
		d.UserID, tokenHash,
	).Scan(&d.ID, new(string))
}

// ListUserDevices lists all registered push devices for userID with decrypted tokens for internal use.
func (s *Store) ListUserDevices(ctx context.Context, userID string) ([]*domain.DeviceRegistration, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, user_id, platform, device_token_enc, device_token_masked,
		       device_name, app_version, updated_at, created_at
		FROM device_registrations WHERE user_id = ? ORDER BY updated_at DESC`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]*domain.DeviceRegistration, 0)
	for rows.Next() {
		var (
			d          domain.DeviceRegistration
			tokenEnc   string
			updatedStr string
			createdStr string
		)
		if err := rows.Scan(
			&d.ID, &d.UserID, &d.Platform, &tokenEnc, &d.MaskedToken,
			&d.DeviceName, &d.AppVersion, &updatedStr, &createdStr,
		); err != nil {
			return nil, err
		}
		if tokenEnc != "" {
			if d.DeviceToken, err = s.box.Decrypt(tokenEnc); err != nil {
				return nil, fmt.Errorf("decrypt device token: %w", err)
			}
		}
		if d.UpdatedAt, err = parseTime(updatedStr); err != nil {
			return nil, err
		}
		if d.CreatedAt, err = parseTime(createdStr); err != nil {
			return nil, err
		}
		out = append(out, &d)
	}
	return out, rows.Err()
}

// DeleteDeviceRegistration deletes a device registration. Scopes to userID when non-empty.
func (s *Store) DeleteDeviceRegistration(ctx context.Context, id, userID string) error {
	var (
		res sql.Result
		err error
	)
	if userID != "" {
		res, err = s.db.ExecContext(ctx, "DELETE FROM device_registrations WHERE id = ? AND user_id = ?", id, userID)
	} else {
		res, err = s.db.ExecContext(ctx, "DELETE FROM device_registrations WHERE id = ?", id)
	}
	if err != nil {
		return err
	}
	return requireRowsAffected(res)
}

func requireRowsAffected(res sql.Result) error {
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return domain.ErrNotFound
	}
	return nil
}
