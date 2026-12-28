package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/robfig/cron/v3"

	"anbo-alert/internal/crypto"
	"anbo-alert/internal/domain"
)

// MonitorFilter optionally filters ListMonitorsForUser.
type MonitorFilter struct {
	GroupID string
	NodeID  string
	Type    domain.MonitorType
	Status  domain.MonitorStatus
	Enabled *bool
	Tag     string
	Query   string
}

// MonitorStateUpdate carries runtime probe state fields updated after a check execution.
type MonitorStateUpdate struct {
	Status            domain.MonitorStatus
	ConsecutiveFails  int
	ConsecutiveOK     int
	LastCheckAt       *time.Time
	LastLatencyMS     float64
	LastStatusCode    int
	LastError         string
	LastTLSWarnSentAt *time.Time
	TLSExpiresAt      *time.Time
	TLSDaysLeft       *int
	NextRunAt         *time.Time
}

// IncidentFilter optionally filters ListIncidentsForUser.
type IncidentFilter struct {
	MonitorID string
	NodeID    string
	State     domain.IncidentState
	Limit     int
	Offset    int
}

// CleanupStats summarizes records deleted by CleanupOldRecords.
type CleanupStats struct {
	CheckResults  int64 `json:"check_results"`
	HourlyRollups int64 `json:"hourly_rollups"`
	DailyRollups  int64 `json:"daily_rollups"`
	Sessions      int64 `json:"sessions"`
	Grants        int64 `json:"grants"`
}

// --- Groups ---

const groupSelectCols = `id, owner_id, name, color, description, sort_order, shared, created_at, updated_at`

func scanGroup(scanner interface{ Scan(dest ...any) error }) (*domain.Group, error) {
	var (
		g          domain.Group
		sharedInt  int
		createdStr string
		updatedStr string
	)
	if err := scanner.Scan(&g.ID, &g.OwnerID, &g.Name, &g.Color, &g.Description, &g.SortOrder, &sharedInt, &createdStr, &updatedStr); err != nil {
		return nil, err
	}
	g.Shared = sharedInt != 0
	var err error
	if g.CreatedAt, err = parseTime(createdStr); err != nil {
		return nil, err
	}
	if g.UpdatedAt, err = parseTime(updatedStr); err != nil {
		return nil, err
	}
	return &g, nil
}

// CreateGroup inserts a new group.
func (s *Store) CreateGroup(ctx context.Context, g *domain.Group) error {
	if g == nil || g.OwnerID == "" || strings.TrimSpace(g.Name) == "" {
		return domain.ErrInvalidInput
	}
	if g.ID == "" {
		g.ID = uuid.NewString()
	}
	now := time.Now().UTC()
	if g.CreatedAt.IsZero() {
		g.CreatedAt = now
	}
	g.UpdatedAt = g.CreatedAt

	_, err := s.db.ExecContext(ctx, `
		INSERT INTO groups (id, owner_id, name, color, description, sort_order, shared, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		g.ID, g.OwnerID, strings.TrimSpace(g.Name), g.Color, g.Description,
		g.SortOrder, boolToInt(g.Shared), formatTime(g.CreatedAt), formatTime(g.UpdatedAt),
	)
	return err
}

// GetGroup fetches a group by ID.
func (s *Store) GetGroup(ctx context.Context, id string) (*domain.Group, error) {
	g, err := scanGroup(s.db.QueryRowContext(ctx, "SELECT "+groupSelectCols+" FROM groups WHERE id = ?", id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, domain.ErrNotFound
	}
	return g, err
}

func (s *Store) listAllGroups(ctx context.Context) ([]*domain.Group, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT "+groupSelectCols+" FROM groups ORDER BY sort_order ASC, name ASC")
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]*domain.Group, 0)
	for rows.Next() {
		g, err := scanGroup(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

// ListGroupsForUser returns all groups accessible to user with MyAccess populated.
func (s *Store) ListGroupsForUser(ctx context.Context, user *domain.User) ([]*domain.Group, error) {
	if user == nil || !user.Active {
		return []*domain.Group{}, nil
	}
	groups, err := s.listAllGroups(ctx)
	if err != nil {
		return nil, err
	}
	var grantMap map[grantKey]domain.AccessLevel
	if user.Role != domain.RoleAdmin {
		grantMap, err = s.loadActiveGrantMap(ctx, s.db, user.ID, time.Now().UTC())
		if err != nil {
			return nil, err
		}
	}
	out := make([]*domain.Group, 0, len(groups))
	for _, g := range groups {
		lvl := computeGroupAccess(user, g, grantMap)
		if lvl.Rank() > 0 {
			g.MyAccess = lvl
			out = append(out, g)
		}
	}
	return out, nil
}

// UpdateGroup updates a group's editable fields.
func (s *Store) UpdateGroup(ctx context.Context, g *domain.Group) error {
	if g == nil || g.ID == "" || strings.TrimSpace(g.Name) == "" {
		return domain.ErrInvalidInput
	}
	g.UpdatedAt = time.Now().UTC()
	res, err := s.db.ExecContext(ctx, `
		UPDATE groups SET name = ?, color = ?, description = ?, sort_order = ?, shared = ?, updated_at = ?
		WHERE id = ?`,
		strings.TrimSpace(g.Name), g.Color, g.Description, g.SortOrder,
		boolToInt(g.Shared), formatTime(g.UpdatedAt), g.ID,
	)
	if err != nil {
		return err
	}
	return requireRowsAffected(res)
}

// DeleteGroup deletes a group (nodes/monitors referencing it have group_id set NULL).
func (s *Store) DeleteGroup(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, "DELETE FROM groups WHERE id = ?", id)
	if err != nil {
		return err
	}
	return requireRowsAffected(res)
}

// --- Nodes ---

const nodeSelectCols = `
	id, owner_id, group_id, name, host, region, tags_json,
	description, metadata_json, shared, derived_status, created_at, updated_at`

func scanNode(scanner interface{ Scan(dest ...any) error }) (*domain.Node, error) {
	var (
		n          domain.Node
		gid        sql.NullString
		tagsJSON   string
		metaJSON   string
		sharedInt  int
		statusStr  string
		createdStr string
		updatedStr string
	)
	if err := scanner.Scan(
		&n.ID, &n.OwnerID, &gid, &n.Name, &n.Host, &n.Region, &tagsJSON,
		&n.Description, &metaJSON, &sharedInt, &statusStr, &createdStr, &updatedStr,
	); err != nil {
		return nil, err
	}
	n.GroupID = gid.String
	n.Shared = sharedInt != 0
	n.DerivedStatus = domain.MonitorStatus(statusStr)
	if err := unmarshalJSON(tagsJSON, &n.Tags); err != nil {
		return nil, fmt.Errorf("decode node tags: %w", err)
	}
	if n.Tags == nil {
		n.Tags = []string{}
	}
	if err := unmarshalJSON(metaJSON, &n.Metadata); err != nil {
		return nil, fmt.Errorf("decode node metadata: %w", err)
	}
	var err error
	if n.CreatedAt, err = parseTime(createdStr); err != nil {
		return nil, err
	}
	if n.UpdatedAt, err = parseTime(updatedStr); err != nil {
		return nil, err
	}
	return &n, nil
}

// CreateNode inserts a new node.
func (s *Store) CreateNode(ctx context.Context, n *domain.Node) error {
	if n == nil || n.OwnerID == "" || strings.TrimSpace(n.Name) == "" {
		return domain.ErrInvalidInput
	}
	if n.ID == "" {
		n.ID = uuid.NewString()
	}
	if n.DerivedStatus == "" {
		n.DerivedStatus = domain.StatusPending
	}
	now := time.Now().UTC()
	if n.CreatedAt.IsZero() {
		n.CreatedAt = now
	}
	n.UpdatedAt = n.CreatedAt

	_, err := s.db.ExecContext(ctx, `
		INSERT INTO nodes (
			id, owner_id, group_id, name, host, region, tags_json,
			description, metadata_json, shared, derived_status, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		n.ID, n.OwnerID, nullStr(n.GroupID), strings.TrimSpace(n.Name), n.Host, n.Region,
		marshalJSON(n.Tags, "[]"), n.Description, marshalJSON(n.Metadata, "{}"),
		boolToInt(n.Shared), string(n.DerivedStatus), formatTime(n.CreatedAt), formatTime(n.UpdatedAt),
	)
	return err
}

// GetNode fetches a node by ID along with aggregated monitor counts.
func (s *Store) GetNode(ctx context.Context, id string) (*domain.Node, error) {
	n, err := scanNode(s.db.QueryRowContext(ctx, "SELECT "+nodeSelectCols+" FROM nodes WHERE id = ?", id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, domain.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	var total, up, deg, down int
	err = s.db.QueryRowContext(ctx, `
		SELECT
			COUNT(*),
			COALESCE(SUM(CASE WHEN status = 'up' THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN status = 'degraded' THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN status = 'down' THEN 1 ELSE 0 END), 0)
		FROM monitors WHERE node_id = ?`, id,
	).Scan(&total, &up, &deg, &down)
	if err == nil {
		n.MonitorCount = total
		n.UpCount = up
		n.DegradedCount = deg
		n.DownCount = down
	}
	return n, nil
}

func (s *Store) listAllNodesBasic(ctx context.Context) ([]*domain.Node, map[string]string, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT "+nodeSelectCols+" FROM nodes ORDER BY name ASC")
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()

	nodes := make([]*domain.Node, 0)
	nodeGroupMap := make(map[string]string)
	for rows.Next() {
		n, err := scanNode(rows)
		if err != nil {
			return nil, nil, err
		}
		nodes = append(nodes, n)
		nodeGroupMap[n.ID] = n.GroupID
	}
	return nodes, nodeGroupMap, rows.Err()
}

// ListNodesForUser returns all nodes accessible to user with MyAccess and monitor counts populated.
func (s *Store) ListNodesForUser(ctx context.Context, user *domain.User, groupID string) ([]*domain.Node, error) {
	if user == nil || !user.Active {
		return []*domain.Node{}, nil
	}
	nodes, nodeGroupMap, err := s.listAllNodesBasic(ctx)
	if err != nil {
		return nil, err
	}
	var grantMap map[grantKey]domain.AccessLevel
	if user.Role != domain.RoleAdmin {
		grantMap, err = s.loadActiveGrantMap(ctx, s.db, user.ID, time.Now().UTC())
		if err != nil {
			return nil, err
		}
	}

	// Count only monitors the user can actually view per node so private counts never leak.
	type nodeAgg struct{ total, up, degraded, down int }
	aggs := make(map[string]*nodeAgg)
	mrows, err := s.db.QueryContext(ctx, "SELECT id, owner_id, node_id, group_id, shared, status FROM monitors WHERE node_id IS NOT NULL AND node_id != ''")
	if err != nil {
		return nil, err
	}
	for mrows.Next() {
		var (
			mid, mowner, mnode, mstatus string
			mgroup                      sql.NullString
			mshared                     int
		)
		if err := mrows.Scan(&mid, &mowner, &mnode, &mgroup, &mshared, &mstatus); err != nil {
			_ = mrows.Close()
			return nil, err
		}
		if !computeMonitorAccess(user, mid, mowner, mshared != 0, mnode, mgroup.String, nodeGroupMap, grantMap).Satisfies(domain.AccessView) {
			continue
		}
		a := aggs[mnode]
		if a == nil {
			a = &nodeAgg{}
			aggs[mnode] = a
		}
		a.total++
		switch domain.MonitorStatus(mstatus) {
		case domain.StatusUp:
			a.up++
		case domain.StatusDegraded:
			a.degraded++
		case domain.StatusDown:
			a.down++
		}
	}
	if err := mrows.Err(); err != nil {
		_ = mrows.Close()
		return nil, err
	}
	_ = mrows.Close()

	out := make([]*domain.Node, 0, len(nodes))
	for _, n := range nodes {
		if groupID != "" && n.GroupID != groupID {
			continue
		}
		lvl := computeNodeAccess(user, n, grantMap)
		if lvl.Rank() == 0 {
			continue
		}
		n.MyAccess = lvl
		if a := aggs[n.ID]; a != nil {
			n.MonitorCount = a.total
			n.UpCount = a.up
			n.DegradedCount = a.degraded
			n.DownCount = a.down
		}
		out = append(out, n)
	}
	return out, nil
}

// UpdateNode updates a node's mutable fields.
func (s *Store) UpdateNode(ctx context.Context, n *domain.Node) error {
	if n == nil || n.ID == "" || strings.TrimSpace(n.Name) == "" {
		return domain.ErrInvalidInput
	}
	n.UpdatedAt = time.Now().UTC()
	res, err := s.db.ExecContext(ctx, `
		UPDATE nodes SET
			group_id = ?, name = ?, host = ?, region = ?, tags_json = ?,
			description = ?, metadata_json = ?, shared = ?, updated_at = ?
		WHERE id = ?`,
		nullStr(n.GroupID), strings.TrimSpace(n.Name), n.Host, n.Region,
		marshalJSON(n.Tags, "[]"), n.Description, marshalJSON(n.Metadata, "{}"),
		boolToInt(n.Shared), formatTime(n.UpdatedAt), n.ID,
	)
	if err != nil {
		return err
	}
	return requireRowsAffected(res)
}

// DeleteNode deletes a node (monitors referencing it have node_id set NULL).
func (s *Store) DeleteNode(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, "DELETE FROM nodes WHERE id = ?", id)
	if err != nil {
		return err
	}
	return requireRowsAffected(res)
}

// RecalculateNodeStatus derives and persists a node's overall status from its monitors.
func (s *Store) RecalculateNodeStatus(ctx context.Context, nodeID string) (domain.MonitorStatus, error) {
	return s.recalculateNodeStatus(ctx, s.db, nodeID)
}

func (s *Store) recalculateNodeStatus(ctx context.Context, q queryer, nodeID string) (domain.MonitorStatus, error) {
	if nodeID == "" {
		return domain.StatusPending, nil
	}
	rows, err := q.QueryContext(ctx, "SELECT enabled, status FROM monitors WHERE node_id = ?", nodeID)
	if err != nil {
		return domain.StatusPending, err
	}

	var (
		total, paused                         int
		hasDown, hasDegraded, hasMaint, hasUp bool
	)
	for rows.Next() {
		var enabled int
		var stStr string
		if err := rows.Scan(&enabled, &stStr); err != nil {
			_ = rows.Close()
			return domain.StatusPending, err
		}
		total++
		st := domain.MonitorStatus(stStr)
		if enabled == 0 || st == domain.StatusPaused {
			paused++
			continue
		}
		switch st {
		case domain.StatusDown:
			hasDown = true
		case domain.StatusDegraded:
			hasDegraded = true
		case domain.StatusMaintenance:
			hasMaint = true
		case domain.StatusUp:
			hasUp = true
		}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return domain.StatusPending, err
	}
	_ = rows.Close()

	derived := domain.StatusPending
	switch {
	case hasDown:
		derived = domain.StatusDown
	case hasDegraded:
		derived = domain.StatusDegraded
	case hasMaint:
		derived = domain.StatusMaintenance
	case hasUp:
		derived = domain.StatusUp
	case total > 0 && paused == total:
		derived = domain.StatusPaused
	default:
		derived = domain.StatusPending
	}

	if _, err := q.ExecContext(ctx, "UPDATE nodes SET derived_status = ?, updated_at = ? WHERE id = ?",
		string(derived), formatTime(time.Now()), nodeID); err != nil {
		return derived, err
	}
	return derived, nil
}

// --- Monitors ---

const monitorSelectCols = `
	id, owner_id, node_id, group_id, name, type, config_enc,
	interval_sec, retry_interval_sec, max_retries, recovery_threshold,
	timeout_ms, latency_warn_ms, tls_warn_days, grace_period_sec,
	enabled, shared, tags_json, description, status,
	consecutive_fails, consecutive_ok, last_check_at, last_latency_ms,
	last_status_code, last_error, last_tls_warn_sent_at, tls_expires_at,
	tls_days_left, heartbeat_token_hash, heartbeat_token_masked,
	next_run_at, created_at, updated_at`

func (s *Store) scanMonitor(scanner interface{ Scan(dest ...any) error }) (*domain.Monitor, error) {
	var (
		m              domain.Monitor
		nid            sql.NullString
		gid            sql.NullString
		typeStr        string
		configEnc      string
		enabledInt     int
		sharedInt      int
		tagsJSON       string
		statusStr      string
		lastCheckStr   sql.NullString
		lastTLSSentStr sql.NullString
		tlsExpStr      sql.NullString
		tlsDaysLeft    sql.NullInt64
		hbHash         sql.NullString
		nextRunStr     sql.NullString
		createdStr     string
		updatedStr     string
	)
	if err := scanner.Scan(
		&m.ID, &m.OwnerID, &nid, &gid, &m.Name, &typeStr, &configEnc,
		&m.IntervalSec, &m.RetryIntervalSec, &m.MaxRetries, &m.RecoveryThreshold,
		&m.TimeoutMS, &m.LatencyWarnMS, &m.TLSWarnDays, &m.GracePeriodSec,
		&enabledInt, &sharedInt, &tagsJSON, &m.Description, &statusStr,
		&m.ConsecutiveFails, &m.ConsecutiveOK, &lastCheckStr, &m.LastLatencyMS,
		&m.LastStatusCode, &m.LastError, &lastTLSSentStr, &tlsExpStr,
		&tlsDaysLeft, &hbHash, &m.HeartbeatMasked,
		&nextRunStr, &createdStr, &updatedStr,
	); err != nil {
		return nil, err
	}
	m.NodeID = nid.String
	m.GroupID = gid.String
	m.Type = domain.MonitorType(typeStr)
	m.Enabled = enabledInt != 0
	m.Shared = sharedInt != 0
	m.Status = domain.MonitorStatus(statusStr)
	m.HeartbeatTokenHash = hbHash.String

	if configEnc != "" {
		pt, err := s.box.Decrypt(configEnc)
		if err != nil {
			return nil, fmt.Errorf("decrypt monitor config %s: %w", m.ID, err)
		}
		m.Config = json.RawMessage(pt)
	} else {
		m.Config = json.RawMessage("{}")
	}

	if err := unmarshalJSON(tagsJSON, &m.Tags); err != nil {
		return nil, fmt.Errorf("decode monitor tags: %w", err)
	}
	if m.Tags == nil {
		m.Tags = []string{}
	}
	m.LastCheckAt = parseTimePtr(lastCheckStr)
	m.LastTLSWarnSentAt = parseTimePtr(lastTLSSentStr)
	m.TLSExpiresAt = parseTimePtr(tlsExpStr)
	if tlsDaysLeft.Valid {
		v := int(tlsDaysLeft.Int64)
		m.TLSDaysLeft = &v
	}
	m.NextRunAt = parseTimePtr(nextRunStr)
	var err error
	if m.CreatedAt, err = parseTime(createdStr); err != nil {
		return nil, err
	}
	if m.UpdatedAt, err = parseTime(updatedStr); err != nil {
		return nil, err
	}
	return &m, nil
}

// CreateMonitor inserts a monitor, encrypting its protocol config JSON at rest.
func (s *Store) CreateMonitor(ctx context.Context, m *domain.Monitor) error {
	if m == nil || m.OwnerID == "" || strings.TrimSpace(m.Name) == "" || !m.Type.Valid() {
		return domain.ErrInvalidInput
	}
	if m.ID == "" {
		m.ID = uuid.NewString()
	}
	if len(m.Config) == 0 {
		m.Config = json.RawMessage("{}")
	}
	if !json.Valid(m.Config) {
		return fmt.Errorf("%w: monitor config must be valid JSON", domain.ErrInvalidInput)
	}
	configEnc, err := s.box.Encrypt(string(m.Config))
	if err != nil {
		return fmt.Errorf("encrypt monitor config: %w", err)
	}
	if m.Status == "" {
		if m.Enabled {
			m.Status = domain.StatusPending
		} else {
			m.Status = domain.StatusPaused
		}
	}
	now := time.Now().UTC()
	if m.CreatedAt.IsZero() {
		m.CreatedAt = now
	}
	m.UpdatedAt = m.CreatedAt

	var tlsDays any
	if m.TLSDaysLeft != nil {
		tlsDays = *m.TLSDaysLeft
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	_, err = tx.ExecContext(ctx, `
		INSERT INTO monitors (
			id, owner_id, node_id, group_id, name, type, config_enc,
			interval_sec, retry_interval_sec, max_retries, recovery_threshold,
			timeout_ms, latency_warn_ms, tls_warn_days, grace_period_sec,
			enabled, shared, tags_json, description, status,
			consecutive_fails, consecutive_ok, last_check_at, last_latency_ms,
			last_status_code, last_error, last_tls_warn_sent_at, tls_expires_at,
			tls_days_left, heartbeat_token_hash, heartbeat_token_masked,
			next_run_at, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		m.ID, m.OwnerID, nullStr(m.NodeID), nullStr(m.GroupID), strings.TrimSpace(m.Name), string(m.Type), configEnc,
		m.IntervalSec, m.RetryIntervalSec, m.MaxRetries, m.RecoveryThreshold,
		m.TimeoutMS, m.LatencyWarnMS, m.TLSWarnDays, m.GracePeriodSec,
		boolToInt(m.Enabled), boolToInt(m.Shared), marshalJSON(m.Tags, "[]"), m.Description, string(m.Status),
		m.ConsecutiveFails, m.ConsecutiveOK, formatTimePtr(m.LastCheckAt), m.LastLatencyMS,
		m.LastStatusCode, m.LastError, formatTimePtr(m.LastTLSWarnSentAt), formatTimePtr(m.TLSExpiresAt),
		tlsDays, nullStr(m.HeartbeatTokenHash), m.HeartbeatMasked,
		formatTimePtr(m.NextRunAt), formatTime(m.CreatedAt), formatTime(m.UpdatedAt),
	)
	if err != nil {
		if isUniqueConstraintErr(err) {
			return domain.ErrConflict
		}
		return err
	}
	if m.NodeID != "" {
		if _, err := s.recalculateNodeStatus(ctx, tx, m.NodeID); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// GetMonitor fetches a monitor by ID with decrypted raw Config JSON for internal probing.
// Callers serving external APIs must mask secrets inside Config.
func (s *Store) GetMonitor(ctx context.Context, id string) (*domain.Monitor, error) {
	m, err := s.scanMonitor(s.db.QueryRowContext(ctx, "SELECT "+monitorSelectCols+" FROM monitors WHERE id = ?", id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, domain.ErrNotFound
	}
	return m, err
}

// ListMonitorsForUser returns accessible monitors matching optional filters with MyAccess populated.
func (s *Store) ListMonitorsForUser(ctx context.Context, user *domain.User, f MonitorFilter) ([]*domain.Monitor, error) {
	if user == nil || !user.Active {
		return []*domain.Monitor{}, nil
	}
	var (
		clauses []string
		args    []any
	)
	if f.GroupID != "" {
		clauses = append(clauses, "group_id = ?")
		args = append(args, f.GroupID)
	}
	if f.NodeID != "" {
		clauses = append(clauses, "node_id = ?")
		args = append(args, f.NodeID)
	}
	if f.Type != "" {
		clauses = append(clauses, "type = ?")
		args = append(args, string(f.Type))
	}
	if f.Status != "" {
		clauses = append(clauses, "status = ?")
		args = append(args, string(f.Status))
	}
	if f.Enabled != nil {
		clauses = append(clauses, "enabled = ?")
		args = append(args, boolToInt(*f.Enabled))
	}
	if q := strings.TrimSpace(f.Query); q != "" {
		clauses = append(clauses, "(name LIKE ? OR description LIKE ?)")
		pat := "%" + q + "%"
		args = append(args, pat, pat)
	}

	query := "SELECT " + monitorSelectCols + " FROM monitors"
	if len(clauses) > 0 {
		query += " WHERE " + strings.Join(clauses, " AND ")
	}
	query += " ORDER BY name ASC"

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	all := make([]*domain.Monitor, 0)
	for rows.Next() {
		m, err := s.scanMonitor(rows)
		if err != nil {
			_ = rows.Close()
			return nil, err
		}
		all = append(all, m)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, err
	}
	_ = rows.Close()

	var (
		grantMap     map[grantKey]domain.AccessLevel
		nodeGroupMap map[string]string
	)
	if user.Role != domain.RoleAdmin {
		grantMap, err = s.loadActiveGrantMap(ctx, s.db, user.ID, time.Now().UTC())
		if err != nil {
			return nil, err
		}
		nodeGroupMap, err = s.loadNodeGroupMap(ctx)
		if err != nil {
			return nil, err
		}
	}

	out := make([]*domain.Monitor, 0, len(all))
	for _, m := range all {
		if f.Tag != "" && !containsString(m.Tags, f.Tag) {
			continue
		}
		lvl := computeMonitorAccess(user, m.ID, m.OwnerID, m.Shared, m.NodeID, m.GroupID, nodeGroupMap, grantMap)
		if lvl.Rank() == 0 {
			continue
		}
		m.MyAccess = lvl
		out = append(out, m)
	}
	return out, nil
}

func (s *Store) loadNodeGroupMap(ctx context.Context) (map[string]string, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT id, group_id FROM nodes")
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	m := make(map[string]string)
	for rows.Next() {
		var id string
		var gid sql.NullString
		if err := rows.Scan(&id, &gid); err != nil {
			return nil, err
		}
		m[id] = gid.String
	}
	return m, rows.Err()
}

// ListEnabledMonitors returns all enabled monitors (for scheduler startup/tick).
func (s *Store) ListEnabledMonitors(ctx context.Context) ([]*domain.Monitor, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT "+monitorSelectCols+" FROM monitors WHERE enabled = 1 ORDER BY next_run_at ASC")
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]*domain.Monitor, 0)
	for rows.Next() {
		m, err := s.scanMonitor(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// ListMonitorsByNode returns all monitors attached to nodeID.
func (s *Store) ListMonitorsByNode(ctx context.Context, nodeID string) ([]*domain.Monitor, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT "+monitorSelectCols+" FROM monitors WHERE node_id = ? ORDER BY name ASC", nodeID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]*domain.Monitor, 0)
	for rows.Next() {
		m, err := s.scanMonitor(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// GetMonitorByHeartbeatTokenHash locates a heartbeat monitor by its SHA-256 token hash.
func (s *Store) GetMonitorByHeartbeatTokenHash(ctx context.Context, tokenHash string) (*domain.Monitor, error) {
	if tokenHash == "" {
		return nil, domain.ErrNotFound
	}
	m, err := s.scanMonitor(s.db.QueryRowContext(ctx,
		"SELECT "+monitorSelectCols+" FROM monitors WHERE heartbeat_token_hash = ?", tokenHash))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, domain.ErrNotFound
	}
	return m, err
}

// UpdateMonitor updates a monitor's configuration fields (re-encrypting Config JSON at rest)
// and recalculates derived status on affected nodes.
func (s *Store) UpdateMonitor(ctx context.Context, m *domain.Monitor) error {
	if m == nil || m.ID == "" || strings.TrimSpace(m.Name) == "" || !m.Type.Valid() {
		return domain.ErrInvalidInput
	}
	if len(m.Config) == 0 {
		m.Config = json.RawMessage("{}")
	}
	if !json.Valid(m.Config) {
		return fmt.Errorf("%w: monitor config must be valid JSON", domain.ErrInvalidInput)
	}
	configEnc, err := s.box.Encrypt(string(m.Config))
	if err != nil {
		return fmt.Errorf("encrypt monitor config: %w", err)
	}
	m.UpdatedAt = time.Now().UTC()

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	var oldNodeID sql.NullString
	if err := tx.QueryRowContext(ctx, "SELECT node_id FROM monitors WHERE id = ?", m.ID).Scan(&oldNodeID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return domain.ErrNotFound
		}
		return err
	}

	res, err := tx.ExecContext(ctx, `
		UPDATE monitors SET
			node_id = ?, group_id = ?, name = ?, type = ?, config_enc = ?,
			interval_sec = ?, retry_interval_sec = ?, max_retries = ?, recovery_threshold = ?,
			timeout_ms = ?, latency_warn_ms = ?, tls_warn_days = ?, grace_period_sec = ?,
			enabled = ?, shared = ?, tags_json = ?, description = ?, status = ?, updated_at = ?
		WHERE id = ?`,
		nullStr(m.NodeID), nullStr(m.GroupID), strings.TrimSpace(m.Name), string(m.Type), configEnc,
		m.IntervalSec, m.RetryIntervalSec, m.MaxRetries, m.RecoveryThreshold,
		m.TimeoutMS, m.LatencyWarnMS, m.TLSWarnDays, m.GracePeriodSec,
		boolToInt(m.Enabled), boolToInt(m.Shared), marshalJSON(m.Tags, "[]"), m.Description,
		string(m.Status), formatTime(m.UpdatedAt), m.ID,
	)
	if err != nil {
		return err
	}
	if err := requireRowsAffected(res); err != nil {
		return err
	}

	if oldNodeID.Valid && oldNodeID.String != "" {
		if _, err := s.recalculateNodeStatus(ctx, tx, oldNodeID.String); err != nil {
			return err
		}
	}
	if m.NodeID != "" && m.NodeID != oldNodeID.String {
		if _, err := s.recalculateNodeStatus(ctx, tx, m.NodeID); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// UpdateMonitorState updates only runtime health fields and refreshes the parent node's derived status.
func (s *Store) UpdateMonitorState(ctx context.Context, monitorID string, st MonitorStateUpdate) error {
	if monitorID == "" {
		return domain.ErrInvalidInput
	}
	var tlsDays any
	if st.TLSDaysLeft != nil {
		tlsDays = *st.TLSDaysLeft
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	var nodeID sql.NullString
	if err := tx.QueryRowContext(ctx, "SELECT node_id FROM monitors WHERE id = ?", monitorID).Scan(&nodeID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return domain.ErrNotFound
		}
		return err
	}

	res, err := tx.ExecContext(ctx, `
		UPDATE monitors SET
			status = ?, consecutive_fails = ?, consecutive_ok = ?,
			last_check_at = ?, last_latency_ms = ?, last_status_code = ?, last_error = ?,
			last_tls_warn_sent_at = ?, tls_expires_at = ?, tls_days_left = ?,
			next_run_at = ?, updated_at = ?
		WHERE id = ?`,
		string(st.Status), st.ConsecutiveFails, st.ConsecutiveOK,
		formatTimePtr(st.LastCheckAt), st.LastLatencyMS, st.LastStatusCode, st.LastError,
		formatTimePtr(st.LastTLSWarnSentAt), formatTimePtr(st.TLSExpiresAt), tlsDays,
		formatTimePtr(st.NextRunAt), formatTime(time.Now()), monitorID,
	)
	if err != nil {
		return err
	}
	if err := requireRowsAffected(res); err != nil {
		return err
	}
	if nodeID.Valid && nodeID.String != "" {
		if _, err := s.recalculateNodeStatus(ctx, tx, nodeID.String); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// RotateHeartbeatToken stores a new heartbeat token hash and masked preview on a monitor.
func (s *Store) RotateHeartbeatToken(ctx context.Context, monitorID, tokenHash, masked string) error {
	if monitorID == "" || tokenHash == "" {
		return domain.ErrInvalidInput
	}
	if masked == "" {
		masked = crypto.MaskSecret(tokenHash)
	}
	res, err := s.db.ExecContext(ctx, `
		UPDATE monitors SET heartbeat_token_hash = ?, heartbeat_token_masked = ?, updated_at = ?
		WHERE id = ?`,
		tokenHash, masked, formatTime(time.Now()), monitorID,
	)
	if err != nil {
		if isUniqueConstraintErr(err) {
			return domain.ErrConflict
		}
		return err
	}
	return requireRowsAffected(res)
}

// DeleteMonitor deletes a monitor and updates its former node's derived status.
func (s *Store) DeleteMonitor(ctx context.Context, id string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	var nodeID sql.NullString
	if err := tx.QueryRowContext(ctx, "SELECT node_id FROM monitors WHERE id = ?", id).Scan(&nodeID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return domain.ErrNotFound
		}
		return err
	}
	res, err := tx.ExecContext(ctx, "DELETE FROM monitors WHERE id = ?", id)
	if err != nil {
		return err
	}
	if err := requireRowsAffected(res); err != nil {
		return err
	}
	if nodeID.Valid && nodeID.String != "" {
		if _, err := s.recalculateNodeStatus(ctx, tx, nodeID.String); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// --- Checks & Rollups ---

// InsertCheckResult appends a single probe execution record.
func (s *Store) InsertCheckResult(ctx context.Context, r *domain.CheckResult) error {
	if r == nil || r.MonitorID == "" {
		return domain.ErrInvalidInput
	}
	if r.CheckedAt.IsZero() {
		r.CheckedAt = time.Now().UTC()
	}
	res, err := s.db.ExecContext(ctx, `
		INSERT INTO check_results (monitor_id, status, latency_ms, status_code, timing_json, meta_json, error_msg, checked_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		r.MonitorID, string(r.Status), r.LatencyMS, r.StatusCode,
		marshalJSON(r.Timing, "{}"), marshalJSON(r.Meta, "{}"), r.ErrorMsg, formatTime(r.CheckedAt),
	)
	if err != nil {
		return err
	}
	id, err := res.LastInsertId()
	if err == nil {
		r.ID = id
	}
	return nil
}

// ListCheckResults returns check history for monitorID ordered newest first.
func (s *Store) ListCheckResults(ctx context.Context, monitorID string, since, until *time.Time, limit int) ([]*domain.CheckResult, error) {
	if limit <= 0 || limit > 5000 {
		limit = 200
	}
	clauses := []string{"monitor_id = ?"}
	args := []any{monitorID}
	if since != nil && !since.IsZero() {
		clauses = append(clauses, "checked_at >= ?")
		args = append(args, formatTime(*since))
	}
	if until != nil && !until.IsZero() {
		clauses = append(clauses, "checked_at <= ?")
		args = append(args, formatTime(*until))
	}
	args = append(args, limit)

	rows, err := s.db.QueryContext(ctx, `
		SELECT id, monitor_id, status, latency_ms, status_code, timing_json, meta_json, error_msg, checked_at
		FROM check_results
		WHERE `+strings.Join(clauses, " AND ")+`
		ORDER BY checked_at DESC
		LIMIT ?`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]*domain.CheckResult, 0)
	for rows.Next() {
		var (
			r          domain.CheckResult
			stStr      string
			timingJSON string
			metaJSON   string
			checkedStr string
		)
		if err := rows.Scan(&r.ID, &r.MonitorID, &stStr, &r.LatencyMS, &r.StatusCode, &timingJSON, &metaJSON, &r.ErrorMsg, &checkedStr); err != nil {
			return nil, err
		}
		r.Status = domain.MonitorStatus(stStr)
		_ = unmarshalJSON(timingJSON, &r.Timing)
		_ = unmarshalJSON(metaJSON, &r.Meta)
		if r.CheckedAt, err = parseTime(checkedStr); err != nil {
			return nil, err
		}
		out = append(out, &r)
	}
	return out, rows.Err()
}

// UpsertRollup inserts or replaces a single hourly/daily check rollup bucket.
func (s *Store) UpsertRollup(ctx context.Context, r *domain.CheckRollup) error {
	return s.upsertRollup(ctx, s.db, r)
}

func (s *Store) upsertRollup(ctx context.Context, q queryer, r *domain.CheckRollup) error {
	if r == nil || r.MonitorID == "" || (r.BucketType != "hour" && r.BucketType != "day") {
		return domain.ErrInvalidInput
	}
	_, err := q.ExecContext(ctx, `
		INSERT INTO check_rollups (
			monitor_id, bucket_type, bucket_start, total_checks, up_count,
			degraded_count, down_count, avg_latency_ms, p95_latency_ms,
			max_latency_ms, uptime_percent
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(monitor_id, bucket_type, bucket_start) DO UPDATE SET
			total_checks = excluded.total_checks,
			up_count = excluded.up_count,
			degraded_count = excluded.degraded_count,
			down_count = excluded.down_count,
			avg_latency_ms = excluded.avg_latency_ms,
			p95_latency_ms = excluded.p95_latency_ms,
			max_latency_ms = excluded.max_latency_ms,
			uptime_percent = excluded.uptime_percent`,
		r.MonitorID, r.BucketType, formatTime(r.BucketStart), r.TotalChecks, r.UpCount,
		r.DegradedCount, r.DownCount, r.AvgLatencyMS, r.P95LatencyMS,
		r.MaxLatencyMS, r.UptimePercent,
	)
	return err
}

// ListRollups returns rollup buckets ordered chronologically ascending.
func (s *Store) ListRollups(ctx context.Context, monitorID, bucketType string, since, until *time.Time) ([]*domain.CheckRollup, error) {
	if bucketType != "hour" && bucketType != "day" {
		return nil, domain.ErrInvalidInput
	}
	clauses := []string{"monitor_id = ?", "bucket_type = ?"}
	args := []any{monitorID, bucketType}
	if since != nil && !since.IsZero() {
		clauses = append(clauses, "bucket_start >= ?")
		args = append(args, formatTime(*since))
	}
	if until != nil && !until.IsZero() {
		clauses = append(clauses, "bucket_start <= ?")
		args = append(args, formatTime(*until))
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT monitor_id, bucket_type, bucket_start, total_checks, up_count,
		       degraded_count, down_count, avg_latency_ms, p95_latency_ms,
		       max_latency_ms, uptime_percent
		FROM check_rollups
		WHERE `+strings.Join(clauses, " AND ")+`
		ORDER BY bucket_start ASC`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]*domain.CheckRollup, 0)
	for rows.Next() {
		var r domain.CheckRollup
		var startStr string
		if err := rows.Scan(
			&r.MonitorID, &r.BucketType, &startStr, &r.TotalChecks, &r.UpCount,
			&r.DegradedCount, &r.DownCount, &r.AvgLatencyMS, &r.P95LatencyMS,
			&r.MaxLatencyMS, &r.UptimePercent,
		); err != nil {
			return nil, err
		}
		if r.BucketStart, err = parseTime(startStr); err != nil {
			return nil, err
		}
		out = append(out, &r)
	}
	return out, rows.Err()
}

// ComputeRollupsSince recomputes both hourly and daily rollups for all buckets overlapping since.
func (s *Store) ComputeRollupsSince(ctx context.Context, since time.Time) (int, error) {
	u := since.UTC()
	dayStart := time.Date(u.Year(), u.Month(), u.Day(), 0, 0, 0, 0, time.UTC)

	type bucketKey struct {
		monitorID  string
		bucketType string
		start      time.Time
	}
	type bucketAcc struct {
		total     int
		up        int
		degraded  int
		down      int
		sumLat    float64
		maxLat    float64
		latencies []float64
	}

	rows, err := s.db.QueryContext(ctx, `
		SELECT monitor_id, status, latency_ms, checked_at
		FROM check_results
		WHERE checked_at >= ?`, formatTime(dayStart))
	if err != nil {
		return 0, err
	}

	buckets := make(map[bucketKey]*bucketAcc)
	addSample := func(k bucketKey, st domain.MonitorStatus, lat float64) {
		acc := buckets[k]
		if acc == nil {
			acc = &bucketAcc{}
			buckets[k] = acc
		}
		acc.total++
		switch st {
		case domain.StatusUp:
			acc.up++
		case domain.StatusDegraded:
			acc.degraded++
		case domain.StatusDown:
			acc.down++
		}
		acc.sumLat += lat
		if lat > acc.maxLat {
			acc.maxLat = lat
		}
		acc.latencies = append(acc.latencies, lat)
	}

	for rows.Next() {
		var (
			mid, stStr, checkedStr string
			lat                    float64
		)
		if err := rows.Scan(&mid, &stStr, &lat, &checkedStr); err != nil {
			_ = rows.Close()
			return 0, err
		}
		ts, err := parseTime(checkedStr)
		if err != nil {
			continue
		}
		ts = ts.UTC()
		st := domain.MonitorStatus(stStr)
		hourBucket := time.Date(ts.Year(), ts.Month(), ts.Day(), ts.Hour(), 0, 0, 0, time.UTC)
		dayBucket := time.Date(ts.Year(), ts.Month(), ts.Day(), 0, 0, 0, 0, time.UTC)
		addSample(bucketKey{mid, "hour", hourBucket}, st, lat)
		addSample(bucketKey{mid, "day", dayBucket}, st, lat)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return 0, err
	}
	_ = rows.Close()

	if len(buckets) == 0 {
		return 0, nil
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()

	written := 0
	for k, acc := range buckets {
		sort.Float64s(acc.latencies)
		p95 := 0.0
		if len(acc.latencies) > 0 {
			idx := int(math.Ceil(0.95*float64(len(acc.latencies)))) - 1
			if idx < 0 {
				idx = 0
			}
			if idx >= len(acc.latencies) {
				idx = len(acc.latencies) - 1
			}
			p95 = acc.latencies[idx]
		}
		avg := 0.0
		if acc.total > 0 {
			avg = acc.sumLat / float64(acc.total)
		}
		uptimeDenom := acc.up + acc.degraded + acc.down
		uptime := 0.0
		if uptimeDenom > 0 {
			uptime = float64(acc.up+acc.degraded) / float64(uptimeDenom) * 100.0
		}
		rollup := &domain.CheckRollup{
			MonitorID:     k.monitorID,
			BucketType:    k.bucketType,
			BucketStart:   k.start,
			TotalChecks:   acc.total,
			UpCount:       acc.up,
			DegradedCount: acc.degraded,
			DownCount:     acc.down,
			AvgLatencyMS:  avg,
			P95LatencyMS:  p95,
			MaxLatencyMS:  acc.maxLat,
			UptimePercent: uptime,
		}
		if err := s.upsertRollup(ctx, tx, rollup); err != nil {
			return 0, err
		}
		written++
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return written, nil
}

// CleanupOldRecords enforces retention policies for check_results, rollups, expired sessions, and expired grants.
func (s *Store) CleanupOldRecords(ctx context.Context, rawDays, hourlyDays, dailyDays int) (*CleanupStats, error) {
	now := time.Now().UTC()
	stats := &CleanupStats{}

	if rawDays > 0 {
		cutoff := formatTime(now.Add(-time.Duration(rawDays) * 24 * time.Hour))
		res, err := s.db.ExecContext(ctx, "DELETE FROM check_results WHERE checked_at < ?", cutoff)
		if err != nil {
			return stats, err
		}
		stats.CheckResults, _ = res.RowsAffected()
	}
	if hourlyDays > 0 {
		cutoff := formatTime(now.Add(-time.Duration(hourlyDays) * 24 * time.Hour))
		res, err := s.db.ExecContext(ctx, "DELETE FROM check_rollups WHERE bucket_type = 'hour' AND bucket_start < ?", cutoff)
		if err != nil {
			return stats, err
		}
		stats.HourlyRollups, _ = res.RowsAffected()
	}
	if dailyDays > 0 {
		cutoff := formatTime(now.Add(-time.Duration(dailyDays) * 24 * time.Hour))
		res, err := s.db.ExecContext(ctx, "DELETE FROM check_rollups WHERE bucket_type = 'day' AND bucket_start < ?", cutoff)
		if err != nil {
			return stats, err
		}
		stats.DailyRollups, _ = res.RowsAffected()
	}
	var err error
	if stats.Sessions, err = s.DeleteExpiredSessions(ctx, now); err != nil {
		return stats, err
	}
	if stats.Grants, err = s.DeleteExpiredGrants(ctx, now); err != nil {
		return stats, err
	}
	return stats, nil
}

// --- Incidents ---

const incidentSelectCols = `
	i.id, i.owner_id, i.monitor_id, i.node_id, COALESCE(m.name, ''), COALESCE(n.name, ''),
	i.severity, i.state, i.started_at, i.acknowledged_at, i.acknowledged_by,
	i.resolved_at, i.duration_sec, i.summary, i.last_error, i.bark_message_id,
	i.repeat_count, i.escalated, i.last_notified_at, i.created_at, i.updated_at`

const incidentFromJoin = `
	FROM incidents i
	LEFT JOIN monitors m ON m.id = i.monitor_id
	LEFT JOIN nodes n ON n.id = i.node_id`

func scanIncident(scanner interface{ Scan(dest ...any) error }) (*domain.Incident, error) {
	var (
		inc           domain.Incident
		nid           sql.NullString
		stateStr      string
		startedStr    string
		ackAtStr      sql.NullString
		resolvedAtStr sql.NullString
		escalatedInt  int
		lastNotified  sql.NullString
		createdStr    string
		updatedStr    string
	)
	if err := scanner.Scan(
		&inc.ID, &inc.OwnerID, &inc.MonitorID, &nid, &inc.MonitorName, &inc.NodeName,
		&inc.Severity, &stateStr, &startedStr, &ackAtStr, &inc.AcknowledgedBy,
		&resolvedAtStr, &inc.DurationSec, &inc.Summary, &inc.LastError, &inc.BarkMessageID,
		&inc.RepeatCount, &escalatedInt, &lastNotified, &createdStr, &updatedStr,
	); err != nil {
		return nil, err
	}
	inc.NodeID = nid.String
	inc.State = domain.IncidentState(stateStr)
	inc.Escalated = escalatedInt != 0
	var err error
	if inc.StartedAt, err = parseTime(startedStr); err != nil {
		return nil, err
	}
	inc.AcknowledgedAt = parseTimePtr(ackAtStr)
	inc.ResolvedAt = parseTimePtr(resolvedAtStr)
	inc.LastNotifiedAt = parseTimePtr(lastNotified)
	if inc.CreatedAt, err = parseTime(createdStr); err != nil {
		return nil, err
	}
	if inc.UpdatedAt, err = parseTime(updatedStr); err != nil {
		return nil, err
	}
	return &inc, nil
}

// CreateIncident inserts a new incident record.
func (s *Store) CreateIncident(ctx context.Context, inc *domain.Incident) error {
	if inc == nil || inc.OwnerID == "" || inc.MonitorID == "" {
		return domain.ErrInvalidInput
	}
	if inc.ID == "" {
		inc.ID = uuid.NewString()
	}
	if inc.Severity == "" {
		inc.Severity = "critical"
	}
	if inc.State == "" {
		inc.State = domain.IncidentOpen
	}
	now := time.Now().UTC()
	if inc.StartedAt.IsZero() {
		inc.StartedAt = now
	}
	if inc.CreatedAt.IsZero() {
		inc.CreatedAt = now
	}
	inc.UpdatedAt = inc.CreatedAt

	_, err := s.db.ExecContext(ctx, `
		INSERT INTO incidents (
			id, owner_id, monitor_id, node_id, severity, state, started_at,
			acknowledged_at, acknowledged_by, resolved_at, duration_sec, summary,
			last_error, bark_message_id, repeat_count, escalated, last_notified_at,
			created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		inc.ID, inc.OwnerID, inc.MonitorID, nullStr(inc.NodeID), inc.Severity, string(inc.State),
		formatTime(inc.StartedAt), formatTimePtr(inc.AcknowledgedAt), inc.AcknowledgedBy,
		formatTimePtr(inc.ResolvedAt), inc.DurationSec, inc.Summary, inc.LastError,
		inc.BarkMessageID, inc.RepeatCount, boolToInt(inc.Escalated),
		formatTimePtr(inc.LastNotifiedAt), formatTime(inc.CreatedAt), formatTime(inc.UpdatedAt),
	)
	return err
}

// GetIncident fetches an incident by ID.
func (s *Store) GetIncident(ctx context.Context, id string) (*domain.Incident, error) {
	inc, err := scanIncident(s.db.QueryRowContext(ctx, "SELECT "+incidentSelectCols+incidentFromJoin+" WHERE i.id = ?", id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, domain.ErrNotFound
	}
	return inc, err
}

// GetOpenIncidentForMonitor returns the latest unresolved (open or acknowledged) incident for monitorID.
func (s *Store) GetOpenIncidentForMonitor(ctx context.Context, monitorID string) (*domain.Incident, error) {
	inc, err := scanIncident(s.db.QueryRowContext(ctx,
		"SELECT "+incidentSelectCols+incidentFromJoin+
			" WHERE i.monitor_id = ? AND i.state IN ('open', 'acknowledged') ORDER BY i.started_at DESC LIMIT 1",
		monitorID,
	))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, domain.ErrNotFound
	}
	return inc, err
}

// ListIncidentsForUser lists incidents scoped to monitors accessible to user.
func (s *Store) ListIncidentsForUser(ctx context.Context, user *domain.User, f IncidentFilter) ([]*domain.Incident, error) {
	if user == nil || !user.Active {
		return []*domain.Incident{}, nil
	}
	if f.Limit <= 0 || f.Limit > 500 {
		f.Limit = 100
	}
	var (
		clauses []string
		args    []any
	)
	if f.MonitorID != "" {
		clauses = append(clauses, "i.monitor_id = ?")
		args = append(args, f.MonitorID)
	}
	if f.NodeID != "" {
		clauses = append(clauses, "i.node_id = ?")
		args = append(args, f.NodeID)
	}
	if f.State != "" {
		clauses = append(clauses, "i.state = ?")
		args = append(args, string(f.State))
	}

	q := "SELECT " + incidentSelectCols + incidentFromJoin
	if len(clauses) > 0 {
		q += " WHERE " + strings.Join(clauses, " AND ")
	}
	q += " ORDER BY i.started_at DESC"
	if user.Role == domain.RoleAdmin {
		q += " LIMIT ? OFFSET ?"
		args = append(args, f.Limit, f.Offset)
	}

	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	all := make([]*domain.Incident, 0)
	for rows.Next() {
		inc, err := scanIncident(rows)
		if err != nil {
			_ = rows.Close()
			return nil, err
		}
		all = append(all, inc)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, err
	}
	_ = rows.Close()

	if user.Role == domain.RoleAdmin {
		return all, nil
	}

	accessible, err := s.ListMonitorsForUser(ctx, user, MonitorFilter{})
	if err != nil {
		return nil, err
	}
	allowed := make(map[string]struct{}, len(accessible))
	for _, m := range accessible {
		allowed[m.ID] = struct{}{}
	}
	out := make([]*domain.Incident, 0)
	skipped := 0
	for _, inc := range all {
		if _, ok := allowed[inc.MonitorID]; !ok {
			continue
		}
		if skipped < f.Offset {
			skipped++
			continue
		}
		out = append(out, inc)
		if len(out) >= f.Limit {
			break
		}
	}
	return out, nil
}

// UpdateIncident updates mutable incident fields.
func (s *Store) UpdateIncident(ctx context.Context, inc *domain.Incident) error {
	if inc == nil || inc.ID == "" {
		return domain.ErrInvalidInput
	}
	inc.UpdatedAt = time.Now().UTC()
	res, err := s.db.ExecContext(ctx, `
		UPDATE incidents SET
			severity = ?, state = ?, acknowledged_at = ?, acknowledged_by = ?,
			resolved_at = ?, duration_sec = ?, summary = ?, last_error = ?,
			bark_message_id = ?, repeat_count = ?, escalated = ?,
			last_notified_at = ?, updated_at = ?
		WHERE id = ?`,
		inc.Severity, string(inc.State), formatTimePtr(inc.AcknowledgedAt), inc.AcknowledgedBy,
		formatTimePtr(inc.ResolvedAt), inc.DurationSec, inc.Summary, inc.LastError,
		inc.BarkMessageID, inc.RepeatCount, boolToInt(inc.Escalated),
		formatTimePtr(inc.LastNotifiedAt), formatTime(inc.UpdatedAt), inc.ID,
	)
	if err != nil {
		return err
	}
	return requireRowsAffected(res)
}

// AckIncident transitions an open incident to acknowledged.
func (s *Store) AckIncident(ctx context.Context, id, userID string, at time.Time) error {
	if at.IsZero() {
		at = time.Now().UTC()
	}
	res, err := s.db.ExecContext(ctx, `
		UPDATE incidents SET
			state = 'acknowledged', acknowledged_at = COALESCE(acknowledged_at, ?),
			acknowledged_by = CASE WHEN acknowledged_by = '' THEN ? ELSE acknowledged_by END,
			updated_at = ?
		WHERE id = ? AND state != 'resolved'`,
		formatTime(at), userID, formatTime(at), id,
	)
	if err != nil {
		return err
	}
	return requireRowsAffected(res)
}

// ResolveIncident transitions an incident to resolved and calculates duration_sec.
func (s *Store) ResolveIncident(ctx context.Context, id string, at time.Time) error {
	if at.IsZero() {
		at = time.Now().UTC()
	}
	var startedStr string
	if err := s.db.QueryRowContext(ctx, "SELECT started_at FROM incidents WHERE id = ?", id).Scan(&startedStr); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return domain.ErrNotFound
		}
		return err
	}
	startedAt, _ := parseTime(startedStr)
	dur := int64(at.Sub(startedAt).Seconds())
	if dur < 0 {
		dur = 0
	}
	res, err := s.db.ExecContext(ctx, `
		UPDATE incidents SET
			state = 'resolved', resolved_at = ?, duration_sec = ?, updated_at = ?
		WHERE id = ?`,
		formatTime(at), dur, formatTime(at), id,
	)
	if err != nil {
		return err
	}
	return requireRowsAffected(res)
}

// --- Maintenance Windows ---

const maintSelectCols = `
	id, owner_id, name, description, scope_type, scope_id, starts_at, ends_at,
	cron_expr, duration_min, timezone, suppress_notifications, enabled, created_at, updated_at`

func scanMaintenance(scanner interface{ Scan(dest ...any) error }) (*domain.MaintenanceWindow, error) {
	var (
		mw          domain.MaintenanceWindow
		scopeStr    string
		startsStr   string
		endsStr     string
		suppressInt int
		enabledInt  int
		createdStr  string
		updatedStr  string
	)
	if err := scanner.Scan(
		&mw.ID, &mw.OwnerID, &mw.Name, &mw.Description, &scopeStr, &mw.ScopeID,
		&startsStr, &endsStr, &mw.CronExpr, &mw.DurationMin, &mw.Timezone,
		&suppressInt, &enabledInt, &createdStr, &updatedStr,
	); err != nil {
		return nil, err
	}
	mw.ScopeType = domain.ResourceType(scopeStr)
	mw.SuppressNotifications = suppressInt != 0
	mw.Enabled = enabledInt != 0
	var err error
	if mw.StartsAt, err = parseTime(startsStr); err != nil {
		return nil, err
	}
	if mw.EndsAt, err = parseTime(endsStr); err != nil {
		return nil, err
	}
	if mw.CreatedAt, err = parseTime(createdStr); err != nil {
		return nil, err
	}
	if mw.UpdatedAt, err = parseTime(updatedStr); err != nil {
		return nil, err
	}
	return &mw, nil
}

// CreateMaintenance inserts a maintenance window.
func (s *Store) CreateMaintenance(ctx context.Context, mw *domain.MaintenanceWindow) error {
	if mw == nil || mw.OwnerID == "" || strings.TrimSpace(mw.Name) == "" {
		return domain.ErrInvalidInput
	}
	if mw.ScopeType != domain.ResourceGlobal && !mw.ScopeType.Valid() {
		return domain.ErrInvalidInput
	}
	if mw.ID == "" {
		mw.ID = uuid.NewString()
	}
	if mw.Timezone == "" {
		mw.Timezone = "UTC"
	}
	now := time.Now().UTC()
	if mw.CreatedAt.IsZero() {
		mw.CreatedAt = now
	}
	mw.UpdatedAt = mw.CreatedAt

	_, err := s.db.ExecContext(ctx, `
		INSERT INTO maintenance_windows (
			id, owner_id, name, description, scope_type, scope_id, starts_at, ends_at,
			cron_expr, duration_min, timezone, suppress_notifications, enabled, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		mw.ID, mw.OwnerID, strings.TrimSpace(mw.Name), mw.Description, string(mw.ScopeType),
		mw.ScopeID, formatTime(mw.StartsAt), formatTime(mw.EndsAt), mw.CronExpr, mw.DurationMin,
		mw.Timezone, boolToInt(mw.SuppressNotifications), boolToInt(mw.Enabled),
		formatTime(mw.CreatedAt), formatTime(mw.UpdatedAt),
	)
	return err
}

// GetMaintenance fetches a maintenance window by ID.
func (s *Store) GetMaintenance(ctx context.Context, id string) (*domain.MaintenanceWindow, error) {
	mw, err := scanMaintenance(s.db.QueryRowContext(ctx, "SELECT "+maintSelectCols+" FROM maintenance_windows WHERE id = ?", id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, domain.ErrNotFound
	}
	return mw, err
}

// ListMaintenance lists maintenance windows, optionally filtered by ownerID.
func (s *Store) ListMaintenance(ctx context.Context, ownerID string) ([]*domain.MaintenanceWindow, error) {
	q := "SELECT " + maintSelectCols + " FROM maintenance_windows"
	var args []any
	if ownerID != "" {
		q += " WHERE owner_id = ?"
		args = append(args, ownerID)
	}
	q += " ORDER BY starts_at DESC"
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]*domain.MaintenanceWindow, 0)
	for rows.Next() {
		mw, err := scanMaintenance(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, mw)
	}
	return out, rows.Err()
}

// UpdateMaintenance updates a maintenance window.
func (s *Store) UpdateMaintenance(ctx context.Context, mw *domain.MaintenanceWindow) error {
	if mw == nil || mw.ID == "" || strings.TrimSpace(mw.Name) == "" {
		return domain.ErrInvalidInput
	}
	if mw.ScopeType != domain.ResourceGlobal && !mw.ScopeType.Valid() {
		return domain.ErrInvalidInput
	}
	if mw.Timezone == "" {
		mw.Timezone = "UTC"
	}
	mw.UpdatedAt = time.Now().UTC()
	res, err := s.db.ExecContext(ctx, `
		UPDATE maintenance_windows SET
			name = ?, description = ?, scope_type = ?, scope_id = ?,
			starts_at = ?, ends_at = ?, cron_expr = ?, duration_min = ?,
			timezone = ?, suppress_notifications = ?, enabled = ?, updated_at = ?
		WHERE id = ?`,
		strings.TrimSpace(mw.Name), mw.Description, string(mw.ScopeType), mw.ScopeID,
		formatTime(mw.StartsAt), formatTime(mw.EndsAt), mw.CronExpr, mw.DurationMin,
		mw.Timezone, boolToInt(mw.SuppressNotifications), boolToInt(mw.Enabled),
		formatTime(mw.UpdatedAt), mw.ID,
	)
	if err != nil {
		return err
	}
	return requireRowsAffected(res)
}

// DeleteMaintenance removes a maintenance window by ID.
func (s *Store) DeleteMaintenance(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, "DELETE FROM maintenance_windows WHERE id = ?", id)
	if err != nil {
		return err
	}
	return requireRowsAffected(res)
}

// ListActiveMaintenance returns all enabled maintenance windows active at time at,
// evaluating both one-time [starts_at, ends_at) windows and optional recurring cron windows.
func (s *Store) ListActiveMaintenance(ctx context.Context, at time.Time) ([]*domain.MaintenanceWindow, error) {
	if at.IsZero() {
		at = time.Now().UTC()
	}
	rows, err := s.db.QueryContext(ctx, "SELECT "+maintSelectCols+" FROM maintenance_windows WHERE enabled = 1")
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]*domain.MaintenanceWindow, 0)
	for rows.Next() {
		mw, err := scanMaintenance(rows)
		if err != nil {
			return nil, err
		}
		if isMaintenanceActive(mw, at) {
			out = append(out, mw)
		}
	}
	return out, rows.Err()
}

func isMaintenanceActive(mw *domain.MaintenanceWindow, at time.Time) bool {
	if !mw.Enabled {
		return false
	}
	if !at.Before(mw.StartsAt) && at.Before(mw.EndsAt) {
		return true
	}
	if mw.CronExpr == "" || mw.DurationMin <= 0 {
		return false
	}
	loc := time.UTC
	if mw.Timezone != "" {
		if l, err := time.LoadLocation(mw.Timezone); err == nil {
			loc = l
		}
	}
	sched, err := cron.ParseStandard(mw.CronExpr)
	if err != nil {
		return false
	}
	dur := time.Duration(mw.DurationMin) * time.Minute
	localAt := at.In(loc)
	// Step from just before localAt - dur to check if a scheduled occurrence covers localAt.
	candidate := sched.Next(localAt.Add(-dur - time.Second))
	if !candidate.After(localAt) && candidate.Add(dur).After(localAt) {
		return true
	}
	return false
}

func containsString(list []string, target string) bool {
	for _, s := range list {
		if s == target {
			return true
		}
	}
	return false
}
