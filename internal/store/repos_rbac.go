package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"

	"anbo-alert/internal/domain"
)

// GrantFilter narrows ListGrants queries.
type GrantFilter struct {
	SubjectID      string
	ResourceType   domain.ResourceType
	ResourceID     string
	IncludeExpired bool
}

// AccessibleResource summarizes a resource visible to a user and the effective access level.
type AccessibleResource struct {
	ID          string             `json:"id"`
	Name        string             `json:"name"`
	OwnerID     string             `json:"owner_id"`
	Shared      bool               `json:"shared"`
	AccessLevel domain.AccessLevel `json:"access_level"`
	GroupID     string             `json:"group_id,omitempty"`
	NodeID      string             `json:"node_id,omitempty"`
	Type        domain.MonitorType `json:"type,omitempty"`
}

// UserEffectiveAccessSummary reports explicit grants and resolved access across all resources.
type UserEffectiveAccessSummary struct {
	UserID   string                  `json:"user_id"`
	Role     domain.Role             `json:"role"`
	Grants   []*domain.ResourceGrant `json:"grants"`
	Groups   []AccessibleResource    `json:"groups"`
	Nodes    []AccessibleResource    `json:"nodes"`
	Monitors []AccessibleResource    `json:"monitors"`
}

const grantSelectCols = `
	id, subject_type, subject_id, resource_type, resource_id,
	access_level, granted_by, expires_at, note, created_at`

func scanGrant(scanner interface{ Scan(dest ...any) error }) (*domain.ResourceGrant, error) {
	var (
		g          domain.ResourceGrant
		rtStr      string
		alStr      string
		expiresStr sql.NullString
		createdStr string
	)
	if err := scanner.Scan(
		&g.ID, &g.SubjectType, &g.SubjectID, &rtStr, &g.ResourceID,
		&alStr, &g.GrantedBy, &expiresStr, &g.Note, &createdStr,
	); err != nil {
		return nil, err
	}
	g.ResourceType = domain.ResourceType(rtStr)
	g.AccessLevel = domain.AccessLevel(alStr)
	g.ExpiresAt = parseTimePtr(expiresStr)
	var err error
	if g.CreatedAt, err = parseTime(createdStr); err != nil {
		return nil, fmt.Errorf("parse grant created_at: %w", err)
	}
	return &g, nil
}

// CreateGrant inserts or updates a resource grant for (subject_type, subject_id, resource_type, resource_id).
func (s *Store) CreateGrant(ctx context.Context, g *domain.ResourceGrant) error {
	if g == nil || g.SubjectID == "" || g.ResourceID == "" {
		return domain.ErrInvalidInput
	}
	if !g.ResourceType.Valid() || !g.AccessLevel.Valid() {
		return domain.ErrInvalidInput
	}
	if g.SubjectType == "" {
		g.SubjectType = "user"
	}
	if g.ID == "" {
		g.ID = uuid.NewString()
	}
	if g.CreatedAt.IsZero() {
		g.CreatedAt = time.Now().UTC()
	}

	_, err := s.db.ExecContext(ctx, `
		INSERT INTO resource_grants (
			id, subject_type, subject_id, resource_type, resource_id,
			access_level, granted_by, expires_at, note, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(subject_type, subject_id, resource_type, resource_id) DO UPDATE SET
			access_level = excluded.access_level,
			granted_by = excluded.granted_by,
			expires_at = excluded.expires_at,
			note = excluded.note`,
		g.ID, g.SubjectType, g.SubjectID, string(g.ResourceType), g.ResourceID,
		string(g.AccessLevel), g.GrantedBy, formatTimePtr(g.ExpiresAt), g.Note, formatTime(g.CreatedAt),
	)
	if err != nil {
		if isForeignKeyErr(err) {
			return fmt.Errorf("%w: subject user not found", domain.ErrNotFound)
		}
		return err
	}
	return s.db.QueryRowContext(ctx, `
		SELECT id, created_at FROM resource_grants
		WHERE subject_type = ? AND subject_id = ? AND resource_type = ? AND resource_id = ?`,
		g.SubjectType, g.SubjectID, string(g.ResourceType), g.ResourceID,
	).Scan(&g.ID, new(string))
}

// GetGrant fetches a resource grant by ID.
func (s *Store) GetGrant(ctx context.Context, id string) (*domain.ResourceGrant, error) {
	g, err := scanGrant(s.db.QueryRowContext(ctx, "SELECT "+grantSelectCols+" FROM resource_grants WHERE id = ?", id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, domain.ErrNotFound
	}
	return g, err
}

// ListGrants lists resource grants matching the optional filter criteria.
func (s *Store) ListGrants(ctx context.Context, f GrantFilter) ([]*domain.ResourceGrant, error) {
	var (
		clauses []string
		args    []any
	)
	if f.SubjectID != "" {
		clauses = append(clauses, "subject_id = ?")
		args = append(args, f.SubjectID)
	}
	if f.ResourceType != "" {
		clauses = append(clauses, "resource_type = ?")
		args = append(args, string(f.ResourceType))
	}
	if f.ResourceID != "" {
		clauses = append(clauses, "resource_id = ?")
		args = append(args, f.ResourceID)
	}
	if !f.IncludeExpired {
		clauses = append(clauses, "(expires_at IS NULL OR expires_at > ?)")
		args = append(args, formatTime(time.Now()))
	}
	q := "SELECT " + grantSelectCols + " FROM resource_grants"
	if len(clauses) > 0 {
		q += " WHERE " + strings.Join(clauses, " AND ")
	}
	q += " ORDER BY created_at DESC"

	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]*domain.ResourceGrant, 0)
	for rows.Next() {
		g, err := scanGrant(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

// DeleteGrant removes a resource grant by ID.
func (s *Store) DeleteGrant(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, "DELETE FROM resource_grants WHERE id = ?", id)
	if err != nil {
		return err
	}
	return requireRowsAffected(res)
}

// DeleteExpiredGrants removes grants that expired before before.
func (s *Store) DeleteExpiredGrants(ctx context.Context, before time.Time) (int64, error) {
	res, err := s.db.ExecContext(ctx, "DELETE FROM resource_grants WHERE expires_at IS NOT NULL AND expires_at <= ?", formatTime(before))
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

type grantKey struct {
	resourceType domain.ResourceType
	resourceID   string
}

func (s *Store) loadActiveGrantMap(ctx context.Context, q queryer, userID string, now time.Time) (map[grantKey]domain.AccessLevel, error) {
	rows, err := q.QueryContext(ctx, `
		SELECT resource_type, resource_id, access_level
		FROM resource_grants
		WHERE subject_type = 'user' AND subject_id = ?
		  AND (expires_at IS NULL OR expires_at > ?)`,
		userID, formatTime(now),
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	m := make(map[grantKey]domain.AccessLevel)
	for rows.Next() {
		var rtStr, rid, alStr string
		if err := rows.Scan(&rtStr, &rid, &alStr); err != nil {
			return nil, err
		}
		k := grantKey{resourceType: domain.ResourceType(rtStr), resourceID: rid}
		al := domain.AccessLevel(alStr)
		if al.Rank() > m[k].Rank() {
			m[k] = al
		}
	}
	return m, rows.Err()
}

func maxAccess(a, b domain.AccessLevel) domain.AccessLevel {
	if b.Rank() > a.Rank() {
		return b
	}
	return a
}

// EffectiveAccess computes user's highest effective AccessLevel on a group, node, or monitor:
//   - admin -> AccessManage
//   - owner -> AccessManage
//   - shared == true -> at least AccessView
//   - non-expired resource_grants cascading group -> node -> monitor (highest rank wins)
func (s *Store) EffectiveAccess(ctx context.Context, user *domain.User, resType domain.ResourceType, resID string) (domain.AccessLevel, error) {
	return s.effectiveAccess(ctx, s.db, user, resType, resID, time.Now().UTC())
}

func (s *Store) effectiveAccess(ctx context.Context, q queryer, user *domain.User, resType domain.ResourceType, resID string, now time.Time) (domain.AccessLevel, error) {
	if user == nil || !user.Active {
		return domain.AccessNone, nil
	}
	if !resType.Valid() || resID == "" {
		return domain.AccessNone, domain.ErrInvalidInput
	}
	if user.Role == domain.RoleAdmin {
		return domain.AccessManage, nil
	}

	var (
		ownerID  string
		shared   int
		groupIDs = make(map[string]struct{})
		nodeID   string
	)

	switch resType {
	case domain.ResourceGroup:
		err := q.QueryRowContext(ctx, "SELECT owner_id, shared FROM groups WHERE id = ?", resID).Scan(&ownerID, &shared)
		if errors.Is(err, sql.ErrNoRows) {
			return domain.AccessNone, domain.ErrNotFound
		}
		if err != nil {
			return domain.AccessNone, err
		}
		groupIDs[resID] = struct{}{}

	case domain.ResourceNode:
		var gid sql.NullString
		err := q.QueryRowContext(ctx, "SELECT owner_id, shared, group_id FROM nodes WHERE id = ?", resID).Scan(&ownerID, &shared, &gid)
		if errors.Is(err, sql.ErrNoRows) {
			return domain.AccessNone, domain.ErrNotFound
		}
		if err != nil {
			return domain.AccessNone, err
		}
		nodeID = resID
		if gid.Valid && gid.String != "" {
			groupIDs[gid.String] = struct{}{}
		}

	case domain.ResourceMonitor:
		var nid, gid sql.NullString
		err := q.QueryRowContext(ctx, "SELECT owner_id, shared, node_id, group_id FROM monitors WHERE id = ?", resID).Scan(&ownerID, &shared, &nid, &gid)
		if errors.Is(err, sql.ErrNoRows) {
			return domain.AccessNone, domain.ErrNotFound
		}
		if err != nil {
			return domain.AccessNone, err
		}
		if gid.Valid && gid.String != "" {
			groupIDs[gid.String] = struct{}{}
		}
		if nid.Valid && nid.String != "" {
			nodeID = nid.String
			var nodeGroupID sql.NullString
			if err := q.QueryRowContext(ctx, "SELECT group_id FROM nodes WHERE id = ?", nodeID).Scan(&nodeGroupID); err == nil {
				if nodeGroupID.Valid && nodeGroupID.String != "" {
					groupIDs[nodeGroupID.String] = struct{}{}
				}
			}
		}
	}

	if ownerID == user.ID {
		return domain.AccessManage, nil
	}

	best := domain.AccessNone
	if shared != 0 {
		best = domain.AccessView
	}

	// Build candidate grant lookup keys for cascading inheritance: group -> node -> monitor.
	var (
		orClauses []string
		args      = []any{user.ID, formatTime(now)}
	)
	for gid := range groupIDs {
		orClauses = append(orClauses, "(resource_type = 'group' AND resource_id = ?)")
		args = append(args, gid)
	}
	if nodeID != "" {
		orClauses = append(orClauses, "(resource_type = 'node' AND resource_id = ?)")
		args = append(args, nodeID)
	}
	if resType == domain.ResourceMonitor {
		orClauses = append(orClauses, "(resource_type = 'monitor' AND resource_id = ?)")
		args = append(args, resID)
	}
	if len(orClauses) == 0 {
		return best, nil
	}

	query := `SELECT access_level FROM resource_grants
		WHERE subject_type = 'user' AND subject_id = ?
		  AND (expires_at IS NULL OR expires_at > ?)
		  AND (` + strings.Join(orClauses, " OR ") + `)`
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return domain.AccessNone, err
	}
	defer rows.Close()

	for rows.Next() {
		var alStr string
		if err := rows.Scan(&alStr); err != nil {
			return domain.AccessNone, err
		}
		best = maxAccess(best, domain.AccessLevel(alStr))
	}
	if err := rows.Err(); err != nil {
		return domain.AccessNone, err
	}
	return best, nil
}

// GetUserEffectiveAccessSummary returns a user's active explicit grants and every
// accessible group, node, and monitor with its resolved AccessLevel.
func (s *Store) GetUserEffectiveAccessSummary(ctx context.Context, user *domain.User) (*UserEffectiveAccessSummary, error) {
	if user == nil {
		return nil, domain.ErrUnauthorized
	}
	summary := &UserEffectiveAccessSummary{
		UserID:   user.ID,
		Role:     user.Role,
		Grants:   []*domain.ResourceGrant{},
		Groups:   []AccessibleResource{},
		Nodes:    []AccessibleResource{},
		Monitors: []AccessibleResource{},
	}
	grants, err := s.ListGrants(ctx, GrantFilter{SubjectID: user.ID})
	if err != nil {
		return nil, err
	}
	summary.Grants = grants

	if !user.Active {
		return summary, nil
	}

	now := time.Now().UTC()
	grantMap, err := s.loadActiveGrantMap(ctx, s.db, user.ID, now)
	if err != nil {
		return nil, err
	}

	// Groups
	groups, err := s.listAllGroups(ctx)
	if err != nil {
		return nil, err
	}
	for _, g := range groups {
		lvl := computeGroupAccess(user, g, grantMap)
		if lvl.Rank() > 0 {
			summary.Groups = append(summary.Groups, AccessibleResource{
				ID:          g.ID,
				Name:        g.Name,
				OwnerID:     g.OwnerID,
				Shared:      g.Shared,
				AccessLevel: lvl,
			})
		}
	}

	// Nodes
	nodes, nodeGroupMap, err := s.listAllNodesBasic(ctx)
	if err != nil {
		return nil, err
	}
	for _, n := range nodes {
		lvl := computeNodeAccess(user, n, grantMap)
		if lvl.Rank() > 0 {
			summary.Nodes = append(summary.Nodes, AccessibleResource{
				ID:          n.ID,
				Name:        n.Name,
				OwnerID:     n.OwnerID,
				Shared:      n.Shared,
				AccessLevel: lvl,
				GroupID:     n.GroupID,
			})
		}
	}

	// Monitors
	rows, err := s.db.QueryContext(ctx, "SELECT id, name, owner_id, node_id, group_id, type, shared FROM monitors ORDER BY name ASC")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var (
			ar      AccessibleResource
			nid     sql.NullString
			gid     sql.NullString
			typStr  string
			sharedI int
		)
		if err := rows.Scan(&ar.ID, &ar.Name, &ar.OwnerID, &nid, &gid, &typStr, &sharedI); err != nil {
			return nil, err
		}
		ar.NodeID = nid.String
		ar.GroupID = gid.String
		ar.Type = domain.MonitorType(typStr)
		ar.Shared = sharedI != 0
		lvl := computeMonitorAccess(user, ar.ID, ar.OwnerID, ar.Shared, ar.NodeID, ar.GroupID, nodeGroupMap, grantMap)
		if lvl.Rank() > 0 {
			ar.AccessLevel = lvl
			summary.Monitors = append(summary.Monitors, ar)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return summary, nil
}

func computeGroupAccess(user *domain.User, g *domain.Group, grants map[grantKey]domain.AccessLevel) domain.AccessLevel {
	if user == nil || !user.Active {
		return domain.AccessNone
	}
	if user.Role == domain.RoleAdmin || g.OwnerID == user.ID {
		return domain.AccessManage
	}
	best := domain.AccessNone
	if g.Shared {
		best = domain.AccessView
	}
	return maxAccess(best, grants[grantKey{domain.ResourceGroup, g.ID}])
}

func computeNodeAccess(user *domain.User, n *domain.Node, grants map[grantKey]domain.AccessLevel) domain.AccessLevel {
	if user == nil || !user.Active {
		return domain.AccessNone
	}
	if user.Role == domain.RoleAdmin || n.OwnerID == user.ID {
		return domain.AccessManage
	}
	best := domain.AccessNone
	if n.Shared {
		best = domain.AccessView
	}
	if n.GroupID != "" {
		best = maxAccess(best, grants[grantKey{domain.ResourceGroup, n.GroupID}])
	}
	best = maxAccess(best, grants[grantKey{domain.ResourceNode, n.ID}])
	return best
}

func computeMonitorAccess(
	user *domain.User,
	monitorID, ownerID string,
	shared bool,
	nodeID, groupID string,
	nodeGroupMap map[string]string,
	grants map[grantKey]domain.AccessLevel,
) domain.AccessLevel {
	if user == nil || !user.Active {
		return domain.AccessNone
	}
	if user.Role == domain.RoleAdmin || ownerID == user.ID {
		return domain.AccessManage
	}
	best := domain.AccessNone
	if shared {
		best = domain.AccessView
	}
	if groupID != "" {
		best = maxAccess(best, grants[grantKey{domain.ResourceGroup, groupID}])
	}
	if nodeID != "" {
		best = maxAccess(best, grants[grantKey{domain.ResourceNode, nodeID}])
		if ng := nodeGroupMap[nodeID]; ng != "" && ng != groupID {
			best = maxAccess(best, grants[grantKey{domain.ResourceGroup, ng}])
		}
	}
	best = maxAccess(best, grants[grantKey{domain.ResourceMonitor, monitorID}])
	return best
}

// TransferOwnership transfers ownership of a single resource or all groups, nodes, monitors,
// incidents, and maintenance windows owned by fromUserID (when resourceType == "") to toUserID.
func (s *Store) TransferOwnership(ctx context.Context, fromUserID, toUserID string, resourceType domain.ResourceType, resourceID string) error {
	if fromUserID == "" || toUserID == "" {
		return domain.ErrInvalidInput
	}
	if fromUserID == toUserID {
		return nil
	}
	// Verify destination user exists.
	var exists int
	if err := s.db.QueryRowContext(ctx, "SELECT 1 FROM users WHERE id = ?", toUserID).Scan(&exists); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("%w: target user not found", domain.ErrNotFound)
		}
		return err
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	now := formatTime(time.Now())
	switch resourceType {
	case "":
		for _, tbl := range []string{"groups", "nodes", "monitors", "incidents", "maintenance_windows"} {
			if _, err := tx.ExecContext(ctx, "UPDATE "+tbl+" SET owner_id = ?, updated_at = ? WHERE owner_id = ?", toUserID, now, fromUserID); err != nil {
				return err
			}
		}
	case domain.ResourceGroup:
		if resourceID == "" {
			return domain.ErrInvalidInput
		}
		res, err := tx.ExecContext(ctx, "UPDATE groups SET owner_id = ?, updated_at = ? WHERE id = ? AND owner_id = ?", toUserID, now, resourceID, fromUserID)
		if err != nil {
			return err
		}
		if err := requireRowsAffected(res); err != nil {
			return err
		}
	case domain.ResourceNode:
		if resourceID == "" {
			return domain.ErrInvalidInput
		}
		res, err := tx.ExecContext(ctx, "UPDATE nodes SET owner_id = ?, updated_at = ? WHERE id = ? AND owner_id = ?", toUserID, now, resourceID, fromUserID)
		if err != nil {
			return err
		}
		if err := requireRowsAffected(res); err != nil {
			return err
		}
	case domain.ResourceMonitor:
		if resourceID == "" {
			return domain.ErrInvalidInput
		}
		res, err := tx.ExecContext(ctx, "UPDATE monitors SET owner_id = ?, updated_at = ? WHERE id = ? AND owner_id = ?", toUserID, now, resourceID, fromUserID)
		if err != nil {
			return err
		}
		if err := requireRowsAffected(res); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "UPDATE incidents SET owner_id = ?, updated_at = ? WHERE monitor_id = ? AND owner_id = ?", toUserID, now, resourceID, fromUserID); err != nil {
			return err
		}
	default:
		return domain.ErrInvalidInput
	}

	return tx.Commit()
}
