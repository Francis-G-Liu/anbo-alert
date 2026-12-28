package domain

import "errors"

// Sentinel domain errors mapped to HTTP status codes / RFC 9457 Problem Details at API boundary.
var (
	ErrNotFound         = errors.New("resource not found")
	ErrForbidden        = errors.New("permission denied")
	ErrUnauthorized     = errors.New("unauthorized")
	ErrConflict         = errors.New("resource conflict")
	ErrInvalidInput     = errors.New("invalid input")
	ErrQuotaExceeded    = errors.New("quota exceeded")
	ErrDisabled         = errors.New("resource or account disabled")
	ErrRateLimited      = errors.New("rate limit exceeded")
	ErrNotImplemented   = errors.New("not implemented")
	ErrProbeUnavailable = errors.New("probe type unavailable")
	ErrPayloadTooLarge  = errors.New("payload too large")
)

// Role represents a built-in system role.
type Role string

const (
	RoleAdmin    Role = "admin"
	RoleOperator Role = "operator"
	RoleMember   Role = "member"
	RoleViewer   Role = "viewer"
)

func (r Role) Valid() bool {
	switch r {
	case RoleAdmin, RoleOperator, RoleMember, RoleViewer:
		return true
	default:
		return false
	}
}

// Granular system permissions.
const (
	PermUsersRead         = "users.read"
	PermUsersManage       = "users.manage"
	PermSettingsRead      = "settings.read"
	PermSettingsManage    = "settings.manage"
	PermAuditRead         = "audit.read"
	PermGrantsManage      = "grants.manage"
	PermGroupsCreate      = "groups.create"
	PermNodesCreate       = "nodes.create"
	PermMonitorsCreate    = "monitors.create"
	PermMonitorsDocker    = "monitors.docker"
	PermMonitorsSNMP      = "monitors.snmp"
	PermClashManage       = "clash.manage"
	PermBarkManage        = "bark.manage"
	PermAlertsManage      = "alerts.manage"
	PermMaintenanceManage = "maintenance.manage"
	PermAPIKeysManage     = "api_keys.manage"
)

// AllPermissions enumerates all recognized granular permission keys.
var AllPermissions = []string{
	PermUsersRead,
	PermUsersManage,
	PermSettingsRead,
	PermSettingsManage,
	PermAuditRead,
	PermGrantsManage,
	PermGroupsCreate,
	PermNodesCreate,
	PermMonitorsCreate,
	PermMonitorsDocker,
	PermMonitorsSNMP,
	PermClashManage,
	PermBarkManage,
	PermAlertsManage,
	PermMaintenanceManage,
	PermAPIKeysManage,
}

// DefaultPermissionsForRole returns the default permission slice for a built-in role.
func DefaultPermissionsForRole(r Role) []string {
	switch r {
	case RoleAdmin:
		out := make([]string, len(AllPermissions))
		copy(out, AllPermissions)
		return out
	case RoleOperator:
		return []string{
			PermGroupsCreate,
			PermNodesCreate,
			PermMonitorsCreate,
			PermMonitorsSNMP,
			PermClashManage,
			PermBarkManage,
			PermAlertsManage,
			PermMaintenanceManage,
			PermAPIKeysManage,
		}
	case RoleMember:
		return []string{
			PermBarkManage,
			PermAlertsManage,
			PermAPIKeysManage,
		}
	case RoleViewer:
		return []string{
			PermAPIKeysManage,
		}
	default:
		return nil
	}
}

// HasPermission checks if a role + permission set satisfies perm.
func HasPermission(role Role, perms []string, perm string) bool {
	if role == RoleAdmin {
		return true
	}
	for _, p := range perms {
		if p == perm || p == "*" {
			return true
		}
	}
	return false
}

// AccessLevel defines ordered service/resource authorization levels.
type AccessLevel string

const (
	AccessNone    AccessLevel = ""
	AccessView    AccessLevel = "view"
	AccessOperate AccessLevel = "operate"
	AccessManage  AccessLevel = "manage"
)

func (a AccessLevel) Rank() int {
	switch a {
	case AccessView:
		return 1
	case AccessOperate:
		return 2
	case AccessManage:
		return 3
	default:
		return 0
	}
}

func (a AccessLevel) Valid() bool {
	return a.Rank() > 0
}

func (a AccessLevel) Satisfies(required AccessLevel) bool {
	return a.Rank() >= required.Rank()
}

// ResourceType identifies an ACL-governed resource type.
type ResourceType string

const (
	ResourceGlobal  ResourceType = "global"
	ResourceGroup   ResourceType = "group"
	ResourceNode    ResourceType = "node"
	ResourceMonitor ResourceType = "monitor"
)

func (rt ResourceType) Valid() bool {
	switch rt {
	case ResourceGroup, ResourceNode, ResourceMonitor:
		return true
	default:
		return false
	}
}
