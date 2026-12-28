package auth

import (
	"fmt"
	"strings"

	"anbo-alert/internal/domain"
)

var allowedPermissionSet = func() map[string]struct{} {
	m := make(map[string]struct{}, len(domain.AllPermissions))
	for _, p := range domain.AllPermissions {
		m[p] = struct{}{}
	}
	return m
}()

// ValidateRole verifies that r is a recognized system role.
func ValidateRole(r domain.Role) error {
	if !r.Valid() {
		return fmt.Errorf("%w: unknown role %q", domain.ErrInvalidInput, r)
	}
	return nil
}

// IsValidPermission reports whether perm is a known granular permission key.
func IsValidPermission(perm string) bool {
	_, ok := allowedPermissionSet[perm]
	return ok
}

// SanitizePermissions validates, deduplicates, and canonicalizes a permission list for role.
// If custom is empty, the default permissions for role are returned.
// Admins always receive all permissions.
func SanitizePermissions(role domain.Role, custom []string) ([]string, error) {
	if err := ValidateRole(role); err != nil {
		return nil, err
	}
	if role == domain.RoleAdmin {
		return domain.DefaultPermissionsForRole(domain.RoleAdmin), nil
	}
	if len(custom) == 0 {
		return domain.DefaultPermissionsForRole(role), nil
	}

	seen := make(map[string]struct{}, len(custom))
	for _, raw := range custom {
		p := strings.TrimSpace(raw)
		if p == "" {
			continue
		}
		if !IsValidPermission(p) {
			return nil, fmt.Errorf("%w: unknown permission %q", domain.ErrInvalidInput, p)
		}
		seen[p] = struct{}{}
	}

	out := make([]string, 0, len(seen))
	for _, p := range domain.AllPermissions {
		if _, ok := seen[p]; ok {
			out = append(out, p)
		}
	}
	return out, nil
}

// HasPermission returns true when user is active and possesses perm (or is an admin).
func HasPermission(user *domain.User, perm string) bool {
	if user == nil || !user.Active {
		return false
	}
	return domain.HasPermission(user.Role, user.Permissions, perm)
}

// RequirePermission returns a domain sentinel error if user is missing, disabled, or lacks perm.
func RequirePermission(user *domain.User, perm string) error {
	if user == nil {
		return domain.ErrUnauthorized
	}
	if !user.Active {
		return domain.ErrDisabled
	}
	if !domain.HasPermission(user.Role, user.Permissions, perm) {
		return fmt.Errorf("%w: missing permission %s", domain.ErrForbidden, perm)
	}
	return nil
}

// ValidateAccessLevel verifies that level is one of view, operate, or manage.
func ValidateAccessLevel(level domain.AccessLevel) error {
	if !level.Valid() {
		return fmt.Errorf("%w: invalid access level %q", domain.ErrInvalidInput, level)
	}
	return nil
}

// ValidateResourceType verifies that rt is a valid resource type.
// When allowGlobal is true, domain.ResourceGlobal is also accepted.
func ValidateResourceType(rt domain.ResourceType, allowGlobal bool) error {
	if allowGlobal && rt == domain.ResourceGlobal {
		return nil
	}
	if !rt.Valid() {
		return fmt.Errorf("%w: invalid resource type %q", domain.ErrInvalidInput, rt)
	}
	return nil
}
