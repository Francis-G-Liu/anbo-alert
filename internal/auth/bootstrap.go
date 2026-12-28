package auth

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/google/uuid"

	"anbo-alert/internal/domain"
	"anbo-alert/internal/store"
)

// EnsureBootstrapAdmin creates the initial admin user if and only if the users table is empty.
// If password is empty, a cryptographically secure 24-character password is generated,
// MustChangePassword is set to true, and the generated password is returned once for logging.
func EnsureBootstrapAdmin(ctx context.Context, st *store.Store, username, email, password, tz string) (generatedPassword string, err error) {
	count, err := st.CountUsers(ctx)
	if err != nil {
		return "", fmt.Errorf("count users: %w", err)
	}
	if count > 0 {
		return "", nil
	}

	username = strings.TrimSpace(username)
	if username == "" {
		username = "admin"
	}
	email = strings.TrimSpace(email)
	if email == "" {
		email = "admin@local"
	}
	tz = strings.TrimSpace(tz)
	if tz == "" {
		tz = "UTC"
	}

	mustChange := false
	rawPassword := password
	if strings.TrimSpace(rawPassword) == "" {
		rawPassword, err = GenerateRandomPassword(24)
		if err != nil {
			return "", err
		}
		generatedPassword = rawPassword
		mustChange = true
	}

	hash, err := HashPassword(rawPassword)
	if err != nil {
		return "", fmt.Errorf("hash bootstrap password: %w", err)
	}

	admin := &domain.User{
		ID:                 uuid.NewString(),
		Username:           username,
		DisplayName:        "Administrator",
		Email:              email,
		PasswordHash:       hash,
		Role:               domain.RoleAdmin,
		Permissions:        domain.DefaultPermissionsForRole(domain.RoleAdmin),
		Active:             true,
		MustChangePassword: mustChange,
		Timezone:           tz,
		CreatedBy:          "bootstrap",
	}

	if err := st.CreateUser(ctx, admin); err != nil {
		// Handle concurrent startup bootstrap gracefully.
		if errors.Is(err, domain.ErrConflict) {
			if n, cerr := st.CountUsers(ctx); cerr == nil && n > 0 {
				return "", nil
			}
		}
		return "", fmt.Errorf("create bootstrap admin: %w", err)
	}
	return generatedPassword, nil
}
