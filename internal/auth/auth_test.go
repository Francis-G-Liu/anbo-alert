package auth_test

import (
	"context"
	"crypto/rand"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"anbo-alert/internal/auth"
	"anbo-alert/internal/crypto"
	"anbo-alert/internal/domain"
	"anbo-alert/internal/store"
)

func openTestStore(t *testing.T) *store.Store {
	t.Helper()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	box, err := crypto.NewBox(key)
	if err != nil {
		t.Fatal(err)
	}
	dbPath := filepath.Join(t.TempDir(), "test.db")
	st, err := store.Open(dbPath, box)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func TestArgon2idHashAndVerify(t *testing.T) {
	hash, err := auth.HashPassword("S3cur3-P@ssphrase!")
	if err != nil {
		t.Fatalf("HashPassword failed: %v", err)
	}
	if !strings.HasPrefix(hash, "$argon2id$v=19$") {
		t.Fatalf("unexpected hash prefix: %s", hash)
	}

	ok, err := auth.VerifyPassword("S3cur3-P@ssphrase!", hash)
	if err != nil || !ok {
		t.Fatalf("expected valid password match, got ok=%v err=%v", ok, err)
	}
	ok, err = auth.VerifyPassword("wrong-password", hash)
	if err != nil || ok {
		t.Fatalf("expected password mismatch, got ok=%v err=%v", ok, err)
	}
	if ok, err := auth.VerifyPassword("x", "not-a-valid-hash"); err == nil || ok {
		t.Fatalf("expected error on malformed hash, got ok=%v err=%v", ok, err)
	}
	if _, err := auth.HashPassword(""); err == nil {
		t.Fatal("expected error on empty password")
	}

	// Same password must produce different salts/hashes.
	hash2, err := auth.HashPassword("S3cur3-P@ssphrase!")
	if err != nil {
		t.Fatal(err)
	}
	if hash == hash2 {
		t.Fatal("expected unique salts per hash")
	}
}

func TestJWTIssueAndVerify(t *testing.T) {
	mgr, err := auth.NewManager("super-secret-jwt-key-1234567890", 5*time.Minute)
	if err != nil {
		t.Fatalf("NewManager failed: %v", err)
	}
	user := &domain.User{
		ID:       "u-1",
		Username: "alice",
		Role:     domain.RoleOperator,
	}

	tok, exp, err := mgr.IssueAccessToken(user, "sess-1", 3)
	if err != nil {
		t.Fatalf("IssueAccessToken failed: %v", err)
	}
	if time.Until(exp) <= 4*time.Minute {
		t.Fatalf("unexpected expiry: %v", exp)
	}

	claims, err := mgr.VerifyAccessToken(tok)
	if err != nil {
		t.Fatalf("VerifyAccessToken failed: %v", err)
	}
	if claims.UserID != "u-1" || claims.Username != "alice" || claims.Role != domain.RoleOperator || claims.SessionID != "sess-1" || claims.TokenVersion != 3 {
		t.Fatalf("claims mismatch: %+v", claims)
	}

	// Wrong secret must fail with ErrUnauthorized.
	otherMgr, _ := auth.NewManager("different-secret-key-9876543210", 5*time.Minute)
	if _, err := otherMgr.VerifyAccessToken(tok); !errors.Is(err, domain.ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized for wrong secret, got %v", err)
	}

	// Expired token must fail.
	expiredTok := jwt.NewWithClaims(jwt.SigningMethodHS256, auth.Claims{
		UserID:    "u-1",
		Username:  "alice",
		Role:      domain.RoleOperator,
		SessionID: "sess-1",
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    "anbo-alert",
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(-time.Minute)),
		},
	})
	signedExpired, _ := expiredTok.SignedString([]byte("super-secret-jwt-key-1234567890"))
	if _, err := mgr.VerifyAccessToken(signedExpired); !errors.Is(err, domain.ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized for expired token, got %v", err)
	}

	// Unsigned / alg:none token must fail.
	noneTok, _ := jwt.NewWithClaims(jwt.SigningMethodNone, auth.Claims{
		UserID:    "u-1",
		Username:  "alice",
		Role:      domain.RoleAdmin,
		SessionID: "sess-1",
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    "anbo-alert",
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour)),
		},
	}).SignedString(jwt.UnsafeAllowNoneSignatureType)
	if _, err := mgr.VerifyAccessToken(noneTok); !errors.Is(err, domain.ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized for alg=none token, got %v", err)
	}

	// Short secret rejected.
	if _, err := auth.NewManager("short", time.Minute); err == nil {
		t.Fatal("expected error for short JWT secret")
	}
}

func TestEnsureBootstrapAdmin(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)

	// Empty password generates random 24-char password and sets MustChangePassword=true.
	gen, err := auth.EnsureBootstrapAdmin(ctx, st, "rootadmin", "root@local", "", "Asia/Shanghai")
	if err != nil {
		t.Fatalf("EnsureBootstrapAdmin failed: %v", err)
	}
	if len(gen) != 24 {
		t.Fatalf("expected 24-char generated password, got len=%d", len(gen))
	}
	u, err := st.GetUserByUsername(ctx, "rootadmin")
	if err != nil {
		t.Fatalf("GetUserByUsername failed: %v", err)
	}
	if u.Role != domain.RoleAdmin || !u.MustChangePassword || !u.Active || u.Timezone != "Asia/Shanghai" {
		t.Fatalf("unexpected bootstrap admin: %+v", u)
	}
	ok, err := auth.VerifyPassword(gen, u.PasswordHash)
	if err != nil || !ok {
		t.Fatalf("generated password failed verification: ok=%v err=%v", ok, err)
	}

	// Second call is a no-op when users already exist.
	gen2, err := auth.EnsureBootstrapAdmin(ctx, st, "another", "a@local", "explicit-pass", "UTC")
	if err != nil {
		t.Fatalf("second EnsureBootstrapAdmin failed: %v", err)
	}
	if gen2 != "" {
		t.Fatalf("expected empty generated password on second call, got %q", gen2)
	}
	n, _ := st.CountUsers(ctx)
	if n != 1 {
		t.Fatalf("expected 1 user after second bootstrap, got %d", n)
	}

	// Explicit password sets MustChangePassword=false.
	st2 := openTestStore(t)
	gen3, err := auth.EnsureBootstrapAdmin(ctx, st2, "", "", "MyExplicitPass123!", "")
	if err != nil {
		t.Fatalf("EnsureBootstrapAdmin explicit failed: %v", err)
	}
	if gen3 != "" {
		t.Fatalf("expected empty generated password when explicit password given, got %q", gen3)
	}
	admin2, err := st2.GetUserByUsername(ctx, "admin")
	if err != nil {
		t.Fatal(err)
	}
	if admin2.MustChangePassword {
		t.Fatal("expected MustChangePassword=false for explicit password")
	}
	if ok, _ := auth.VerifyPassword("MyExplicitPass123!", admin2.PasswordHash); !ok {
		t.Fatal("explicit password verification failed")
	}
}

func TestRBACHelpers(t *testing.T) {
	if err := auth.ValidateRole(domain.RoleMember); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(auth.ValidateRole("supergod"), domain.ErrInvalidInput) {
		t.Fatal("expected ErrInvalidInput for invalid role")
	}

	// Empty custom returns defaults.
	perms, err := auth.SanitizePermissions(domain.RoleMember, nil)
	if err != nil || len(perms) == 0 {
		t.Fatalf("expected default member perms, got %v err=%v", perms, err)
	}

	// Deduplicates and canonicalizes.
	perms, err = auth.SanitizePermissions(domain.RoleViewer, []string{
		domain.PermAPIKeysManage,
		domain.PermGroupsCreate,
		domain.PermAPIKeysManage,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(perms) != 2 {
		t.Fatalf("expected 2 deduplicated perms, got %v", perms)
	}

	// Rejects unknown permission or wildcard for non-admin.
	if _, err := auth.SanitizePermissions(domain.RoleMember, []string{"*"}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for wildcard permission, got %v", err)
	}
	if _, err := auth.SanitizePermissions(domain.RoleMember, []string{"nonexistent.perm"}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for unknown permission, got %v", err)
	}

	// RequirePermission enforces active state and nil user.
	if !errors.Is(auth.RequirePermission(nil, domain.PermGroupsCreate), domain.ErrUnauthorized) {
		t.Fatal("expected ErrUnauthorized for nil user")
	}
	disabled := &domain.User{Role: domain.RoleAdmin, Active: false}
	if !errors.Is(auth.RequirePermission(disabled, domain.PermUsersManage), domain.ErrDisabled) {
		t.Fatal("expected ErrDisabled for inactive user")
	}
	member := &domain.User{Role: domain.RoleMember, Active: true, Permissions: []string{domain.PermBarkManage}}
	if err := auth.RequirePermission(member, domain.PermBarkManage); err != nil {
		t.Fatalf("expected allowed bark.manage, got %v", err)
	}
	if !errors.Is(auth.RequirePermission(member, domain.PermUsersManage), domain.ErrForbidden) {
		t.Fatal("expected ErrForbidden for users.manage")
	}

	if !errors.Is(auth.ValidateResourceType(domain.ResourceGlobal, false), domain.ErrInvalidInput) {
		t.Fatal("expected ErrInvalidInput when global disallowed")
	}
	if err := auth.ValidateResourceType(domain.ResourceGlobal, true); err != nil {
		t.Fatalf("expected global allowed, got %v", err)
	}
}
