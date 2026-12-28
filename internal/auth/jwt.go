package auth

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"

	"anbo-alert/internal/domain"
)

const defaultIssuer = "anbo-alert"

// Claims represents the signed JWT access token payload.
type Claims struct {
	UserID       string      `json:"user_id"`
	Username     string      `json:"username"`
	Role         domain.Role `json:"role"`
	SessionID    string      `json:"session_id"`
	TokenVersion int         `json:"token_version"`
	jwt.RegisteredClaims
}

// Manager mints and verifies HS256 JWT access tokens.
type Manager struct {
	secret    []byte
	accessTTL time.Duration
	issuer    string
}

// NewManager creates a JWT Manager with the provided HMAC secret and access token TTL.
func NewManager(secret string, accessTTL time.Duration) (*Manager, error) {
	secret = strings.TrimSpace(secret)
	if len(secret) < 16 {
		return nil, errors.New("jwt secret must be at least 16 bytes")
	}
	if accessTTL <= 0 {
		accessTTL = 15 * time.Minute
	}
	return &Manager{
		secret:    []byte(secret),
		accessTTL: accessTTL,
		issuer:    defaultIssuer,
	}, nil
}

// AccessTTL returns the configured access token lifetime.
func (m *Manager) AccessTTL() time.Duration {
	return m.accessTTL
}

// IssueAccessToken signs a new HS256 JWT access token for the user and session.
func (m *Manager) IssueAccessToken(user *domain.User, sessionID string, tokenVersion int) (string, time.Time, error) {
	if user == nil || user.ID == "" {
		return "", time.Time{}, domain.ErrInvalidInput
	}
	if strings.TrimSpace(sessionID) == "" {
		return "", time.Time{}, domain.ErrInvalidInput
	}
	now := time.Now().UTC()
	exp := now.Add(m.accessTTL)
	claims := Claims{
		UserID:       user.ID,
		Username:     user.Username,
		Role:         user.Role,
		SessionID:    sessionID,
		TokenVersion: tokenVersion,
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    m.issuer,
			Subject:   user.ID,
			ID:        uuid.NewString(),
			IssuedAt:  jwt.NewNumericDate(now),
			NotBefore: jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(exp),
		},
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	signed, err := tok.SignedString(m.secret)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("sign access token: %w", err)
	}
	return signed, exp, nil
}

// VerifyAccessToken validates signature, algorithm, expiration, and required claims.
func (m *Manager) VerifyAccessToken(tokenString string) (*Claims, error) {
	tokenString = strings.TrimSpace(tokenString)
	if tokenString == "" {
		return nil, domain.ErrUnauthorized
	}
	claims := &Claims{}
	parsed, err := jwt.ParseWithClaims(
		tokenString,
		claims,
		func(t *jwt.Token) (any, error) {
			if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {
				return nil, fmt.Errorf("%w: unexpected signing method %v", domain.ErrUnauthorized, t.Header["alg"])
			}
			return m.secret, nil
		},
		jwt.WithValidMethods([]string{jwt.SigningMethodHS256.Alg()}),
		jwt.WithIssuer(m.issuer),
		jwt.WithExpirationRequired(),
	)
	if err != nil || !parsed.Valid {
		if err != nil {
			return nil, fmt.Errorf("%w: %v", domain.ErrUnauthorized, err)
		}
		return nil, domain.ErrUnauthorized
	}
	if claims.UserID == "" || claims.SessionID == "" || !claims.Role.Valid() {
		return nil, fmt.Errorf("%w: incomplete token claims", domain.ErrUnauthorized)
	}
	return claims, nil
}
