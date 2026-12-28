package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const encPrefix = "enc:v1:"

// Box encrypts and decrypts sensitive strings at rest using AES-256-GCM.
type Box struct {
	aead cipher.AEAD
}

// NewBox constructs a Box from a 32-byte key.
func NewBox(key []byte) (*Box, error) {
	if len(key) != 32 {
		return nil, fmt.Errorf("master key must be 32 bytes, got %d", len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &Box{aead: aead}, nil
}

// LoadOrCreateMasterKey loads a 32-byte master key from raw env input or keyFile.
// If neither exists, it generates a random 32-byte key and persists it with 0600 permissions.
func LoadOrCreateMasterKey(envValue, keyFile string) (key []byte, generated bool, err error) {
	if s := strings.TrimSpace(envValue); s != "" {
		k, err := decodeKeyString(s)
		return k, false, err
	}
	if keyFile != "" {
		if data, err := os.ReadFile(keyFile); err == nil {
			k, decErr := decodeKeyString(strings.TrimSpace(string(data)))
			if decErr == nil {
				return k, false, nil
			}
			return nil, false, fmt.Errorf("invalid master key file %s: %w", keyFile, decErr)
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, false, fmt.Errorf("read master key file %s: %w", keyFile, err)
		}
	}

	key = make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		return nil, false, fmt.Errorf("generate master key: %w", err)
	}
	if keyFile != "" {
		if err := os.MkdirAll(filepath.Dir(keyFile), 0o700); err != nil {
			return nil, false, fmt.Errorf("create key dir: %w", err)
		}
		if err := os.WriteFile(keyFile, []byte(base64.StdEncoding.EncodeToString(key)+"\n"), 0o600); err != nil {
			return nil, false, fmt.Errorf("write master key file: %w", err)
		}
	}
	return key, true, nil
}

func decodeKeyString(s string) ([]byte, error) {
	if raw, err := base64.StdEncoding.DecodeString(s); err == nil && len(raw) == 32 {
		return raw, nil
	}
	if raw, err := hex.DecodeString(s); err == nil && len(raw) == 32 {
		return raw, nil
	}
	if len(s) < 16 {
		return nil, errors.New("master key string too short (provide 32-byte base64, 64-char hex, or >=16 char passphrase)")
	}
	sum := sha256.Sum256([]byte(s))
	return sum[:], nil
}

// Encrypt encrypts plaintext into a versioned base64 string.
func (b *Box) Encrypt(plaintext string) (string, error) {
	if plaintext == "" {
		return "", nil
	}
	nonce := make([]byte, b.aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	ct := b.aead.Seal(nonce, nonce, []byte(plaintext), nil)
	return encPrefix + base64.StdEncoding.EncodeToString(ct), nil
}

// Decrypt decrypts a string previously produced by Encrypt.
func (b *Box) Decrypt(encoded string) (string, error) {
	if encoded == "" {
		return "", nil
	}
	if !strings.HasPrefix(encoded, encPrefix) {
		return "", errors.New("ciphertext missing expected version prefix")
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(encoded, encPrefix))
	if err != nil {
		return "", fmt.Errorf("decode ciphertext: %w", err)
	}
	ns := b.aead.NonceSize()
	if len(raw) < ns {
		return "", errors.New("ciphertext too short")
	}
	pt, err := b.aead.Open(nil, raw[:ns], raw[ns:], nil)
	if err != nil {
		return "", fmt.Errorf("decrypt ciphertext: %w", err)
	}
	return string(pt), nil
}

// MaskSecret masks a secret leaving only the last 4 characters visible.
func MaskSecret(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	if len(s) <= 4 {
		return "****"
	}
	return "****" + s[len(s)-4:]
}

// RandomToken returns a URL-safe random token of n entropy bytes.
func RandomToken(n int) (string, error) {
	b := make([]byte, n)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// SHA256Hex returns lowercase hex SHA-256 hash of input.
func SHA256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}
