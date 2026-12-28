package crypto

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestBoxEncryptDecrypt(t *testing.T) {
	key, gen, err := LoadOrCreateMasterKey("", filepath.Join(t.TempDir(), ".master.key"))
	if err != nil {
		t.Fatalf("LoadOrCreateMasterKey: %v", err)
	}
	if !gen || len(key) != 32 {
		t.Fatalf("expected generated 32-byte key, got gen=%v len=%d", gen, len(key))
	}

	box, err := NewBox(key)
	if err != nil {
		t.Fatalf("NewBox: %v", err)
	}
	secret := "bark_device_key_super_secret_123456"
	ct, err := box.Encrypt(secret)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	if !strings.HasPrefix(ct, encPrefix) || strings.Contains(ct, secret) {
		t.Fatalf("unexpected ciphertext format: %s", ct)
	}
	pt, err := box.Decrypt(ct)
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}
	if pt != secret {
		t.Fatalf("expected %q, got %q", secret, pt)
	}
}

func TestMaskSecret(t *testing.T) {
	if got := MaskSecret("abcdefgh1234"); got != "****1234" {
		t.Fatalf("expected ****1234, got %s", got)
	}
	if got := MaskSecret("ab"); got != "****" {
		t.Fatalf("expected ****, got %s", got)
	}
	if got := MaskSecret(""); got != "" {
		t.Fatalf("expected empty, got %q", got)
	}
}
