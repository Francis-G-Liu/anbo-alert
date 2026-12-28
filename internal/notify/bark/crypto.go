package bark

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"strings"
)

const ivAlphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

// AlgorithmSpec defines the cipher parameters for a Bark encryption algorithm.
type AlgorithmSpec struct {
	Name   string
	Mode   string // "CBC" | "ECB" | "GCM"
	KeyLen int    // bytes: 16 | 24 | 32
	IVLen  int    // bytes: 16 (CBC) | 0 (ECB) | 12 (GCM)
}

var supportedAlgorithms = map[string]AlgorithmSpec{
	"AES-128-CBC": {Name: "AES-128-CBC", Mode: "CBC", KeyLen: 16, IVLen: 16},
	"AES-192-CBC": {Name: "AES-192-CBC", Mode: "CBC", KeyLen: 24, IVLen: 16},
	"AES-256-CBC": {Name: "AES-256-CBC", Mode: "CBC", KeyLen: 32, IVLen: 16},
	"AES-128-ECB": {Name: "AES-128-ECB", Mode: "ECB", KeyLen: 16, IVLen: 0},
	"AES-192-ECB": {Name: "AES-192-ECB", Mode: "ECB", KeyLen: 24, IVLen: 0},
	"AES-256-ECB": {Name: "AES-256-ECB", Mode: "ECB", KeyLen: 32, IVLen: 0},
	"AES-128-GCM": {Name: "AES-128-GCM", Mode: "GCM", KeyLen: 16, IVLen: 12},
	"AES-192-GCM": {Name: "AES-192-GCM", Mode: "GCM", KeyLen: 24, IVLen: 12},
	"AES-256-GCM": {Name: "AES-256-GCM", Mode: "GCM", KeyLen: 32, IVLen: 12},
}

// LookupAlgorithm returns the AlgorithmSpec for a supported Bark algorithm name.
func LookupAlgorithm(algorithm string) (AlgorithmSpec, bool) {
	spec, ok := supportedAlgorithms[strings.ToUpper(strings.TrimSpace(algorithm))]
	return spec, ok
}

// ValidateEncryptionConfig validates Bark end-to-end encryption settings.
func ValidateEncryptionConfig(enabled bool, algorithm, key, ivMode, fixedIV string) error {
	if !enabled {
		return nil
	}
	spec, ok := LookupAlgorithm(algorithm)
	if !ok {
		return fmt.Errorf("unsupported bark encryption algorithm %q", algorithm)
	}
	if len(key) != spec.KeyLen {
		return fmt.Errorf("%s requires a %d-byte key, got %d bytes", spec.Name, spec.KeyLen, len(key))
	}
	mode := normalizeIVMode(ivMode)
	if mode != "random" && mode != "fixed" {
		return fmt.Errorf("invalid iv_mode %q (must be \"random\" or \"fixed\")", ivMode)
	}
	if spec.IVLen > 0 && mode == "fixed" {
		if len(fixedIV) != spec.IVLen {
			return fmt.Errorf("%s with fixed iv_mode requires a %d-byte IV, got %d bytes", spec.Name, spec.IVLen, len(fixedIV))
		}
	}
	return nil
}

// EncryptPayload encrypts a Bark JSON payload using one of the 9 supported AES modes
// (AES-{128,192,256}-{CBC,ECB,GCM}) and returns the base64-encoded ciphertext and IV used.
//
// Wire format compatibility with Finb/Bark:
//   - CBC/ECB: PKCS7 padding over 16-byte AES blocks, base64-encoded ciphertext.
//   - GCM: standard 12-byte nonce with Go cipher.NewGCM Seal(nil, nonce, plaintext, nil),
//     producing ciphertext||tag (16-byte authentication tag appended), base64-encoded.
//   - Random IVs use CSPRNG ASCII alphanumeric bytes of the exact required length (16 for CBC,
//     12 for GCM) so the Bark iOS client handles them identically as UTF-8 or raw bytes.
func EncryptPayload(algorithm, key, ivMode, fixedIV string, plaintext []byte) (ciphertextB64 string, ivUsed string, err error) {
	if err := ValidateEncryptionConfig(true, algorithm, key, ivMode, fixedIV); err != nil {
		return "", "", err
	}
	spec, _ := LookupAlgorithm(algorithm)
	block, err := aes.NewCipher([]byte(key))
	if err != nil {
		return "", "", fmt.Errorf("create aes cipher: %w", err)
	}

	mode := normalizeIVMode(ivMode)
	switch spec.Mode {
	case "CBC":
		ivBytes, ivStr, err := resolveIV(spec.IVLen, mode, fixedIV)
		if err != nil {
			return "", "", err
		}
		padded := pkcs7Pad(plaintext, aes.BlockSize)
		out := make([]byte, len(padded))
		cipher.NewCBCEncrypter(block, ivBytes).CryptBlocks(out, padded)
		return base64.StdEncoding.EncodeToString(out), ivStr, nil

	case "ECB":
		padded := pkcs7Pad(plaintext, aes.BlockSize)
		out := make([]byte, len(padded))
		for i := 0; i < len(padded); i += aes.BlockSize {
			block.Encrypt(out[i:i+aes.BlockSize], padded[i:i+aes.BlockSize])
		}
		return base64.StdEncoding.EncodeToString(out), "", nil

	case "GCM":
		ivBytes, ivStr, err := resolveIV(spec.IVLen, mode, fixedIV)
		if err != nil {
			return "", "", err
		}
		aead, err := cipher.NewGCM(block)
		if err != nil {
			return "", "", fmt.Errorf("create gcm cipher: %w", err)
		}
		// Seal appends the 16-byte GCM authentication tag directly after ciphertext (ciphertext||tag).
		out := aead.Seal(nil, ivBytes, plaintext, nil)
		return base64.StdEncoding.EncodeToString(out), ivStr, nil

	default:
		return "", "", fmt.Errorf("unsupported cipher mode %q", spec.Mode)
	}
}

// DecryptPayload decrypts a base64-encoded Bark ciphertext produced by EncryptPayload
// (or a compatible Finb/Bark sender). For GCM, ciphertext must be base64(ciphertext||tag).
func DecryptPayload(algorithm, key, ivStr, ciphertextB64 string) ([]byte, error) {
	spec, ok := LookupAlgorithm(algorithm)
	if !ok {
		return nil, fmt.Errorf("unsupported bark encryption algorithm %q", algorithm)
	}
	if len(key) != spec.KeyLen {
		return nil, fmt.Errorf("%s requires a %d-byte key, got %d bytes", spec.Name, spec.KeyLen, len(key))
	}
	ct, err := base64.StdEncoding.DecodeString(ciphertextB64)
	if err != nil {
		return nil, fmt.Errorf("decode ciphertext base64: %w", err)
	}
	block, err := aes.NewCipher([]byte(key))
	if err != nil {
		return nil, fmt.Errorf("create aes cipher: %w", err)
	}

	switch spec.Mode {
	case "CBC":
		if len(ivStr) != spec.IVLen {
			return nil, fmt.Errorf("%s requires a %d-byte IV, got %d bytes", spec.Name, spec.IVLen, len(ivStr))
		}
		if len(ct) == 0 || len(ct)%aes.BlockSize != 0 {
			return nil, errors.New("ciphertext length must be a positive multiple of 16 bytes for CBC")
		}
		plain := make([]byte, len(ct))
		cipher.NewCBCDecrypter(block, []byte(ivStr)).CryptBlocks(plain, ct)
		return pkcs7Unpad(plain, aes.BlockSize)

	case "ECB":
		if len(ct) == 0 || len(ct)%aes.BlockSize != 0 {
			return nil, errors.New("ciphertext length must be a positive multiple of 16 bytes for ECB")
		}
		plain := make([]byte, len(ct))
		for i := 0; i < len(ct); i += aes.BlockSize {
			block.Decrypt(plain[i:i+aes.BlockSize], ct[i:i+aes.BlockSize])
		}
		return pkcs7Unpad(plain, aes.BlockSize)

	case "GCM":
		if len(ivStr) != spec.IVLen {
			return nil, fmt.Errorf("%s requires a %d-byte IV, got %d bytes", spec.Name, spec.IVLen, len(ivStr))
		}
		aead, err := cipher.NewGCM(block)
		if err != nil {
			return nil, fmt.Errorf("create gcm cipher: %w", err)
		}
		if len(ct) < aead.Overhead() {
			return nil, errors.New("ciphertext too short for GCM authentication tag")
		}
		plain, err := aead.Open(nil, []byte(ivStr), ct, nil)
		if err != nil {
			return nil, fmt.Errorf("gcm decrypt: %w", err)
		}
		return plain, nil

	default:
		return nil, fmt.Errorf("unsupported cipher mode %q", spec.Mode)
	}
}

func normalizeIVMode(ivMode string) string {
	mode := strings.ToLower(strings.TrimSpace(ivMode))
	if mode == "" {
		return "random"
	}
	return mode
}

func resolveIV(ivLen int, mode, fixedIV string) ([]byte, string, error) {
	if mode == "fixed" {
		if len(fixedIV) != ivLen {
			return nil, "", fmt.Errorf("fixed IV must be %d bytes, got %d bytes", ivLen, len(fixedIV))
		}
		return []byte(fixedIV), fixedIV, nil
	}
	s, err := randomASCII(ivLen)
	if err != nil {
		return nil, "", fmt.Errorf("generate random IV: %w", err)
	}
	return []byte(s), s, nil
}

func randomASCII(n int) (string, error) {
	max := big.NewInt(int64(len(ivAlphabet)))
	out := make([]byte, n)
	for i := range out {
		idx, err := rand.Int(rand.Reader, max)
		if err != nil {
			return "", err
		}
		out[i] = ivAlphabet[idx.Int64()]
	}
	return string(out), nil
}

func pkcs7Pad(data []byte, blockSize int) []byte {
	padLen := blockSize - (len(data) % blockSize)
	padding := bytes.Repeat([]byte{byte(padLen)}, padLen)
	out := make([]byte, 0, len(data)+padLen)
	out = append(out, data...)
	out = append(out, padding...)
	return out
}

func pkcs7Unpad(data []byte, blockSize int) ([]byte, error) {
	if len(data) == 0 || len(data)%blockSize != 0 {
		return nil, errors.New("invalid padded data length")
	}
	padLen := int(data[len(data)-1])
	if padLen == 0 || padLen > blockSize || padLen > len(data) {
		return nil, errors.New("invalid pkcs7 padding length")
	}
	for i := len(data) - padLen; i < len(data); i++ {
		if data[i] != byte(padLen) {
			return nil, errors.New("invalid pkcs7 padding bytes")
		}
	}
	return data[:len(data)-padLen], nil
}
