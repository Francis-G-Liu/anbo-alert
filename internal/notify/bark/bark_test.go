package bark

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"anbo-alert/internal/domain"
	"anbo-alert/internal/notify"
)

func intPtr(v int) *int { return &v }

type handlerTransport struct {
	handler http.Handler
}

func (h handlerTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	rec := httptest.NewRecorder()
	h.handler.ServeHTTP(rec, req)
	resp := rec.Result()
	resp.Request = req
	return resp, nil
}

func newMockClient(baseURL string, handler http.HandlerFunc) (*Client, string) {
	c := NewClient()
	c.Transport = handlerTransport{handler: handler}
	return c, baseURL
}

func TestCatalogCompleteness(t *testing.T) {
	cat := Catalog()
	if len(cat.Sounds) != 31 {
		t.Fatalf("expected 31 built-in sounds, got %d", len(cat.Sounds))
	}
	if !IsValidSound("alarm") || !IsValidSound("update") || IsValidSound("nonexistent") {
		t.Fatalf("IsValidSound returned unexpected result")
	}
	if len(cat.Levels) != 4 {
		t.Fatalf("expected 4 levels, got %d", len(cat.Levels))
	}
	if !IsValidLevel("critical") || !IsValidLevel("timeSensitive") || IsValidLevel("urgent") {
		t.Fatalf("IsValidLevel returned unexpected result")
	}
	if len(cat.EncryptionAlgorithms) != 9 {
		t.Fatalf("expected 9 encryption algorithms, got %d", len(cat.EncryptionAlgorithms))
	}
	if len(cat.IVModes) != 2 {
		t.Fatalf("expected 2 IV modes, got %d", len(cat.IVModes))
	}
	if len(cat.BadgeModes) != 3 {
		t.Fatalf("expected 3 badge modes, got %d", len(cat.BadgeModes))
	}
	if len(cat.Actions) != 2 {
		t.Fatalf("expected 2 actions, got %d", len(cat.Actions))
	}
	if len(cat.TemplateVariables) != 18 {
		t.Fatalf("expected 18 template variables, got %d", len(cat.TemplateVariables))
	}
	if len(cat.EventTypes) != 8 {
		t.Fatalf("expected 8 event types, got %d", len(cat.EventTypes))
	}
}

func TestCryptoRoundTripAll9Modes(t *testing.T) {
	cases := []struct {
		alg     string
		key     string
		fixedIV string
		wantIV  int
	}{
		{"AES-128-CBC", "0123456789abcdef", "fedcba9876543210", 16},
		{"AES-192-CBC", "0123456789abcdef01234567", "fedcba9876543210", 16},
		{"AES-256-CBC", "0123456789abcdef0123456789abcdef", "fedcba9876543210", 16},
		{"AES-128-ECB", "0123456789abcdef", "", 0},
		{"AES-192-ECB", "0123456789abcdef01234567", "", 0},
		{"AES-256-ECB", "0123456789abcdef0123456789abcdef", "", 0},
		{"AES-128-GCM", "0123456789abcdef", "123456789012", 12},
		{"AES-192-GCM", "0123456789abcdef01234567", "123456789012", 12},
		{"AES-256-GCM", "0123456789abcdef0123456789abcdef", "123456789012", 12},
	}

	plaintexts := [][]byte{
		[]byte(`{"title":"Alert","body":"Server down"}`),
		[]byte(`0123456789abcdef`), // exact 16-byte block boundary for PKCS7
		[]byte(`中文告警测试 🚀 1234567890`),
		{},
	}

	for _, tc := range cases {
		for _, mode := range []string{"random", "fixed"} {
			for _, pt := range plaintexts {
				ct, ivUsed, err := EncryptPayload(tc.alg, tc.key, mode, tc.fixedIV, pt)
				if err != nil {
					t.Fatalf("%s (%s) encrypt failed: %v", tc.alg, mode, err)
				}
				if len(ivUsed) != tc.wantIV {
					t.Fatalf("%s (%s): expected IV len %d, got %d (%q)", tc.alg, mode, tc.wantIV, len(ivUsed), ivUsed)
				}
				if mode == "fixed" && tc.wantIV > 0 && ivUsed != tc.fixedIV {
					t.Fatalf("%s fixed IV mismatch: got %q want %q", tc.alg, ivUsed, tc.fixedIV)
				}
				if mode == "random" && tc.wantIV > 0 {
					for i := 0; i < len(ivUsed); i++ {
						c := ivUsed[i]
						isAlnum := (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
						if !isAlnum {
							t.Fatalf("%s random IV contains non-ASCII-alnum byte %q", tc.alg, c)
						}
					}
				}
				got, err := DecryptPayload(tc.alg, tc.key, ivUsed, ct)
				if err != nil {
					t.Fatalf("%s (%s) decrypt failed: %v", tc.alg, mode, err)
				}
				if !bytes.Equal(got, pt) {
					t.Fatalf("%s (%s) roundtrip mismatch: got %q want %q", tc.alg, mode, got, pt)
				}
			}
		}
	}
}

func TestCryptoKnownVectors(t *testing.T) {
	// Independent AES-128-CBC + PKCS7 vector check.
	key := "1234567890123456"
	iv := "abcdefghijklmnop"
	pt := []byte(`{"body":"test"}`) // 15 bytes -> 1 byte of 0x01 padding
	block, err := aes.NewCipher([]byte(key))
	if err != nil {
		t.Fatal(err)
	}
	padded := append(append([]byte(nil), pt...), 0x01)
	wantCBC := make([]byte, len(padded))
	cipher.NewCBCEncrypter(block, []byte(iv)).CryptBlocks(wantCBC, padded)
	wantCBCB64 := base64.StdEncoding.EncodeToString(wantCBC)

	gotCBCB64, gotIV, err := EncryptPayload("AES-128-CBC", key, "fixed", iv, pt)
	if err != nil {
		t.Fatal(err)
	}
	if gotIV != iv || gotCBCB64 != wantCBCB64 {
		t.Fatalf("CBC vector mismatch:\ngot  ct=%s iv=%s\nwant ct=%s iv=%s", gotCBCB64, gotIV, wantCBCB64, iv)
	}

	// Independent AES-256-ECB + PKCS7 vector check.
	key256 := "0123456789abcdef0123456789abcdef"
	block256, err := aes.NewCipher([]byte(key256))
	if err != nil {
		t.Fatal(err)
	}
	wantECB := make([]byte, len(padded))
	block256.Encrypt(wantECB, padded)
	gotECBB64, gotECBIV, err := EncryptPayload("AES-256-ECB", key256, "fixed", "ignored-iv", pt)
	if err != nil {
		t.Fatal(err)
	}
	if gotECBIV != "" || gotECBB64 != base64.StdEncoding.EncodeToString(wantECB) {
		t.Fatalf("ECB vector mismatch")
	}

	// Independent AES-256-GCM (ciphertext||tag) vector check.
	nonce := "123456789012"
	aead, err := cipher.NewGCM(block256)
	if err != nil {
		t.Fatal(err)
	}
	wantGCM := aead.Seal(nil, []byte(nonce), pt, nil)
	gotGCMB64, gotNonce, err := EncryptPayload("AES-256-GCM", key256, "fixed", nonce, pt)
	if err != nil {
		t.Fatal(err)
	}
	if gotNonce != nonce || gotGCMB64 != base64.StdEncoding.EncodeToString(wantGCM) {
		t.Fatalf("GCM vector mismatch")
	}
	// Verify GCM detects tampered ciphertext.
	raw, _ := base64.StdEncoding.DecodeString(gotGCMB64)
	raw[0] ^= 0xff
	if _, err := DecryptPayload("AES-256-GCM", key256, nonce, base64.StdEncoding.EncodeToString(raw)); err == nil {
		t.Fatalf("expected GCM authentication error on tampered ciphertext")
	}
}

func TestCryptoValidationErrors(t *testing.T) {
	if err := ValidateEncryptionConfig(false, "INVALID", "bad", "bad", "bad"); err != nil {
		t.Fatalf("disabled config should not fail: %v", err)
	}
	badCases := []struct {
		name    string
		alg     string
		key     string
		ivMode  string
		fixedIV string
	}{
		{"unsupported algorithm", "AES-512-CBC", "1234567890123456", "random", ""},
		{"short CBC key", "AES-128-CBC", "short", "random", ""},
		{"wrong AES-192 key", "AES-192-ECB", "1234567890123456", "random", ""},
		{"wrong AES-256 key", "AES-256-GCM", "1234567890123456", "random", ""},
		{"invalid iv mode", "AES-128-CBC", "1234567890123456", "derived", ""},
		{"short fixed CBC IV", "AES-128-CBC", "1234567890123456", "fixed", "1234"},
		{"wrong fixed GCM IV", "AES-256-GCM", "0123456789abcdef0123456789abcdef", "fixed", "0123456789abcdef"},
	}
	for _, tc := range badCases {
		if err := ValidateEncryptionConfig(true, tc.alg, tc.key, tc.ivMode, tc.fixedIV); err == nil {
			t.Errorf("%s: expected validation error", tc.name)
		}
	}
	// Invalid PKCS7 padding must fail strict unpad.
	key := "1234567890123456"
	iv := "abcdefghijklmnop"
	block, _ := aes.NewCipher([]byte(key))
	badPlain := []byte("0123456789abcd\x03\x02")
	badCT := make([]byte, 16)
	cipher.NewCBCEncrypter(block, []byte(iv)).CryptBlocks(badCT, badPlain)
	if _, err := DecryptPayload("AES-128-CBC", key, iv, base64.StdEncoding.EncodeToString(badCT)); err == nil {
		t.Fatalf("expected invalid pkcs7 padding error")
	}
}

func TestClientSingleKeyMarkdownCriticalAndMaskedSummary(t *testing.T) {
	var gotPath string
	var gotAuth string
	var gotCustom string
	var gotBody map[string]any

	client, baseURL := newMockClient("https://bark.example.test", func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotAuth = r.Header.Get("Authorization")
		gotCustom = r.Header.Get("X-Bark-Proxy")
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &gotBody)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"code":200,"message":"success"}`))
	})

	ch := &domain.BarkChannel{
		ID:         "ch-1",
		ServerURL:  baseURL + "/",
		DeviceKeys: []string{"SECRETKEY1234567890"},
		AuthHeaders: map[string]string{
			"Authorization": "Bearer super-secret-token",
			"X-Bark-Proxy":  "proxy-secret-val",
		},
		Defaults: domain.BarkDefaults{
			Level:       "active",
			Volume:      intPtr(9), // should NOT emit when level != critical
			Sound:       "alarm",
			Group:       "Production",
			UseMarkdown: true,
			AutoCopy:    intPtr(1),
			IsArchive:   intPtr(1),
			Action:      "none",
			SoundURL:    "https://cdn.example.test/alert.caf",
			Icon:        "https://cdn.example.test/icon.png",
			Image:       "https://cdn.example.test/graph.png",
			TTL:         intPtr(300),
			BadgeMode:   "fixed",
			Badge:       intPtr(2),
		},
		Enabled: true,
	}

	res := client.Send(context.Background(), ch, notify.Message{
		EventType: domain.EventDown,
		Title:     "API Down",
		Subtitle:  "sg-01",
		Body:      "**503 Service Unavailable**",
		Copy:      "https://alert.example.test/inc/1",
		Overrides: domain.BarkDefaults{
			Level: "critical",
			Call:  intPtr(1),
		},
	})
	if res.ErrorMsg != "" {
		t.Fatalf("unexpected error: %s", res.ErrorMsg)
	}
	if res.HTTPStatus != 200 {
		t.Fatalf("expected 200, got %d", res.HTTPStatus)
	}
	if gotPath != "/push" {
		t.Fatalf("expected /push, got %s", gotPath)
	}
	if gotAuth != "Bearer super-secret-token" || gotCustom != "proxy-secret-val" {
		t.Fatalf("custom auth headers missing: auth=%q custom=%q", gotAuth, gotCustom)
	}
	if gotBody["device_key"] != "SECRETKEY1234567890" {
		t.Fatalf("expected device_key, got %v", gotBody["device_key"])
	}
	if _, hasPlural := gotBody["device_keys"]; hasPlural {
		t.Fatalf("should not send device_keys for single device key")
	}
	if _, hasBody := gotBody["body"]; hasBody {
		t.Fatalf("body must be omitted when markdown is set")
	}
	if gotBody["markdown"] != "**503 Service Unavailable**" {
		t.Fatalf("expected promoted markdown, got %v", gotBody["markdown"])
	}
	if gotBody["level"] != "critical" || gotBody["volume"] != float64(9) || gotBody["call"] != float64(1) {
		t.Fatalf("unexpected critical params: level=%v volume=%v call=%v", gotBody["level"], gotBody["volume"], gotBody["call"])
	}
	if gotBody["soundUrl"] != "https://cdn.example.test/alert.caf" || gotBody["action"] != "none" || gotBody["badge"] != float64(2) || gotBody["ttl"] != float64(300) {
		t.Fatalf("missing extended bark parameters: %v", gotBody)
	}

	// Ensure masked RequestSummary NEVER leaks secrets.
	summaryStr := string(res.RequestSummary)
	for _, secret := range []string{"SECRETKEY1234567890", "super-secret-token", "proxy-secret-val"} {
		if strings.Contains(summaryStr, secret) {
			t.Fatalf("RequestSummary leaked secret %q: %s", secret, summaryStr)
		}
	}
	if !strings.Contains(summaryStr, "****7890") {
		t.Fatalf("expected masked device key in summary: %s", summaryStr)
	}
}

func TestClientVolumeAndBadgePrecedence(t *testing.T) {
	var gotBody map[string]any
	client, baseURL := newMockClient("https://bark.example.test", func(w http.ResponseWriter, r *http.Request) {
		gotBody = nil
		_ = json.NewDecoder(r.Body).Decode(&gotBody)
		_, _ = w.Write([]byte(`{"code":200,"message":"success"}`))
	})

	ch := &domain.BarkChannel{
		ServerURL:  baseURL,
		DeviceKeys: []string{"key1"},
		Defaults: domain.BarkDefaults{
			Level:     "timeSensitive",
			Volume:    intPtr(8),
			BadgeMode: "fixed",
			Badge:     intPtr(3),
		},
	}
	res := client.Send(context.Background(), ch, notify.Message{Title: "Notice", Body: "Degraded"})
	if res.ErrorMsg != "" {
		t.Fatalf("unexpected error: %s", res.ErrorMsg)
	}
	if _, hasVol := gotBody["volume"]; hasVol {
		t.Fatalf("volume should be omitted for non-critical default, got %v", gotBody["volume"])
	}
	if gotBody["badge"] != float64(3) {
		t.Fatalf("expected fixed badge 3, got %v", gotBody["badge"])
	}

	// Explicit override volume must emit and clamp to 0..10; msg.Badge overrides fixed badge.
	res = client.Send(context.Background(), ch, notify.Message{
		Title:     "Notice",
		Body:      "Explicit",
		Badge:     intPtr(7),
		Overrides: domain.BarkDefaults{Volume: intPtr(15)},
	})
	if res.ErrorMsg != "" {
		t.Fatalf("unexpected error: %s", res.ErrorMsg)
	}
	if gotBody["volume"] != float64(10) {
		t.Fatalf("expected clamped volume 10, got %v", gotBody["volume"])
	}
	if gotBody["badge"] != float64(7) {
		t.Fatalf("expected dynamic badge 7, got %v", gotBody["badge"])
	}

	// badge_mode=none must omit badge when msg.Badge is nil.
	ch.Defaults.BadgeMode = "none"
	res = client.Send(context.Background(), ch, notify.Message{Title: "Notice", Body: "NoBadge"})
	if res.ErrorMsg != "" {
		t.Fatalf("unexpected error: %s", res.ErrorMsg)
	}
	if _, hasBadge := gotBody["badge"]; hasBadge {
		t.Fatalf("expected badge omitted in none mode, got %v", gotBody["badge"])
	}
}

func TestClientBatchChunkingAndSelfHostedDefault(t *testing.T) {
	var mu sync.Mutex
	var chunks [][]string

	client, baseURL := newMockClient("https://api.day.app", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		rawKeys, ok := body["device_keys"].([]any)
		if !ok {
			t.Errorf("expected device_keys array, got %T (%v)", body["device_keys"], body)
		}
		var ks []string
		for _, k := range rawKeys {
			ks = append(ks, k.(string))
		}
		mu.Lock()
		chunks = append(chunks, ks)
		mu.Unlock()
		_, _ = w.Write([]byte(`{"code":200,"message":"success"}`))
	})

	keys := make([]string, 25)
	for i := range keys {
		keys[i] = "devkey-" + string(rune('a'+i))
	}
	ch := &domain.BarkChannel{
		ServerURL:  baseURL,
		DeviceKeys: keys,
		BatchSize:  0, // official defaults to 10
	}
	res := client.Send(context.Background(), ch, notify.Message{Title: "Batch", Body: "Hello"})
	if res.ErrorMsg != "" {
		t.Fatalf("unexpected error: %s", res.ErrorMsg)
	}
	if len(chunks) != 3 || len(chunks[0]) != 10 || len(chunks[1]) != 10 || len(chunks[2]) != 5 {
		t.Fatalf("unexpected official chunking: %d chunks", len(chunks))
	}

	chunks = nil
	ch.IsSelfHosted = true
	res = client.SendTest(context.Background(), ch, domain.BarkDefaults{})
	if res.ErrorMsg != "" {
		t.Fatalf("unexpected self-hosted test error: %s", res.ErrorMsg)
	}
	if len(chunks) != 1 || len(chunks[0]) != 25 {
		t.Fatalf("expected 1 chunk of 25 for self-hosted default batch size 100, got %d chunks", len(chunks))
	}
}

func TestClientEncryptedPayloadDecryptionAndFixedIVMasking(t *testing.T) {
	key := "0123456789abcdef0123456789abcdef"
	fixedIV := "fixed-iv-123"
	var gotWire map[string]any

	client, baseURL := newMockClient("https://bark.example.test", func(w http.ResponseWriter, r *http.Request) {
		gotWire = nil
		_ = json.NewDecoder(r.Body).Decode(&gotWire)
		_, _ = w.Write([]byte(`{"code":200,"message":"success"}`))
	})

	ch := &domain.BarkChannel{
		ServerURL:    baseURL,
		DeviceKeys:   []string{"enc-device-key-001"},
		EncEnabled:   true,
		EncAlgorithm: "AES-256-GCM",
		EncKey:       key,
		EncIVMode:    "random",
	}
	res := client.Send(context.Background(), ch, notify.Message{
		EventType:     domain.EventDown,
		Title:         "DB Down",
		Body:          "postgres unreachable",
		BarkMessageID: "anbo-inc-42",
	})
	if res.ErrorMsg != "" {
		t.Fatalf("unexpected error: %s", res.ErrorMsg)
	}
	if !res.Encrypted {
		t.Fatalf("expected Encrypted=true")
	}
	if _, hasPlainTitle := gotWire["title"]; hasPlainTitle {
		t.Fatalf("plaintext title must not be sent on wire when encrypted")
	}
	ct, _ := gotWire["ciphertext"].(string)
	iv, _ := gotWire["iv"].(string)
	pt, err := DecryptPayload("AES-256-GCM", key, iv, ct)
	if err != nil {
		t.Fatalf("mock server failed to decrypt ciphertext: %v", err)
	}
	var inner map[string]any
	if err := json.Unmarshal(pt, &inner); err != nil {
		t.Fatal(err)
	}
	if inner["title"] != "DB Down" || inner["body"] != "postgres unreachable" || inner["id"] != "anbo-inc-42" {
		t.Fatalf("unexpected decrypted payload: %v", inner)
	}
	if strings.Contains(string(res.RequestSummary), key) {
		t.Fatalf("RequestSummary leaked enc_key")
	}

	// Fixed IV must not appear verbatim in masked summary.
	ch.EncIVMode = "fixed"
	ch.EncFixedIV = fixedIV
	resFixed := client.Send(context.Background(), ch, notify.Message{Title: "Secret", Body: "Fixed"})
	if resFixed.ErrorMsg != "" {
		t.Fatalf("unexpected fixed-IV error: %s", resFixed.ErrorMsg)
	}
	if strings.Contains(string(resFixed.RequestSummary), fixedIV) {
		t.Fatalf("RequestSummary leaked fixed IV verbatim: %s", string(resFixed.RequestSummary))
	}
}

func TestClientRecall(t *testing.T) {
	var gotWire map[string]any
	client, baseURL := newMockClient("https://bark.example.test", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&gotWire)
		_, _ = w.Write([]byte(`{"code":200,"message":"success"}`))
	})

	ch := &domain.BarkChannel{
		ServerURL:    baseURL,
		DeviceKeys:   []string{"key1", "key2"},
		EncEnabled:   true,
		EncAlgorithm: "AES-128-CBC",
		EncKey:       "0123456789abcdef",
		EncIVMode:    "random",
	}
	res := client.Recall(context.Background(), ch, "anbo-inc-99")
	if res.ErrorMsg != "" {
		t.Fatalf("unexpected recall error: %s", res.ErrorMsg)
	}
	if res.Encrypted {
		t.Fatalf("recall should be sent unencrypted")
	}
	if gotWire["id"] != "anbo-inc-99" || gotWire["delete"] != float64(1) {
		t.Fatalf("unexpected recall payload: %v", gotWire)
	}
	if _, hasCT := gotWire["ciphertext"]; hasCT {
		t.Fatalf("recall must not wrap ciphertext")
	}
}

func TestClientAPNsPayloadTruncationGuard(t *testing.T) {
	var rawBody []byte
	client, baseURL := newMockClient("https://bark.example.test", func(w http.ResponseWriter, r *http.Request) {
		rawBody, _ = io.ReadAll(r.Body)
		_, _ = w.Write([]byte(`{"code":200,"message":"success"}`))
	})

	ch := &domain.BarkChannel{
		ServerURL:  baseURL,
		DeviceKeys: []string{"k1"},
	}
	huge := strings.Repeat("警", 2500) // 7500 UTF-8 bytes
	res := client.Send(context.Background(), ch, notify.Message{
		Title: "Oversized",
		Body:  huge,
	})
	if res.ErrorMsg != "" {
		t.Fatalf("unexpected error: %s", res.ErrorMsg)
	}
	var wire map[string]any
	if err := json.Unmarshal(rawBody, &wire); err != nil {
		t.Fatal(err)
	}
	bodyStr, _ := wire["body"].(string)
	if !strings.HasSuffix(bodyStr, "...") {
		t.Fatalf("expected truncated body ending with '...', got len=%d", len(bodyStr))
	}
	delete(wire, "device_key")
	contentRaw, _ := json.Marshal(wire)
	if len(contentRaw) > MaxAPNsPayloadBytes {
		t.Fatalf("content payload exceeded %d bytes: got %d", MaxAPNsPayloadBytes, len(contentRaw))
	}
	var summary map[string]any
	if err := json.Unmarshal(res.RequestSummary, &summary); err != nil {
		t.Fatal(err)
	}
	if summary["truncated"] != true {
		t.Fatalf("expected summary.truncated=true, got %v", summary)
	}
}

func TestClientRetryability4xxVs5xx(t *testing.T) {
	c400, u400 := newMockClient("https://bark.example.test", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"code":400,"message":"invalid device key"}`))
	})
	res400 := c400.Send(context.Background(), &domain.BarkChannel{
		ServerURL:  u400,
		DeviceKeys: []string{"bad"},
	}, notify.Message{Title: "Hi"})
	if res400.ErrorMsg == "" || res400.Retryable || res400.HTTPStatus != 400 {
		t.Fatalf("expected non-retryable 400 error, got %+v", res400)
	}

	// HTTP 200 with Bark envelope code 400 must also be non-retryable.
	c200Err, u200Err := newMockClient("https://bark.example.test", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"code":400,"message":"device key is empty"}`))
	})
	res200Err := c200Err.Send(context.Background(), &domain.BarkChannel{
		ServerURL:  u200Err,
		DeviceKeys: []string{"bad"},
	}, notify.Message{Title: "Hi"})
	if res200Err.ErrorMsg == "" || res200Err.Retryable {
		t.Fatalf("expected non-retryable envelope 400 error, got %+v", res200Err)
	}

	// HTTP 429 must be retryable.
	c429, u429 := newMockClient("https://bark.example.test", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte(`{"code":429,"message":"rate limited"}`))
	})
	res429 := c429.Send(context.Background(), &domain.BarkChannel{
		ServerURL:  u429,
		DeviceKeys: []string{"good"},
	}, notify.Message{Title: "Hi"})
	if res429.ErrorMsg == "" || !res429.Retryable || res429.HTTPStatus != 429 {
		t.Fatalf("expected retryable 429 error, got %+v", res429)
	}

	c502, u502 := newMockClient("https://bark.example.test", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte(`bad gateway`))
	})
	res502 := c502.Send(context.Background(), &domain.BarkChannel{
		ServerURL:  u502,
		DeviceKeys: []string{"good"},
	}, notify.Message{Title: "Hi"})
	if res502.ErrorMsg == "" || !res502.Retryable || res502.HTTPStatus != 502 {
		t.Fatalf("expected retryable 502 error, got %+v", res502)
	}
}
