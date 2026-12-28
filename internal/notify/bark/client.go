package bark

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"anbo-alert/internal/crypto"
	"anbo-alert/internal/domain"
	"anbo-alert/internal/notify"
)

const (
	// DefaultServerURL is the official Bark push relay server.
	DefaultServerURL = "https://api.day.app"
	// DefaultBatchSizeOfficial matches api.day.app's batch device_keys limit.
	DefaultBatchSizeOfficial = 10
	// DefaultBatchSizeSelfHosted is the default chunk size for self-hosted bark-server.
	DefaultBatchSizeSelfHosted = 100
	// DefaultTimeoutMS is the default HTTP request timeout in milliseconds.
	DefaultTimeoutMS = 10000
	// MaxAPNsPayloadBytes guards serialized content payload size before wrapping device keys.
	MaxAPNsPayloadBytes = 3900
	maxResponseBodyRead = 8192
)

// Client delivers notifications to official or self-hosted Bark servers using POST /push.
type Client struct {
	UserAgent       string
	MaxPayloadBytes int
	// Transport optionally overrides the HTTP transport used for outbound Bark requests.
	// When nil, a pooled transport respecting http.ProxyFromEnvironment and ch.TLSSkipVerify is used.
	Transport http.RoundTripper

	trMu       sync.Once
	defaultTr  *http.Transport
	insecureTr *http.Transport
}

// NewClient constructs a Bark Client with sensible defaults.
func NewClient() *Client {
	return &Client{
		UserAgent:       "AnboAlert/1.0",
		MaxPayloadBytes: MaxAPNsPayloadBytes,
	}
}

// Compile-time interface check.
var _ notify.Notifier = (*Client)(nil)

// SendTest sends a verification push to a Bark channel with optional parameter overrides.
func (c *Client) SendTest(ctx context.Context, ch *domain.BarkChannel, overrides domain.BarkDefaults) notify.DeliveryResult {
	msg := notify.Message{
		EventType: domain.EventTest,
		Title:     "Anbo Alert Test",
		Body:      "Your Bark notification channel is configured correctly.",
		Overrides: overrides,
	}
	return c.Send(ctx, ch, msg)
}

// Recall deletes a previously delivered notification identified by barkMessageID.
func (c *Client) Recall(ctx context.Context, ch *domain.BarkChannel, barkMessageID string) notify.DeliveryResult {
	return c.Send(ctx, ch, notify.Message{
		EventType:     domain.EventRecovered,
		BarkMessageID: barkMessageID,
		Delete:        true,
	})
}

// Send delivers msg to ch over HTTP POST <server_url>/push.
func (c *Client) Send(ctx context.Context, ch *domain.BarkChannel, msg notify.Message) notify.DeliveryResult {
	if ch == nil {
		return notify.DeliveryResult{ErrorMsg: "bark channel is nil", Retryable: false}
	}
	serverURL, err := normalizeServerURL(ch.ServerURL)
	if err != nil {
		return notify.DeliveryResult{ErrorMsg: err.Error(), Retryable: false}
	}
	endpoint := serverURL + "/push"

	keys := cleanDeviceKeys(ch.DeviceKeys)
	if len(keys) == 0 {
		return notify.DeliveryResult{ErrorMsg: "bark channel has no valid device keys", Retryable: false}
	}

	if msg.Delete && strings.TrimSpace(msg.BarkMessageID) == "" {
		return notify.DeliveryResult{ErrorMsg: "bark message id is required to recall notification", Retryable: false}
	}

	effective := MergeDefaults(ch.Defaults, msg.Overrides)
	batchSize := resolveBatchSize(ch, serverURL)
	chunks := chunkKeys(keys, batchSize)

	var (
		contentBytes  []byte
		contentMap    map[string]any
		truncated     bool
		originalBytes int
		finalBytes    int
		encrypted     bool
		ciphertextB64 string
		ivUsed        string
	)

	if msg.Delete {
		// Recall/delete pushes are sent unencrypted with id + delete: 1 so bark-server
		// emits the silent APNs removal command and iOS matches the notification id.
		contentMap = map[string]any{
			"id":     strings.TrimSpace(msg.BarkMessageID),
			"delete": 1,
		}
		contentBytes, err = json.Marshal(contentMap)
		if err != nil {
			return notify.DeliveryResult{ErrorMsg: fmt.Sprintf("marshal recall payload: %v", err), Retryable: false}
		}
		originalBytes = len(contentBytes)
		finalBytes = len(contentBytes)
	} else {
		maxBytes := c.maxPayloadBytes()
		contentMap, contentBytes, truncated, originalBytes, finalBytes, err = buildBoundedContent(effective, msg, maxBytes)
		if err != nil {
			return notify.DeliveryResult{ErrorMsg: fmt.Sprintf("build bark payload: %v", err), Retryable: false}
		}
		if ch.EncEnabled {
			if err := ValidateEncryptionConfig(true, ch.EncAlgorithm, ch.EncKey, ch.EncIVMode, ch.EncFixedIV); err != nil {
				return notify.DeliveryResult{ErrorMsg: fmt.Sprintf("invalid bark encryption config: %v", err), Retryable: false}
			}
			ciphertextB64, ivUsed, err = EncryptPayload(ch.EncAlgorithm, ch.EncKey, ch.EncIVMode, ch.EncFixedIV, contentBytes)
			if err != nil {
				return notify.DeliveryResult{ErrorMsg: fmt.Sprintf("encrypt bark payload: %v", err), Retryable: false}
			}
			encrypted = true
		}
	}

	summary := buildMaskedSummary(
		endpoint, keys, len(chunks), batchSize,
		ch, encrypted, ivUsed,
		msg.EventType, contentMap, len(ciphertextB64),
		truncated, originalBytes, finalBytes,
	)
	summaryJSON, _ := json.Marshal(summary)

	httpClient := c.httpClient(ch)
	singleKeyMode := len(keys) == 1

	var (
		lastStatus    int
		firstErrCode  int
		lastBody      string
		failedChunks  []string
		anyRetryable  bool
		successChunks int
	)

	for idx, chunk := range chunks {
		wireBody, marshalErr := buildWirePayload(chunk, singleKeyMode, msg.Delete, contentMap, encrypted, ciphertextB64, ivUsed)
		if marshalErr != nil {
			failedChunks = append(failedChunks, fmt.Sprintf("chunk %d: marshal error: %v", idx+1, marshalErr))
			continue
		}
		status, body, retryable, reqErr := c.postJSON(ctx, httpClient, endpoint, ch.AuthHeaders, wireBody)
		if status != 0 {
			lastStatus = status
		}
		if body != "" {
			lastBody = body
		}
		if reqErr != nil {
			if firstErrCode == 0 && status != 0 {
				firstErrCode = status
			}
			if retryable {
				anyRetryable = true
			}
			failedChunks = append(failedChunks, fmt.Sprintf("chunk %d: %v", idx+1, reqErr))
			continue
		}
		successChunks++
	}

	res := notify.DeliveryResult{
		HTTPStatus:     lastStatus,
		ResponseBody:   lastBody,
		Encrypted:      encrypted,
		RequestSummary: summaryJSON,
	}
	if len(failedChunks) > 0 {
		if firstErrCode != 0 {
			res.HTTPStatus = firstErrCode
		}
		res.Retryable = anyRetryable
		if successChunks > 0 {
			res.ErrorMsg = fmt.Sprintf("%d/%d chunks failed: %s", len(failedChunks), len(chunks), strings.Join(failedChunks, "; "))
		} else {
			res.ErrorMsg = strings.Join(failedChunks, "; ")
		}
	}
	return res
}

func (c *Client) maxPayloadBytes() int {
	if c != nil && c.MaxPayloadBytes > 0 {
		return c.MaxPayloadBytes
	}
	return MaxAPNsPayloadBytes
}

func (c *Client) userAgent() string {
	if c != nil && c.UserAgent != "" {
		return c.UserAgent
	}
	return "AnboAlert/1.0"
}

func (c *Client) postJSON(ctx context.Context, client *http.Client, endpoint string, authHeaders map[string]string, payload []byte) (httpStatus int, respBody string, retryable bool, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return 0, "", false, fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", c.userAgent())
	for k, v := range authHeaders {
		name := strings.TrimSpace(k)
		if name == "" {
			continue
		}
		req.Header.Set(name, v)
	}

	resp, err := client.Do(req)
	if err != nil {
		if errors.Is(err, context.Canceled) {
			return 0, "", false, fmt.Errorf("request canceled: %w", err)
		}
		return 0, "", true, fmt.Errorf("http request failed: %w", err)
	}
	defer resp.Body.Close()

	raw, readErr := io.ReadAll(io.LimitReader(resp.Body, maxResponseBodyRead))
	bodyStr := strings.TrimSpace(string(raw))
	if readErr != nil && resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return resp.StatusCode, bodyStr, true, fmt.Errorf("read response: %w", readErr)
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return resp.StatusCode, bodyStr, isRetryableStatus(resp.StatusCode), fmt.Errorf("bark returned HTTP %d: %s", resp.StatusCode, truncateForErr(bodyStr))
	}

	// bark-server may return HTTP 200 with a JSON body containing an application-level error code.
	if len(raw) > 0 {
		var envelope struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		}
		if json.Unmarshal(raw, &envelope) == nil && envelope.Code != 0 && (envelope.Code < 200 || envelope.Code >= 300) {
			msg := envelope.Message
			if msg == "" {
				msg = bodyStr
			}
			return resp.StatusCode, bodyStr, isRetryableStatus(envelope.Code), fmt.Errorf("bark returned code %d: %s", envelope.Code, truncateForErr(msg))
		}
	}
	return resp.StatusCode, bodyStr, false, nil
}

func isRetryableStatus(code int) bool {
	if code == http.StatusRequestTimeout || code == http.StatusTooManyRequests {
		return true
	}
	return code >= 500
}

func truncateForErr(s string) string {
	s = strings.TrimSpace(s)
	if len(s) <= 200 {
		return s
	}
	return s[:200] + "..."
}

// MergeDefaults merges base and override BarkDefaults. Non-zero / non-nil override values win.
// Note: because boolean fields are non-pointer bools, override booleans apply when true.
func MergeDefaults(base, override domain.BarkDefaults) domain.BarkDefaults {
	out := base
	if override.Level != "" {
		out.Level = override.Level
	}
	if override.Volume != nil {
		v := *override.Volume
		out.Volume = &v
	}
	if override.Call != nil {
		v := *override.Call
		out.Call = &v
	}
	if override.Sound != "" {
		out.Sound = override.Sound
	}
	if override.SoundURL != "" {
		out.SoundURL = override.SoundURL
	}
	if override.Icon != "" {
		out.Icon = override.Icon
	}
	if override.Image != "" {
		out.Image = override.Image
	}
	if override.Group != "" {
		out.Group = override.Group
	}
	if override.BadgeMode != "" {
		out.BadgeMode = override.BadgeMode
	}
	if override.Badge != nil {
		v := *override.Badge
		out.Badge = &v
	}
	if override.URL != "" {
		out.URL = override.URL
	}
	if override.Action != "" {
		out.Action = override.Action
	}
	if override.Copy != "" {
		out.Copy = override.Copy
	}
	if override.AutoCopy != nil {
		v := *override.AutoCopy
		out.AutoCopy = &v
	}
	if override.IsArchive != nil {
		v := *override.IsArchive
		out.IsArchive = &v
	}
	if override.TTL != nil {
		v := *override.TTL
		out.TTL = &v
	}
	if override.UseMarkdown {
		out.UseMarkdown = true
	}
	if override.RecallOnOk {
		out.RecallOnOk = true
	}
	if override.UpdateSameID {
		out.UpdateSameID = true
	}
	return out
}

func buildContentMap(effective domain.BarkDefaults, msg notify.Message) map[string]any {
	content := make(map[string]any)

	if msg.Title != "" {
		content["title"] = msg.Title
	}
	if msg.Subtitle != "" {
		content["subtitle"] = msg.Subtitle
	}

	body := msg.Body
	markdown := msg.Markdown
	if effective.UseMarkdown && markdown == "" && body != "" {
		markdown = body
		body = ""
	}
	if markdown != "" {
		// Bark ignores body when markdown is present, so omit body explicitly.
		content["markdown"] = markdown
	} else if body != "" {
		content["body"] = body
	}

	if effective.Level != "" {
		content["level"] = effective.Level
	}

	// Only emit volume when level == "critical" or volume was explicitly set in msg.Overrides.
	if msg.Overrides.Volume != nil {
		content["volume"] = clampInt(*msg.Overrides.Volume, 0, 10)
	} else if effective.Level == "critical" && effective.Volume != nil {
		content["volume"] = clampInt(*effective.Volume, 0, 10)
	}

	if effective.Call != nil {
		content["call"] = normalizeFlag(*effective.Call)
	}
	if effective.Sound != "" {
		content["sound"] = effective.Sound
	}
	if effective.SoundURL != "" {
		content["soundUrl"] = effective.SoundURL
	}
	if effective.Icon != "" {
		content["icon"] = effective.Icon
	}
	if effective.Image != "" {
		content["image"] = effective.Image
	}

	group := msg.Group
	if group == "" {
		group = effective.Group
	}
	if group != "" {
		content["group"] = group
	}

	// Dynamic msg.Badge (e.g. open_incidents count) takes precedence over fixed default badge.
	if msg.Badge != nil {
		if *msg.Badge >= 0 {
			content["badge"] = *msg.Badge
		}
	} else if (effective.BadgeMode == "fixed" || effective.BadgeMode == "") && effective.Badge != nil && *effective.Badge >= 0 {
		content["badge"] = *effective.Badge
	}

	targetURL := msg.URL
	if targetURL == "" {
		targetURL = effective.URL
	}
	if targetURL != "" {
		content["url"] = targetURL
	}
	if effective.Action != "" {
		content["action"] = effective.Action
	}

	copyText := msg.Copy
	if copyText == "" {
		copyText = effective.Copy
	}
	if copyText != "" {
		content["copy"] = copyText
	}
	if effective.AutoCopy != nil {
		content["autoCopy"] = normalizeFlag(*effective.AutoCopy)
	}
	if effective.IsArchive != nil {
		content["isArchive"] = normalizeFlag(*effective.IsArchive)
	}
	if effective.TTL != nil && *effective.TTL > 0 {
		content["ttl"] = *effective.TTL
	}
	if msg.BarkMessageID != "" {
		content["id"] = msg.BarkMessageID
	}
	if msg.Delete {
		content["delete"] = 1
	}

	return content
}

func buildBoundedContent(effective domain.BarkDefaults, msg notify.Message, maxBytes int) (content map[string]any, raw []byte, truncated bool, origBytes, finalBytes int, err error) {
	content = buildContentMap(effective, msg)
	raw, err = json.Marshal(content)
	if err != nil {
		return nil, nil, false, 0, 0, err
	}
	origBytes = len(raw)
	if origBytes <= maxBytes {
		return content, raw, false, origBytes, origBytes, nil
	}

	truncated = true
	// Truncate primary content fields in priority order, preserving valid UTF-8 boundaries.
	fields := []string{"markdown", "body", "copy", "subtitle", "title"}
	for _, field := range fields {
		val, ok := content[field].(string)
		if !ok || val == "" {
			continue
		}
		raw, err = truncateFieldToFit(content, field, val, maxBytes)
		if err != nil {
			return nil, nil, true, origBytes, len(raw), err
		}
		if len(raw) <= maxBytes {
			return content, raw, true, origBytes, len(raw), nil
		}
	}
	return content, raw, true, origBytes, len(raw), nil
}

func truncateFieldToFit(content map[string]any, field, original string, maxBytes int) ([]byte, error) {
	runes := []rune(original)
	// First check if replacing with "..." alone fits.
	content[field] = "..."
	raw, err := json.Marshal(content)
	if err != nil {
		return nil, err
	}
	if len(raw) > maxBytes {
		// Even "..." exceeds budget; drop field if not the final fallback.
		delete(content, field)
		return json.Marshal(content)
	}

	lo, hi := 0, len(runes)
	best := "..."
	bestRaw := raw
	for lo <= hi {
		mid := lo + (hi-lo)/2
		candidate := string(runes[:mid]) + "..."
		content[field] = candidate
		b, marshalErr := json.Marshal(content)
		if marshalErr != nil {
			return nil, marshalErr
		}
		if len(b) <= maxBytes {
			best = candidate
			bestRaw = b
			lo = mid + 1
		} else {
			hi = mid - 1
		}
	}
	content[field] = best
	return bestRaw, nil
}

func buildWirePayload(chunk []string, singleKeyMode bool, isDelete bool, contentMap map[string]any, encrypted bool, ciphertextB64, ivUsed string) ([]byte, error) {
	var body map[string]any
	if encrypted && !isDelete {
		body = map[string]any{
			"ciphertext": ciphertextB64,
		}
		if ivUsed != "" {
			body["iv"] = ivUsed
		}
	} else {
		body = make(map[string]any, len(contentMap)+1)
		for k, v := range contentMap {
			body[k] = v
		}
	}

	if singleKeyMode && len(chunk) == 1 {
		body["device_key"] = chunk[0]
	} else {
		body["device_keys"] = chunk
	}
	return json.Marshal(body)
}

func buildMaskedSummary(
	endpoint string,
	keys []string,
	chunkCount, batchSize int,
	ch *domain.BarkChannel,
	encrypted bool,
	ivUsed string,
	eventType domain.AlertEventType,
	contentMap map[string]any,
	ciphertextLen int,
	truncated bool,
	origBytes, finalBytes int,
) map[string]any {
	maskedKeys := make([]string, len(keys))
	for i, k := range keys {
		maskedKeys[i] = crypto.MaskSecret(k)
	}
	headerKeys := make([]string, 0, len(ch.AuthHeaders))
	for k := range ch.AuthHeaders {
		if strings.TrimSpace(k) != "" {
			headerKeys = append(headerKeys, k)
		}
	}
	sort.Strings(headerKeys)

	payloadCopy := make(map[string]any, len(contentMap))
	for k, v := range contentMap {
		payloadCopy[k] = v
	}

	summary := map[string]any{
		"endpoint":           endpoint,
		"event_type":         string(eventType),
		"device_keys_masked": maskedKeys,
		"device_count":       len(keys),
		"chunk_count":        chunkCount,
		"batch_size":         batchSize,
		"encrypted":          encrypted,
		"payload_bytes":      finalBytes,
		"payload":            payloadCopy,
	}
	if len(headerKeys) > 0 {
		summary["auth_header_keys"] = headerKeys
	}
	if encrypted {
		summary["enc_algorithm"] = strings.ToUpper(strings.TrimSpace(ch.EncAlgorithm))
		summary["enc_iv_mode"] = normalizeIVMode(ch.EncIVMode)
		summary["ciphertext_len"] = ciphertextLen
		if ivUsed != "" {
			if normalizeIVMode(ch.EncIVMode) == "fixed" {
				// Never leak a configured fixed IV verbatim in audit logs.
				summary["iv_masked"] = crypto.MaskSecret(ivUsed)
			} else {
				summary["iv"] = ivUsed
			}
		}
	}
	if truncated {
		summary["truncated"] = true
		summary["original_payload_bytes"] = origBytes
	}
	return summary
}

func (c *Client) httpClient(ch *domain.BarkChannel) *http.Client {
	timeoutMS := ch.TimeoutMS
	if timeoutMS <= 0 {
		timeoutMS = DefaultTimeoutMS
	}
	if c.Transport != nil {
		return &http.Client{
			Timeout:   time.Duration(timeoutMS) * time.Millisecond,
			Transport: c.Transport,
		}
	}
	c.trMu.Do(func() {
		makeTr := func(skipVerify bool) *http.Transport {
			var tr *http.Transport
			if base, ok := http.DefaultTransport.(*http.Transport); ok {
				tr = base.Clone()
			} else {
				tr = &http.Transport{}
			}
			tr.Proxy = http.ProxyFromEnvironment
			if skipVerify {
				if tr.TLSClientConfig == nil {
					tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} //nolint:gosec // explicitly configured per Bark channel
				} else {
					tr.TLSClientConfig = tr.TLSClientConfig.Clone()
					tr.TLSClientConfig.InsecureSkipVerify = true //nolint:gosec // explicitly configured per Bark channel
				}
			}
			return tr
		}
		c.defaultTr = makeTr(false)
		c.insecureTr = makeTr(true)
	})
	tr := c.defaultTr
	if ch.TLSSkipVerify {
		tr = c.insecureTr
	}
	return &http.Client{
		Timeout:   time.Duration(timeoutMS) * time.Millisecond,
		Transport: tr,
	}
}

func normalizeServerURL(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return DefaultServerURL, nil
	}
	u, err := url.Parse(s)
	if err != nil {
		return "", fmt.Errorf("invalid bark server_url %q: %w", raw, err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", fmt.Errorf("bark server_url must use http or https scheme, got %q", u.Scheme)
	}
	if u.Host == "" {
		return "", fmt.Errorf("bark server_url missing host: %q", raw)
	}
	// Strip query/fragment if any and trim trailing slashes before appending /push.
	u.RawQuery = ""
	u.Fragment = ""
	return strings.TrimRight(u.String(), "/"), nil
}

func cleanDeviceKeys(keys []string) []string {
	seen := make(map[string]struct{}, len(keys))
	out := make([]string, 0, len(keys))
	for _, k := range keys {
		trimmed := strings.TrimSpace(k)
		if trimmed == "" {
			continue
		}
		if _, dup := seen[trimmed]; dup {
			continue
		}
		seen[trimmed] = struct{}{}
		out = append(out, trimmed)
	}
	return out
}

func resolveBatchSize(ch *domain.BarkChannel, normalizedURL string) int {
	if ch.BatchSize > 0 {
		return ch.BatchSize
	}
	if ch.IsSelfHosted {
		return DefaultBatchSizeSelfHosted
	}
	if u, err := url.Parse(normalizedURL); err == nil && strings.EqualFold(u.Hostname(), "api.day.app") {
		return DefaultBatchSizeOfficial
	}
	return DefaultBatchSizeOfficial
}

func chunkKeys(keys []string, size int) [][]string {
	if size <= 0 || size >= len(keys) {
		return [][]string{keys}
	}
	chunks := make([][]string, 0, (len(keys)+size-1)/size)
	for i := 0; i < len(keys); i += size {
		end := i + size
		if end > len(keys) {
			end = len(keys)
		}
		chunks = append(chunks, keys[i:end])
	}
	return chunks
}

func clampInt(v, minVal, maxVal int) int {
	if v < minVal {
		return minVal
	}
	if v > maxVal {
		return maxVal
	}
	return v
}

func normalizeFlag(v int) int {
	if v <= 0 {
		return 0
	}
	return 1
}
