package clash

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/metacubex/mihomo/common/convert"
	"go.yaml.in/yaml/v3"

	"anbo-alert/internal/crypto"
)

const (
	// DefaultUserAgent is sent when fetching remote Clash subscriptions unless overridden.
	DefaultUserAgent = "clash.meta/1.19"
	// MaxSubscriptionBodyBytes caps remote subscription downloads at 16 MB.
	MaxSubscriptionBodyBytes = 16 << 20
	defaultFetchTimeout      = 20 * time.Second
	maxFetchRedirects        = 10
)

var supportedProtocols = []string{
	"ss",
	"ssr",
	"vmess",
	"vless",
	"trojan",
	"hysteria",
	"hysteria2",
	"tuic",
	"wireguard",
	"snell",
	"anytls",
	"mieru",
	"naive",
	"http",
	"socks5",
	"ssh",
	"sudoku",
	"masque",
	"shadowquic",
	"trusttunnel",
	"gost-relay",
	"openvpn",
	"tailscale",
	"zerotier",
	"easytier",
}

var sensitiveProxyKeys = map[string]struct{}{
	"password":       {},
	"uuid":           {},
	"private-key":    {},
	"private_key":    {},
	"public-key":     {},
	"public_key":     {},
	"preshared-key":  {},
	"preshared_key":  {},
	"short-id":       {},
	"short_id":       {},
	"secret":         {},
	"psk":            {},
	"obfs-password":  {},
	"obfs_password":  {},
	"protocol-param": {},
	"protocol_param": {},
	"obfs-param":     {},
	"obfs_param":     {},
	"token":          {},
	"auth-str":       {},
	"auth_str":       {},
	"auth":           {},
}

// ParsedSubscription represents a parsed Clash YAML or V2Ray URI subscription.
type ParsedSubscription struct {
	SourceType        string        `json:"source_type"`
	Proxies           []ParsedProxy `json:"proxies"`
	UploadBytes       int64         `json:"upload_bytes"`
	DownloadBytes     int64         `json:"download_bytes"`
	TotalBytes        int64         `json:"total_bytes"`
	ExpireAt          *time.Time    `json:"expire_at,omitempty"`
	UpdateIntervalMin int           `json:"update_interval_min"`
}

// ParsedProxy represents one normalized Clash/Mihomo proxy node.
type ParsedProxy struct {
	StableKey string          `json:"stable_key"`
	Name      string          `json:"name"`
	Protocol  string          `json:"protocol"`
	Server    string          `json:"server"`
	Port      int             `json:"port"`
	UDP       bool            `json:"udp"`
	Mapping   map[string]any  `json:"mapping"`
	RawJSON   json.RawMessage `json:"raw_json"`
}

// SupportedProtocols returns the list of supported Clash/Mihomo outbound protocol types.
func SupportedProtocols() []string {
	out := make([]string, len(supportedProtocols))
	copy(out, supportedProtocols)
	return out
}

// FetchSubscription downloads and parses a remote Clash YAML or Base64/URI subscription.
func FetchSubscription(
	ctx context.Context,
	rawURL string,
	userAgent string,
	headers map[string]string,
	allowPrivateIPs bool,
	blockMetadataIPs bool,
	timeout time.Duration,
) (*ParsedSubscription, error) {
	u, err := validateHTTPURL(rawURL, allowPrivateIPs, blockMetadataIPs, false)
	if err != nil {
		return nil, err
	}
	if err := ValidateTargetHost(ctx, u.Hostname(), allowPrivateIPs, blockMetadataIPs); err != nil {
		return nil, err
	}
	if timeout <= 0 {
		timeout = defaultFetchTimeout
	}

	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	dialer := &net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}
	transport := &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(dCtx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			host = strings.Trim(host, "[]")
			if ip, err := netip.ParseAddr(host); err == nil {
				if err := checkAddrPolicy(ip, allowPrivateIPs, blockMetadataIPs); err != nil {
					return nil, err
				}
				return dialer.DialContext(dCtx, network, addr)
			}
			ips, err := net.DefaultResolver.LookupNetIP(dCtx, "ip", host)
			if err != nil {
				return nil, err
			}
			if len(ips) == 0 {
				return nil, fmt.Errorf("no IP addresses found for %s", host)
			}
			var lastErr error
			for _, ip := range ips {
				if err := checkAddrPolicy(ip, allowPrivateIPs, blockMetadataIPs); err != nil {
					return nil, fmt.Errorf("resolved %s -> %s: %w", host, ip, err)
				}
				conn, err := dialer.DialContext(dCtx, network, net.JoinHostPort(ip.String(), port))
				if err == nil {
					return conn, nil
				}
				lastErr = err
			}
			return nil, lastErr
		},
	}
	defer transport.CloseIdleConnections()

	client := &http.Client{
		Transport: transport,
		Timeout:   timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= maxFetchRedirects {
				return fmt.Errorf("stopped after %d redirects", maxFetchRedirects)
			}
			if _, err := validateHTTPURL(req.URL.String(), allowPrivateIPs, blockMetadataIPs, false); err != nil {
				return err
			}
			return ValidateTargetHost(req.Context(), req.URL.Hostname(), allowPrivateIPs, blockMetadataIPs)
		},
	}

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", DefaultUserAgent)
	for k, v := range headers {
		k = strings.TrimSpace(k)
		if k == "" {
			continue
		}
		req.Header.Set(k, v)
	}
	if ua := strings.TrimSpace(userAgent); ua != "" {
		req.Header.Set("User-Agent", ua)
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch subscription: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("subscription server returned HTTP %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxSubscriptionBodyBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read subscription body: %w", err)
	}
	if len(body) > MaxSubscriptionBodyBytes {
		return nil, fmt.Errorf("subscription body exceeds %d bytes limit", MaxSubscriptionBodyBytes)
	}

	sourceType, proxies, err := ParseContent(body)
	if err != nil {
		return nil, err
	}

	upload, download, total, expireAt := ParseUserInfoHeader(resp.Header.Get("subscription-userinfo"))
	updateIntervalMin := parseUpdateIntervalHeader(resp.Header.Get("profile-update-interval"))

	return &ParsedSubscription{
		SourceType:        sourceType,
		Proxies:           proxies,
		UploadBytes:       upload,
		DownloadBytes:     download,
		TotalBytes:        total,
		ExpireAt:          expireAt,
		UpdateIntervalMin: updateIntervalMin,
	}, nil
}

// ParseContent parses Clash/Mihomo YAML ("proxies:" list) or Base64/plain V2Ray URI lists.
func ParseContent(data []byte) (sourceType string, proxies []ParsedProxy, err error) {
	trimmed := bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})
	trimmed = bytes.TrimSpace(trimmed)
	if len(trimmed) == 0 {
		return "", nil, errors.New("subscription content is empty")
	}

	if rawList, ok := tryParseClashYAML(trimmed); ok {
		parsed, err := normalizeProxyList(rawList)
		if err != nil {
			return "", nil, err
		}
		return "yaml", parsed, nil
	}

	normalizedURI := normalizeURISchemes(trimmed)
	converted, err := convert.ConvertsV2Ray(normalizedURI)
	if err != nil {
		return "", nil, fmt.Errorf("parse subscription content: %w", err)
	}
	rawList := make([]any, 0, len(converted))
	for _, m := range converted {
		rawList = append(rawList, m)
	}
	parsed, err := normalizeProxyList(rawList)
	if err != nil {
		return "", nil, err
	}
	return "uri_list", parsed, nil
}

// ParseSingleProxy normalizes either a raw Clash proxy mapping or a single share URI.
func ParseSingleProxy(mapping map[string]any, proxyURI string) (*ParsedProxy, error) {
	if len(mapping) > 0 {
		normAny := normalizeValue(mapping)
		normMap, ok := normAny.(map[string]any)
		if !ok {
			return nil, errors.New("proxy mapping must be an object")
		}
		p, err := buildParsedProxy(normMap, nil)
		if err != nil {
			return nil, err
		}
		return &p, nil
	}

	uri := strings.TrimSpace(proxyURI)
	if uri == "" {
		return nil, errors.New("either proxy mapping or proxy_uri is required")
	}
	converted, err := convert.ConvertsV2Ray(normalizeURISchemes([]byte(uri)))
	if err != nil {
		return nil, fmt.Errorf("parse proxy_uri: %w", err)
	}
	if len(converted) == 0 {
		return nil, errors.New("no valid proxy found in proxy_uri")
	}
	p, err := buildParsedProxy(converted[0], nil)
	if err != nil {
		return nil, err
	}
	return &p, nil
}

// ParseUserInfoHeader parses the standard subscription-userinfo response header:
// "upload=123; download=456; total=789; expire=1735689600".
func ParseUserInfoHeader(raw string) (upload, download, total int64, expireAt *time.Time) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0, 0, 0, nil
	}
	for _, part := range strings.Split(raw, ";") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		k, v, ok := strings.Cut(part, "=")
		if !ok {
			continue
		}
		k = strings.ToLower(strings.TrimSpace(k))
		v = strings.TrimSpace(v)
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < 0 {
			continue
		}
		switch k {
		case "upload":
			upload = n
		case "download":
			download = n
		case "total":
			total = n
		case "expire":
			if n > 0 {
				t := time.Unix(n, 0).UTC()
				expireAt = &t
			}
		}
	}
	return upload, download, total, expireAt
}

// RedactProxyJSON masks credential fields inside a serialized Clash proxy configuration.
func RedactProxyJSON(raw json.RawMessage) json.RawMessage {
	if len(bytes.TrimSpace(raw)) == 0 {
		return raw
	}
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil {
		return raw
	}
	redactMap(obj)
	out, err := json.Marshal(obj)
	if err != nil {
		return raw
	}
	return out
}

func redactMap(m map[string]any) {
	for k, v := range m {
		kl := strings.ToLower(strings.TrimSpace(k))
		if kl == "headers" {
			if hm, ok := v.(map[string]any); ok {
				redactHeadersMap(hm)
				continue
			}
		}
		if _, secret := sensitiveProxyKeys[kl]; secret {
			m[k] = maskValue(v)
			continue
		}
		redactNested(v)
	}
}

func redactHeadersMap(hm map[string]any) {
	for hk, hv := range hm {
		if isSensitiveHeaderName(hk) {
			hm[hk] = maskValue(hv)
		}
	}
}

func isSensitiveHeaderName(name string) bool {
	l := strings.ToLower(strings.TrimSpace(name))
	for _, needle := range []string{"auth", "token", "secret", "key", "cookie", "password", "sign", "credential"} {
		if strings.Contains(l, needle) {
			return true
		}
	}
	return false
}

func redactNested(v any) {
	switch tv := v.(type) {
	case map[string]any:
		redactMap(tv)
	case []any:
		for _, elem := range tv {
			redactNested(elem)
		}
	}
}

func maskValue(v any) any {
	switch tv := v.(type) {
	case nil:
		return nil
	case string:
		if strings.TrimSpace(tv) == "" {
			return tv
		}
		return crypto.MaskSecret(tv)
	case []any:
		out := make([]any, len(tv))
		for i, elem := range tv {
			out[i] = maskValue(elem)
		}
		return out
	default:
		return "****"
	}
}

func parseUpdateIntervalHeader(raw string) int {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0
	}
	hours, err := strconv.ParseFloat(raw, 64)
	if err != nil || hours <= 0 || math.IsNaN(hours) || math.IsInf(hours, 0) {
		return 0
	}
	return int(math.Round(hours * 60))
}

func tryParseClashYAML(data []byte) ([]any, bool) {
	var doc map[string]any
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, false
	}
	if doc == nil {
		return nil, false
	}
	rawProxies, ok := doc["proxies"]
	if !ok {
		return nil, false
	}
	list, ok := rawProxies.([]any)
	if !ok {
		return nil, false
	}
	return list, true
}

// normalizeURISchemes rewrites "mieru://" lines to "mierus://" because mihomo's
// ConvertsV2Ray only dispatches the "mierus" scheme. Also decodes base64 input
// first when the payload contains no "://" scheme marker so base64 subscriptions
// carrying "mieru://" entries are normalized consistently.
func normalizeURISchemes(data []byte) []byte {
	src := data
	if !bytes.Contains(src, []byte("://")) {
		if decoded, ok := tryDecodeBase64Subscription(src); ok {
			src = decoded
		}
	}
	lines := bytes.Split(src, []byte("\n"))
	changed := false
	for i, line := range lines {
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) >= len("mieru://") && strings.EqualFold(string(trimmed[:len("mieru://")]), "mieru://") {
			lines[i] = append([]byte("mierus://"), trimmed[len("mieru://"):]...)
			changed = true
		}
	}
	if !changed {
		return data
	}
	return bytes.Join(lines, []byte("\n"))
}

func tryDecodeBase64Subscription(data []byte) ([]byte, bool) {
	compact := strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r == ' ' || r == '\t' {
			return -1
		}
		return r
	}, string(data))
	if compact == "" {
		return nil, false
	}
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	} {
		if out, err := enc.DecodeString(compact); err == nil && bytes.Contains(out, []byte("://")) {
			return out, true
		}
	}
	return nil, false
}

func normalizeProxyList(rawList []any) ([]ParsedProxy, error) {
	usedNames := make(map[string]int, len(rawList))
	out := make([]ParsedProxy, 0, len(rawList))
	for _, item := range rawList {
		normAny := normalizeValue(item)
		m, ok := normAny.(map[string]any)
		if !ok || len(m) == 0 {
			continue
		}
		p, err := buildParsedProxy(m, usedNames)
		if err != nil {
			continue
		}
		out = append(out, p)
	}
	if len(out) == 0 {
		return nil, errors.New("no valid proxies found in subscription")
	}
	return out, nil
}

func buildParsedProxy(m map[string]any, usedNames map[string]int) (ParsedProxy, error) {
	normAny := normalizeValue(m)
	nm, ok := normAny.(map[string]any)
	if !ok {
		return ParsedProxy{}, errors.New("proxy mapping must be an object")
	}

	protocol := strings.ToLower(strings.TrimSpace(asString(nm["type"])))
	if protocol == "" {
		return ParsedProxy{}, errors.New("proxy type is required")
	}
	if protocol == "hy2" {
		protocol = "hysteria2"
	}
	nm["type"] = protocol

	server := strings.TrimSpace(asString(nm["server"]))
	port := asInt(nm["port"])
	if port > 0 {
		nm["port"] = port
	}
	udp := asBool(nm["udp"])

	name := strings.TrimSpace(asString(nm["name"]))
	if name == "" {
		switch {
		case server != "" && port > 0:
			name = fmt.Sprintf("%s-%s:%d", protocol, server, port)
		case server != "":
			name = fmt.Sprintf("%s-%s", protocol, server)
		default:
			name = protocol
		}
	}
	if usedNames != nil {
		if idx, exists := usedNames[name]; exists {
			idx++
			usedNames[name] = idx
			name = fmt.Sprintf("%s-%02d", name, idx)
		} else {
			usedNames[name] = 0
		}
	}
	nm["name"] = name

	rawJSON, err := json.Marshal(nm)
	if err != nil {
		return ParsedProxy{}, fmt.Errorf("marshal proxy %q: %w", name, err)
	}

	sum := sha256.Sum256([]byte(fmt.Sprintf("%s|%s|%s|%d", name, protocol, server, port)))
	stableKey := hex.EncodeToString(sum[:16])

	return ParsedProxy{
		StableKey: stableKey,
		Name:      name,
		Protocol:  protocol,
		Server:    server,
		Port:      port,
		UDP:       udp,
		Mapping:   nm,
		RawJSON:   rawJSON,
	}, nil
}

// normalizeValue recursively converts YAML-decoded map[any]any values into
// JSON-safe map[string]any maps while deep-copying nested slices and maps.
func normalizeValue(v any) any {
	switch tv := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(tv))
		for k, val := range tv {
			out[k] = normalizeValue(val)
		}
		return out
	case map[any]any:
		out := make(map[string]any, len(tv))
		for k, val := range tv {
			out[fmt.Sprint(k)] = normalizeValue(val)
		}
		return out
	case []any:
		out := make([]any, len(tv))
		for i, val := range tv {
			out[i] = normalizeValue(val)
		}
		return out
	case []map[string]any:
		out := make([]any, len(tv))
		for i, val := range tv {
			out[i] = normalizeValue(val)
		}
		return out
	case []string:
		out := make([]string, len(tv))
		copy(out, tv)
		return out
	case map[string]string:
		out := make(map[string]any, len(tv))
		for k, val := range tv {
			out[k] = val
		}
		return out
	default:
		return v
	}
}

func asString(v any) string {
	switch tv := v.(type) {
	case nil:
		return ""
	case string:
		return tv
	default:
		return fmt.Sprint(tv)
	}
}

func asInt(v any) int {
	switch tv := v.(type) {
	case int:
		return tv
	case int8:
		return int(tv)
	case int16:
		return int(tv)
	case int32:
		return int(tv)
	case int64:
		return int(tv)
	case uint:
		return int(tv)
	case uint8:
		return int(tv)
	case uint16:
		return int(tv)
	case uint32:
		return int(tv)
	case uint64:
		return int(tv)
	case float32:
		return int(tv)
	case float64:
		return int(tv)
	case json.Number:
		n, err := tv.Int64()
		if err != nil {
			return 0
		}
		return int(n)
	case string:
		n, err := strconv.Atoi(strings.TrimSpace(tv))
		if err != nil {
			return 0
		}
		return n
	default:
		return 0
	}
}

func asBool(v any) bool {
	switch tv := v.(type) {
	case bool:
		return tv
	case string:
		b, err := strconv.ParseBool(strings.TrimSpace(tv))
		return err == nil && b
	case int:
		return tv != 0
	case int64:
		return tv != 0
	case float64:
		return tv != 0
	default:
		return false
	}
}
