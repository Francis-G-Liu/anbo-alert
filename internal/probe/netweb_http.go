package probe

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/tidwall/gjson"

	"anbo-alert/internal/domain"
)

const (
	maxHTTPBodyBytes    = 2 << 20 // 2 MB
	defaultMaxRedirects = 10
)

type httpConfig struct {
	URL             string            `json:"url"`
	Method          string            `json:"method"`
	Headers         map[string]string `json:"headers"`
	Body            string            `json:"body"`
	AuthType        string            `json:"auth_type"` // none | basic | bearer
	AuthUser        string            `json:"auth_user"`
	AuthPass        string            `json:"auth_pass"`
	AuthToken       string            `json:"auth_token"`
	ExpectedStatus  string            `json:"expected_status"`
	Keyword         string            `json:"keyword"`
	KeywordNegate   bool              `json:"keyword_negate"`
	Regex           string            `json:"regex"`
	JSONPath        string            `json:"json_path"`
	JSONExpected    string            `json:"json_expected"`
	FollowRedirects *bool             `json:"follow_redirects"`
	MaxRedirects    int               `json:"max_redirects"`
	TLSSkipVerify   bool              `json:"tls_skip_verify"`
	TLSWarnDays     int               `json:"tls_warn_days"`
	ProxyURL        string            `json:"proxy_url"`
}

type httpProber struct{}

func (p *httpProber) Type() domain.MonitorType { return domain.TypeHTTP }

func (p *httpProber) ValidateConfig(raw json.RawMessage) error {
	var cfg httpConfig
	if err := UnmarshalConfig(raw, &cfg); err != nil {
		return err
	}
	u, err := url.Parse(strings.TrimSpace(cfg.URL))
	if err != nil {
		return fmt.Errorf("invalid url: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return errors.New("url scheme must be http or https")
	}
	if u.Hostname() == "" {
		return errors.New("url host is required")
	}
	if method := strings.ToUpper(strings.TrimSpace(cfg.Method)); method != "" {
		for _, ch := range method {
			if ch < 'A' || ch > 'Z' {
				return fmt.Errorf("invalid http method %q", cfg.Method)
			}
		}
	}
	switch strings.ToLower(strings.TrimSpace(cfg.AuthType)) {
	case "", "none":
	case "basic":
		if cfg.AuthUser == "" {
			return errors.New("auth_user is required for basic auth")
		}
	case "bearer":
		if cfg.AuthToken == "" {
			return errors.New("auth_token is required for bearer auth")
		}
	default:
		return fmt.Errorf("unsupported auth_type %q (use none, basic, or bearer)", cfg.AuthType)
	}
	if cfg.Regex != "" {
		if _, err := regexp.Compile(cfg.Regex); err != nil {
			return fmt.Errorf("invalid regex: %w", err)
		}
	}
	if cfg.MaxRedirects < 0 {
		return errors.New("max_redirects must be >= 0")
	}
	if cfg.TLSWarnDays < 0 {
		return errors.New("tls_warn_days must be >= 0")
	}
	if strings.TrimSpace(cfg.ProxyURL) != "" {
		pu, err := url.Parse(strings.TrimSpace(cfg.ProxyURL))
		if err != nil {
			return fmt.Errorf("invalid proxy_url: %w", err)
		}
		if pu.Scheme != "http" && pu.Scheme != "https" && pu.Scheme != "socks5" {
			return errors.New("proxy_url scheme must be http, https, or socks5")
		}
		if pu.Hostname() == "" {
			return errors.New("proxy_url host is required")
		}
	}
	return nil
}

type httpTraceTimings struct {
	mu           sync.Mutex
	dnsStart     time.Time
	dnsDur       time.Duration
	connectStart time.Time
	connectDur   time.Duration
	tlsStart     time.Time
	tlsDur       time.Duration
	reqStart     time.Time
	firstByte    time.Time
}

func (t *httpTraceTimings) clientTrace() *httptrace.ClientTrace {
	return &httptrace.ClientTrace{
		DNSStart: func(httptrace.DNSStartInfo) {
			t.mu.Lock()
			t.dnsStart = time.Now()
			t.mu.Unlock()
		},
		DNSDone: func(httptrace.DNSDoneInfo) {
			t.mu.Lock()
			if !t.dnsStart.IsZero() {
				t.dnsDur += time.Since(t.dnsStart)
				t.dnsStart = time.Time{}
			}
			t.mu.Unlock()
		},
		ConnectStart: func(_, _ string) {
			t.mu.Lock()
			if t.connectStart.IsZero() {
				t.connectStart = time.Now()
			}
			t.mu.Unlock()
		},
		ConnectDone: func(_, _ string, _ error) {
			t.mu.Lock()
			if !t.connectStart.IsZero() {
				t.connectDur += time.Since(t.connectStart)
				t.connectStart = time.Time{}
			}
			t.mu.Unlock()
		},
		TLSHandshakeStart: func() {
			t.mu.Lock()
			t.tlsStart = time.Now()
			t.mu.Unlock()
		},
		TLSHandshakeDone: func(tls.ConnectionState, error) {
			t.mu.Lock()
			if !t.tlsStart.IsZero() {
				t.tlsDur += time.Since(t.tlsStart)
				t.tlsStart = time.Time{}
			}
			t.mu.Unlock()
		},
		GotFirstResponseByte: func() {
			t.mu.Lock()
			if t.firstByte.IsZero() {
				t.firstByte = time.Now()
			}
			t.mu.Unlock()
		},
	}
}

func (t *httpTraceTimings) toMap(total time.Duration) map[string]float64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	var ttfb time.Duration
	if !t.reqStart.IsZero() && !t.firstByte.IsZero() && t.firstByte.After(t.reqStart) {
		ttfb = t.firstByte.Sub(t.reqStart)
	}
	return map[string]float64{
		"dns_ms":   RoundMS(t.dnsDur),
		"tcp_ms":   RoundMS(t.connectDur),
		"tls_ms":   RoundMS(t.tlsDur),
		"ttfb_ms":  RoundMS(ttfb),
		"total_ms": RoundMS(total),
	}
}

func (p *httpProber) Probe(ctx context.Context, raw json.RawMessage, timeout time.Duration, opts Options) Result {
	var cfg httpConfig
	if err := UnmarshalConfig(raw, &cfg); err != nil {
		return Result{OK: false, ErrorMsg: err.Error()}
	}
	if err := p.ValidateConfig(raw); err != nil {
		return Result{OK: false, ErrorMsg: err.Error()}
	}

	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	targetURL, err := url.Parse(strings.TrimSpace(cfg.URL))
	if err != nil {
		return Result{OK: false, ErrorMsg: err.Error()}
	}
	if err := ValidateTargetHost(probeCtx, targetURL.Hostname(), opts); err != nil {
		return Result{OK: false, ErrorMsg: err.Error()}
	}

	transport := &http.Transport{
		DisableKeepAlives: true,
		DialContext:       safeDialContext(opts),
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: cfg.TLSSkipVerify,
		},
		TLSHandshakeTimeout: timeout,
		ForceAttemptHTTP2:   true,
	}
	if strings.TrimSpace(cfg.ProxyURL) != "" {
		pu, err := url.Parse(strings.TrimSpace(cfg.ProxyURL))
		if err != nil {
			return Result{OK: false, ErrorMsg: fmt.Sprintf("invalid proxy_url: %v", err)}
		}
		if err := ValidateTargetHost(probeCtx, pu.Hostname(), opts); err != nil {
			return Result{OK: false, ErrorMsg: fmt.Sprintf("proxy blocked: %v", err)}
		}
		transport.Proxy = http.ProxyURL(pu)
	}

	followRedirects := true
	if cfg.FollowRedirects != nil {
		followRedirects = *cfg.FollowRedirects
	}
	maxRedirects := cfg.MaxRedirects
	if maxRedirects <= 0 {
		maxRedirects = defaultMaxRedirects
	}
	redirectCount := 0

	client := &http.Client{
		Transport: transport,
		Timeout:   timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if !followRedirects {
				return http.ErrUseLastResponse
			}
			if len(via) > maxRedirects {
				return fmt.Errorf("exceeded max redirects (%d)", maxRedirects)
			}
			if req.URL.Scheme != "http" && req.URL.Scheme != "https" {
				return fmt.Errorf("redirect to disallowed scheme %q", req.URL.Scheme)
			}
			if err := ValidateTargetHost(req.Context(), req.URL.Hostname(), opts); err != nil {
				return fmt.Errorf("redirect target blocked: %w", err)
			}
			redirectCount = len(via)
			return nil
		},
	}
	defer client.CloseIdleConnections()

	method := strings.ToUpper(strings.TrimSpace(cfg.Method))
	if method == "" {
		method = http.MethodGet
	}

	var bodyReader io.Reader
	if cfg.Body != "" {
		bodyReader = strings.NewReader(cfg.Body)
	}

	timings := &httpTraceTimings{reqStart: time.Now()}
	reqCtx := httptrace.WithClientTrace(probeCtx, timings.clientTrace())
	req, err := http.NewRequestWithContext(reqCtx, method, targetURL.String(), bodyReader)
	if err != nil {
		return Result{OK: false, ErrorMsg: err.Error()}
	}

	hasUA := false
	for k, v := range cfg.Headers {
		if strings.EqualFold(k, "host") {
			req.Host = v
			continue
		}
		if strings.EqualFold(k, "user-agent") {
			hasUA = true
		}
		req.Header.Set(k, v)
	}
	if !hasUA {
		req.Header.Set("User-Agent", "AnboAlert/1.0")
	}

	switch strings.ToLower(strings.TrimSpace(cfg.AuthType)) {
	case "basic":
		req.SetBasicAuth(cfg.AuthUser, cfg.AuthPass)
	case "bearer":
		req.Header.Set("Authorization", "Bearer "+cfg.AuthToken)
	}

	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		total := time.Since(start)
		return Result{
			OK:        false,
			LatencyMS: RoundMS(total),
			Timing:    timings.toMap(total),
			ErrorMsg:  TruncateString(err.Error(), 512),
		}
	}
	defer resp.Body.Close()

	limited := io.LimitReader(resp.Body, maxHTTPBodyBytes+1)
	body, readErr := io.ReadAll(limited)
	total := time.Since(start)

	truncated := false
	if len(body) > maxHTTPBodyBytes {
		body = body[:maxHTTPBodyBytes]
		truncated = true
	}

	meta := map[string]any{
		"url":            resp.Request.URL.String(),
		"method":         method,
		"http_version":   resp.Proto,
		"redirects":      redirectCount,
		"content_type":   resp.Header.Get("Content-Type"),
		"content_length": len(body),
		"body_truncated": truncated,
	}

	res := Result{
		OK:         true,
		LatencyMS:  RoundMS(total),
		StatusCode: resp.StatusCode,
		Timing:     timings.toMap(total),
		Meta:       meta,
	}

	var tlsWarn bool
	if resp.TLS != nil {
		expAt, daysLeft, tlsMeta, warn := ParseTLSExpiry(*resp.TLS, cfg.TLSWarnDays)
		res.TLSExpiresAt = expAt
		res.TLSDaysLeft = daysLeft
		for k, v := range tlsMeta {
			meta[k] = v
		}
		tlsWarn = warn
	}

	if readErr != nil {
		res.OK = false
		res.ErrorMsg = fmt.Sprintf("read response body: %s", TruncateString(readErr.Error(), 400))
		return res
	}

	if !MatchStatusCodes(resp.StatusCode, cfg.ExpectedStatus) {
		want := strings.TrimSpace(cfg.ExpectedStatus)
		if want == "" {
			want = "200-299"
		}
		res.OK = false
		res.ErrorMsg = fmt.Sprintf("unexpected status code %d (expected %s)", resp.StatusCode, want)
		return res
	}

	if cfg.Keyword != "" {
		found := bytes.Contains(body, []byte(cfg.Keyword))
		if cfg.KeywordNegate && found {
			res.OK = false
			res.ErrorMsg = fmt.Sprintf("forbidden keyword %q found in response", TruncateString(cfg.Keyword, 128))
			return res
		}
		if !cfg.KeywordNegate && !found {
			res.OK = false
			res.ErrorMsg = fmt.Sprintf("keyword %q not found in response", TruncateString(cfg.Keyword, 128))
			return res
		}
	}

	if cfg.Regex != "" {
		re, err := regexp.Compile(cfg.Regex)
		if err != nil {
			res.OK = false
			res.ErrorMsg = fmt.Sprintf("invalid regex: %v", err)
			return res
		}
		if !re.Match(body) {
			res.OK = false
			res.ErrorMsg = fmt.Sprintf("regex %q did not match response", TruncateString(cfg.Regex, 128))
			return res
		}
	}

	if cfg.JSONPath != "" {
		if !gjson.ValidBytes(body) {
			res.OK = false
			res.ErrorMsg = "response body is not valid JSON"
			return res
		}
		val := gjson.GetBytes(body, cfg.JSONPath)
		if !val.Exists() {
			res.OK = false
			res.ErrorMsg = fmt.Sprintf("json path %q not found", cfg.JSONPath)
			return res
		}
		meta["json_value"] = TruncateString(val.String(), 256)
		if cfg.JSONExpected != "" && val.String() != cfg.JSONExpected && val.Raw != cfg.JSONExpected {
			res.OK = false
			res.ErrorMsg = fmt.Sprintf("json path %q = %q (expected %q)", cfg.JSONPath, TruncateString(val.String(), 128), cfg.JSONExpected)
			return res
		}
	}

	if tlsWarn && res.TLSDaysLeft != nil {
		res.Degraded = true
		res.ErrorMsg = fmt.Sprintf("TLS certificate expires in %d days", *res.TLSDaysLeft)
	}

	return res
}
