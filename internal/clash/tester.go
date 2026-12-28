package clash

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/constant"

	"anbo-alert/internal/domain"
)

const (
	// DefaultTestURL is used for proxy availability and latency checks.
	DefaultTestURL = "https://www.gstatic.com/generate_204"
	// DefaultSpeedTestURL is used for streaming download speed measurements.
	DefaultSpeedTestURL = "https://speed.cloudflare.com/__down?bytes=10000000"
	// DefaultSpeedMaxBytes caps download speed test transfer at 10 MiB.
	DefaultSpeedMaxBytes int64 = 10 * 1024 * 1024
	// DefaultSpeedMaxDuration caps download speed test duration at 10 seconds.
	DefaultSpeedMaxDuration = 10 * time.Second
	// DefaultExitIPURL is queried through the proxy to discover its outbound IP.
	DefaultExitIPURL = "https://api.ipify.org"
	// DefaultTestTimeout is the default timeout for availability and exit-IP requests.
	DefaultTestTimeout = 10 * time.Second
	// MaxSpeedMaxBytes is the hard upper cap for SpeedMaxBytes (100 MiB).
	MaxSpeedMaxBytes int64 = 100 * 1024 * 1024
	// MaxSpeedMaxDuration is the hard upper cap for SpeedMaxDuration (60s).
	MaxSpeedMaxDuration = 60 * time.Second

	defaultBatchConcurrency = 8
	defaultSpeedConcurrency = 2
	maxBatchConcurrency     = 32
	maxExitIPBytes          = 128
	maxStatusDrainBytes     = 4096
)

// TestOptions configures availability, exit-IP, and speed tests through a Clash proxy node.
type TestOptions struct {
	TestURL          string
	ExpectedStatus   string
	Timeout          time.Duration
	CheckSpeed       bool
	SpeedTestURL     string
	SpeedMaxBytes    int64
	SpeedMaxDuration time.Duration
	CheckExitIP      bool
	ExitIPURL        string
	AllowPrivateIPs  bool
	BlockMetadataIPs bool
}

func (o TestOptions) withDefaults() TestOptions {
	if strings.TrimSpace(o.TestURL) == "" {
		o.TestURL = DefaultTestURL
	}
	if strings.TrimSpace(o.ExpectedStatus) == "" {
		o.ExpectedStatus = "200-299,204"
	}
	if o.Timeout <= 0 {
		o.Timeout = DefaultTestTimeout
	}
	if strings.TrimSpace(o.SpeedTestURL) == "" {
		o.SpeedTestURL = DefaultSpeedTestURL
	}
	if o.SpeedMaxBytes <= 0 {
		o.SpeedMaxBytes = DefaultSpeedMaxBytes
	} else if o.SpeedMaxBytes > MaxSpeedMaxBytes {
		o.SpeedMaxBytes = MaxSpeedMaxBytes
	}
	if o.SpeedMaxDuration <= 0 {
		o.SpeedMaxDuration = DefaultSpeedMaxDuration
	} else if o.SpeedMaxDuration > MaxSpeedMaxDuration {
		o.SpeedMaxDuration = MaxSpeedMaxDuration
	}
	if strings.TrimSpace(o.ExitIPURL) == "" {
		o.ExitIPURL = DefaultExitIPURL
	}
	return o
}

// TestProxy instantiates a Mihomo outbound proxy from mapping and runs availability,
// latency, optional exit-IP, and optional streaming download speed tests.
func TestProxy(ctx context.Context, mapping map[string]any, opts TestOptions) domain.ClashNodeTestResult {
	opts = opts.withDefaults()
	res := domain.ClashNodeTestResult{
		TestedAt: time.Now().UTC(),
	}
	if len(mapping) == 0 {
		res.ErrorMsg = "proxy mapping is empty"
		return res
	}

	parsed, err := buildParsedProxy(mapping, nil)
	if err != nil {
		res.ErrorMsg = err.Error()
		return res
	}
	res.Name = parsed.Name
	res.Protocol = parsed.Protocol
	res.Server = parsed.Server
	res.Port = parsed.Port

	if parsed.Server != "" {
		if err := ValidateTargetHost(ctx, parsed.Server, opts.AllowPrivateIPs, opts.BlockMetadataIPs); err != nil {
			res.ErrorMsg = err.Error()
			return res
		}
	}
	if _, err := validateHTTPURL(opts.TestURL, opts.AllowPrivateIPs, opts.BlockMetadataIPs, true); err != nil {
		res.ErrorMsg = fmt.Sprintf("invalid test_url: %v", err)
		return res
	}

	proxy, err := adapter.ParseProxy(parsed.Mapping)
	if err != nil {
		res.ErrorMsg = fmt.Sprintf("parse proxy: %v", err)
		return res
	}
	defer func() { _ = proxy.Close() }()

	transport := &http.Transport{
		DisableKeepAlives:     true,
		TLSHandshakeTimeout:   opts.Timeout,
		ResponseHeaderTimeout: opts.Timeout,
		DialContext: func(dialCtx context.Context, network, addr string) (net.Conn, error) {
			meta, err := buildMetadata(addr)
			if err != nil {
				return nil, err
			}
			return proxy.DialContext(dialCtx, meta)
		},
	}
	defer transport.CloseIdleConnections()

	// 1. Availability & latency probe.
	probeAvailability(ctx, transport, opts, &res)
	if !res.Available {
		return res
	}

	// 2. Optional exit IP check.
	if opts.CheckExitIP {
		res.ExitIP = probeExitIP(ctx, transport, opts)
	}

	// 3. Optional streaming download speed test.
	if opts.CheckSpeed {
		probeDownloadSpeed(ctx, transport, opts, &res)
	}

	return res
}

func probeAvailability(ctx context.Context, transport *http.Transport, opts TestOptions, res *domain.ClashNodeTestResult) {
	testCtx, cancel := context.WithTimeout(ctx, opts.Timeout)
	defer cancel()

	var (
		mu   sync.Mutex
		ttfb time.Duration
	)
	start := time.Now()
	trace := &httptrace.ClientTrace{
		GotFirstResponseByte: func() {
			mu.Lock()
			if ttfb == 0 {
				ttfb = time.Since(start)
			}
			mu.Unlock()
		},
	}
	req, err := http.NewRequestWithContext(httptrace.WithClientTrace(testCtx, trace), http.MethodGet, opts.TestURL, nil)
	if err != nil {
		res.ErrorMsg = err.Error()
		return
	}

	client := &http.Client{
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		res.LatencyMS = roundMS(time.Since(start))
		res.ErrorMsg = err.Error()
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxStatusDrainBytes))
	_ = resp.Body.Close()

	totalDur := time.Since(start)
	res.LatencyMS = roundMS(totalDur)
	mu.Lock()
	ttfbDur := ttfb
	mu.Unlock()
	if ttfbDur > 0 {
		res.TTFBMS = roundMS(ttfbDur)
	} else {
		res.TTFBMS = res.LatencyMS
	}
	res.StatusCode = resp.StatusCode

	if !matchStatusCodes(resp.StatusCode, opts.ExpectedStatus) {
		res.Available = false
		res.ErrorMsg = fmt.Sprintf("unexpected HTTP status %d (expected %s)", resp.StatusCode, opts.ExpectedStatus)
		return
	}
	res.Available = true
}

func probeExitIP(ctx context.Context, transport *http.Transport, opts TestOptions) string {
	if _, err := validateHTTPURL(opts.ExitIPURL, opts.AllowPrivateIPs, opts.BlockMetadataIPs, true); err != nil {
		return ""
	}
	ipCtx, cancel := context.WithTimeout(ctx, opts.Timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ipCtx, http.MethodGet, opts.ExitIPURL, nil)
	if err != nil {
		return ""
	}
	client := &http.Client{
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return errors.New("too many redirects")
			}
			_, err := validateHTTPURL(req.URL.String(), opts.AllowPrivateIPs, opts.BlockMetadataIPs, true)
			return err
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return ""
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return ""
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxExitIPBytes))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(body))
}

func probeDownloadSpeed(ctx context.Context, transport *http.Transport, opts TestOptions, res *domain.ClashNodeTestResult) {
	if _, err := validateHTTPURL(opts.SpeedTestURL, opts.AllowPrivateIPs, opts.BlockMetadataIPs, true); err != nil {
		res.SpeedError = fmt.Sprintf("invalid speed_test_url: %v", err)
		return
	}
	spdCtx, cancel := context.WithTimeout(ctx, opts.SpeedMaxDuration)
	defer cancel()

	req, err := http.NewRequestWithContext(spdCtx, http.MethodGet, opts.SpeedTestURL, nil)
	if err != nil {
		res.SpeedError = err.Error()
		return
	}
	client := &http.Client{
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return errors.New("too many redirects")
			}
			_, err := validateHTTPURL(req.URL.String(), opts.AllowPrivateIPs, opts.BlockMetadataIPs, true)
			return err
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		res.SpeedError = err.Error()
		return
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		res.SpeedError = fmt.Sprintf("speed test HTTP %d", resp.StatusCode)
		return
	}

	dlStart := time.Now()
	n, readErr := io.Copy(io.Discard, io.LimitReader(resp.Body, opts.SpeedMaxBytes))
	dur := time.Since(dlStart).Seconds()
	if dur < 1e-6 {
		dur = 1e-6
	}

	res.SpeedBytes = n
	res.SpeedDurationS = math.Round(dur*1000) / 1000
	if n > 0 {
		res.SpeedMbps = math.Round((float64(n)*8/dur)/1e6*100) / 100
		res.SpeedMBps = math.Round((float64(n)/dur)/(1024*1024)*100) / 100
	}

	if readErr != nil && !errors.Is(readErr, io.EOF) {
		// Hitting SpeedMaxDuration with downloaded bytes is an expected bounded measurement.
		if errors.Is(spdCtx.Err(), context.DeadlineExceeded) && ctx.Err() == nil && n > 0 {
			return
		}
		res.SpeedError = readErr.Error()
	}
}

func buildMetadata(addr string) (*constant.Metadata, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("split target addr %q: %w", addr, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return nil, fmt.Errorf("invalid target port %q", portStr)
	}
	host = strings.Trim(strings.TrimSpace(host), "[]")
	meta := &constant.Metadata{
		NetWork: constant.TCP,
		DstPort: uint16(port),
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		meta.DstIP = ip.Unmap()
	} else {
		meta.Host = host
	}
	return meta, nil
}

// BatchTest tests a slice of ClashNode entries using a bounded worker pool and invokes
// onResult (if non-nil) as each node completes so callers can stream real-time progress.
func BatchTest(
	ctx context.Context,
	nodes []domain.ClashNode,
	opts TestOptions,
	concurrency int,
	onResult func(domain.ClashNodeTestResult),
) []domain.ClashNodeTestResult {
	if len(nodes) == 0 {
		return []domain.ClashNodeTestResult{}
	}
	if concurrency <= 0 {
		if opts.CheckSpeed {
			concurrency = defaultSpeedConcurrency
		} else {
			concurrency = defaultBatchConcurrency
		}
	}
	if concurrency > maxBatchConcurrency {
		concurrency = maxBatchConcurrency
	}
	if concurrency > len(nodes) {
		concurrency = len(nodes)
	}

	results := make([]domain.ClashNodeTestResult, len(nodes))
	jobs := make(chan int, len(nodes))
	for i := range nodes {
		jobs <- i
	}
	close(jobs)

	var (
		wg       sync.WaitGroup
		callback sync.Mutex
	)
	for range concurrency {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for idx := range jobs {
				node := nodes[idx]
				var r domain.ClashNodeTestResult
				if err := ctx.Err(); err != nil {
					r = domain.ClashNodeTestResult{
						NodeID:   node.ID,
						Name:     node.Name,
						Protocol: node.Protocol,
						Server:   node.Server,
						Port:     node.Port,
						ErrorMsg: err.Error(),
						TestedAt: time.Now().UTC(),
					}
				} else {
					var mapping map[string]any
					if err := json.Unmarshal(node.Config, &mapping); err != nil {
						r = domain.ClashNodeTestResult{
							NodeID:   node.ID,
							Name:     node.Name,
							Protocol: node.Protocol,
							Server:   node.Server,
							Port:     node.Port,
							ErrorMsg: fmt.Sprintf("invalid node config JSON: %v", err),
							TestedAt: time.Now().UTC(),
						}
					} else {
						r = TestProxy(ctx, mapping, opts)
						r.NodeID = node.ID
						if r.Name == "" {
							r.Name = node.Name
						}
						if r.Protocol == "" {
							r.Protocol = node.Protocol
						}
						if r.Server == "" {
							r.Server = node.Server
						}
						if r.Port == 0 {
							r.Port = node.Port
						}
					}
				}
				results[idx] = r
				if onResult != nil {
					callback.Lock()
					onResult(r)
					callback.Unlock()
				}
			}
		}()
	}
	wg.Wait()
	return results
}

func roundMS(d time.Duration) float64 {
	return math.Round(float64(d.Microseconds())/10.0) / 100.0
}
