package probe

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"syscall"
	"time"

	probing "github.com/prometheus-community/pro-bing"

	"anbo-alert/internal/domain"
)

const icmpPermissionHint = "On Linux/Docker set sysctl net.ipv4.ping_group_range=\"0 2147483647\" or grant CAP_NET_RAW; on Windows Docker Desktop/WSL2 raw or unprivileged ICMP sockets may be blocked inside the container — use TCP/HTTP/DNS checks or configure host capabilities."

type icmpConfig struct {
	Host           string   `json:"host"`
	Count          int      `json:"count"`
	IntervalMS     int      `json:"interval_ms"`
	PacketSize     int      `json:"packet_size"`
	MaxLossPercent *float64 `json:"max_loss_percent"`
}

type icmpProber struct{}

func (p *icmpProber) Type() domain.MonitorType { return domain.TypeICMP }

func (p *icmpProber) ValidateConfig(raw json.RawMessage) error {
	var cfg icmpConfig
	if err := UnmarshalConfig(raw, &cfg); err != nil {
		return err
	}
	if strings.TrimSpace(cfg.Host) == "" {
		return errors.New("host is required")
	}
	if cfg.Count < 0 || cfg.Count > 20 {
		return errors.New("count must be between 1 and 20")
	}
	if cfg.IntervalMS < 0 || cfg.IntervalMS > 10000 {
		return errors.New("interval_ms must be between 1 and 10000")
	}
	if cfg.PacketSize < 0 || cfg.PacketSize > 1472 {
		return errors.New("packet_size must be between 1 and 1472")
	}
	if cfg.MaxLossPercent != nil && (*cfg.MaxLossPercent < 0 || *cfg.MaxLossPercent > 100) {
		return errors.New("max_loss_percent must be between 0 and 100")
	}
	return nil
}

// DetectICMP runs a fast, safe loopback probe to determine whether unprivileged
// UDP-ICMP or privileged raw ICMP sockets are available in the current environment.
func DetectICMP() (available bool, reason string) {
	if err := tryLoopbackICMP(false); err == nil {
		return true, "unprivileged UDP-ICMP available"
	} else if !isICMPPermissionError(err) {
		// Non-permission error (e.g. loopback reply blocked/timeout): still test privileged
		if pErr := tryLoopbackICMP(true); pErr == nil {
			return true, "privileged raw ICMP available"
		}
		return false, fmt.Sprintf("ICMP probe unavailable (%v). %s", err, icmpPermissionHint)
	} else {
		unprivErr := err
		if pErr := tryLoopbackICMP(true); pErr == nil {
			return true, "privileged raw ICMP available"
		} else {
			return false, fmt.Sprintf("ICMP socket permission denied (unprivileged: %v; raw: %v). %s", unprivErr, pErr, icmpPermissionHint)
		}
	}
}

func tryLoopbackICMP(privileged bool) error {
	pinger, err := probing.NewPinger("127.0.0.1")
	if err != nil {
		return err
	}
	pinger.Count = 1
	pinger.Size = 32
	pinger.Interval = 50 * time.Millisecond
	pinger.Timeout = 400 * time.Millisecond
	pinger.SetPrivileged(privileged)

	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	return pinger.RunWithContext(ctx)
}

func isICMPPermissionError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "operation not permitted") ||
		strings.Contains(msg, "permission denied") ||
		strings.Contains(msg, "access is denied") ||
		strings.Contains(msg, "ping_group_range") ||
		strings.Contains(msg, "cap_net_raw") ||
		strings.Contains(msg, "not privileged")
}

func runICMPOnce(ctx context.Context, target string, count int, interval time.Duration, size int, timeout time.Duration, privileged bool) (*probing.Statistics, error) {
	pinger, err := probing.NewPinger(target)
	if err != nil {
		return nil, err
	}
	pinger.Count = count
	pinger.Interval = interval
	pinger.Size = size
	pinger.Timeout = timeout
	pinger.SetPrivileged(privileged)

	if err := pinger.RunWithContext(ctx); err != nil {
		return nil, err
	}
	return pinger.Statistics(), nil
}

func (p *icmpProber) Probe(ctx context.Context, raw json.RawMessage, timeout time.Duration, opts Options) Result {
	var cfg icmpConfig
	if err := UnmarshalConfig(raw, &cfg); err != nil {
		return Result{OK: false, ErrorMsg: err.Error()}
	}
	if err := p.ValidateConfig(raw); err != nil {
		return Result{OK: false, ErrorMsg: err.Error()}
	}

	host := strings.Trim(strings.TrimSpace(cfg.Host), "[]")
	count := cfg.Count
	if count == 0 {
		count = 3
	}
	intervalMS := cfg.IntervalMS
	if intervalMS == 0 {
		intervalMS = 200
	}
	size := cfg.PacketSize
	if size == 0 {
		size = 56
	}
	maxLoss := 50.0
	if cfg.MaxLossPercent != nil {
		maxLoss = *cfg.MaxLossPercent
	}

	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	ips, err := resolveSafeIPs(probeCtx, host, opts)
	if err != nil {
		return Result{OK: false, ErrorMsg: err.Error()}
	}
	targetIP := ips[0].String()
	interval := time.Duration(intervalMS) * time.Millisecond

	start := time.Now()
	privileged := false
	stats, err := runICMPOnce(probeCtx, targetIP, count, interval, size, timeout, false)
	if err != nil && isICMPPermissionError(err) {
		privileged = true
		stats, err = runICMPOnce(probeCtx, targetIP, count, interval, size, timeout, true)
	}
	total := time.Since(start)

	if err != nil {
		errMsg := TruncateString(err.Error(), 350)
		if isICMPPermissionError(err) {
			errMsg = fmt.Sprintf("ICMP socket permission denied: %s. %s", errMsg, icmpPermissionHint)
		}
		return Result{
			OK:        false,
			LatencyMS: RoundMS(total),
			Timing:    map[string]float64{"total_ms": RoundMS(total)},
			Meta: map[string]any{
				"host":        host,
				"resolved_ip": targetIP,
				"privileged":  privileged,
			},
			ErrorMsg: errMsg,
		}
	}

	meta := map[string]any{
		"host":                host,
		"resolved_ip":         targetIP,
		"privileged":          privileged,
		"packets_sent":        stats.PacketsSent,
		"packets_recv":        stats.PacketsRecv,
		"packet_loss_percent": stats.PacketLoss,
		"min_rtt_ms":          RoundMS(stats.MinRtt),
		"avg_rtt_ms":          RoundMS(stats.AvgRtt),
		"max_rtt_ms":          RoundMS(stats.MaxRtt),
		"stddev_rtt_ms":       RoundMS(stats.StdDevRtt),
		"max_loss_percent":    maxLoss,
	}
	timing := map[string]float64{
		"min_ms":   RoundMS(stats.MinRtt),
		"avg_ms":   RoundMS(stats.AvgRtt),
		"max_ms":   RoundMS(stats.MaxRtt),
		"total_ms": RoundMS(total),
	}

	latency := RoundMS(stats.AvgRtt)
	if stats.PacketsRecv == 0 {
		latency = RoundMS(total)
		return Result{
			OK:        false,
			LatencyMS: latency,
			Timing:    timing,
			Meta:      meta,
			ErrorMsg:  fmt.Sprintf("100%% packet loss (%d/%d received)", stats.PacketsRecv, stats.PacketsSent),
		}
	}
	if stats.PacketLoss > maxLoss {
		return Result{
			OK:        false,
			LatencyMS: latency,
			Timing:    timing,
			Meta:      meta,
			ErrorMsg:  fmt.Sprintf("packet loss %.1f%% exceeds threshold %.1f%%", stats.PacketLoss, maxLoss),
		}
	}

	res := Result{
		OK:        true,
		LatencyMS: latency,
		Timing:    timing,
		Meta:      meta,
	}
	if stats.PacketLoss > 0 {
		res.Degraded = true
		res.ErrorMsg = fmt.Sprintf("partial packet loss %.1f%% (%d/%d received)", stats.PacketLoss, stats.PacketsRecv, stats.PacketsSent)
	}
	return res
}
