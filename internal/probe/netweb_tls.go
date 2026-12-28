package probe

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"anbo-alert/internal/domain"
)

type tlsConfig struct {
	Host       string `json:"host"`
	Port       int    `json:"port"`
	ServerName string `json:"server_name"`
	MinVersion string `json:"min_version"` // TLS1.2 | TLS1.3
	SkipVerify bool   `json:"skip_verify"`
	WarnDays   int    `json:"warn_days"`
}

type tlsProber struct{}

func (p *tlsProber) Type() domain.MonitorType { return domain.TypeTLS }

func (p *tlsProber) ValidateConfig(raw json.RawMessage) error {
	var cfg tlsConfig
	if err := UnmarshalConfig(raw, &cfg); err != nil {
		return err
	}
	if strings.TrimSpace(cfg.Host) == "" {
		return errors.New("host is required")
	}
	if cfg.Port < 0 || cfg.Port > 65535 {
		return errors.New("port must be between 1 and 65535")
	}
	if cfg.WarnDays < 0 {
		return errors.New("warn_days must be >= 0")
	}
	if mv := strings.ToUpper(strings.TrimSpace(cfg.MinVersion)); mv != "" {
		switch mv {
		case "TLS1.0", "1.0", "TLS1.1", "1.1", "TLS1.2", "1.2", "TLS1.3", "1.3":
		default:
			return fmt.Errorf("unsupported min_version %q (use TLS1.2 or TLS1.3)", cfg.MinVersion)
		}
	}
	return nil
}

func (p *tlsProber) Probe(ctx context.Context, raw json.RawMessage, timeout time.Duration, opts Options) Result {
	var cfg tlsConfig
	if err := UnmarshalConfig(raw, &cfg); err != nil {
		return Result{OK: false, ErrorMsg: err.Error()}
	}
	if err := p.ValidateConfig(raw); err != nil {
		return Result{OK: false, ErrorMsg: err.Error()}
	}

	host := strings.Trim(strings.TrimSpace(cfg.Host), "[]")
	port := cfg.Port
	if port == 0 {
		port = 443
	}
	warnDays := cfg.WarnDays
	if warnDays == 0 {
		warnDays = 14
	}
	serverName := strings.TrimSpace(cfg.ServerName)
	if serverName == "" {
		serverName = host
	}

	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	if err := ValidateTargetHost(probeCtx, host, opts); err != nil {
		return Result{OK: false, ErrorMsg: err.Error()}
	}

	addr := FormatHostPort(host, port)
	start := time.Now()
	tcpConn, err := safeDialContext(opts)(probeCtx, "tcp", addr)
	tcpDur := time.Since(start)
	if err != nil {
		return Result{
			OK:        false,
			LatencyMS: RoundMS(tcpDur),
			Timing: map[string]float64{
				"tcp_ms":   RoundMS(tcpDur),
				"total_ms": RoundMS(tcpDur),
			},
			Meta: map[string]any{
				"host":        host,
				"port":        port,
				"server_name": serverName,
			},
			ErrorMsg: TruncateString(err.Error(), 512),
		}
	}

	tlsCfg := &tls.Config{
		ServerName:         serverName,
		MinVersion:         ParseMinTLSVersion(cfg.MinVersion),
		InsecureSkipVerify: cfg.SkipVerify,
	}
	tlsConn := tls.Client(tcpConn, tlsCfg)
	defer tlsConn.Close()

	tlsStart := time.Now()
	err = tlsConn.HandshakeContext(probeCtx)
	tlsDur := time.Since(tlsStart)
	total := time.Since(start)

	timing := map[string]float64{
		"tcp_ms":   RoundMS(tcpDur),
		"tls_ms":   RoundMS(tlsDur),
		"total_ms": RoundMS(total),
	}
	meta := map[string]any{
		"host":        host,
		"port":        port,
		"server_name": serverName,
		"skip_verify": cfg.SkipVerify,
		"verified":    !cfg.SkipVerify,
		"warn_days":   warnDays,
	}

	if err != nil {
		return Result{
			OK:        false,
			LatencyMS: RoundMS(total),
			Timing:    timing,
			Meta:      meta,
			ErrorMsg:  fmt.Sprintf("tls handshake failed: %s", TruncateString(err.Error(), 450)),
		}
	}

	state := tlsConn.ConnectionState()
	expAt, daysLeft, certMeta, warn := ParseTLSExpiry(state, warnDays)
	for k, v := range certMeta {
		meta[k] = v
	}

	res := Result{
		OK:           true,
		LatencyMS:    RoundMS(total),
		Timing:       timing,
		Meta:         meta,
		TLSExpiresAt: expAt,
		TLSDaysLeft:  daysLeft,
	}

	if len(state.PeerCertificates) > 0 {
		leaf := state.PeerCertificates[0]
		ipStrs := make([]string, 0, len(leaf.IPAddresses))
		for _, ip := range leaf.IPAddresses {
			ipStrs = append(ipStrs, ip.String())
		}
		meta["cert_not_before"] = leaf.NotBefore.UTC().Format(time.RFC3339)
		meta["cert_serial"] = leaf.SerialNumber.Text(16)
		meta["cert_sig_alg"] = leaf.SignatureAlgorithm.String()
		meta["cert_ips"] = ipStrs
		meta["chain_length"] = len(state.PeerCertificates)

		now := time.Now()
		if now.After(leaf.NotAfter) {
			res.OK = false
			res.ErrorMsg = fmt.Sprintf("TLS certificate expired at %s", leaf.NotAfter.UTC().Format(time.RFC3339))
			return res
		}
		if now.Before(leaf.NotBefore) {
			res.OK = false
			res.ErrorMsg = fmt.Sprintf("TLS certificate not yet valid until %s", leaf.NotBefore.UTC().Format(time.RFC3339))
			return res
		}
	}

	if warn && daysLeft != nil {
		res.Degraded = true
		res.ErrorMsg = fmt.Sprintf("TLS certificate expires in %d days", *daysLeft)
	}
	return res
}
