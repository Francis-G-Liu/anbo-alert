package probe

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"regexp"
	"strings"
	"sync"
	"time"

	"anbo-alert/internal/domain"

	"golang.org/x/crypto/ssh"
)

var errKEXComplete = errors.New("ssh kex and host key check complete")

// SSHConfig configures an SSH transport handshake, banner regex, and host key pin check.
type SSHConfig struct {
	Host                  string `json:"host"`
	Port                  int    `json:"port,omitempty"`
	ExpectedBannerRegex   string `json:"expected_banner_regex,omitempty"`
	ExpectedHostKeySHA256 string `json:"expected_host_key_sha256,omitempty"`
}

type sshProber struct{}

func (p *sshProber) Type() domain.MonitorType { return domain.TypeSSH }

func (p *sshProber) ValidateConfig(raw json.RawMessage) error {
	var cfg SSHConfig
	if err := UnmarshalConfig(raw, &cfg); err != nil {
		return err
	}
	if strings.TrimSpace(cfg.Host) == "" {
		return errors.New("host is required")
	}
	if cfg.Port < 0 || cfg.Port > 65535 {
		return errors.New("port must be between 1 and 65535")
	}
	if cfg.ExpectedBannerRegex != "" {
		if _, err := regexp.Compile(cfg.ExpectedBannerRegex); err != nil {
			return fmt.Errorf("invalid expected_banner_regex: %w", err)
		}
	}
	return nil
}

func normalizeSSHFP(fp string) string {
	fp = strings.TrimSpace(fp)
	fp = strings.TrimPrefix(fp, "SHA256:")
	fp = strings.TrimPrefix(fp, "sha256:")
	fp = strings.TrimRight(fp, "=")
	return fp
}

// sshBannerSnifferConn transparently captures the RFC 4253 SSH identification line
// during ssh.NewClientConn so we perform only a single TCP connection and handshake.
type sshBannerSnifferConn struct {
	net.Conn
	mu     sync.Mutex
	buf    bytes.Buffer
	banner string
	done   bool
}

func (c *sshBannerSnifferConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.mu.Lock()
		if !c.done {
			rem := 1024 - c.buf.Len()
			if rem > 0 {
				chunk := p[:n]
				if len(chunk) > rem {
					chunk = chunk[:rem]
				}
				c.buf.Write(chunk)
				// Inspect complete lines until we see the "SSH-" identification string.
				for {
					data := c.buf.Bytes()
					idx := bytes.IndexByte(data, '\n')
					if idx < 0 {
						break
					}
					line := strings.TrimRight(string(data[:idx]), "\r")
					c.buf.Next(idx + 1)
					if strings.HasPrefix(line, "SSH-") {
						c.banner = line
						c.done = true
						break
					}
				}
			} else {
				c.done = true
			}
		}
		c.mu.Unlock()
	}
	return n, err
}

func (c *sshBannerSnifferConn) Banner() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.banner
}

func (p *sshProber) Probe(ctx context.Context, raw json.RawMessage, timeout time.Duration, opts Options) Result {
	var cfg SSHConfig
	if err := UnmarshalConfig(raw, &cfg); err != nil {
		return Result{OK: false, ErrorMsg: err.Error()}
	}
	if err := p.ValidateConfig(raw); err != nil {
		return Result{OK: false, ErrorMsg: err.Error()}
	}

	var bannerRe *regexp.Regexp
	if cfg.ExpectedBannerRegex != "" {
		bannerRe, _ = regexp.Compile(cfg.ExpectedBannerRegex)
	}

	host := strings.Trim(strings.TrimSpace(cfg.Host), "[]")
	port := cfg.Port
	if port == 0 {
		port = 22
	}
	addr := FormatHostPort(host, port)

	timeout = EffectiveTimeout(timeout, opts.DefaultTimeout)
	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	if err := ValidateTargetHost(probeCtx, host, opts); err != nil {
		return Result{OK: false, ErrorMsg: err.Error()}
	}

	start := time.Now()
	timing := map[string]float64{}
	meta := map[string]any{"host": host, "port": port}

	dialStart := time.Now()
	rawConn, err := (&net.Dialer{}).DialContext(probeCtx, "tcp", addr)
	timing["dial_ms"] = RoundMS(time.Since(dialStart))
	if err != nil {
		return Result{
			OK:        false,
			LatencyMS: RoundMS(time.Since(start)),
			Timing:    timing,
			Meta:      meta,
			ErrorMsg:  TruncateString(fmt.Sprintf("ssh dial %s failed: %v", addr, err), 512),
		}
	}
	defer rawConn.Close()

	if deadline, ok := probeCtx.Deadline(); ok {
		_ = rawConn.SetDeadline(deadline)
	}
	stopCancel := context.AfterFunc(probeCtx, func() { _ = rawConn.Close() })
	defer stopCancel()

	sniffer := &sshBannerSnifferConn{Conn: rawConn}
	var hostKeyFP, hostKeyType string
	var pinErr error

	kexStart := time.Now()
	sshCfg := &ssh.ClientConfig{
		User:    "anbo-probe",
		Auth:    []ssh.AuthMethod{},
		Timeout: timeout,
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			hostKeyType = key.Type()
			hostKeyFP = ssh.FingerprintSHA256(key)
			if cfg.ExpectedHostKeySHA256 != "" {
				if normalizeSSHFP(hostKeyFP) != normalizeSSHFP(cfg.ExpectedHostKeySHA256) {
					pinErr = fmt.Errorf("ssh host key mismatch: got %s, expected %s", hostKeyFP, cfg.ExpectedHostKeySHA256)
					return pinErr
				}
			}
			// Abort immediately after verified KEX + host key check (no auth attempted).
			return errKEXComplete
		},
	}

	clientConn, _, _, sshErr := ssh.NewClientConn(sniffer, addr, sshCfg)
	timing["kex_ms"] = RoundMS(time.Since(kexStart))
	if clientConn != nil {
		_ = clientConn.Close()
	}

	banner := sniffer.Banner()
	if banner != "" {
		meta["banner"] = TruncateString(banner, 256)
	}
	if hostKeyType != "" {
		meta["host_key_type"] = hostKeyType
	}
	if hostKeyFP != "" {
		meta["host_key_sha256"] = hostKeyFP
	}

	res := Result{
		LatencyMS: RoundMS(time.Since(start)),
		Timing:    timing,
		Meta:      meta,
	}

	if pinErr != nil {
		res.ErrorMsg = pinErr.Error()
		return res
	}
	if !errors.Is(sshErr, errKEXComplete) {
		res.ErrorMsg = TruncateString(fmt.Sprintf("ssh handshake failed: %v", sshErr), 512)
		return res
	}
	if bannerRe != nil && !bannerRe.MatchString(banner) {
		res.ErrorMsg = fmt.Sprintf("ssh banner %q did not match regex %q", banner, cfg.ExpectedBannerRegex)
		return res
	}

	res.OK = true
	return res
}

// --- FTP / FTPS ---

// FTPConfig configures a pure-stdlib FTP/FTPS probe.
type FTPConfig struct {
	Host          string `json:"host"`
	Port          int    `json:"port,omitempty"`
	Mode          string `json:"mode,omitempty"` // plain | explicit_tls | implicit_tls (aliases: starttls, tls)
	Username      string `json:"username,omitempty"`
	Password      string `json:"password,omitempty"`
	TLSSkipVerify bool   `json:"tls_skip_verify,omitempty"`
	ServerName    string `json:"server_name,omitempty"`
	TLSWarnDays   int    `json:"tls_warn_days,omitempty"`
}

type ftpProber struct{}

func (p *ftpProber) Type() domain.MonitorType { return domain.TypeFTP }

func normalizeFTPModeAndPort(mode string, port int) (string, int, error) {
	m := strings.ToLower(strings.TrimSpace(mode))
	switch m {
	case "":
		if port == 990 {
			m = "implicit_tls"
		} else {
			m = "plain"
		}
	case "plain":
	case "explicit_tls", "starttls", "auth_tls":
		m = "explicit_tls"
	case "implicit_tls", "tls", "ftps":
		m = "implicit_tls"
	default:
		return "", 0, fmt.Errorf("invalid ftp mode %q (expected plain, explicit_tls, or implicit_tls)", mode)
	}
	if port == 0 {
		if m == "implicit_tls" {
			port = 990
		} else {
			port = 21
		}
	}
	return m, port, nil
}

func (p *ftpProber) ValidateConfig(raw json.RawMessage) error {
	var cfg FTPConfig
	if err := UnmarshalConfig(raw, &cfg); err != nil {
		return err
	}
	if strings.TrimSpace(cfg.Host) == "" {
		return errors.New("host is required")
	}
	if cfg.Port < 0 || cfg.Port > 65535 {
		return errors.New("port must be between 1 and 65535")
	}
	if _, _, err := normalizeFTPModeAndPort(cfg.Mode, cfg.Port); err != nil {
		return err
	}
	if hasCRLF(cfg.Username) || hasCRLF(cfg.Password) {
		return errors.New("username and password cannot contain CR or LF characters")
	}
	if cfg.Password != "" && cfg.Username == "" {
		return errors.New("username is required when password is set")
	}
	if cfg.TLSWarnDays < 0 {
		return errors.New("tls_warn_days cannot be negative")
	}
	return nil
}

func (p *ftpProber) Probe(ctx context.Context, raw json.RawMessage, timeout time.Duration, opts Options) Result {
	var cfg FTPConfig
	if err := UnmarshalConfig(raw, &cfg); err != nil {
		return Result{OK: false, ErrorMsg: err.Error()}
	}
	if err := p.ValidateConfig(raw); err != nil {
		return Result{OK: false, ErrorMsg: err.Error()}
	}

	mode, port, _ := normalizeFTPModeAndPort(cfg.Mode, cfg.Port)
	host := strings.Trim(strings.TrimSpace(cfg.Host), "[]")

	timeout = EffectiveTimeout(timeout, opts.DefaultTimeout)
	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	if err := ValidateTargetHost(probeCtx, host, opts); err != nil {
		return Result{OK: false, ErrorMsg: err.Error()}
	}

	start := time.Now()
	meta := map[string]any{"host": host, "port": port, "mode": mode}
	conn, tlsState, timing, err := dialTCPOrTLS(probeCtx, host, port, mode == "implicit_tls", cfg.TLSSkipVerify, cfg.ServerName)
	res := Result{Timing: timing, Meta: meta}
	if err != nil {
		res.LatencyMS = RoundMS(time.Since(start))
		res.ErrorMsg = TruncateString(err.Error(), 512)
		return res
	}
	defer conn.Close()

	if deadline, ok := probeCtx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	stopCancel := context.AfterFunc(probeCtx, func() { _ = conn.Close() })
	defer stopCancel()

	tlsWarn := applyTLSExpiry(&res, tlsState, cfg.TLSWarnDays)
	br := bufio.NewReaderSize(conn, 8192)

	// 1. Expect 220 banner.
	code, lines, err := readNumericReply(br)
	if err != nil {
		res.LatencyMS = RoundMS(time.Since(start))
		res.ErrorMsg = TruncateString(fmt.Sprintf("ftp read greeting failed: %v", err), 512)
		return res
	}
	res.StatusCode = code
	if len(lines) > 0 {
		meta["banner"] = TruncateString(strings.Join(lines, " | "), 256)
	}
	if code != 220 {
		res.LatencyMS = RoundMS(time.Since(start))
		res.ErrorMsg = TruncateString(fmt.Sprintf("ftp expected 220 greeting, got %d: %s", code, strings.Join(lines, " ")), 512)
		return res
	}

	// 2. Optional explicit AUTH TLS.
	if mode == "explicit_tls" {
		if _, err := fmt.Fprintf(conn, "AUTH TLS\r\n"); err != nil {
			res.LatencyMS = RoundMS(time.Since(start))
			res.ErrorMsg = TruncateString(fmt.Sprintf("ftp write AUTH TLS failed: %v", err), 512)
			return res
		}
		code, lines, err = readNumericReply(br)
		if err != nil {
			res.LatencyMS = RoundMS(time.Since(start))
			res.ErrorMsg = TruncateString(fmt.Sprintf("ftp read AUTH TLS reply failed: %v", err), 512)
			return res
		}
		res.StatusCode = code
		if code != 234 {
			res.LatencyMS = RoundMS(time.Since(start))
			res.ErrorMsg = TruncateString(fmt.Sprintf("ftp AUTH TLS rejected with %d: %s", code, strings.Join(lines, " ")), 512)
			return res
		}
		if br.Buffered() > 0 {
			res.LatencyMS = RoundMS(time.Since(start))
			res.ErrorMsg = "ftp unexpected buffered data before AUTH TLS upgrade"
			return res
		}
		tlsConn, st, tlsDur, err := upgradeConnTLS(probeCtx, conn, host, cfg.ServerName, cfg.TLSSkipVerify)
		timing["tls_ms"] = RoundMS(tlsDur)
		if err != nil {
			res.LatencyMS = RoundMS(time.Since(start))
			res.ErrorMsg = TruncateString(fmt.Sprintf("ftp AUTH TLS handshake failed: %v", err), 512)
			return res
		}
		conn = tlsConn
		br = bufio.NewReaderSize(conn, 8192)
		tlsWarn = applyTLSExpiry(&res, st, cfg.TLSWarnDays)
	}

	// 3. Optional USER/PASS login.
	if cfg.Username != "" {
		if _, err := fmt.Fprintf(conn, "USER %s\r\n", cfg.Username); err != nil {
			res.LatencyMS = RoundMS(time.Since(start))
			res.ErrorMsg = TruncateString(fmt.Sprintf("ftp write USER failed: %v", err), 512)
			return res
		}
		code, lines, err = readNumericReply(br)
		if err != nil {
			res.LatencyMS = RoundMS(time.Since(start))
			res.ErrorMsg = TruncateString(fmt.Sprintf("ftp read USER reply failed: %v", err), 512)
			return res
		}
		res.StatusCode = code
		if code == 331 {
			if _, err := fmt.Fprintf(conn, "PASS %s\r\n", cfg.Password); err != nil {
				res.LatencyMS = RoundMS(time.Since(start))
				res.ErrorMsg = TruncateString(fmt.Sprintf("ftp write PASS failed: %v", err), 512)
				return res
			}
			code, lines, err = readNumericReply(br)
			if err != nil {
				res.LatencyMS = RoundMS(time.Since(start))
				res.ErrorMsg = TruncateString(fmt.Sprintf("ftp read PASS reply failed: %v", err), 512)
				return res
			}
			res.StatusCode = code
		}
		if code != 230 {
			res.LatencyMS = RoundMS(time.Since(start))
			res.ErrorMsg = TruncateString(fmt.Sprintf("ftp login failed with %d: %s", code, strings.Join(lines, " ")), 512)
			return res
		}
		meta["auth_checked"] = true
	}

	// 4. Clean QUIT (best effort).
	_, _ = fmt.Fprintf(conn, "QUIT\r\n")
	_, _, _ = readNumericReply(br)

	res.OK = true
	res.LatencyMS = RoundMS(time.Since(start))
	if tlsWarn {
		res.Degraded = true
		res.ErrorMsg = fmt.Sprintf("tls certificate expires in %d days", *res.TLSDaysLeft)
	}
	return res
}
