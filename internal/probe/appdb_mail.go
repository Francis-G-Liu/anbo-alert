package probe

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"anbo-alert/internal/domain"
)

// MailConfig is the shared configuration for SMTP, IMAP, and POP3 probes.
type MailConfig struct {
	Host          string `json:"host"`
	Port          int    `json:"port,omitempty"`
	Mode          string `json:"mode,omitempty"` // plain | starttls | tls
	HELO          string `json:"helo,omitempty"` // SMTP EHLO domain
	Username      string `json:"username,omitempty"`
	Password      string `json:"password,omitempty"`
	TLSSkipVerify bool   `json:"tls_skip_verify,omitempty"`
	ServerName    string `json:"server_name,omitempty"`
	TLSWarnDays   int    `json:"tls_warn_days,omitempty"`
}

func validateMailConfig(cfg MailConfig, allowHELO bool) error {
	if strings.TrimSpace(cfg.Host) == "" {
		return errors.New("host is required")
	}
	if cfg.Port < 0 || cfg.Port > 65535 {
		return errors.New("port must be between 1 and 65535")
	}
	switch strings.ToLower(strings.TrimSpace(cfg.Mode)) {
	case "", "plain", "starttls", "tls":
	default:
		return fmt.Errorf("invalid mode %q (expected plain, starttls, or tls)", cfg.Mode)
	}
	if hasCRLF(cfg.Username) || hasCRLF(cfg.Password) {
		return errors.New("username and password cannot contain CR or LF characters")
	}
	if cfg.Password != "" && cfg.Username == "" {
		return errors.New("username is required when password is set")
	}
	if allowHELO && hasCRLF(cfg.HELO) {
		return errors.New("helo cannot contain CR or LF characters")
	}
	if cfg.TLSWarnDays < 0 {
		return errors.New("tls_warn_days cannot be negative")
	}
	return nil
}

func normalizeMailModeAndPort(mode string, port, plainPort, starttlsPort, tlsPort int) (string, int) {
	m := strings.ToLower(strings.TrimSpace(mode))
	if m == "" {
		if port == tlsPort {
			m = "tls"
		} else {
			m = "plain"
		}
	}
	if port == 0 {
		switch m {
		case "tls":
			port = tlsPort
		case "starttls":
			port = starttlsPort
		default:
			port = plainPort
		}
	}
	return m, port
}

func hasCRLF(s string) bool {
	return strings.ContainsAny(s, "\r\n")
}

func applyTLSExpiry(res *Result, state *tls.ConnectionState, warnDays int) bool {
	if state == nil {
		return false
	}
	var tlsMeta map[string]any
	var warn bool
	res.TLSExpiresAt, res.TLSDaysLeft, tlsMeta, warn = ParseTLSExpiry(*state, warnDays)
	if res.Meta == nil {
		res.Meta = map[string]any{}
	}
	for k, v := range tlsMeta {
		res.Meta[k] = v
	}
	return warn
}

// --- SMTP ---

type smtpProber struct{}

func (p *smtpProber) Type() domain.MonitorType { return domain.TypeSMTP }

func (p *smtpProber) ValidateConfig(raw json.RawMessage) error {
	var cfg MailConfig
	if err := UnmarshalConfig(raw, &cfg); err != nil {
		return err
	}
	return validateMailConfig(cfg, true)
}

func (p *smtpProber) Probe(ctx context.Context, raw json.RawMessage, timeout time.Duration, opts Options) Result {
	var cfg MailConfig
	if err := UnmarshalConfig(raw, &cfg); err != nil {
		return Result{OK: false, ErrorMsg: err.Error()}
	}
	if err := validateMailConfig(cfg, true); err != nil {
		return Result{OK: false, ErrorMsg: err.Error()}
	}

	mode, port := normalizeMailModeAndPort(cfg.Mode, cfg.Port, 25, 587, 465)
	host := strings.Trim(strings.TrimSpace(cfg.Host), "[]")
	helo := strings.TrimSpace(cfg.HELO)
	if helo == "" {
		helo = "anbo-alert.local"
	}

	timeout = EffectiveTimeout(timeout, opts.DefaultTimeout)
	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	if err := ValidateTargetHost(probeCtx, host, opts); err != nil {
		return Result{OK: false, ErrorMsg: err.Error()}
	}

	start := time.Now()
	meta := map[string]any{"host": host, "port": port, "mode": mode}
	conn, tlsState, timing, err := dialTCPOrTLS(probeCtx, host, port, mode == "tls", cfg.TLSSkipVerify, cfg.ServerName)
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
		res.ErrorMsg = TruncateString(fmt.Sprintf("smtp read greeting failed: %v", err), 512)
		return res
	}
	res.StatusCode = code
	if len(lines) > 0 {
		meta["banner"] = TruncateString(strings.Join(lines, " | "), 256)
	}
	if code != 220 {
		res.LatencyMS = RoundMS(time.Since(start))
		res.ErrorMsg = TruncateString(fmt.Sprintf("smtp expected 220 greeting, got %d: %s", code, strings.Join(lines, " ")), 512)
		return res
	}

	// 2. EHLO.
	if _, err := fmt.Fprintf(conn, "EHLO %s\r\n", helo); err != nil {
		res.LatencyMS = RoundMS(time.Since(start))
		res.ErrorMsg = TruncateString(fmt.Sprintf("smtp write EHLO failed: %v", err), 512)
		return res
	}
	code, lines, err = readNumericReply(br)
	if err != nil {
		res.LatencyMS = RoundMS(time.Since(start))
		res.ErrorMsg = TruncateString(fmt.Sprintf("smtp read EHLO reply failed: %v", err), 512)
		return res
	}
	res.StatusCode = code
	if code != 250 {
		res.LatencyMS = RoundMS(time.Since(start))
		res.ErrorMsg = TruncateString(fmt.Sprintf("smtp EHLO failed with %d: %s", code, strings.Join(lines, " ")), 512)
		return res
	}
	meta["capabilities"] = lines

	// 3. Optional STARTTLS upgrade.
	if mode == "starttls" {
		if _, err := fmt.Fprintf(conn, "STARTTLS\r\n"); err != nil {
			res.LatencyMS = RoundMS(time.Since(start))
			res.ErrorMsg = TruncateString(fmt.Sprintf("smtp write STARTTLS failed: %v", err), 512)
			return res
		}
		code, lines, err = readNumericReply(br)
		if err != nil {
			res.LatencyMS = RoundMS(time.Since(start))
			res.ErrorMsg = TruncateString(fmt.Sprintf("smtp read STARTTLS reply failed: %v", err), 512)
			return res
		}
		res.StatusCode = code
		if code != 220 {
			res.LatencyMS = RoundMS(time.Since(start))
			res.ErrorMsg = TruncateString(fmt.Sprintf("smtp STARTTLS rejected with %d: %s", code, strings.Join(lines, " ")), 512)
			return res
		}
		if br.Buffered() > 0 {
			res.LatencyMS = RoundMS(time.Since(start))
			res.ErrorMsg = "smtp unexpected buffered data before STARTTLS upgrade"
			return res
		}
		tlsConn, st, tlsDur, err := upgradeConnTLS(probeCtx, conn, host, cfg.ServerName, cfg.TLSSkipVerify)
		timing["tls_ms"] = RoundMS(tlsDur)
		if err != nil {
			res.LatencyMS = RoundMS(time.Since(start))
			res.ErrorMsg = TruncateString(fmt.Sprintf("smtp STARTTLS handshake failed: %v", err), 512)
			return res
		}
		conn = tlsConn
		br = bufio.NewReaderSize(conn, 8192)
		tlsWarn = applyTLSExpiry(&res, st, cfg.TLSWarnDays)

		// Per RFC 3207, re-issue EHLO after STARTTLS.
		if _, err := fmt.Fprintf(conn, "EHLO %s\r\n", helo); err != nil {
			res.LatencyMS = RoundMS(time.Since(start))
			res.ErrorMsg = TruncateString(fmt.Sprintf("smtp post-TLS EHLO write failed: %v", err), 512)
			return res
		}
		code, lines, err = readNumericReply(br)
		if err != nil {
			res.LatencyMS = RoundMS(time.Since(start))
			res.ErrorMsg = TruncateString(fmt.Sprintf("smtp post-TLS EHLO read failed: %v", err), 512)
			return res
		}
		res.StatusCode = code
		if code != 250 {
			res.LatencyMS = RoundMS(time.Since(start))
			res.ErrorMsg = TruncateString(fmt.Sprintf("smtp post-TLS EHLO failed with %d: %s", code, strings.Join(lines, " ")), 512)
			return res
		}
		meta["capabilities"] = lines
	}

	// 4. Optional AUTH PLAIN.
	if cfg.Username != "" {
		token := base64.StdEncoding.EncodeToString([]byte("\x00" + cfg.Username + "\x00" + cfg.Password))
		if _, err := fmt.Fprintf(conn, "AUTH PLAIN %s\r\n", token); err != nil {
			res.LatencyMS = RoundMS(time.Since(start))
			res.ErrorMsg = TruncateString(fmt.Sprintf("smtp write AUTH PLAIN failed: %v", err), 512)
			return res
		}
		code, lines, err = readNumericReply(br)
		if err != nil {
			res.LatencyMS = RoundMS(time.Since(start))
			res.ErrorMsg = TruncateString(fmt.Sprintf("smtp read AUTH reply failed: %v", err), 512)
			return res
		}
		res.StatusCode = code
		if code != 235 {
			res.LatencyMS = RoundMS(time.Since(start))
			res.ErrorMsg = TruncateString(fmt.Sprintf("smtp AUTH PLAIN failed with %d: %s", code, strings.Join(lines, " ")), 512)
			return res
		}
		meta["auth_checked"] = true
	}

	// 5. Clean QUIT (best effort).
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

// --- IMAP ---

type imapProber struct{}

func (p *imapProber) Type() domain.MonitorType { return domain.TypeIMAP }

func (p *imapProber) ValidateConfig(raw json.RawMessage) error {
	var cfg MailConfig
	if err := UnmarshalConfig(raw, &cfg); err != nil {
		return err
	}
	return validateMailConfig(cfg, false)
}

func (p *imapProber) Probe(ctx context.Context, raw json.RawMessage, timeout time.Duration, opts Options) Result {
	var cfg MailConfig
	if err := UnmarshalConfig(raw, &cfg); err != nil {
		return Result{OK: false, ErrorMsg: err.Error()}
	}
	if err := validateMailConfig(cfg, false); err != nil {
		return Result{OK: false, ErrorMsg: err.Error()}
	}

	mode, port := normalizeMailModeAndPort(cfg.Mode, cfg.Port, 143, 143, 993)
	host := strings.Trim(strings.TrimSpace(cfg.Host), "[]")

	timeout = EffectiveTimeout(timeout, opts.DefaultTimeout)
	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	if err := ValidateTargetHost(probeCtx, host, opts); err != nil {
		return Result{OK: false, ErrorMsg: err.Error()}
	}

	start := time.Now()
	meta := map[string]any{"host": host, "port": port, "mode": mode}
	conn, tlsState, timing, err := dialTCPOrTLS(probeCtx, host, port, mode == "tls", cfg.TLSSkipVerify, cfg.ServerName)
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

	// 1. Expect untagged "* OK" greeting.
	greeting, err := readLineTrimmed(br, 4096)
	if err != nil {
		res.LatencyMS = RoundMS(time.Since(start))
		res.ErrorMsg = TruncateString(fmt.Sprintf("imap read greeting failed: %v", err), 512)
		return res
	}
	meta["banner"] = TruncateString(greeting, 256)
	if !strings.HasPrefix(strings.ToUpper(greeting), "* OK") {
		res.LatencyMS = RoundMS(time.Since(start))
		res.ErrorMsg = TruncateString(fmt.Sprintf("imap expected '* OK' greeting, got: %s", greeting), 512)
		return res
	}

	// 2. Optional STARTTLS.
	if mode == "starttls" {
		if _, err := fmt.Fprintf(conn, "A001 STARTTLS\r\n"); err != nil {
			res.LatencyMS = RoundMS(time.Since(start))
			res.ErrorMsg = TruncateString(fmt.Sprintf("imap write STARTTLS failed: %v", err), 512)
			return res
		}
		reply, err := readIMAPTaggedReply(br, "A001")
		if err != nil {
			res.LatencyMS = RoundMS(time.Since(start))
			res.ErrorMsg = TruncateString(fmt.Sprintf("imap read STARTTLS reply failed: %v", err), 512)
			return res
		}
		if !strings.HasPrefix(strings.ToUpper(reply), "A001 OK") {
			res.LatencyMS = RoundMS(time.Since(start))
			res.ErrorMsg = TruncateString(fmt.Sprintf("imap STARTTLS rejected: %s", reply), 512)
			return res
		}
		if br.Buffered() > 0 {
			res.LatencyMS = RoundMS(time.Since(start))
			res.ErrorMsg = "imap unexpected buffered data before STARTTLS upgrade"
			return res
		}
		tlsConn, st, tlsDur, err := upgradeConnTLS(probeCtx, conn, host, cfg.ServerName, cfg.TLSSkipVerify)
		timing["tls_ms"] = RoundMS(tlsDur)
		if err != nil {
			res.LatencyMS = RoundMS(time.Since(start))
			res.ErrorMsg = TruncateString(fmt.Sprintf("imap STARTTLS handshake failed: %v", err), 512)
			return res
		}
		conn = tlsConn
		br = bufio.NewReaderSize(conn, 8192)
		tlsWarn = applyTLSExpiry(&res, st, cfg.TLSWarnDays)
	}

	// 3. Optional LOGIN.
	if cfg.Username != "" {
		user := imapQuote(cfg.Username)
		pass := imapQuote(cfg.Password)
		if _, err := fmt.Fprintf(conn, "A002 LOGIN %s %s\r\n", user, pass); err != nil {
			res.LatencyMS = RoundMS(time.Since(start))
			res.ErrorMsg = TruncateString(fmt.Sprintf("imap write LOGIN failed: %v", err), 512)
			return res
		}
		reply, err := readIMAPTaggedReply(br, "A002")
		if err != nil {
			res.LatencyMS = RoundMS(time.Since(start))
			res.ErrorMsg = TruncateString(fmt.Sprintf("imap read LOGIN reply failed: %v", err), 512)
			return res
		}
		if !strings.HasPrefix(strings.ToUpper(reply), "A002 OK") {
			res.LatencyMS = RoundMS(time.Since(start))
			res.ErrorMsg = TruncateString(fmt.Sprintf("imap LOGIN failed: %s", reply), 512)
			return res
		}
		meta["auth_checked"] = true
	}

	// 4. Clean LOGOUT (best effort).
	_, _ = fmt.Fprintf(conn, "A003 LOGOUT\r\n")
	_, _ = readIMAPTaggedReply(br, "A003")

	res.OK = true
	res.LatencyMS = RoundMS(time.Since(start))
	if tlsWarn {
		res.Degraded = true
		res.ErrorMsg = fmt.Sprintf("tls certificate expires in %d days", *res.TLSDaysLeft)
	}
	return res
}

func imapQuote(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	return `"` + s + `"`
}

func readIMAPTaggedReply(br *bufio.Reader, tag string) (string, error) {
	prefix := tag + " "
	for i := 0; i < 64; i++ {
		line, err := readLineTrimmed(br, 4096)
		if err != nil {
			return "", err
		}
		if strings.HasPrefix(line, prefix) {
			return line, nil
		}
	}
	return "", fmt.Errorf("too many untagged IMAP lines waiting for %s", tag)
}

// --- POP3 ---

type pop3Prober struct{}

func (p *pop3Prober) Type() domain.MonitorType { return domain.TypePOP3 }

func (p *pop3Prober) ValidateConfig(raw json.RawMessage) error {
	var cfg MailConfig
	if err := UnmarshalConfig(raw, &cfg); err != nil {
		return err
	}
	return validateMailConfig(cfg, false)
}

func (p *pop3Prober) Probe(ctx context.Context, raw json.RawMessage, timeout time.Duration, opts Options) Result {
	var cfg MailConfig
	if err := UnmarshalConfig(raw, &cfg); err != nil {
		return Result{OK: false, ErrorMsg: err.Error()}
	}
	if err := validateMailConfig(cfg, false); err != nil {
		return Result{OK: false, ErrorMsg: err.Error()}
	}

	mode, port := normalizeMailModeAndPort(cfg.Mode, cfg.Port, 110, 110, 995)
	host := strings.Trim(strings.TrimSpace(cfg.Host), "[]")

	timeout = EffectiveTimeout(timeout, opts.DefaultTimeout)
	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	if err := ValidateTargetHost(probeCtx, host, opts); err != nil {
		return Result{OK: false, ErrorMsg: err.Error()}
	}

	start := time.Now()
	meta := map[string]any{"host": host, "port": port, "mode": mode}
	conn, tlsState, timing, err := dialTCPOrTLS(probeCtx, host, port, mode == "tls", cfg.TLSSkipVerify, cfg.ServerName)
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

	// 1. Expect "+OK" greeting.
	greeting, err := readLineTrimmed(br, 4096)
	if err != nil {
		res.LatencyMS = RoundMS(time.Since(start))
		res.ErrorMsg = TruncateString(fmt.Sprintf("pop3 read greeting failed: %v", err), 512)
		return res
	}
	meta["banner"] = TruncateString(greeting, 256)
	if !strings.HasPrefix(greeting, "+OK") {
		res.LatencyMS = RoundMS(time.Since(start))
		res.ErrorMsg = TruncateString(fmt.Sprintf("pop3 expected '+OK' greeting, got: %s", greeting), 512)
		return res
	}

	// 2. Optional STLS upgrade.
	if mode == "starttls" {
		if _, err := fmt.Fprintf(conn, "STLS\r\n"); err != nil {
			res.LatencyMS = RoundMS(time.Since(start))
			res.ErrorMsg = TruncateString(fmt.Sprintf("pop3 write STLS failed: %v", err), 512)
			return res
		}
		reply, err := readLineTrimmed(br, 4096)
		if err != nil {
			res.LatencyMS = RoundMS(time.Since(start))
			res.ErrorMsg = TruncateString(fmt.Sprintf("pop3 read STLS reply failed: %v", err), 512)
			return res
		}
		if !strings.HasPrefix(reply, "+OK") {
			res.LatencyMS = RoundMS(time.Since(start))
			res.ErrorMsg = TruncateString(fmt.Sprintf("pop3 STLS rejected: %s", reply), 512)
			return res
		}
		if br.Buffered() > 0 {
			res.LatencyMS = RoundMS(time.Since(start))
			res.ErrorMsg = "pop3 unexpected buffered data before STLS upgrade"
			return res
		}
		tlsConn, st, tlsDur, err := upgradeConnTLS(probeCtx, conn, host, cfg.ServerName, cfg.TLSSkipVerify)
		timing["tls_ms"] = RoundMS(tlsDur)
		if err != nil {
			res.LatencyMS = RoundMS(time.Since(start))
			res.ErrorMsg = TruncateString(fmt.Sprintf("pop3 STLS handshake failed: %v", err), 512)
			return res
		}
		conn = tlsConn
		br = bufio.NewReaderSize(conn, 8192)
		tlsWarn = applyTLSExpiry(&res, st, cfg.TLSWarnDays)
	}

	// 3. Optional USER/PASS.
	if cfg.Username != "" {
		if _, err := fmt.Fprintf(conn, "USER %s\r\n", cfg.Username); err != nil {
			res.LatencyMS = RoundMS(time.Since(start))
			res.ErrorMsg = TruncateString(fmt.Sprintf("pop3 write USER failed: %v", err), 512)
			return res
		}
		reply, err := readLineTrimmed(br, 4096)
		if err != nil {
			res.LatencyMS = RoundMS(time.Since(start))
			res.ErrorMsg = TruncateString(fmt.Sprintf("pop3 read USER reply failed: %v", err), 512)
			return res
		}
		if !strings.HasPrefix(reply, "+OK") {
			res.LatencyMS = RoundMS(time.Since(start))
			res.ErrorMsg = TruncateString(fmt.Sprintf("pop3 USER failed: %s", reply), 512)
			return res
		}

		if _, err := fmt.Fprintf(conn, "PASS %s\r\n", cfg.Password); err != nil {
			res.LatencyMS = RoundMS(time.Since(start))
			res.ErrorMsg = TruncateString(fmt.Sprintf("pop3 write PASS failed: %v", err), 512)
			return res
		}
		reply, err = readLineTrimmed(br, 4096)
		if err != nil {
			res.LatencyMS = RoundMS(time.Since(start))
			res.ErrorMsg = TruncateString(fmt.Sprintf("pop3 read PASS reply failed: %v", err), 512)
			return res
		}
		if !strings.HasPrefix(reply, "+OK") {
			res.LatencyMS = RoundMS(time.Since(start))
			res.ErrorMsg = TruncateString(fmt.Sprintf("pop3 PASS failed: %s", reply), 512)
			return res
		}
		meta["auth_checked"] = true
	}

	// 4. Clean QUIT (best effort).
	_, _ = fmt.Fprintf(conn, "QUIT\r\n")
	_, _ = readLineTrimmed(br, 4096)

	res.OK = true
	res.LatencyMS = RoundMS(time.Since(start))
	if tlsWarn {
		res.Degraded = true
		res.ErrorMsg = fmt.Sprintf("tls certificate expires in %d days", *res.TLSDaysLeft)
	}
	return res
}

// --- Shared line/reply helpers (also reused by FTP) ---

func readLineTrimmed(br *bufio.Reader, maxLen int) (string, error) {
	line, err := br.ReadSlice('\n')
	if errors.Is(err, bufio.ErrBufferFull) {
		return "", fmt.Errorf("line exceeds buffer limit (%d bytes)", br.Size())
	}
	if err != nil {
		return "", err
	}
	if len(line) > maxLen {
		return "", fmt.Errorf("line exceeds %d bytes", maxLen)
	}
	return strings.TrimRight(string(line), "\r\n"), nil
}

// readNumericReply parses RFC 5321 (SMTP) and RFC 959 (FTP) single- or multi-line replies.
func readNumericReply(br *bufio.Reader) (int, []string, error) {
	var lines []string
	var finalCode int
	for i := 0; i < 128; i++ {
		line, err := readLineTrimmed(br, 4096)
		if err != nil {
			return 0, lines, err
		}
		if len(line) < 3 {
			return 0, lines, fmt.Errorf("malformed reply line: %q", line)
		}
		code, err := strconv.Atoi(line[:3])
		if err != nil {
			return 0, lines, fmt.Errorf("invalid reply code in %q", line)
		}
		if len(line) == 3 {
			lines = append(lines, "")
			return code, lines, nil
		}
		sep := line[3]
		text := line[4:]
		if sep == ' ' {
			lines = append(lines, text)
			if finalCode != 0 && code != finalCode {
				return code, lines, fmt.Errorf("mismatched multi-line reply code: %d vs %d", finalCode, code)
			}
			return code, lines, nil
		}
		if sep == '-' {
			if finalCode == 0 {
				finalCode = code
			}
			lines = append(lines, text)
			continue
		}
		return 0, lines, fmt.Errorf("unexpected reply separator %q in %q", sep, line)
	}
	return 0, lines, errors.New("reply exceeded maximum line count")
}
