package probe

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/gorilla/websocket"

	"anbo-alert/internal/domain"
)

const maxWSMessageBytes = 1 << 20 // 1 MB

type wsConfig struct {
	URL           string            `json:"url"`
	Headers       map[string]string `json:"headers"`
	Subprotocols  []string          `json:"subprotocols"`
	SendMessage   string            `json:"send_message"`
	ExpectMessage string            `json:"expect_message"`
	TLSSkipVerify bool              `json:"tls_skip_verify"`
	TLSWarnDays   int               `json:"tls_warn_days"`
}

type wsProber struct{}

func (p *wsProber) Type() domain.MonitorType { return domain.TypeWebSocket }

func (p *wsProber) ValidateConfig(raw json.RawMessage) error {
	var cfg wsConfig
	if err := UnmarshalConfig(raw, &cfg); err != nil {
		return err
	}
	u, err := url.Parse(strings.TrimSpace(cfg.URL))
	if err != nil {
		return fmt.Errorf("invalid url: %w", err)
	}
	if u.Scheme != "ws" && u.Scheme != "wss" {
		return errors.New("url scheme must be ws or wss")
	}
	if u.Hostname() == "" {
		return errors.New("url host is required")
	}
	if cfg.TLSWarnDays < 0 {
		return errors.New("tls_warn_days must be >= 0")
	}
	if err := validateExpectSyntax(cfg.ExpectMessage); err != nil {
		return err
	}
	if _, err := DecodePayload(cfg.SendMessage); err != nil {
		return fmt.Errorf("invalid send_message payload: %w", err)
	}
	return nil
}

func (p *wsProber) Probe(ctx context.Context, raw json.RawMessage, timeout time.Duration, opts Options) Result {
	var cfg wsConfig
	if err := UnmarshalConfig(raw, &cfg); err != nil {
		return Result{OK: false, ErrorMsg: err.Error()}
	}
	if err := p.ValidateConfig(raw); err != nil {
		return Result{OK: false, ErrorMsg: err.Error()}
	}

	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	u, err := url.Parse(strings.TrimSpace(cfg.URL))
	if err != nil {
		return Result{OK: false, ErrorMsg: err.Error()}
	}
	if err := ValidateTargetHost(probeCtx, u.Hostname(), opts); err != nil {
		return Result{OK: false, ErrorMsg: err.Error()}
	}

	reqHeaders := make(http.Header, len(cfg.Headers))
	for k, v := range cfg.Headers {
		reqHeaders.Set(k, v)
	}

	dialer := websocket.Dialer{
		HandshakeTimeout: timeout,
		Subprotocols:     cfg.Subprotocols,
		NetDialContext:   safeDialContext(opts),
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: cfg.TLSSkipVerify,
			ServerName:         u.Hostname(),
		},
	}

	start := time.Now()
	conn, resp, err := dialer.DialContext(probeCtx, u.String(), reqHeaders)
	handshakeDur := time.Since(start)
	statusCode := 0
	if resp != nil {
		statusCode = resp.StatusCode
		if resp.Body != nil {
			_ = resp.Body.Close()
		}
	}
	if err != nil {
		return Result{
			OK:         false,
			LatencyMS:  RoundMS(handshakeDur),
			StatusCode: statusCode,
			Timing: map[string]float64{
				"handshake_ms": RoundMS(handshakeDur),
				"total_ms":     RoundMS(handshakeDur),
			},
			Meta: map[string]any{
				"url": u.String(),
			},
			ErrorMsg: fmt.Sprintf("websocket dial failed: %s", TruncateString(err.Error(), 450)),
		}
	}

	defer func() {
		_ = conn.WriteControl(
			websocket.CloseMessage,
			websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""),
			time.Now().Add(time.Second),
		)
		_ = conn.Close()
	}()

	conn.SetReadLimit(maxWSMessageBytes)
	deadline := time.Now().Add(timeout)
	if dl, ok := probeCtx.Deadline(); ok {
		deadline = dl
	}
	_ = conn.SetReadDeadline(deadline)
	_ = conn.SetWriteDeadline(deadline)

	meta := map[string]any{
		"url":         u.String(),
		"subprotocol": conn.Subprotocol(),
	}

	res := Result{
		OK:         true,
		StatusCode: statusCode,
		Meta:       meta,
	}

	var tlsWarn bool
	if u.Scheme == "wss" {
		if tlsConn, ok := conn.UnderlyingConn().(*tls.Conn); ok {
			expAt, daysLeft, tlsMeta, warn := ParseTLSExpiry(tlsConn.ConnectionState(), cfg.TLSWarnDays)
			res.TLSExpiresAt = expAt
			res.TLSDaysLeft = daysLeft
			for k, v := range tlsMeta {
				meta[k] = v
			}
			tlsWarn = warn
		}
	}

	if cfg.SendMessage != "" {
		msgType := websocket.TextMessage
		if strings.HasPrefix(cfg.SendMessage, "hex:") {
			msgType = websocket.BinaryMessage
		}
		payload, err := DecodePayload(cfg.SendMessage)
		if err != nil {
			total := time.Since(start)
			res.OK = false
			res.LatencyMS = RoundMS(total)
			res.Timing = map[string]float64{
				"handshake_ms": RoundMS(handshakeDur),
				"total_ms":     RoundMS(total),
			}
			res.ErrorMsg = fmt.Sprintf("invalid send_message payload: %v", err)
			return res
		}
		if err := conn.WriteMessage(msgType, payload); err != nil {
			total := time.Since(start)
			res.OK = false
			res.LatencyMS = RoundMS(total)
			res.Timing = map[string]float64{
				"handshake_ms": RoundMS(handshakeDur),
				"total_ms":     RoundMS(total),
			}
			res.ErrorMsg = fmt.Sprintf("websocket send failed: %s", TruncateString(err.Error(), 400))
			return res
		}
		meta["sent_bytes"] = len(payload)
	}

	if cfg.ExpectMessage != "" {
		msgType, msg, err := conn.ReadMessage()
		if err != nil {
			total := time.Since(start)
			res.OK = false
			res.LatencyMS = RoundMS(total)
			res.Timing = map[string]float64{
				"handshake_ms": RoundMS(handshakeDur),
				"total_ms":     RoundMS(total),
			}
			res.ErrorMsg = fmt.Sprintf("websocket read failed: %s", TruncateString(err.Error(), 400))
			return res
		}
		meta["received_bytes"] = len(msg)
		meta["received_preview"] = formatPreview(msg, msgType == websocket.BinaryMessage || strings.HasPrefix(cfg.ExpectMessage, "hex:"), 512)
		matched, err := matchRichExpect(msg, cfg.ExpectMessage)
		if err != nil {
			total := time.Since(start)
			res.OK = false
			res.LatencyMS = RoundMS(total)
			res.Timing = map[string]float64{
				"handshake_ms": RoundMS(handshakeDur),
				"total_ms":     RoundMS(total),
			}
			res.ErrorMsg = err.Error()
			return res
		}
		if !matched {
			total := time.Since(start)
			res.OK = false
			res.LatencyMS = RoundMS(total)
			res.Timing = map[string]float64{
				"handshake_ms": RoundMS(handshakeDur),
				"total_ms":     RoundMS(total),
			}
			res.ErrorMsg = fmt.Sprintf("received message did not match expect %q", TruncateString(cfg.ExpectMessage, 128))
			return res
		}
	}

	total := time.Since(start)
	res.LatencyMS = RoundMS(total)
	res.Timing = map[string]float64{
		"handshake_ms": RoundMS(handshakeDur),
		"total_ms":     RoundMS(total),
	}
	if tlsWarn && res.TLSDaysLeft != nil {
		res.Degraded = true
		res.ErrorMsg = fmt.Sprintf("TLS certificate expires in %d days", *res.TLSDaysLeft)
	}
	return res
}
