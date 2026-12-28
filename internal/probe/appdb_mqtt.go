package probe

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"anbo-alert/internal/domain"
)

const (
	mqttPktConnect    byte = 1
	mqttPktConnAck    byte = 2
	mqttPktPublish    byte = 3
	mqttPktPubAck     byte = 4
	mqttPktPingReq    byte = 12
	mqttPktPingResp   byte = 13
	mqttPktDisconnect byte = 14
)

// MQTTConfig configures a pure-stdlib MQTT 3.1.1 wire probe over TCP or TLS.
type MQTTConfig struct {
	Host           string `json:"host"`
	Port           int    `json:"port,omitempty"`
	TLS            bool   `json:"tls,omitempty"`
	TLSSkipVerify  bool   `json:"tls_skip_verify,omitempty"`
	ServerName     string `json:"server_name,omitempty"`
	ClientID       string `json:"client_id,omitempty"`
	Username       string `json:"username,omitempty"`
	Password       string `json:"password,omitempty"`
	KeepAliveSec   int    `json:"keep_alive_sec,omitempty"`
	PublishTopic   string `json:"publish_topic,omitempty"`
	PublishPayload string `json:"publish_payload,omitempty"`
	TLSWarnDays    int    `json:"tls_warn_days,omitempty"`
}

type mqttProber struct{}

func (p *mqttProber) Type() domain.MonitorType { return domain.TypeMQTT }

func (p *mqttProber) effectivePort(cfg MQTTConfig) int {
	if cfg.Port > 0 {
		return cfg.Port
	}
	if cfg.TLS {
		return 8883
	}
	return 1883
}

func (p *mqttProber) ValidateConfig(raw json.RawMessage) error {
	var cfg MQTTConfig
	if err := UnmarshalConfig(raw, &cfg); err != nil {
		return err
	}
	if strings.TrimSpace(cfg.Host) == "" {
		return errors.New("host is required")
	}
	if cfg.Port < 0 || cfg.Port > 65535 {
		return errors.New("port must be between 1 and 65535")
	}
	if cfg.KeepAliveSec < 0 || cfg.KeepAliveSec > 65535 {
		return errors.New("keep_alive_sec must be between 0 and 65535")
	}
	// MQTT 3.1.1 [MQTT-3.1.2-22]: Password flag requires Username flag.
	if cfg.Password != "" && cfg.Username == "" {
		return errors.New("username is required when password is set for MQTT 3.1.1")
	}
	if len(cfg.ClientID) > 65535 || len(cfg.Username) > 65535 || len(cfg.Password) > 65535 {
		return errors.New("mqtt string field exceeds 65535 bytes")
	}
	if cfg.PublishTopic != "" {
		if strings.ContainsAny(cfg.PublishTopic, "+#\x00") {
			return errors.New("publish_topic cannot contain wildcards (+, #) or NUL bytes")
		}
		if len(cfg.PublishTopic) > 65535 {
			return errors.New("publish_topic exceeds 65535 bytes")
		}
	}
	if cfg.TLSWarnDays < 0 {
		return errors.New("tls_warn_days cannot be negative")
	}
	return nil
}

func (p *mqttProber) Probe(ctx context.Context, raw json.RawMessage, timeout time.Duration, opts Options) Result {
	var cfg MQTTConfig
	if err := UnmarshalConfig(raw, &cfg); err != nil {
		return Result{OK: false, ErrorMsg: err.Error()}
	}
	if err := p.ValidateConfig(raw); err != nil {
		return Result{OK: false, ErrorMsg: err.Error()}
	}

	timeout = EffectiveTimeout(timeout, opts.DefaultTimeout)
	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	host := strings.Trim(strings.TrimSpace(cfg.Host), "[]")
	port := p.effectivePort(cfg)
	if err := ValidateTargetHost(probeCtx, host, opts); err != nil {
		return Result{OK: false, ErrorMsg: err.Error()}
	}

	clientID := cfg.ClientID
	if clientID == "" {
		var rnd [4]byte
		_, _ = rand.Read(rnd[:])
		clientID = "anbo-probe-" + hex.EncodeToString(rnd[:])
	}
	keepAlive := cfg.KeepAliveSec
	if keepAlive <= 0 {
		keepAlive = 15
	}

	start := time.Now()
	timing := map[string]float64{}
	meta := map[string]any{
		"host":      host,
		"port":      port,
		"tls":       cfg.TLS,
		"client_id": clientID,
		"protocol":  "MQTT/3.1.1",
	}

	conn, tlsState, dialTiming, err := dialTCPOrTLS(probeCtx, host, port, cfg.TLS, cfg.TLSSkipVerify, cfg.ServerName)
	for k, v := range dialTiming {
		timing[k] = v
	}
	if err != nil {
		return Result{
			OK:        false,
			LatencyMS: RoundMS(time.Since(start)),
			Timing:    timing,
			Meta:      meta,
			ErrorMsg:  TruncateString(err.Error(), 512),
		}
	}
	defer conn.Close()

	if deadline, ok := probeCtx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	stopCancel := context.AfterFunc(probeCtx, func() { _ = conn.Close() })
	defer stopCancel()

	res := Result{
		Timing: timing,
		Meta:   meta,
	}
	var tlsWarn bool
	if cfg.TLS && tlsState != nil {
		var tlsMeta map[string]any
		res.TLSExpiresAt, res.TLSDaysLeft, tlsMeta, tlsWarn = ParseTLSExpiry(*tlsState, cfg.TLSWarnDays)
		for k, v := range tlsMeta {
			meta[k] = v
		}
	}

	// 1. Send CONNECT and verify CONNACK.
	connStart := time.Now()
	connectPkt, err := mqttBuildConnect(clientID, cfg.Username, cfg.Password, uint16(keepAlive))
	if err != nil {
		res.LatencyMS = RoundMS(time.Since(start))
		res.ErrorMsg = TruncateString(err.Error(), 512)
		return res
	}
	if _, err := conn.Write(connectPkt); err != nil {
		res.LatencyMS = RoundMS(time.Since(start))
		res.ErrorMsg = TruncateString(fmt.Sprintf("mqtt write CONNECT failed: %v", err), 512)
		return res
	}
	pktType, flags, body, err := mqttReadPacket(conn, 1024)
	timing["connect_ms"] = RoundMS(time.Since(connStart))
	if err != nil {
		res.LatencyMS = RoundMS(time.Since(start))
		res.ErrorMsg = TruncateString(fmt.Sprintf("mqtt read CONNACK failed: %v", err), 512)
		return res
	}
	if pktType != mqttPktConnAck || flags != 0 || len(body) != 2 {
		res.LatencyMS = RoundMS(time.Since(start))
		res.ErrorMsg = fmt.Sprintf("mqtt unexpected packet waiting for CONNACK: type=%d flags=%d len=%d", pktType, flags, len(body))
		return res
	}
	meta["session_present"] = (body[0] & 0x01) != 0
	rc := body[1]
	meta["connack_code"] = int(rc)
	res.StatusCode = int(rc)
	if rc != 0 {
		res.LatencyMS = RoundMS(time.Since(start))
		res.ErrorMsg = fmt.Sprintf("mqtt CONNACK rejected (code %d): %s", rc, mqttConnAckReason(rc))
		return res
	}

	// 2. Send PINGREQ and verify PINGRESP.
	pingStart := time.Now()
	if _, err := conn.Write([]byte{mqttPktPingReq << 4, 0x00}); err != nil {
		res.LatencyMS = RoundMS(time.Since(start))
		res.ErrorMsg = TruncateString(fmt.Sprintf("mqtt write PINGREQ failed: %v", err), 512)
		return res
	}
	pktType, _, body, err = mqttReadPacket(conn, 1024)
	timing["ping_ms"] = RoundMS(time.Since(pingStart))
	if err != nil {
		res.LatencyMS = RoundMS(time.Since(start))
		res.ErrorMsg = TruncateString(fmt.Sprintf("mqtt read PINGRESP failed: %v", err), 512)
		return res
	}
	if pktType != mqttPktPingResp || len(body) != 0 {
		res.LatencyMS = RoundMS(time.Since(start))
		res.ErrorMsg = fmt.Sprintf("mqtt unexpected packet waiting for PINGRESP: type=%d len=%d", pktType, len(body))
		return res
	}

	// 3. Optional QoS 1 PUBLISH and verify PUBACK.
	if cfg.PublishTopic != "" {
		const packetID uint16 = 1
		pubStart := time.Now()
		pubPkt, err := mqttBuildPublishQoS1(cfg.PublishTopic, []byte(cfg.PublishPayload), packetID)
		if err != nil {
			res.LatencyMS = RoundMS(time.Since(start))
			res.ErrorMsg = TruncateString(err.Error(), 512)
			return res
		}
		if _, err := conn.Write(pubPkt); err != nil {
			res.LatencyMS = RoundMS(time.Since(start))
			res.ErrorMsg = TruncateString(fmt.Sprintf("mqtt write PUBLISH failed: %v", err), 512)
			return res
		}
		pktType, _, body, err = mqttReadPacket(conn, 1024)
		timing["publish_ms"] = RoundMS(time.Since(pubStart))
		if err != nil {
			res.LatencyMS = RoundMS(time.Since(start))
			res.ErrorMsg = TruncateString(fmt.Sprintf("mqtt read PUBACK failed: %v", err), 512)
			return res
		}
		if pktType != mqttPktPubAck || len(body) != 2 {
			res.LatencyMS = RoundMS(time.Since(start))
			res.ErrorMsg = fmt.Sprintf("mqtt unexpected packet waiting for PUBACK: type=%d len=%d", pktType, len(body))
			return res
		}
		ackID := binary.BigEndian.Uint16(body)
		if ackID != packetID {
			res.LatencyMS = RoundMS(time.Since(start))
			res.ErrorMsg = fmt.Sprintf("mqtt PUBACK packet id mismatch: got %d, expected %d", ackID, packetID)
			return res
		}
		meta["publish_topic"] = cfg.PublishTopic
		meta["publish_acked"] = true
	}

	// 4. Clean DISCONNECT (best effort).
	_, _ = conn.Write([]byte{mqttPktDisconnect << 4, 0x00})

	res.OK = true
	res.LatencyMS = RoundMS(time.Since(start))
	if tlsWarn {
		res.Degraded = true
		res.ErrorMsg = fmt.Sprintf("tls certificate expires in %d days", *res.TLSDaysLeft)
	}
	return res
}

func mqttBuildConnect(clientID, username, password string, keepAlive uint16) ([]byte, error) {
	var body bytes.Buffer
	// Variable header: Protocol Name "MQTT", Level 4 (3.1.1), Connect Flags, Keep Alive.
	if err := mqttWriteString(&body, "MQTT"); err != nil {
		return nil, err
	}
	body.WriteByte(0x04) // MQTT 3.1.1

	var connectFlags byte = 0x02 // Clean Session
	if username != "" {
		connectFlags |= 0x80
		if password != "" {
			connectFlags |= 0x40
		}
	}
	body.WriteByte(connectFlags)
	var ka [2]byte
	binary.BigEndian.PutUint16(ka[:], keepAlive)
	body.Write(ka[:])

	// Payload: ClientID, optional Username, optional Password.
	if err := mqttWriteString(&body, clientID); err != nil {
		return nil, err
	}
	if username != "" {
		if err := mqttWriteString(&body, username); err != nil {
			return nil, err
		}
		if password != "" {
			if err := mqttWriteString(&body, password); err != nil {
				return nil, err
			}
		}
	}
	return mqttEncodePacket(mqttPktConnect, 0x00, body.Bytes())
}

func mqttBuildPublishQoS1(topic string, payload []byte, packetID uint16) ([]byte, error) {
	var body bytes.Buffer
	if err := mqttWriteString(&body, topic); err != nil {
		return nil, err
	}
	var pid [2]byte
	binary.BigEndian.PutUint16(pid[:], packetID)
	body.Write(pid[:])
	body.Write(payload)
	// Fixed header flags 0x02 => QoS 1, DUP=0, RETAIN=0.
	return mqttEncodePacket(mqttPktPublish, 0x02, body.Bytes())
}

func mqttWriteString(buf *bytes.Buffer, s string) error {
	if len(s) > 65535 {
		return fmt.Errorf("mqtt string length %d exceeds 65535", len(s))
	}
	var ln [2]byte
	binary.BigEndian.PutUint16(ln[:], uint16(len(s)))
	buf.Write(ln[:])
	buf.WriteString(s)
	return nil
}

func mqttEncodePacket(pktType, flags byte, body []byte) ([]byte, error) {
	rem := len(body)
	if rem > 268435455 {
		return nil, errors.New("mqtt packet exceeds maximum remaining length")
	}
	var out bytes.Buffer
	out.Grow(5 + rem)
	out.WriteByte((pktType << 4) | (flags & 0x0F))
	for {
		encoded := byte(rem % 128)
		rem /= 128
		if rem > 0 {
			encoded |= 0x80
		}
		out.WriteByte(encoded)
		if rem == 0 {
			break
		}
	}
	out.Write(body)
	return out.Bytes(), nil
}

func mqttReadPacket(r io.Reader, maxLen int) (pktType, flags byte, body []byte, err error) {
	var hdr [1]byte
	if _, err = io.ReadFull(r, hdr[:]); err != nil {
		return 0, 0, nil, err
	}
	pktType = hdr[0] >> 4
	flags = hdr[0] & 0x0F

	// Decode variable-length Remaining Length (up to 4 bytes).
	multiplier := 1
	remLen := 0
	var b [1]byte
	for i := 0; i < 4; i++ {
		if _, err = io.ReadFull(r, b[:]); err != nil {
			return 0, 0, nil, err
		}
		remLen += int(b[0]&0x7F) * multiplier
		if (b[0] & 0x80) == 0 {
			break
		}
		if i == 3 {
			return 0, 0, nil, errors.New("malformed mqtt remaining length")
		}
		multiplier *= 128
	}
	if remLen > maxLen {
		return 0, 0, nil, fmt.Errorf("mqtt packet too large: %d bytes", remLen)
	}
	if remLen > 0 {
		body = make([]byte, remLen)
		if _, err = io.ReadFull(r, body); err != nil {
			return 0, 0, nil, err
		}
	}
	return pktType, flags, body, nil
}

func mqttConnAckReason(code byte) string {
	switch code {
	case 0:
		return "accepted"
	case 1:
		return "unacceptable protocol version"
	case 2:
		return "identifier rejected"
	case 3:
		return "server unavailable"
	case 4:
		return "bad username or password"
	case 5:
		return "not authorized"
	default:
		return "unknown reason"
	}
}

// dialTCPOrTLS is a shared helper for TCP and direct-TLS protocol probes.
func dialTCPOrTLS(ctx context.Context, host string, port int, useTLS, skipVerify bool, serverName string) (net.Conn, *tls.ConnectionState, map[string]float64, error) {
	timing := map[string]float64{}
	addr := FormatHostPort(host, port)
	dialer := &net.Dialer{}

	dialStart := time.Now()
	rawConn, err := dialer.DialContext(ctx, "tcp", addr)
	timing["dial_ms"] = RoundMS(time.Since(dialStart))
	if err != nil {
		return nil, nil, timing, fmt.Errorf("dial %s failed: %w", addr, err)
	}
	if !useTLS {
		return rawConn, nil, timing, nil
	}

	tlsConn, state, tlsDur, err := upgradeConnTLS(ctx, rawConn, host, serverName, skipVerify)
	timing["tls_ms"] = RoundMS(tlsDur)
	if err != nil {
		_ = rawConn.Close()
		return nil, nil, timing, fmt.Errorf("tls handshake %s failed: %w", addr, err)
	}
	return tlsConn, state, timing, nil
}

func upgradeConnTLS(ctx context.Context, rawConn net.Conn, host, serverName string, skipVerify bool) (*tls.Conn, *tls.ConnectionState, time.Duration, error) {
	sni := strings.TrimSpace(serverName)
	if sni == "" {
		sni = host
	}
	tlsCfg := &tls.Config{
		InsecureSkipVerify: skipVerify,
		ServerName:         sni,
		MinVersion:         tls.VersionTLS12,
	}
	tlsStart := time.Now()
	tlsConn := tls.Client(rawConn, tlsCfg)
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return nil, nil, time.Since(tlsStart), err
	}
	st := tlsConn.ConnectionState()
	return tlsConn, &st, time.Since(tlsStart), nil
}
