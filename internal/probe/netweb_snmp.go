package probe

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/gosnmp/gosnmp"

	"anbo-alert/internal/domain"
)

const defaultSNMPOID = "1.3.6.1.2.1.1.3.0" // sysUpTime.0

var snmpOIDRegex = regexp.MustCompile(`^\.?[0-9]+(\.[0-9]+)*$`)

type snmpConfig struct {
	Host        string   `json:"host"`
	Port        int      `json:"port"`
	Version     string   `json:"version"` // 1 | 2c | 3
	Community   string   `json:"community"`
	V3Username  string   `json:"v3_username"`
	V3AuthProto string   `json:"v3_auth_proto"` // MD5 | SHA | SHA256 | SHA512 | NONE
	V3AuthPass  string   `json:"v3_auth_pass"`
	V3PrivProto string   `json:"v3_priv_proto"` // DES | AES | AES256 | NONE
	V3PrivPass  string   `json:"v3_priv_pass"`
	OIDs        []string `json:"oids"`
	Expect      string   `json:"expect"`
	MinValue    *float64 `json:"min_value"`
	MaxValue    *float64 `json:"max_value"`
}

type snmpProber struct{}

func (p *snmpProber) Type() domain.MonitorType { return domain.TypeSNMP }

func (p *snmpProber) ValidateConfig(raw json.RawMessage) error {
	var cfg snmpConfig
	if err := UnmarshalConfig(raw, &cfg); err != nil {
		return err
	}
	if strings.TrimSpace(cfg.Host) == "" {
		return errors.New("host is required")
	}
	if cfg.Port < 0 || cfg.Port > 65535 {
		return errors.New("port must be between 1 and 65535")
	}
	ver := strings.ToLower(strings.TrimSpace(cfg.Version))
	switch ver {
	case "", "1", "2c":
	case "3":
		if strings.TrimSpace(cfg.V3Username) == "" {
			return errors.New("v3_username is required for SNMPv3")
		}
		authProto, err := parseSNMPAuthProto(cfg.V3AuthProto)
		if err != nil {
			return err
		}
		privProto, err := parseSNMPPrivProto(cfg.V3PrivProto)
		if err != nil {
			return err
		}
		if authProto != gosnmp.NoAuth && cfg.V3AuthPass == "" {
			return errors.New("v3_auth_pass is required when v3_auth_proto is enabled")
		}
		if privProto != gosnmp.NoPriv {
			if authProto == gosnmp.NoAuth {
				return errors.New("v3_auth_proto is required when v3_priv_proto is enabled")
			}
			if cfg.V3PrivPass == "" {
				return errors.New("v3_priv_pass is required when v3_priv_proto is enabled")
			}
		}
	default:
		return fmt.Errorf("unsupported snmp version %q (use 1, 2c, or 3)", cfg.Version)
	}
	for _, oid := range cfg.OIDs {
		oid = strings.TrimSpace(oid)
		if !snmpOIDRegex.MatchString(oid) {
			return fmt.Errorf("invalid oid %q", oid)
		}
	}
	if cfg.MinValue != nil && cfg.MaxValue != nil && *cfg.MinValue > *cfg.MaxValue {
		return errors.New("min_value must be <= max_value")
	}
	if err := validateExpectSyntax(cfg.Expect); err != nil {
		return err
	}
	return nil
}

func parseSNMPAuthProto(s string) (gosnmp.SnmpV3AuthProtocol, error) {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "", "NONE", "NOAUTH":
		return gosnmp.NoAuth, nil
	case "MD5":
		return gosnmp.MD5, nil
	case "SHA":
		return gosnmp.SHA, nil
	case "SHA256":
		return gosnmp.SHA256, nil
	case "SHA512":
		return gosnmp.SHA512, nil
	default:
		return gosnmp.NoAuth, fmt.Errorf("unsupported v3_auth_proto %q", s)
	}
}

func parseSNMPPrivProto(s string) (gosnmp.SnmpV3PrivProtocol, error) {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "", "NONE", "NOPRIV":
		return gosnmp.NoPriv, nil
	case "DES":
		return gosnmp.DES, nil
	case "AES":
		return gosnmp.AES, nil
	case "AES256":
		return gosnmp.AES256, nil
	default:
		return gosnmp.NoPriv, fmt.Errorf("unsupported v3_priv_proto %q", s)
	}
}

func (p *snmpProber) Probe(ctx context.Context, raw json.RawMessage, timeout time.Duration, opts Options) Result {
	var cfg snmpConfig
	if err := UnmarshalConfig(raw, &cfg); err != nil {
		return Result{OK: false, ErrorMsg: err.Error()}
	}
	if err := p.ValidateConfig(raw); err != nil {
		return Result{OK: false, ErrorMsg: err.Error()}
	}

	host := strings.Trim(strings.TrimSpace(cfg.Host), "[]")
	port := cfg.Port
	if port == 0 {
		port = 161
	}
	verStr := strings.ToLower(strings.TrimSpace(cfg.Version))
	if verStr == "" {
		verStr = "2c"
	}
	oids := make([]string, 0, len(cfg.OIDs))
	for _, o := range cfg.OIDs {
		oids = append(oids, strings.TrimSpace(o))
	}
	if len(oids) == 0 {
		oids = []string{defaultSNMPOID}
	}

	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	ips, err := resolveSafeIPs(probeCtx, host, opts)
	if err != nil {
		return Result{OK: false, ErrorMsg: err.Error()}
	}
	targetIP := ips[0].String()

	client := &gosnmp.GoSNMP{
		Target:    targetIP,
		Port:      uint16(port),
		Transport: "udp",
		Timeout:   timeout,
		Retries:   1,
		Context:   probeCtx,
	}

	switch verStr {
	case "1":
		client.Version = gosnmp.Version1
		client.Community = cfg.Community
		if client.Community == "" {
			client.Community = "public"
		}
	case "2c":
		client.Version = gosnmp.Version2c
		client.Community = cfg.Community
		if client.Community == "" {
			client.Community = "public"
		}
	case "3":
		authProto, err := parseSNMPAuthProto(cfg.V3AuthProto)
		if err != nil {
			return Result{OK: false, ErrorMsg: err.Error()}
		}
		privProto, err := parseSNMPPrivProto(cfg.V3PrivProto)
		if err != nil {
			return Result{OK: false, ErrorMsg: err.Error()}
		}
		flags := gosnmp.NoAuthNoPriv
		if authProto != gosnmp.NoAuth && privProto != gosnmp.NoPriv {
			flags = gosnmp.AuthPriv
		} else if authProto != gosnmp.NoAuth {
			flags = gosnmp.AuthNoPriv
		}
		client.Version = gosnmp.Version3
		client.SecurityModel = gosnmp.UserSecurityModel
		client.MsgFlags = flags
		client.SecurityParameters = &gosnmp.UsmSecurityParameters{
			UserName:                 cfg.V3Username,
			AuthenticationProtocol:   authProto,
			AuthenticationPassphrase: cfg.V3AuthPass,
			PrivacyProtocol:          privProto,
			PrivacyPassphrase:        cfg.V3PrivPass,
		}
	}

	meta := map[string]any{
		"host":        host,
		"resolved_ip": targetIP,
		"port":        port,
		"version":     verStr,
	}

	start := time.Now()
	if err := client.Connect(); err != nil {
		total := time.Since(start)
		return Result{
			OK:        false,
			LatencyMS: RoundMS(total),
			Timing:    map[string]float64{"total_ms": RoundMS(total)},
			Meta:      meta,
			ErrorMsg:  fmt.Sprintf("snmp connect failed: %s", TruncateString(err.Error(), 400)),
		}
	}
	if client.Conn != nil {
		defer client.Conn.Close()
	}

	pkt, err := client.Get(oids)
	total := time.Since(start)
	timing := map[string]float64{"total_ms": RoundMS(total)}
	if err != nil {
		return Result{
			OK:        false,
			LatencyMS: RoundMS(total),
			Timing:    timing,
			Meta:      meta,
			ErrorMsg:  fmt.Sprintf("snmp get failed: %s", TruncateString(err.Error(), 400)),
		}
	}
	if pkt.Error != gosnmp.NoError {
		return Result{
			OK:        false,
			LatencyMS: RoundMS(total),
			Timing:    timing,
			Meta:      meta,
			ErrorMsg:  fmt.Sprintf("snmp error: %s (index %d)", pkt.Error.String(), pkt.ErrorIndex),
		}
	}

	values := make(map[string]any, len(pkt.Variables))
	strValues := make([]string, 0, len(pkt.Variables))
	rawBytesList := make([][]byte, 0, len(pkt.Variables))
	numValues := make([]float64, 0, len(pkt.Variables))

	for _, v := range pkt.Variables {
		name := strings.TrimPrefix(v.Name, ".")
		switch v.Type {
		case gosnmp.NoSuchObject:
			return Result{
				OK:        false,
				LatencyMS: RoundMS(total),
				Timing:    timing,
				Meta:      meta,
				ErrorMsg:  fmt.Sprintf("snmp oid %s: noSuchObject", name),
			}
		case gosnmp.NoSuchInstance:
			return Result{
				OK:        false,
				LatencyMS: RoundMS(total),
				Timing:    timing,
				Meta:      meta,
				ErrorMsg:  fmt.Sprintf("snmp oid %s: noSuchInstance", name),
			}
		case gosnmp.EndOfMibView:
			return Result{
				OK:        false,
				LatencyMS: RoundMS(total),
				Timing:    timing,
				Meta:      meta,
				ErrorMsg:  fmt.Sprintf("snmp oid %s: endOfMibView", name),
			}
		}

		val, rawBytes, num, isNum := formatSNMPValue(v)
		values[name] = val
		strVal := fmt.Sprint(val)
		strValues = append(strValues, strVal)
		rawBytesList = append(rawBytesList, rawBytes)
		if isNum {
			numValues = append(numValues, num)
		}
	}
	meta["oids"] = values

	if cfg.Expect != "" {
		matched := false
		for i, s := range strValues {
			data := []byte(s)
			if strings.HasPrefix(cfg.Expect, "hex:") && len(rawBytesList[i]) > 0 {
				data = rawBytesList[i]
			}
			ok, err := matchRichExpect(data, cfg.Expect)
			if err != nil {
				return Result{
					OK:        false,
					LatencyMS: RoundMS(total),
					Timing:    timing,
					Meta:      meta,
					ErrorMsg:  err.Error(),
				}
			}
			if ok {
				matched = true
				break
			}
		}
		if !matched {
			return Result{
				OK:        false,
				LatencyMS: RoundMS(total),
				Timing:    timing,
				Meta:      meta,
				ErrorMsg:  fmt.Sprintf("snmp value did not match expect %q", TruncateString(cfg.Expect, 128)),
			}
		}
	}

	if cfg.MinValue != nil || cfg.MaxValue != nil {
		if len(numValues) == 0 {
			return Result{
				OK:        false,
				LatencyMS: RoundMS(total),
				Timing:    timing,
				Meta:      meta,
				ErrorMsg:  "no numeric SNMP value returned for min_value/max_value comparison",
			}
		}
		for _, num := range numValues {
			if cfg.MinValue != nil && num < *cfg.MinValue {
				return Result{
					OK:        false,
					LatencyMS: RoundMS(total),
					Timing:    timing,
					Meta:      meta,
					ErrorMsg:  fmt.Sprintf("snmp value %g is below min_value %g", num, *cfg.MinValue),
				}
			}
			if cfg.MaxValue != nil && num > *cfg.MaxValue {
				return Result{
					OK:        false,
					LatencyMS: RoundMS(total),
					Timing:    timing,
					Meta:      meta,
					ErrorMsg:  fmt.Sprintf("snmp value %g exceeds max_value %g", num, *cfg.MaxValue),
				}
			}
		}
	}

	return Result{
		OK:        true,
		LatencyMS: RoundMS(total),
		Timing:    timing,
		Meta:      meta,
	}
}

func formatSNMPValue(v gosnmp.SnmpPDU) (val any, rawBytes []byte, num float64, isNum bool) {
	switch v.Type {
	case gosnmp.OctetString:
		if b, ok := v.Value.([]byte); ok {
			return formatPreview(b, false, 512), b, 0, false
		}
		s := fmt.Sprint(v.Value)
		return s, []byte(s), 0, false
	case gosnmp.OpaqueFloat:
		if f, ok := v.Value.(float32); ok {
			return float64(f), nil, float64(f), true
		}
		s := fmt.Sprint(v.Value)
		if f, err := strconv.ParseFloat(s, 64); err == nil {
			return f, nil, f, true
		}
		return s, []byte(s), 0, false
	case gosnmp.OpaqueDouble:
		if f, ok := v.Value.(float64); ok {
			return f, nil, f, true
		}
		s := fmt.Sprint(v.Value)
		if f, err := strconv.ParseFloat(s, 64); err == nil {
			return f, nil, f, true
		}
		return s, []byte(s), 0, false
	case gosnmp.Integer, gosnmp.Counter32, gosnmp.Gauge32, gosnmp.TimeTicks, gosnmp.Counter64:
		bi := gosnmp.ToBigInt(v.Value)
		f, _ := new(big.Float).SetInt(bi).Float64()
		if bi.IsInt64() {
			return bi.Int64(), nil, f, true
		}
		if bi.IsUint64() {
			return bi.Uint64(), nil, f, true
		}
		return bi.String(), nil, f, true
	case gosnmp.IPAddress, gosnmp.ObjectIdentifier:
		s := fmt.Sprint(v.Value)
		return s, []byte(s), 0, false
	case gosnmp.Null:
		return nil, nil, 0, false
	default:
		s := fmt.Sprint(v.Value)
		return s, []byte(s), 0, false
	}
}
