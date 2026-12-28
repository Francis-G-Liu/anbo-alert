package probe

import (
	"anbo-alert/internal/domain"
)

// BuildCatalog returns capability metadata and JSON schemas for all 22 supported monitor protocols.
func BuildCatalog(opts Options, icmpAvail bool, icmpReason string) []Capability {
	dockerReason := ""
	if !opts.EnableDocker {
		dockerReason = "docker probe disabled by server policy (set ANBO_ENABLE_DOCKER_PROBE=true)"
	}

	byType := map[domain.MonitorType]Capability{
		domain.TypeHTTP: {
			Type:        domain.TypeHTTP,
			Category:    "web",
			Name:        "HTTP / HTTPS",
			Description: "Sends HTTP(S) requests with status code, body/regex/JSON assertion, redirect, and TLS expiry checks.",
			DefaultPort: 443,
			Available:   true,
			ConfigSchema: schemaObj(map[string]any{
				"url":              propStr("Target HTTP or HTTPS URL"),
				"method":           propEnum("HTTP method", []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}, "GET"),
				"headers":          propMap("Custom request headers"),
				"body":             propStr("Optional request body"),
				"auth_type":        propEnum("Authentication mode", []string{"none", "basic", "bearer"}, "none"),
				"auth_user":        propStr("Username for basic auth"),
				"auth_pass":        propStr("Password for basic auth"),
				"auth_token":       propStr("Token for bearer auth"),
				"expected_status":  propStrDefault("Accepted status codes or ranges (e.g. 200-299,301)", "200-299"),
				"keyword":          propStr("Optional keyword substring to check in response body"),
				"keyword_negate":   propBool("Fail if keyword is present instead of absent", false),
				"regex":            propStr("Optional regular expression matched against response body"),
				"json_path":        propStr("Optional gjson path evaluated against JSON response body"),
				"json_expected":    propStr("Optional expected string value at json_path"),
				"follow_redirects": propBool("Follow HTTP redirects", true),
				"max_redirects":    propInt("Maximum redirect hops", 10),
				"tls_skip_verify":  propBool("Skip TLS certificate verification", false),
				"tls_warn_days":    propInt("Degrade when leaf certificate expires within N days", 14),
				"proxy_url":        propStr("Optional HTTP/HTTPS/SOCKS proxy URL"),
			}, "url"),
		},
		domain.TypeTLS: {
			Type:        domain.TypeTLS,
			Category:    "web",
			Name:        "TLS / SSL Certificate",
			Description: "Performs a TLS handshake and verifies protocol version, SNI hostname, chain validity, and certificate expiry.",
			DefaultPort: 443,
			Available:   true,
			ConfigSchema: schemaObj(map[string]any{
				"host":        propStr("Target hostname or IP address"),
				"port":        propInt("TCP port", 443),
				"server_name": propStr("Optional TLS SNI server name override"),
				"min_version": propEnum("Minimum acceptable TLS version", []string{"TLS1.0", "TLS1.1", "TLS1.2", "TLS1.3"}, "TLS1.2"),
				"skip_verify": propBool("Skip certificate chain verification", false),
				"warn_days":   propInt("Degrade when certificate expires within N days", 14),
			}, "host"),
		},
		domain.TypeWebSocket: {
			Type:        domain.TypeWebSocket,
			Category:    "web",
			Name:        "WebSocket",
			Description: "Opens a ws:// or wss:// connection, performs optional text/hex send+expect exchange, and captures TLS expiry.",
			DefaultPort: 443,
			Available:   true,
			ConfigSchema: schemaObj(map[string]any{
				"url":             propStr("Target ws:// or wss:// URL"),
				"headers":         propMap("Custom WebSocket handshake headers"),
				"subprotocols":    propStrArray("Optional WebSocket subprotocols"),
				"send_message":    propStr("Optional message to send after connect (plain or hex:...)"),
				"expect_message":  propStr("Optional expected response (substring, regex:..., or hex:...)"),
				"tls_skip_verify": propBool("Skip TLS certificate verification for wss://", false),
				"tls_warn_days":   propInt("Degrade when leaf certificate expires within N days", 14),
			}, "url"),
		},
		domain.TypeTCP: {
			Type:        domain.TypeTCP,
			Category:    "network",
			Name:        "TCP Port / Banner",
			Description: "Connects to a TCP port with optional payload send and banner/response assertion.",
			DefaultPort: 80,
			Available:   true,
			ConfigSchema: schemaObj(map[string]any{
				"host":           propStr("Target hostname or IP address"),
				"port":           propInt("Target TCP port (1-65535)", 80),
				"send":           propStr("Optional payload to write (plain UTF-8 or hex:...)"),
				"expect":         propStr("Optional response assertion (substring, regex:..., or hex:...)"),
				"max_read_bytes": propInt("Maximum banner/response bytes to read", 4096),
			}, "host", "port"),
		},
		domain.TypeUDP: {
			Type:        domain.TypeUDP,
			Category:    "network",
			Name:        "UDP Probe",
			Description: "Sends a UDP datagram (plain or hex:) and verifies an expected response packet.",
			DefaultPort: 53,
			Available:   true,
			ConfigSchema: schemaObj(map[string]any{
				"host":         propStr("Target hostname or IP address"),
				"port":         propInt("Target UDP port (1-65535)", 53),
				"send":         propStr("Payload to transmit (plain UTF-8 or hex:...)"),
				"expect":       propStr("Optional response assertion (substring, regex:..., or hex:...)"),
				"expect_reply": propBool("Wait for a UDP response datagram", true),
			}, "host", "port"),
		},
		domain.TypeICMP: {
			Type:              domain.TypeICMP,
			Category:          "network",
			Name:              "ICMP Ping",
			Description:       "Sends ICMP echo requests and measures packet loss and round-trip latency.",
			Available:         icmpAvail,
			UnavailableReason: icmpReason,
			ConfigSchema: schemaObj(map[string]any{
				"host":             propStr("Target hostname or IP address"),
				"count":            propInt("Number of ICMP echo packets (1-20)", 3),
				"interval_ms":      propInt("Interval between echo packets in milliseconds", 200),
				"packet_size":      propInt("ICMP payload size in bytes (<=1472)", 56),
				"max_loss_percent": propNumber("Maximum allowed packet loss percentage (0-100)", 0),
			}, "host"),
		},
		domain.TypeDNS: {
			Type:        domain.TypeDNS,
			Category:    "network",
			Name:        "DNS Query",
			Description: "Queries a DNS resolver over UDP, TCP, DoT, or DoH for A, AAAA, CNAME, TXT, MX, NS, SRV, PTR, SOA, or CAA records.",
			DefaultPort: 53,
			Available:   true,
			ConfigSchema: schemaObj(map[string]any{
				"domain":          propStr("Domain name to query"),
				"record_type":     propEnum("DNS record type", []string{"A", "AAAA", "CNAME", "TXT", "MX", "NS", "SRV", "PTR", "SOA", "CAA"}, "A"),
				"resolver":        propStr("Optional resolver host[:port] or DoH URL (defaults to system resolver)"),
				"transport":       propEnum("Transport protocol", []string{"udp", "tcp", "dot", "doh"}, "udp"),
				"expected_rcode":  propStrDefault("Expected DNS RCODE", "NOERROR"),
				"expected_values": propStrArray("Optional expected record values or regex patterns"),
				"match_mode":      propEnum("How expected_values are evaluated", []string{"any", "all", "regex", "none"}, "any"),
				"tls_skip_verify": propBool("Skip TLS verification for DoT/DoH", false),
			}, "domain"),
		},
		domain.TypeNTP: {
			Type:        domain.TypeNTP,
			Category:    "network",
			Name:        "NTP Time Sync",
			Description: "Queries an NTP server and validates clock offset threshold.",
			DefaultPort: 123,
			Available:   true,
			ConfigSchema: schemaObj(map[string]any{
				"host":           propStr("NTP server hostname or IP address"),
				"port":           propInt("NTP UDP port", 123),
				"max_offset_ms":  propNumber("Maximum acceptable clock offset in milliseconds", 500),
				"fail_on_offset": propBool("Mark check down instead of degraded when offset exceeds threshold", false),
			}, "host"),
		},
		domain.TypeSNMP: {
			Type:               domain.TypeSNMP,
			Category:           "network",
			Name:               "SNMP GET",
			Description:        "Performs SNMP v1/v2c/v3 GET checks against one or more OIDs with optional value or numeric range assertions.",
			DefaultPort:        161,
			Available:          true,
			RequiresPermission: domain.PermMonitorsSNMP,
			ConfigSchema: schemaObj(map[string]any{
				"host":          propStr("Target SNMP agent host or IP"),
				"port":          propInt("SNMP UDP port", 161),
				"version":       propEnum("SNMP version", []string{"1", "2c", "3"}, "2c"),
				"community":     propStr("SNMP v1/v2c community string"),
				"v3_username":   propStr("SNMPv3 security name"),
				"v3_auth_proto": propEnum("SNMPv3 authentication protocol", []string{"NONE", "MD5", "SHA", "SHA256", "SHA512"}, "NONE"),
				"v3_auth_pass":  propStr("SNMPv3 auth passphrase"),
				"v3_priv_proto": propEnum("SNMPv3 privacy protocol", []string{"NONE", "DES", "AES", "AES256"}, "NONE"),
				"v3_priv_pass":  propStr("SNMPv3 privacy passphrase"),
				"oids":          propStrArray("OIDs to query (defaults to sysUpTime.0)"),
				"expect":        propStr("Optional expected value assertion (substring, regex:..., or hex:...)"),
				"min_value":     propNumber("Optional minimum numeric OID value", 0),
				"max_value":     propNumber("Optional maximum numeric OID value", 0),
			}, "host"),
		},
		domain.TypeGRPC: {
			Type:        domain.TypeGRPC,
			Category:    "rpc_mail",
			Name:        "gRPC Health Check",
			Description: "Calls grpc.health.v1.Health/Check with optional TLS, custom metadata, expected status, and cert expiry tracking.",
			DefaultPort: 50051,
			Available:   true,
			ConfigSchema: schemaObj(map[string]any{
				"target":          propStr("gRPC target (host:port); overrides host/port if set"),
				"host":            propStr("Target hostname or IP address"),
				"port":            propInt("gRPC port (defaults to 443 with TLS, else 50051)", 50051),
				"service":         propStr("Health check service name (empty string for overall server)"),
				"tls":             propBool("Enable TLS transport security", false),
				"tls_skip_verify": propBool("Skip TLS certificate verification", false),
				"server_name":     propStr("Optional TLS SNI server name override"),
				"metadata":        propMap("Optional outgoing gRPC metadata key-value pairs"),
				"expected_status": propEnum("Expected health serving status", []string{"SERVING", "NOT_SERVING", "UNKNOWN", "SERVICE_UNKNOWN"}, "SERVING"),
				"tls_warn_days":   propInt("Degrade when leaf certificate expires within N days", 14),
			}),
		},
		domain.TypeMQTT: {
			Type:        domain.TypeMQTT,
			Category:    "rpc_mail",
			Name:        "MQTT 3.1.1 Broker",
			Description: "Performs CONNECT/CONNACK, PINGREQ/PINGRESP, optional QoS 1 PUBLISH/PUBACK, and clean DISCONNECT over TCP or TLS.",
			DefaultPort: 1883,
			Available:   true,
			ConfigSchema: schemaObj(map[string]any{
				"host":            propStr("MQTT broker hostname or IP address"),
				"port":            propInt("Broker port (defaults to 8883 with TLS, else 1883)", 1883),
				"tls":             propBool("Enable TLS transport", false),
				"tls_skip_verify": propBool("Skip TLS certificate verification", false),
				"server_name":     propStr("Optional TLS SNI server name override"),
				"client_id":       propStr("Optional client ID (auto-generated if empty)"),
				"username":        propStr("Optional broker username"),
				"password":        propStr("Optional broker password (requires username)"),
				"keep_alive_sec":  propInt("MQTT keep-alive interval in seconds", 15),
				"publish_topic":   propStr("Optional topic for QoS 1 test PUBLISH/PUBACK verification"),
				"publish_payload": propStr("Optional payload for QoS 1 test publish"),
				"tls_warn_days":   propInt("Degrade when leaf certificate expires within N days", 14),
			}, "host"),
		},
		domain.TypeSMTP: {
			Type:        domain.TypeSMTP,
			Category:    "rpc_mail",
			Name:        "SMTP Mail Server",
			Description: "Validates 220 banner, EHLO, optional STARTTLS or implicit SMTPS with cert expiry, optional AUTH PLAIN, and QUIT.",
			DefaultPort: 25,
			Available:   true,
			ConfigSchema: schemaObj(map[string]any{
				"host":            propStr("SMTP server hostname or IP address"),
				"port":            propInt("SMTP port (defaults: 25 plain, 587 starttls, 465 tls)", 25),
				"mode":            propEnum("Transport encryption mode", []string{"plain", "starttls", "tls"}, "plain"),
				"helo":            propStrDefault("Domain sent in EHLO command", "anbo-alert.local"),
				"username":        propStr("Optional username for AUTH PLAIN"),
				"password":        propStr("Optional password for AUTH PLAIN (requires username)"),
				"tls_skip_verify": propBool("Skip TLS certificate verification", false),
				"server_name":     propStr("Optional TLS SNI server name override"),
				"tls_warn_days":   propInt("Degrade when leaf certificate expires within N days", 14),
			}, "host"),
		},
		domain.TypeIMAP: {
			Type:        domain.TypeIMAP,
			Category:    "rpc_mail",
			Name:        "IMAP Mail Server",
			Description: "Validates '* OK' greeting, optional STARTTLS or implicit IMAPS with cert expiry, optional LOGIN, and LOGOUT.",
			DefaultPort: 143,
			Available:   true,
			ConfigSchema: schemaObj(map[string]any{
				"host":            propStr("IMAP server hostname or IP address"),
				"port":            propInt("IMAP port (defaults: 143 plain/starttls, 993 tls)", 143),
				"mode":            propEnum("Transport encryption mode", []string{"plain", "starttls", "tls"}, "plain"),
				"username":        propStr("Optional username for LOGIN"),
				"password":        propStr("Optional password for LOGIN (requires username)"),
				"tls_skip_verify": propBool("Skip TLS certificate verification", false),
				"server_name":     propStr("Optional TLS SNI server name override"),
				"tls_warn_days":   propInt("Degrade when leaf certificate expires within N days", 14),
			}, "host"),
		},
		domain.TypePOP3: {
			Type:        domain.TypePOP3,
			Category:    "rpc_mail",
			Name:        "POP3 Mail Server",
			Description: "Validates '+OK' greeting, optional STLS or implicit POP3S with cert expiry, optional USER/PASS, and QUIT.",
			DefaultPort: 110,
			Available:   true,
			ConfigSchema: schemaObj(map[string]any{
				"host":            propStr("POP3 server hostname or IP address"),
				"port":            propInt("POP3 port (defaults: 110 plain/starttls, 995 tls)", 110),
				"mode":            propEnum("Transport encryption mode", []string{"plain", "starttls", "tls"}, "plain"),
				"username":        propStr("Optional username for USER/PASS"),
				"password":        propStr("Optional password for USER/PASS (requires username)"),
				"tls_skip_verify": propBool("Skip TLS certificate verification", false),
				"server_name":     propStr("Optional TLS SNI server name override"),
				"tls_warn_days":   propInt("Degrade when leaf certificate expires within N days", 14),
			}, "host"),
		},
		domain.TypeSSH: {
			Type:        domain.TypeSSH,
			Category:    "rpc_mail",
			Name:        "SSH Handshake & Host Key",
			Description: "Completes an SSH transport + key exchange handshake (no shell login), checking banner regex and optional SHA-256 host key pin.",
			DefaultPort: 22,
			Available:   true,
			ConfigSchema: schemaObj(map[string]any{
				"host":                     propStr("SSH server hostname or IP address"),
				"port":                     propInt("SSH TCP port", 22),
				"expected_banner_regex":    propStr("Optional regex matched against the SSH server version banner"),
				"expected_host_key_sha256": propStr("Optional pinned SHA256 host key fingerprint"),
			}, "host"),
		},
		domain.TypeFTP: {
			Type:        domain.TypeFTP,
			Category:    "rpc_mail",
			Name:        "FTP / FTPS Server",
			Description: "Validates 220 banner, optional explicit AUTH TLS or implicit FTPS with cert expiry, optional USER/PASS login, and QUIT.",
			DefaultPort: 21,
			Available:   true,
			ConfigSchema: schemaObj(map[string]any{
				"host":            propStr("FTP server hostname or IP address"),
				"port":            propInt("FTP port (defaults: 21 plain/explicit_tls, 990 implicit_tls)", 21),
				"mode":            propEnum("Transport encryption mode", []string{"plain", "explicit_tls", "implicit_tls"}, "plain"),
				"username":        propStr("Optional FTP username"),
				"password":        propStr("Optional FTP password (requires username)"),
				"tls_skip_verify": propBool("Skip TLS certificate verification", false),
				"server_name":     propStr("Optional TLS SNI server name override"),
				"tls_warn_days":   propInt("Degrade when leaf certificate expires within N days", 14),
			}, "host"),
		},
		domain.TypeRedis: {
			Type:        domain.TypeRedis,
			Category:    "database",
			Name:        "Redis",
			Description: "Executes PING expecting PONG, reads INFO server metadata, and supports TLS + cert expiry tracking.",
			DefaultPort: 6379,
			Available:   true,
			ConfigSchema: schemaObj(map[string]any{
				"host":                   propStr("Redis hostname or IP address"),
				"port":                   propInt("Redis TCP port", 6379),
				"username":               propStr("Optional Redis ACL username"),
				"password":               propStr("Optional Redis password"),
				"db":                     propInt("Redis logical database index", 0),
				"tls":                    propBool("Enable TLS transport", false),
				"tls_skip_verify":        propBool("Skip TLS certificate verification", false),
				"server_name":            propStr("Optional TLS SNI server name override"),
				"expected_info_contains": propStr("Optional substring required in INFO server output"),
				"tls_warn_days":          propInt("Degrade when leaf certificate expires within N days", 14),
			}, "host"),
		},
		domain.TypePostgres: {
			Type:        domain.TypePostgres,
			Category:    "database",
			Name:        "PostgreSQL",
			Description: "Connects via pgx/v5 to run Ping or an optional read-only scalar query with expected value and TLS expiry checks.",
			DefaultPort: 5432,
			Available:   true,
			ConfigSchema: schemaObj(map[string]any{
				"dsn":            propStr("Optional PostgreSQL DSN/URI (overrides individual connection fields)"),
				"host":           propStr("PostgreSQL hostname or IP address"),
				"port":           propInt("PostgreSQL TCP port", 5432),
				"user":           propStr("Database username"),
				"password":       propStr("Database password"),
				"database":       propStr("Database name"),
				"sslmode":        propEnum("TLS mode", []string{"disable", "allow", "prefer", "require", "verify-ca", "verify-full"}, "disable"),
				"query":          propStr("Optional read-only scalar SQL query (defaults to Ping)"),
				"expected_value": propStr("Optional exact string match for scalar query result"),
				"tls_warn_days":  propInt("Degrade when leaf certificate expires within N days", 14),
			}),
		},
		domain.TypeMySQL: {
			Type:        domain.TypeMySQL,
			Category:    "database",
			Name:        "MySQL / MariaDB",
			Description: "Connects via go-sql-driver/mysql to run Ping or an optional read-only scalar query with expected value and TLS expiry checks.",
			DefaultPort: 3306,
			Available:   true,
			ConfigSchema: schemaObj(map[string]any{
				"dsn":            propStr("Optional MySQL DSN (overrides individual connection fields)"),
				"host":           propStr("MySQL hostname or IP address"),
				"port":           propInt("MySQL TCP port", 3306),
				"user":           propStr("Database username"),
				"password":       propStr("Database password"),
				"database":       propStr("Database name"),
				"tls":            propEnum("TLS mode", []string{"false", "true", "skip-verify"}, "false"),
				"query":          propStr("Optional read-only scalar SQL query (defaults to Ping)"),
				"expected_value": propStr("Optional exact string match for scalar query result"),
				"tls_warn_days":  propInt("Degrade when leaf certificate expires within N days", 14),
			}),
		},
		domain.TypeMongoDB: {
			Type:        domain.TypeMongoDB,
			Category:    "database",
			Name:        "MongoDB",
			Description: "Connects via mongo-driver/v2 and runs primary Ping plus best-effort replica set metadata inspection.",
			DefaultPort: 27017,
			Available:   true,
			ConfigSchema: schemaObj(map[string]any{
				"uri":             propStr("Optional mongodb:// or mongodb+srv:// URI (overrides individual fields)"),
				"host":            propStr("MongoDB hostname or IP address"),
				"port":            propInt("MongoDB TCP port", 27017),
				"username":        propStr("Optional authentication username"),
				"password":        propStr("Optional authentication password"),
				"auth_source":     propStr("Optional authentication database (e.g. admin)"),
				"tls":             propBool("Enable TLS transport", false),
				"tls_skip_verify": propBool("Skip TLS certificate verification", false),
				"server_name":     propStr("Optional TLS SNI server name override"),
				"tls_warn_days":   propInt("Degrade when leaf certificate expires within N days", 14),
			}),
		},
		domain.TypeDocker: {
			Type:               domain.TypeDocker,
			Category:           "infra",
			Name:               "Docker Container",
			Description:        "Inspects container state and healthcheck status via the Docker Engine HTTP API (unix, tcp, http, or https).",
			Available:          opts.EnableDocker,
			UnavailableReason:  dockerReason,
			RequiresPermission: domain.PermMonitorsDocker,
			RequiresEnv:        "ANBO_ENABLE_DOCKER_PROBE=true",
			ConfigSchema: schemaObj(map[string]any{
				"endpoint":        propStrDefault("Docker API endpoint (unix://, tcp://, http://, or https://)", "unix:///var/run/docker.sock"),
				"container":       propStr("Container name or ID"),
				"expected_state":  propStrDefault("Expected container state", "running"),
				"require_healthy": propBool("Fail if container defines a healthcheck and status is not healthy", false),
				"tls_skip_verify": propBool("Skip TLS certificate verification for https:// endpoints", false),
				"headers":         propMap("Optional custom HTTP request headers"),
				"tls_warn_days":   propInt("Degrade when leaf certificate expires within N days", 14),
			}, "container"),
		},
		domain.TypeHeartbeat: {
			Type:        domain.TypeHeartbeat,
			Category:    "passive",
			Name:        "Heartbeat (Push)",
			Description: "Passive monitor expecting periodic inbound HTTP pushes from cron jobs, backups, or remote agents.",
			Available:   true,
			ConfigSchema: schemaObj(map[string]any{
				"expected_payload_contains": propStr("Optional substring required in inbound heartbeat push payload"),
				"max_latency_ms":            propInt("Optional reported latency threshold in milliseconds", 0),
			}),
		},
		domain.TypeClashProxy: {
			Type:               domain.TypeClashProxy,
			Category:           "proxy",
			Name:               "Clash / Mihomo Encrypted Proxy",
			Description:        "Full Mihomo v1.19 proxy probe supporting SS, SSR, VMess, VLESS (REALITY/Vision), Trojan, Hysteria, Hysteria2, TUIC, WireGuard, Snell, AnyTLS, Mieru, HTTP, SOCKS5, and SSH with availability, latency, exit IP, and download speed tests.",
			Available:          true,
			RequiresPermission: domain.PermClashManage,
			ConfigSchema: schemaObj(map[string]any{
				"proxy":                  map[string]any{"type": "object", "description": "Raw Clash/Mihomo proxy node mapping (type, server, port, uuid/password, tls, reality-opts, etc.)"},
				"proxy_uri":              propStr("Single proxy share URI (ss://, ssr://, vmess://, vless://, trojan://, hysteria2://, hy2://, tuic://, anytls://, socks5://)"),
				"test_url":               propStrDefault("Availability & latency test URL", "https://www.gstatic.com/generate_204"),
				"expected_status":        propStrDefault("Expected HTTP status codes/ranges", "200-299,204"),
				"max_latency_ms":         propNumber("Optional latency warning threshold (ms); marks degraded when exceeded", 0),
				"check_speed":            propBool("Run streaming download speed test through the proxy", false),
				"speed_test_url":         propStrDefault("Download speed test URL", "https://speed.cloudflare.com/__down?bytes=10000000"),
				"speed_max_bytes":        propInt("Max bytes to download during speed test (up to 100 MB)", 10485760),
				"speed_max_duration_sec": propInt("Max duration seconds for speed test (1..60)", 10),
				"min_speed_mbps":         propNumber("Optional minimum speed threshold (Mbps); degrades or fails when below", 0),
				"fail_on_slow":           propBool("Treat latency/speed threshold breaches as DOWN instead of DEGRADED", false),
				"check_exit_ip":          propBool("Query exit IP via https://api.ipify.org through the proxy", false),
				"exit_ip_url":            propStrDefault("Custom exit IP endpoint", "https://api.ipify.org"),
			}),
		},
	}

	out := make([]Capability, 0, len(domain.AllMonitorTypes))
	for _, t := range domain.AllMonitorTypes {
		if capInfo, ok := byType[t]; ok {
			out = append(out, capInfo)
		}
	}
	return out
}

func schemaObj(props map[string]any, required ...string) map[string]any {
	s := map[string]any{
		"type":       "object",
		"properties": props,
	}
	if len(required) > 0 {
		s["required"] = required
	}
	return s
}

func propStr(desc string) map[string]any {
	return map[string]any{"type": "string", "description": desc}
}

func propStrDefault(desc, def string) map[string]any {
	return map[string]any{"type": "string", "description": desc, "default": def}
}

func propInt(desc string, def int) map[string]any {
	return map[string]any{"type": "integer", "description": desc, "default": def}
}

func propNumber(desc string, def float64) map[string]any {
	return map[string]any{"type": "number", "description": desc, "default": def}
}

func propStrArray(desc string) map[string]any {
	return map[string]any{
		"type":        "array",
		"description": desc,
		"items":       map[string]any{"type": "string"},
	}
}

func propBool(desc string, def bool) map[string]any {
	return map[string]any{"type": "boolean", "description": desc, "default": def}
}

func propEnum(desc string, values []string, def string) map[string]any {
	return map[string]any{"type": "string", "description": desc, "enum": values, "default": def}
}

func propMap(desc string) map[string]any {
	return map[string]any{
		"type":                 "object",
		"description":          desc,
		"additionalProperties": map[string]any{"type": "string"},
	}
}
