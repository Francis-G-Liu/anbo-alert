export interface FieldMeta {
  label: string
  hint?: string
  placeholder?: string
  options?: Record<string, string>
  wide?: boolean
}

export interface ProtocolMeta {
  shortLabel: string
  name: string
  description: string
  basicFields: string[]
}

export const QUICK_PROTOCOLS = ['http', 'icmp', 'tcp', 'tls', 'dns', 'clash_proxy'] as const

export const CATEGORY_LABELS_ZH: Record<string, string> = {
  web: '网页与证书',
  network: '网络与域名',
  rpc_mail: '远程与邮件',
  database: '数据库与缓存',
  infra: '容器与基础设施',
  passive: '被动心跳',
  proxy: '代理节点',
}

export const PROTOCOL_META: Record<string, ProtocolMeta> = {
  http: {
    shortLabel: 'HTTP 网页',
    name: '网页 / 接口检测',
    description: '访问网址，检查状态码、响应内容和证书有效期。',
    basicFields: ['url'],
  },
  tls: {
    shortLabel: 'SSL 证书',
    name: 'SSL 证书检测',
    description: '检查域名证书是否有效、是否快过期。',
    basicFields: ['host', 'port'],
  },
  websocket: {
    shortLabel: 'WebSocket',
    name: 'WebSocket 连接',
    description: '连接 ws:// 或 wss://，可选发送消息并校验回复。',
    basicFields: ['url'],
  },
  tcp: {
    shortLabel: 'TCP 端口',
    name: 'TCP 端口检测',
    description: '测试服务器某个 TCP 端口是否通畅。',
    basicFields: ['host', 'port'],
  },
  udp: {
    shortLabel: 'UDP 端口',
    name: 'UDP 端口检测',
    description: '发送 UDP 数据包并可选等待响应。',
    basicFields: ['host', 'port', 'send'],
  },
  icmp: {
    shortLabel: 'Ping',
    name: 'Ping 连通性',
    description: '测试网络延迟与丢包率。',
    basicFields: ['host'],
  },
  dns: {
    shortLabel: 'DNS 解析',
    name: 'DNS 解析检测',
    description: '检查域名是否能正确解析到目标记录。',
    basicFields: ['domain', 'record_type', 'resolver'],
  },
  ntp: {
    shortLabel: 'NTP 时间',
    name: 'NTP 时间同步',
    description: '检测时间服务器是否可用及时间偏差。',
    basicFields: ['host', 'port'],
  },
  snmp: {
    shortLabel: 'SNMP',
    name: 'SNMP 设备监控',
    description: '读取路由器、交换机或服务器的 SNMP 指标。',
    basicFields: ['host', 'version', 'community', 'v3_username', 'oids'],
  },
  grpc: {
    shortLabel: 'gRPC',
    name: 'gRPC 健康检查',
    description: '调用标准 gRPC 健康检查接口。',
    basicFields: ['host', 'port', 'service'],
  },
  mqtt: {
    shortLabel: 'MQTT',
    name: 'MQTT 消息服务',
    description: '测试 MQTT 连接与心跳，可选试发一条消息。',
    basicFields: ['host', 'port', 'tls'],
  },
  smtp: {
    shortLabel: 'SMTP',
    name: 'SMTP 发信服务',
    description: '检查邮件发送端口与登录是否正常。',
    basicFields: ['host', 'port', 'mode'],
  },
  imap: {
    shortLabel: 'IMAP',
    name: 'IMAP 收信服务',
    description: '检查 IMAP 邮件端口与登录是否正常。',
    basicFields: ['host', 'port', 'mode'],
  },
  pop3: {
    shortLabel: 'POP3',
    name: 'POP3 收信服务',
    description: '检查 POP3 邮件端口与登录是否正常。',
    basicFields: ['host', 'port', 'mode'],
  },
  ssh: {
    shortLabel: 'SSH',
    name: 'SSH 端口检测',
    description: '测试 SSH 服务握手与版本（不会执行登录）。',
    basicFields: ['host', 'port'],
  },
  ftp: {
    shortLabel: 'FTP',
    name: 'FTP 文件服务',
    description: '检查 FTP / FTPS 端口与登录是否正常。',
    basicFields: ['host', 'port', 'mode'],
  },
  redis: {
    shortLabel: 'Redis',
    name: 'Redis 缓存',
    description: '执行 PING 检测 Redis 是否响应。',
    basicFields: ['host', 'port', 'password'],
  },
  postgres: {
    shortLabel: 'PostgreSQL',
    name: 'PostgreSQL 数据库',
    description: '连接数据库并执行连通性测试或只读查询。',
    basicFields: ['host', 'port', 'user', 'password', 'database'],
  },
  mysql: {
    shortLabel: 'MySQL',
    name: 'MySQL 数据库',
    description: '连接数据库并执行连通性测试或只读查询。',
    basicFields: ['host', 'port', 'user', 'password', 'database'],
  },
  mongodb: {
    shortLabel: 'MongoDB',
    name: 'MongoDB 数据库',
    description: '连接 MongoDB 主节点并执行 Ping 检测。',
    basicFields: ['uri', 'host', 'port'],
  },
  docker: {
    shortLabel: 'Docker',
    name: 'Docker 容器',
    description: '检查指定容器是否在运行及健康状态。',
    basicFields: ['container', 'endpoint'],
  },
  heartbeat: {
    shortLabel: '心跳推送',
    name: '被动心跳监控',
    description: '由定时任务或脚本主动访问专用链接上报存活状态。',
    basicFields: [],
  },
  clash_proxy: {
    shortLabel: '代理节点',
    name: '代理节点检测',
    description: '支持 SS / VMess / VLESS / Trojan / Hysteria2 / TUIC / SOCKS5 等，可测延迟、出口 IP 和网速。',
    basicFields: ['proxy_uri'],
  },
}

const AUTH_OPTIONS: Record<string, string> = {
  none: '无需认证',
  basic: '账号密码 (Basic)',
  bearer: '令牌 (Bearer)',
}

const MAIL_MODE_OPTIONS: Record<string, string> = {
  plain: '明文连接',
  starttls: 'STARTTLS 加密',
  tls: 'SSL / TLS 加密',
}

const FTP_MODE_OPTIONS: Record<string, string> = {
  plain: '明文连接',
  explicit_tls: '显式 TLS',
  implicit_tls: '隐式 TLS',
}

export const FIELD_META: Record<string, FieldMeta> = {
  // Common
  url: {
    label: '检测网址',
    placeholder: 'https://example.com/health',
    wide: true,
  },
  host: {
    label: '服务器地址',
    placeholder: '域名或 IP，例如 100.127.236.71',
  },
  port: {
    label: '端口',
    placeholder: '例如 443',
  },
  username: {
    label: '用户名',
    placeholder: '可选',
  },
  user: {
    label: '用户名',
    placeholder: '数据库用户名',
  },
  password: {
    label: '密码',
    placeholder: '可选',
  },
  database: {
    label: '数据库名',
    placeholder: '可选',
  },
  server_name: {
    label: 'TLS 域名 (SNI)',
    placeholder: '一般留空即可',
  },
  tls: {
    label: '启用 TLS 加密',
    options: {
      false: '不启用',
      true: '启用并校验',
      'skip-verify': '启用（跳过校验）',
    },
  },
  tls_skip_verify: {
    label: '忽略证书校验',
    hint: '自签名证书可开启',
  },
  skip_verify: {
    label: '忽略证书校验',
    hint: '自签名证书可开启',
  },
  tls_warn_days: {
    label: '证书到期提醒（天）',
    hint: '剩余不足此天数时标为降级',
  },
  warn_days: {
    label: '证书到期提醒（天）',
    hint: '剩余不足此天数时标为降级',
  },
  headers: {
    label: '自定义请求头',
    hint: 'JSON 格式，如 {"Authorization":"..."}',
    wide: true,
  },
  mode: {
    label: '加密方式',
    options: { ...MAIL_MODE_OPTIONS, ...FTP_MODE_OPTIONS },
  },
  // HTTP
  method: {
    label: '请求方式',
  },
  body: {
    label: '请求体',
    placeholder: 'POST/PUT 时填写',
    wide: true,
  },
  auth_type: {
    label: '身份认证',
    options: AUTH_OPTIONS,
  },
  auth_user: {
    label: '认证账号',
  },
  auth_pass: {
    label: '认证密码',
  },
  auth_token: {
    label: 'Bearer 令牌',
    wide: true,
  },
  expected_status: {
    label: '期望状态码',
    placeholder: '例如 200-299,301',
  },
  keyword: {
    label: '响应关键词',
    placeholder: '响应体必须包含的文字（可选）',
  },
  keyword_negate: {
    label: '改为“不能包含该关键词”',
    hint: '出现关键词时判为故障',
  },
  regex: {
    label: '正则匹配',
    placeholder: '可选',
  },
  json_path: {
    label: 'JSON 字段路径',
    placeholder: '例如 data.status',
  },
  json_expected: {
    label: 'JSON 期望值',
    placeholder: '例如 ok',
  },
  follow_redirects: {
    label: '自动跟随跳转',
  },
  max_redirects: {
    label: '最多跳转次数',
  },
  proxy_url: {
    label: '通过代理访问',
    placeholder: '可选，如 http://127.0.0.1:7890',
    wide: true,
  },
  // TLS
  min_version: {
    label: '最低 TLS 版本',
  },
  // WebSocket
  subprotocols: {
    label: '子协议',
    hint: '多个用逗号分隔',
  },
  send_message: {
    label: '连接后发送',
    placeholder: '可选（纯文本或 hex:...）',
  },
  expect_message: {
    label: '期望回复内容',
    placeholder: '可选（子串 / regex:... / hex:...）',
  },
  // TCP / UDP
  send: {
    label: '发送内容',
    placeholder: '可选（纯文本或 hex:...）',
  },
  expect: {
    label: '期望回复',
    placeholder: '可选（子串 / regex:... / hex:...）',
  },
  max_read_bytes: {
    label: '最多读取字节数',
  },
  expect_reply: {
    label: '等待回复包',
  },
  // ICMP
  count: {
    label: '发送包数量',
    hint: '1–20 个',
  },
  interval_ms: {
    label: '发包间隔（毫秒）',
  },
  packet_size: {
    label: '数据包大小（字节）',
    hint: '最大 1472',
  },
  max_loss_percent: {
    label: '允许丢包率（%）',
    hint: '0 表示不容忍丢包',
  },
  // DNS
  domain: {
    label: '要解析的域名',
    placeholder: '例如 example.com',
  },
  record_type: {
    label: '记录类型',
  },
  resolver: {
    label: 'DNS 服务器',
    placeholder: '留空用系统默认，如 1.1.1.1',
  },
  transport: {
    label: '传输协议',
    options: {
      udp: 'UDP',
      tcp: 'TCP',
      dot: 'DoT (TLS)',
      doh: 'DoH (HTTPS)',
    },
  },
  expected_rcode: {
    label: '期望返回码',
    placeholder: '默认 NOERROR',
  },
  expected_values: {
    label: '期望解析结果',
    hint: '多个用逗号分隔',
  },
  match_mode: {
    label: '匹配方式',
    options: {
      any: '包含任一',
      all: '包含全部',
      regex: '正则匹配',
      none: '均不包含',
    },
  },
  // NTP
  max_offset_ms: {
    label: '允许时间偏差（毫秒）',
  },
  fail_on_offset: {
    label: '偏差超标直接判故障',
    hint: '关闭时仅标为降级',
  },
  // SNMP
  version: {
    label: '协议版本',
    options: {
      '1': 'v1',
      '2c': 'v2c',
      '3': 'v3',
    },
  },
  community: {
    label: '团体名 (Community)',
    placeholder: '例如 public',
  },
  v3_username: {
    label: 'v3 用户名',
  },
  v3_auth_proto: {
    label: 'v3 认证算法',
  },
  v3_auth_pass: {
    label: 'v3 认证密码',
  },
  v3_priv_proto: {
    label: 'v3 加密算法',
  },
  v3_priv_pass: {
    label: 'v3 加密密码',
  },
  oids: {
    label: '查询 OID',
    hint: '留空默认查询系统运行时间 sysUpTime.0',
  },
  min_value: {
    label: '数值下限',
    hint: '可选',
  },
  max_value: {
    label: '数值上限',
    hint: '可选',
  },
  // gRPC
  target: {
    label: '完整地址 (host:port)',
    placeholder: '填了这里会覆盖下面的地址与端口',
    wide: true,
  },
  service: {
    label: '服务名称',
    placeholder: '留空表示检测整个服务',
  },
  metadata: {
    label: '自定义 Metadata',
    hint: 'JSON 对象',
  },
  // MQTT
  client_id: {
    label: '客户端 ID',
    placeholder: '留空自动生成',
  },
  keep_alive_sec: {
    label: '保活间隔（秒）',
  },
  publish_topic: {
    label: '试发主题 (Topic)',
    placeholder: '可选，用于验证 QoS 1 发布',
  },
  publish_payload: {
    label: '试发消息内容',
    placeholder: '可选',
  },
  // SMTP
  helo: {
    label: 'EHLO 域名',
    placeholder: '例如 anbo-alert.local',
  },
  // SSH
  expected_banner_regex: {
    label: '期望版本标识（正则）',
    placeholder: '可选，例如 OpenSSH',
  },
  expected_host_key_sha256: {
    label: '固定主机指纹 (SHA256)',
    placeholder: '可选，用于防篡改校验',
    wide: true,
  },
  // Redis
  db: {
    label: '数据库编号',
    hint: '默认 0',
  },
  expected_info_contains: {
    label: 'INFO 必含关键词',
    placeholder: '可选',
  },
  // DB
  dsn: {
    label: '完整连接串 (DSN)',
    placeholder: '填写后会覆盖下方主机/端口/账号配置',
    wide: true,
  },
  sslmode: {
    label: 'SSL 模式',
    options: {
      disable: '禁用',
      allow: '允许',
      prefer: '优先',
      require: '强制加密',
      'verify-ca': '校验 CA',
      'verify-full': '完全校验',
    },
  },
  query: {
    label: '只读检测 SQL',
    placeholder: '留空则只做 Ping 测试',
    wide: true,
  },
  expected_value: {
    label: 'SQL 期望结果',
    placeholder: '可选，精确匹配返回值',
  },
  // MongoDB
  uri: {
    label: '连接串 (URI)',
    placeholder: 'mongodb://...（填写后会覆盖下方字段）',
    wide: true,
  },
  auth_source: {
    label: '认证库',
    placeholder: '例如 admin',
  },
  // Docker
  endpoint: {
    label: 'Docker 接口地址',
    placeholder: 'unix:///var/run/docker.sock',
    wide: true,
  },
  container: {
    label: '容器名或 ID',
    placeholder: '例如 nginx',
  },
  expected_state: {
    label: '期望状态',
    placeholder: '默认 running',
  },
  require_healthy: {
    label: '要求健康检查通过',
    hint: '容器配置了 healthcheck 时生效',
  },
  // Heartbeat
  expected_payload_contains: {
    label: '上报内容必含文字',
    placeholder: '可选',
  },
  max_latency_ms: {
    label: '延迟上限（毫秒）',
    hint: '超过后标为降级，0 表示不限制',
  },
  // Clash proxy
  proxy_uri: {
    label: '节点分享链接',
    placeholder: '粘贴 ss:// / vmess:// / vless:// / trojan:// / hy2:// / tuic:// 等',
    wide: true,
  },
  proxy: {
    label: '节点 YAML/JSON 配置',
    hint: '高级用法：与上方链接二选一',
    wide: true,
  },
  test_url: {
    label: '测速网址',
    placeholder: 'https://www.gstatic.com/generate_204',
    wide: true,
  },
  check_speed: {
    label: '测试下载速度',
    hint: '会消耗一定流量',
  },
  speed_test_url: {
    label: '测速文件地址',
    wide: true,
  },
  speed_max_bytes: {
    label: '单次测速流量上限（字节）',
  },
  speed_max_duration_sec: {
    label: '单次测速时长上限（秒）',
  },
  min_speed_mbps: {
    label: '最低速度要求（Mbps）',
    hint: '0 表示不限制',
  },
  fail_on_slow: {
    label: '超时/过慢直接判故障',
    hint: '关闭时仅标为降级',
  },
  check_exit_ip: {
    label: '检测出口 IP',
  },
  exit_ip_url: {
    label: '出口 IP 查询地址',
    wide: true,
  },
}

export function getProtocolMeta(type: string, fallbackName?: string, fallbackDesc?: string): ProtocolMeta {
  return (
    PROTOCOL_META[type] || {
      shortLabel: type.toUpperCase(),
      name: fallbackName || type.toUpperCase(),
      description: fallbackDesc || '',
      basicFields: ['host', 'port', 'url'],
    }
  )
}

export function getFieldMeta(protocolType: string, key: string, fallbackDesc?: string): FieldMeta {
  const base = FIELD_META[key]
  if (base) {
    // Protocol-specific label tweaks
    if (protocolType === 'grpc' && key === 'expected_status') {
      return {
        label: '期望健康状态',
        options: {
          SERVING: '正常 (SERVING)',
          NOT_SERVING: '异常 (NOT_SERVING)',
          UNKNOWN: '未知 (UNKNOWN)',
          SERVICE_UNKNOWN: '服务不存在',
        },
      }
    }
    if (protocolType === 'clash_proxy' && key === 'expected_status') {
      return {
        label: '期望状态码',
        placeholder: '默认 200-299,204',
      }
    }
    if (protocolType === 'clash_proxy' && key === 'test_url') {
      return {
        label: '连通性检测网址',
        placeholder: 'https://www.gstatic.com/generate_204',
        wide: true,
      }
    }
    return base
  }
  return {
    label: key,
    hint: fallbackDesc,
  }
}

export function getOptionLabel(meta: FieldMeta, opt: string): string {
  return meta.options?.[opt] || opt
}

export function shouldShowField(
  protocolType: string,
  key: string,
  draft: Record<string, any>,
): boolean {
  if (protocolType === 'http') {
    if (key === 'auth_user' || key === 'auth_pass') return draft.auth_type === 'basic'
    if (key === 'auth_token') return draft.auth_type === 'bearer'
    if (key === 'max_redirects') return Boolean(draft.follow_redirects)
    if (key === 'keyword_negate') return String(draft.keyword ?? '').trim().length > 0
    if (key === 'json_expected') return String(draft.json_path ?? '').trim().length > 0
    if (key === 'tls_warn_days' || key === 'tls_skip_verify') {
      const u = String(draft.url ?? '').trim().toLowerCase()
      if (u.startsWith('http://')) return false
    }
  }
  if (protocolType === 'websocket') {
    if (key === 'tls_warn_days' || key === 'tls_skip_verify') {
      const u = String(draft.url ?? '').trim().toLowerCase()
      if (u.startsWith('ws://')) return false
    }
  }
  if (protocolType === 'snmp') {
    const isV3 = String(draft.version ?? '2c') === '3'
    if (key === 'community') return !isV3
    if (key.startsWith('v3_')) return isV3
  }
  if (protocolType === 'grpc' || protocolType === 'mqtt' || protocolType === 'redis' || protocolType === 'mongodb') {
    if (key === 'tls_skip_verify' || key === 'server_name' || key === 'tls_warn_days') {
      return Boolean(draft.tls)
    }
  }
  if (protocolType === 'smtp' || protocolType === 'imap' || protocolType === 'pop3' || protocolType === 'ftp') {
    if (key === 'tls_skip_verify' || key === 'server_name' || key === 'tls_warn_days') {
      return String(draft.mode ?? 'plain') !== 'plain'
    }
  }
  if (protocolType === 'clash_proxy') {
    if (
      key === 'speed_test_url' ||
      key === 'speed_max_bytes' ||
      key === 'speed_max_duration_sec' ||
      key === 'min_speed_mbps'
    ) {
      return Boolean(draft.check_speed)
    }
    if (key === 'exit_ip_url') return Boolean(draft.check_exit_ip)
  }
  return true
}

export function translateUnavailableReason(reason?: string, requiresEnv?: string): string {
  if (!reason) return requiresEnv ? `需要服务端开启 ${requiresEnv}` : '服务端暂不支持此检测类型'
  const lower = reason.toLowerCase()
  if (lower.includes('docker probe disabled')) {
    return '服务端未开启 Docker 检测（需设置 ANBO_ENABLE_DOCKER_PROBE=true）'
  }
  if (lower.includes('raw') || lower.includes('icmp')) {
    return `当前环境暂不支持 Ping（${reason}）`
  }
  return reason
}
