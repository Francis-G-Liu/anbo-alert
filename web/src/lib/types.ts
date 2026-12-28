export type MonitorStatus = 'up' | 'degraded' | 'down' | 'paused' | 'maintenance' | 'pending'
export type Role = 'admin' | 'operator' | 'member' | 'viewer'
export type AccessLevel = '' | 'view' | 'operate' | 'manage'
export type ResourceType = 'global' | 'group' | 'node' | 'monitor'

export interface UserQuota {
  max_groups: number
  max_nodes: number
  max_monitors: number
  min_interval_sec: number
}

export interface User {
  id: string
  username: string
  display_name: string
  email: string
  role: Role
  permissions: string[]
  active: boolean
  must_change_password: boolean
  timezone: string
  quota: UserQuota
  last_login_at?: string
  created_by?: string
  created_at: string
  updated_at: string
}

export interface TokenResponse {
  access_token: string
  token_type: string
  expires_at: string
  refresh_token: string
  refresh_expires_at: string
  session_id: string
  user: User
}

export interface Session {
  id: string
  user_id: string
  device_name: string
  platform: string
  client_version: string
  ip: string
  user_agent: string
  expires_at: string
  revoked_at?: string
  last_seen_at: string
  created_at: string
}

export interface APIKey {
  id: string
  user_id: string
  name: string
  key_prefix: string
  scopes?: string[]
  last_used_at?: string
  expires_at?: string
  revoked_at?: string
  created_at: string
}

export interface ResourceGrant {
  id: string
  subject_type: string
  subject_id: string
  resource_type: ResourceType
  resource_id: string
  access_level: AccessLevel
  granted_by: string
  expires_at?: string
  note: string
  created_at: string
}

export interface AccessibleResource {
  id: string
  name: string
  owner_id: string
  shared: boolean
  access_level: AccessLevel
  group_id?: string
  node_id?: string
  type?: string
}

export interface UserEffectiveAccessSummary {
  user_id: string
  role: Role
  grants: ResourceGrant[]
  groups: AccessibleResource[]
  nodes: AccessibleResource[]
  monitors: AccessibleResource[]
}

export interface Group {
  id: string
  owner_id: string
  name: string
  color: string
  description: string
  sort_order: number
  shared: boolean
  my_access?: AccessLevel
  created_at: string
  updated_at: string
}

export interface NodeItem {
  id: string
  owner_id: string
  group_id?: string
  name: string
  host: string
  region: string
  tags: string[]
  description: string
  metadata?: Record<string, string>
  shared: boolean
  derived_status: MonitorStatus
  monitor_count?: number
  up_count?: number
  degraded_count?: number
  down_count?: number
  my_access?: AccessLevel
  created_at: string
  updated_at: string
}

export interface Monitor {
  id: string
  owner_id: string
  node_id?: string
  group_id?: string
  name: string
  type: string
  config: Record<string, any>
  interval_sec: number
  retry_interval_sec: number
  max_retries: number
  recovery_threshold: number
  timeout_ms: number
  latency_warn_ms: number
  tls_warn_days: number
  grace_period_sec: number
  enabled: boolean
  shared: boolean
  tags: string[]
  description: string
  status: MonitorStatus
  consecutive_fails: number
  consecutive_ok: number
  last_check_at?: string
  last_latency_ms: number
  last_status_code?: number
  last_error?: string
  tls_expires_at?: string
  tls_days_left?: number
  heartbeat_token_masked?: string
  next_run_at?: string
  my_access?: AccessLevel
  created_at: string
  updated_at: string
}

export interface CheckResult {
  id: number
  monitor_id: string
  status: MonitorStatus
  latency_ms: number
  status_code?: number
  timing?: Record<string, number>
  meta?: Record<string, any>
  error_msg?: string
  checked_at: string
}

export interface CheckRollup {
  monitor_id: string
  bucket_type: 'hour' | 'day'
  bucket_start: string
  total_checks: number
  up_count: number
  degraded_count: number
  down_count: number
  avg_latency_ms: number
  p95_latency_ms: number
  max_latency_ms: number
  uptime_percent: number
}

export interface Incident {
  id: string
  owner_id: string
  monitor_id: string
  node_id?: string
  monitor_name?: string
  node_name?: string
  severity: 'critical' | 'warning'
  state: 'open' | 'acknowledged' | 'resolved'
  started_at: string
  acknowledged_at?: string
  acknowledged_by?: string
  resolved_at?: string
  duration_sec: number
  summary: string
  last_error: string
  bark_message_id: string
  repeat_count: number
  escalated: boolean
  last_notified_at?: string
  created_at: string
  updated_at: string
}

export interface MaintenanceWindow {
  id: string
  owner_id: string
  name: string
  description: string
  scope_type: ResourceType
  scope_id?: string
  starts_at: string
  ends_at: string
  cron_expr?: string
  duration_min?: number
  timezone: string
  suppress_notifications: boolean
  enabled: boolean
  created_at: string
  updated_at: string
}

export interface BarkDefaults {
  level?: 'passive' | 'active' | 'timeSensitive' | 'critical'
  volume?: number
  call?: number
  sound?: string
  soundUrl?: string
  icon?: string
  image?: string
  group?: string
  badge_mode?: 'none' | 'fixed' | 'open_incidents'
  badge?: number
  url?: string
  action?: string
  copy?: string
  autoCopy?: number
  isArchive?: number
  ttl?: number
  use_markdown?: boolean
  recall_on_recovery?: boolean
  update_same_id?: boolean
}

export interface BarkChannel {
  id: string
  owner_id: string
  name: string
  server_url: string
  device_keys_masked: string[]
  is_self_hosted: boolean
  batch_size: number
  auth_header_keys?: string[]
  tls_skip_verify: boolean
  enc_enabled: boolean
  enc_algorithm: string
  enc_key_masked?: string
  enc_iv_mode: string
  enc_fixed_iv_masked?: string
  defaults: BarkDefaults
  timeout_ms: number
  enabled: boolean
  last_test_at?: string
  last_test_status?: string
  last_test_error?: string
  created_at: string
  updated_at: string
}

export interface BarkCatalog {
  sounds: string[]
  levels: { value: string; label?: string; description?: string }[] | string[]
  algorithms: { name: string; key_bytes: number; iv_bytes: number; mode: string }[]
  iv_modes: string[]
  badge_modes: string[]
  actions: string[]
  template_variables: { name: string; description: string }[] | string[]
  event_types: { type: string; description: string }[] | string[]
}

export interface AlertTemplate {
  title?: string
  subtitle?: string
  body?: string
  markdown?: string
  group?: string
  url?: string
  copy?: string
}

export interface QuietHours {
  enabled: boolean
  start: string
  end: string
  timezone: string
  allow_critical_bypass: boolean
}

export interface AlertRule {
  id: string
  owner_id: string
  name: string
  scope_type: ResourceType
  scope_id?: string
  events: string[]
  channel_ids: string[]
  event_overrides?: Record<string, BarkDefaults>
  templates?: Record<string, AlertTemplate>
  cooldown_sec: number
  repeat_interval_sec: number
  max_repeats: number
  escalate_after_sec: number
  escalate_params?: BarkDefaults
  quiet_hours?: QuietHours
  enabled: boolean
  created_at: string
  updated_at: string
}

export interface NotificationLog {
  id: string
  owner_id: string
  rule_id?: string
  channel_id: string
  incident_id?: string
  monitor_id?: string
  event_type: string
  bark_message_id?: string
  request_summary?: Record<string, any>
  encrypted: boolean
  status: 'pending' | 'sent' | 'failed' | 'suppressed'
  attempts: number
  max_attempts: number
  next_retry_at?: string
  http_status?: number
  response_body?: string
  error_msg?: string
  created_at: string
  sent_at?: string
}

export interface ProbeCapability {
  type: string
  category: string
  name: string
  description: string
  default_port?: number
  available: boolean
  unavailable_reason?: string
  requires_permission?: string
  requires_env?: string
  config_schema: {
    type: string
    required?: string[]
    properties?: Record<string, any>
  }
}

export interface ClashSubscription {
  id: string
  owner_id: string
  name: string
  source_type: 'url' | 'yaml' | 'uri_list'
  url_masked?: string
  header_keys?: string[]
  user_agent: string
  sync_interval_min: number
  enabled: boolean
  test_url: string
  speed_test_url: string
  speed_max_bytes: number
  speed_max_duration_sec: number
  upload_bytes: number
  download_bytes: number
  total_bytes: number
  expire_at?: string
  node_count: number
  available_count: number
  last_sync_at?: string
  last_sync_status?: string
  last_sync_error?: string
  created_at: string
  updated_at: string
}

export interface ClashNode {
  id: string
  owner_id: string
  subscription_id: string
  stable_key: string
  name: string
  protocol: string
  server: string
  port: number
  udp: boolean
  config: Record<string, any>
  available?: boolean | null
  latency_ms: number
  status_code?: number
  speed_mbps: number
  speed_bytes: number
  speed_duration_sec: number
  exit_ip?: string
  last_error?: string
  last_test_at?: string
  last_speed_at?: string
  monitor_id?: string
  removed: boolean
  created_at: string
  updated_at: string
}

export interface ClashNodeTestResult {
  node_id?: string
  name: string
  protocol: string
  server: string
  port: number
  available: boolean
  latency_ms: number
  ttfb_ms?: number
  status_code?: number
  speed_mbps?: number
  speed_mbytes_per_sec?: number
  speed_bytes?: number
  speed_duration_sec?: number
  speed_error?: string
  exit_ip?: string
  error_msg?: string
  tested_at: string
}

export interface DashboardSummary {
  total_groups: number
  total_nodes: number
  total_monitors: number
  up: number
  degraded: number
  down: number
  paused: number
  maintenance: number
  pending: number
  open_incidents: number
  uptime_24h: number
  tls_expiring: number
  updated_at: string
}

export interface AuditLog {
  id: number
  user_id?: string
  username?: string
  action: string
  resource_type?: string
  resource_id?: string
  meta?: Record<string, any>
  ip?: string
  created_at: string
}

export interface SystemStatus {
  version: string
  uptime_sec: number
  go_version: string
  goroutines: number
  heap_alloc_bytes: number
  scheduler_queue_depth: number
  scheduler_active: number
  sse_subscribers: number
  sse_last_event_id: number
  icmp_available: boolean
  icmp_reason: string
  docker_probe_enabled: boolean
  db: {
    path: string
    size_bytes: number
    wal_bytes: number
    table_counts: Record<string, number>
  }
}

export interface SSEEvent {
  id: number
  type: string
  payload: Record<string, any>
  timestamp: string
}

export interface PageResponse<T> {
  items: T[]
  total: number
  limit: number
  offset: number
}

export interface ServerMeta {
  name: string
  version: string
  api_version: string
  self_registration: boolean
  public_base_url: string
  icmp_available: boolean
  icmp_reason: string
  docker_probe_enabled: boolean
  protocols_count: number
  deep_link_scheme: string
}

export function hasPerm(user: User | null | undefined, perm: string): boolean {
  if (!user) return false
  if (user.role === 'admin') return true
  return user.permissions?.includes(perm) || user.permissions?.includes('*')
}

export function formatRelativeTime(iso?: string): string {
  if (!iso) return '从未'
  const ts = new Date(iso).getTime()
  if (Number.isNaN(ts)) return iso
  const diff = Math.floor((Date.now() - ts) / 1000)
  if (diff < 5) return '刚刚'
  if (diff < 60) return `${diff} 秒前`
  if (diff < 3600) return `${Math.floor(diff / 60)} 分钟前`
  if (diff < 86400) return `${Math.floor(diff / 3600)} 小时前`
  return `${Math.floor(diff / 86400)} 天前`
}

export function formatDurationSec(sec: number): string {
  if (sec < 60) return `${Math.max(0, Math.round(sec))} 秒`
  if (sec < 3600) return `${Math.floor(sec / 60)} 分 ${Math.round(sec % 60)} 秒`
  const h = Math.floor(sec / 3600)
  const m = Math.floor((sec % 3600) / 60)
  if (h < 24) return `${h} 小时 ${m} 分`
  return `${Math.floor(h / 24)} 天 ${h % 24} 小时`
}

export function formatBytes(bytes: number): string {
  if (!bytes || bytes <= 0) return '0 B'
  const units = ['B', 'KB', 'MB', 'GB', 'TB']
  let i = 0
  let n = bytes
  while (n >= 1024 && i < units.length - 1) {
    n /= 1024
    i++
  }
  return `${n.toFixed(n >= 100 || i === 0 ? 0 : 1)} ${units[i]}`
}
