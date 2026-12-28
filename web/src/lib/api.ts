import type {
  APIKey,
  AlertRule,
  AlertTemplate,
  AuditLog,
  BarkCatalog,
  BarkChannel,
  BarkDefaults,
  CheckResult,
  CheckRollup,
  ClashNode,
  ClashNodeTestResult,
  ClashSubscription,
  DashboardSummary,
  Group,
  Incident,
  MaintenanceWindow,
  Monitor,
  NodeItem,
  NotificationLog,
  PageResponse,
  ProbeCapability,
  ResourceGrant,
  ResourceType,
  Role,
  ServerMeta,
  Session,
  SystemStatus,
  TokenResponse,
  User,
  UserEffectiveAccessSummary,
  UserQuota,
} from './types'

export class APIError extends Error {
  status: number
  code?: string
  constructor(status: number, message: string, code?: string) {
    super(message)
    this.name = 'APIError'
    this.status = status
    this.code = code
  }
}

let accessToken = ''
let refreshPromise: Promise<TokenResponse | null> | null = null
let onAuthExpired: (() => void) | null = null

export function setAccessToken(token: string) {
  accessToken = token
}

export function getAccessToken(): string {
  return accessToken
}

export function setOnAuthExpired(fn: (() => void) | null) {
  onAuthExpired = fn
}

declare global {
  interface Window {
    __ANBO_BASE_PATH__?: string
  }
}

export const BASE_PATH = (() => {
  const raw = typeof window !== 'undefined' ? (window.__ANBO_BASE_PATH__ || '') : ''
  return raw.replace(/\/+$/, '')
})()

export function withBasePath(path: string): string {
  if (!BASE_PATH || path.startsWith('http://') || path.startsWith('https://')) return path
  return `${BASE_PATH}${path.startsWith('/') ? path : `/${path}`}`
}

async function rawFetch(path: string, init?: RequestInit, skipAuth = false): Promise<Response> {
  const headers = new Headers(init?.headers || {})
  if (init?.body && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json')
  }
  if (!skipAuth && accessToken) {
    headers.set('Authorization', `Bearer ${accessToken}`)
  }
  return fetch(withBasePath(path), {
    ...init,
    headers,
    credentials: 'include',
  })
}

async function parseError(res: Response): Promise<APIError> {
  const text = await res.text()
  try {
    const j = JSON.parse(text)
    return new APIError(res.status, j.detail || j.title || j.message || `HTTP ${res.status}`, j.code)
  } catch {
    return new APIError(res.status, text || `HTTP ${res.status}`)
  }
}

export async function refreshSession(): Promise<TokenResponse | null> {
  if (refreshPromise) return refreshPromise
  refreshPromise = (async () => {
    try {
      const res = await rawFetch('/api/v1/auth/refresh', { method: 'POST', body: '{}' }, true)
      if (!res.ok) {
        accessToken = ''
        return null
      }
      const data = (await res.json()) as TokenResponse
      accessToken = data.access_token
      return data
    } catch {
      return null
    } finally {
      refreshPromise = null
    }
  })()
  return refreshPromise
}

async function request<T>(path: string, init?: RequestInit, opts?: { skipAuth?: boolean; retry?: boolean }): Promise<T> {
  const res = await rawFetch(path, init, opts?.skipAuth)
  if (res.status === 401 && !opts?.skipAuth && opts?.retry !== false) {
    const refreshed = await refreshSession()
    if (refreshed) {
      return request<T>(path, init, { ...opts, retry: false })
    }
    onAuthExpired?.()
    throw new APIError(401, '登录状态已过期，请重新登录', 'unauthorized')
  }
  if (!res.ok) {
    throw await parseError(res)
  }
  if (res.status === 204) return undefined as T
  return (await res.json()) as T
}

export const api = {
  // System & Catalogs
  getMeta: () => request<ServerMeta>('/api/v1/meta', undefined, { skipAuth: true }),
  getProbesCatalog: () => request<{ items: ProbeCapability[] }>('/api/v1/probes/catalog'),
  getBarkCatalog: () => request<BarkCatalog>('/api/v1/bark/catalog'),
  getDashboardSummary: () => request<DashboardSummary>('/api/v1/dashboard/summary'),

  // Auth
  login: async (payload: { username: string; password: string; device_name?: string; platform?: string }) => {
    const data = await request<TokenResponse>('/api/v1/auth/login', {
      method: 'POST',
      body: JSON.stringify({ ...payload, platform: payload.platform ?? 'web', device_name: payload.device_name ?? 'Web Console' }),
    }, { skipAuth: true })
    setAccessToken(data.access_token)
    return data
  },
  logout: async () => {
    try {
      await request('/api/v1/auth/logout', { method: 'POST' })
    } finally {
      setAccessToken('')
    }
  },
  getMe: () => request<User>('/api/v1/auth/me'),
  updateMe: (payload: { display_name?: string; email?: string; timezone?: string }) =>
    request<User>('/api/v1/auth/me', { method: 'PUT', body: JSON.stringify(payload) }),
  changePassword: (current_password: string, new_password: string) =>
    request<{ ok: boolean }>('/api/v1/auth/password', { method: 'PUT', body: JSON.stringify({ current_password, new_password }) }),
  listSessions: () => request<{ items: Session[]; current_session_id: string }>('/api/v1/auth/sessions'),
  revokeSession: (id: string) => request<{ ok: boolean }>(`/api/v1/auth/sessions/${id}`, { method: 'DELETE' }),
  listAPIKeys: () => request<{ items: APIKey[] }>('/api/v1/auth/api-keys'),
  createAPIKey: (payload: { name: string; scopes?: string[]; expires_at?: string }) =>
    request<{ api_key: APIKey; token: string }>('/api/v1/auth/api-keys', { method: 'POST', body: JSON.stringify(payload) }),
  revokeAPIKey: (id: string) => request<{ ok: boolean }>(`/api/v1/auth/api-keys/${id}`, { method: 'DELETE' }),

  // Groups
  listGroups: () => request<{ items: Group[] }>('/api/v1/groups'),
  createGroup: (payload: Partial<Group>) => request<Group>('/api/v1/groups', { method: 'POST', body: JSON.stringify(payload) }),
  updateGroup: (id: string, payload: Partial<Group>) => request<Group>(`/api/v1/groups/${id}`, { method: 'PATCH', body: JSON.stringify(payload) }),
  deleteGroup: (id: string) => request<{ ok: boolean }>(`/api/v1/groups/${id}`, { method: 'DELETE' }),

  // Nodes
  listNodes: (groupId?: string) =>
    request<{ items: NodeItem[] }>(`/api/v1/nodes${groupId ? `?group_id=${encodeURIComponent(groupId)}` : ''}`),
  createNode: (payload: Partial<NodeItem>) => request<NodeItem>('/api/v1/nodes', { method: 'POST', body: JSON.stringify(payload) }),
  updateNode: (id: string, payload: Partial<NodeItem>) => request<NodeItem>(`/api/v1/nodes/${id}`, { method: 'PATCH', body: JSON.stringify(payload) }),
  deleteNode: (id: string) => request<{ ok: boolean }>(`/api/v1/nodes/${id}`, { method: 'DELETE' }),
  pauseNode: (id: string) => request<{ ok: boolean }>(`/api/v1/nodes/${id}/pause`, { method: 'POST' }),
  resumeNode: (id: string) => request<{ ok: boolean }>(`/api/v1/nodes/${id}/resume`, { method: 'POST' }),

  // Monitors
  listMonitors: (params?: { group_id?: string; node_id?: string; type?: string; status?: string; q?: string }) => {
    const qs = new URLSearchParams()
    if (params?.group_id) qs.set('group_id', params.group_id)
    if (params?.node_id) qs.set('node_id', params.node_id)
    if (params?.type) qs.set('type', params.type)
    if (params?.status) qs.set('status', params.status)
    if (params?.q) qs.set('q', params.q)
    const suffix = qs.toString() ? `?${qs.toString()}` : ''
    return request<{ items: Monitor[] }>(`/api/v1/monitors${suffix}`)
  },
  getMonitor: (id: string) => request<Monitor>(`/api/v1/monitors/${id}`),
  createMonitor: (payload: Record<string, any>) =>
    request<Monitor | { monitor: Monitor; heartbeat_token: string; heartbeat_url: string }>('/api/v1/monitors', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  updateMonitor: (id: string, payload: Record<string, any>) =>
    request<Monitor>(`/api/v1/monitors/${id}`, { method: 'PATCH', body: JSON.stringify(payload) }),
  deleteMonitor: (id: string) => request<{ ok: boolean }>(`/api/v1/monitors/${id}`, { method: 'DELETE' }),
  pauseMonitor: (id: string) => request<Monitor>(`/api/v1/monitors/${id}/pause`, { method: 'POST' }),
  resumeMonitor: (id: string) => request<Monitor>(`/api/v1/monitors/${id}/resume`, { method: 'POST' }),
  checkMonitorNow: (id: string) => request<CheckResult>(`/api/v1/monitors/${id}/check-now`, { method: 'POST' }),
  getMonitorChecks: (id: string, limit = 48) => request<{ items: CheckResult[] }>(`/api/v1/monitors/${id}/checks?limit=${limit}`),
  getMonitorMetrics: (id: string, range = '24h') =>
    request<{ range: string; bucket_type: 'raw' | 'hour' | 'day'; items: CheckResult[] | CheckRollup[] }>(
      `/api/v1/monitors/${id}/metrics?range=${encodeURIComponent(range)}`,
    ),
  rotateHeartbeatToken: (id: string) =>
    request<{ heartbeat_token: string; heartbeat_token_masked: string; heartbeat_url: string }>(
      `/api/v1/monitors/${id}/rotate-heartbeat-token`,
      { method: 'POST' },
    ),

  // Incidents & Maintenance
  listIncidents: (params?: { state?: string; monitor_id?: string; limit?: number }) => {
    const qs = new URLSearchParams()
    if (params?.state) qs.set('state', params.state)
    if (params?.monitor_id) qs.set('monitor_id', params.monitor_id)
    if (params?.limit) qs.set('limit', String(params.limit))
    return request<PageResponse<Incident>>(`/api/v1/incidents${qs.toString() ? `?${qs.toString()}` : ''}`)
  },
  ackIncident: (id: string) => request<Incident>(`/api/v1/incidents/${id}/ack`, { method: 'POST' }),
  resolveIncident: (id: string) => request<Incident>(`/api/v1/incidents/${id}/resolve`, { method: 'POST' }),
  getIncidentNotifications: (id: string) =>
    request<PageResponse<NotificationLog>>(`/api/v1/incidents/${id}/notifications`),
  listMaintenance: () => request<{ items: MaintenanceWindow[] }>('/api/v1/maintenance'),
  createMaintenance: (payload: Record<string, any>) =>
    request<MaintenanceWindow>('/api/v1/maintenance', { method: 'POST', body: JSON.stringify(payload) }),
  updateMaintenance: (id: string, payload: Record<string, any>) =>
    request<MaintenanceWindow>(`/api/v1/maintenance/${id}`, { method: 'PATCH', body: JSON.stringify(payload) }),
  deleteMaintenance: (id: string) => request<{ ok: boolean }>(`/api/v1/maintenance/${id}`, { method: 'DELETE' }),

  // Bark & Alerts
  listBarkChannels: (all = false) => request<{ items: BarkChannel[] }>(`/api/v1/bark-channels${all ? '?all=true' : ''}`),
  createBarkChannel: (payload: Record<string, any>) =>
    request<BarkChannel>('/api/v1/bark-channels', { method: 'POST', body: JSON.stringify(payload) }),
  updateBarkChannel: (id: string, payload: Record<string, any>) =>
    request<BarkChannel>(`/api/v1/bark-channels/${id}`, { method: 'PATCH', body: JSON.stringify(payload) }),
  deleteBarkChannel: (id: string) => request<{ ok: boolean }>(`/api/v1/bark-channels/${id}`, { method: 'DELETE' }),
  testBarkChannel: (id: string, overrides: BarkDefaults) =>
    request<{ ok: boolean; http_status: number; encrypted: boolean; retryable: boolean; response_body: string; error_msg: string; request_summary: any }>(
      `/api/v1/bark-channels/${id}/test`,
      { method: 'POST', body: JSON.stringify(overrides) },
    ),
  recallBarkMessage: (id: string, bark_message_id: string) =>
    request<{ ok: boolean; http_status: number; response_body: string; error_msg: string }>(
      `/api/v1/bark-channels/${id}/recall`,
      { method: 'POST', body: JSON.stringify({ bark_message_id }) },
    ),
  listAlertRules: (all = false) => request<{ items: AlertRule[] }>(`/api/v1/alert-rules${all ? '?all=true' : ''}`),
  createAlertRule: (payload: Record<string, any>) =>
    request<AlertRule>('/api/v1/alert-rules', { method: 'POST', body: JSON.stringify(payload) }),
  updateAlertRule: (id: string, payload: Record<string, any>) =>
    request<AlertRule>(`/api/v1/alert-rules/${id}`, { method: 'PATCH', body: JSON.stringify(payload) }),
  deleteAlertRule: (id: string) => request<{ ok: boolean }>(`/api/v1/alert-rules/${id}`, { method: 'DELETE' }),
  previewAlertTemplate: (event_type: string, template: AlertTemplate) =>
    request<{ rendered: AlertTemplate; variables: Record<string, string> }>('/api/v1/alert-rules/preview', {
      method: 'POST',
      body: JSON.stringify({ event_type, template }),
    }),
  listNotifications: (params?: { status?: string; limit?: number; all?: boolean }) => {
    const qs = new URLSearchParams()
    if (params?.status) qs.set('status', params.status)
    if (params?.limit) qs.set('limit', String(params.limit))
    if (params?.all) qs.set('all', 'true')
    return request<PageResponse<NotificationLog>>(`/api/v1/notifications${qs.toString() ? `?${qs.toString()}` : ''}`)
  },
  retryNotification: (id: string) => request<NotificationLog>(`/api/v1/notifications/${id}/retry`, { method: 'POST' }),

  // Clash / Mihomo
  getClashProtocols: () =>
    request<{
      protocols: string[]
      default_test_url: string
      default_speed_test_url: string
      default_speed_max_bytes: number
      default_speed_max_sec: number
      default_exit_ip_url: string
      default_user_agent: string
    }>('/api/v1/clash/protocols'),
  listClashSubscriptions: (all = false) =>
    request<{ items: ClashSubscription[] }>(`/api/v1/clash/subscriptions${all ? '?all=true' : ''}`),
  createClashSubscription: (payload: Record<string, any>) =>
    request<{ subscription: ClashSubscription; added: number; updated: number; removed: number }>(
      '/api/v1/clash/subscriptions',
      { method: 'POST', body: JSON.stringify(payload) },
    ),
  updateClashSubscription: (id: string, payload: Record<string, any>) =>
    request<ClashSubscription>(`/api/v1/clash/subscriptions/${id}`, { method: 'PATCH', body: JSON.stringify(payload) }),
  deleteClashSubscription: (id: string) =>
    request<{ ok: boolean }>(`/api/v1/clash/subscriptions/${id}`, { method: 'DELETE' }),
  syncClashSubscription: (id: string, content?: string) =>
    request<{ subscription: ClashSubscription; added: number; updated: number; removed: number }>(
      `/api/v1/clash/subscriptions/${id}/sync`,
      { method: 'POST', body: JSON.stringify(content ? { content } : {}) },
    ),
  testClashSubscription: (id: string, payload: Record<string, any>) =>
    request<{ total: number; available: number; items: ClashNodeTestResult[] }>(
      `/api/v1/clash/subscriptions/${id}/test`,
      { method: 'POST', body: JSON.stringify(payload) },
    ),
  listClashNodes: (params?: { subscription_id?: string; protocol?: string; q?: string; available?: boolean; include_removed?: boolean; all?: boolean }) => {
    const qs = new URLSearchParams()
    if (params?.subscription_id) qs.set('subscription_id', params.subscription_id)
    if (params?.protocol) qs.set('protocol', params.protocol)
    if (params?.q) qs.set('q', params.q)
    if (params?.available !== undefined) qs.set('available', String(params.available))
    if (params?.include_removed) qs.set('include_removed', 'true')
    if (params?.all) qs.set('all', 'true')
    return request<{ items: ClashNode[] }>(`/api/v1/clash/nodes${qs.toString() ? `?${qs.toString()}` : ''}`)
  },
  deleteClashNode: (id: string) => request<{ ok: boolean }>(`/api/v1/clash/nodes/${id}`, { method: 'DELETE' }),
  testClashNode: (id: string, payload: Record<string, any>) =>
    request<ClashNodeTestResult>(`/api/v1/clash/nodes/${id}/test`, { method: 'POST', body: JSON.stringify(payload) }),
  testClashAdHoc: (payload: Record<string, any>) =>
    request<ClashNodeTestResult>('/api/v1/clash/test-ad-hoc', { method: 'POST', body: JSON.stringify(payload) }),
  promoteClashNode: (id: string, payload: Record<string, any>) =>
    request<Monitor>(`/api/v1/clash/nodes/${id}/promote`, { method: 'POST', body: JSON.stringify(payload) }),

  // Admin & Grants
  listUsers: () => request<{ items: User[] }>('/api/v1/admin/users'),
  createUser: (payload: { username: string; display_name?: string; email?: string; password?: string; role: Role; permissions?: string[]; active?: boolean; must_change_password?: boolean; timezone?: string; quota?: Partial<UserQuota> }) =>
    request<{ user: User; temporary_password?: string }>('/api/v1/admin/users', { method: 'POST', body: JSON.stringify(payload) }),
  updateUser: (id: string, payload: { display_name?: string; email?: string; active?: boolean; timezone?: string; quota?: Partial<UserQuota> }) =>
    request<User>(`/api/v1/admin/users/${id}`, { method: 'PATCH', body: JSON.stringify(payload) }),
  deleteUser: (id: string) => request<{ ok: boolean }>(`/api/v1/admin/users/${id}`, { method: 'DELETE' }),
  updateUserPermissions: (id: string, role: Role, permissions: string[]) =>
    request<User>(`/api/v1/admin/users/${id}/permissions`, { method: 'PUT', body: JSON.stringify({ role, permissions }) }),
  getEffectiveAccess: (id: string) =>
    request<{ user: User; effective_access: UserEffectiveAccessSummary }>(`/api/v1/admin/users/${id}/effective-access`),
  resetUserPassword: (id: string, new_password?: string, revoke_sessions = true) =>
    request<{ ok: boolean; sessions_revoked: number; temporary_password?: string }>(`/api/v1/admin/users/${id}/reset-password`, {
      method: 'POST',
      body: JSON.stringify({ new_password: new_password || '', revoke_sessions }),
    }),
  revokeUserSessions: (id: string) =>
    request<{ ok: boolean; revoked: number }>(`/api/v1/admin/users/${id}/revoke-sessions`, { method: 'POST' }),
  listGrants: (params?: { user_id?: string; resource_type?: string; resource_id?: string; include_expired?: boolean }) => {
    const qs = new URLSearchParams()
    if (params?.user_id) qs.set('user_id', params.user_id)
    if (params?.resource_type) qs.set('resource_type', params.resource_type)
    if (params?.resource_id) qs.set('resource_id', params.resource_id)
    if (params?.include_expired) qs.set('include_expired', 'true')
    return request<{ items: ResourceGrant[] }>(`/api/v1/grants${qs.toString() ? `?${qs.toString()}` : ''}`)
  },
  createGrant: (payload: { user_id: string; resource_type: ResourceType; resource_id: string; access_level: string; expires_at?: string; note?: string }) =>
    request<ResourceGrant>('/api/v1/grants', { method: 'POST', body: JSON.stringify(payload) }),
  deleteGrant: (id: string) => request<{ ok: boolean }>(`/api/v1/grants/${id}`, { method: 'DELETE' }),
  transferOwnership: (payload: { from_user_id: string; to_user_id: string; resource_type?: string; resource_id?: string }) =>
    request<{ ok: boolean }>('/api/v1/admin/resources/transfer-ownership', { method: 'POST', body: JSON.stringify(payload) }),
  listAuditLogs: (params?: { user_id?: string; action?: string; limit?: number }) => {
    const qs = new URLSearchParams()
    if (params?.user_id) qs.set('user_id', params.user_id)
    if (params?.action) qs.set('action', params.action)
    if (params?.limit) qs.set('limit', String(params.limit))
    return request<PageResponse<AuditLog>>(`/api/v1/admin/audit-logs${qs.toString() ? `?${qs.toString()}` : ''}`)
  },
  getSystemStatus: () => request<SystemStatus>('/api/v1/admin/system-status'),
  triggerBackup: () => request<{ ok: boolean; file: string; path: string }>('/api/v1/admin/backup', { method: 'POST' }),
}
