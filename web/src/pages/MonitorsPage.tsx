import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import {
  AlertTriangle,
  Check,
  ChevronDown,
  Clock,
  Copy,
  Eye,
  EyeOff,
  Filter,
  FolderPlus,
  KeyRound,
  Loader2,
  Pause,
  Pencil,
  Play,
  Plus,
  RefreshCw,
  RotateCcw,
  Server,
  Shield,
  ShieldAlert,
  Trash2,
  X,
} from 'lucide-react'
import {
  Area,
  AreaChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts'
import {
  Button,
  LatencySparkline,
  ProtocolBadge,
  STATUS_META,
  StatusDot,
  StatusPill,
  UptimeBar,
} from '../components/UI'
import { useToast } from '../components/Toast'
import { api } from '../lib/api'
import type {
  AccessLevel,
  CheckResult,
  CheckRollup,
  Group,
  Monitor,
  MonitorStatus,
  NodeItem,
  ProbeCapability,
  SSEEvent,
  User,
} from '../lib/types'
import { formatRelativeTime, hasPerm } from '../lib/types'
import {
  CATEGORY_LABELS_ZH,
  QUICK_PROTOCOLS,
  getFieldMeta,
  getOptionLabel,
  getProtocolMeta,
  shouldShowField,
  translateUnavailableReason,
} from '../lib/probeLabels'

type StatusFilter = 'all' | 'up' | 'degraded' | 'down' | 'maintenance' | 'paused' | 'pending'
type MetricsRange = '1h' | '6h' | '24h' | '7d' | '30d' | '90d'

const ACCESS_META: Record<AccessLevel, { label: string; color: string; bg: string }> = {
  '': { label: '无', color: 'var(--ink-muted)', bg: 'rgba(148,163,184,0.1)' },
  view: { label: '只读', color: 'var(--ink-muted)', bg: 'rgba(148,163,184,0.14)' },
  operate: { label: '操作', color: 'var(--info)', bg: 'var(--info-soft)' },
  manage: { label: '管理', color: 'var(--accent-ink)', bg: 'var(--accent-soft)' },
}

const GROUP_COLORS = ['#10b981', '#38bdf8', '#818cf8', '#f59e0b', '#f43f5e', '#ec4899', '#14b8a6', '#64748b']
const METRIC_RANGES: MetricsRange[] = ['1h', '6h', '24h', '7d', '30d', '90d']

interface SchemaProperty {
  type?: string
  description?: string
  enum?: string[]
  default?: any
}

function isSecretKey(key: string): boolean {
  const k = key.toLowerCase()
  return k.includes('password') || k.includes('pass') || k.includes('token') || k.includes('secret') || k === 'community'
}

function deriveMonitorTarget(m: Monitor): string {
  const c = m.config || {}
  const t = m.type.toLowerCase()
  if (t === 'http' || t === 'websocket') return String(c.url || '—')
  if (t === 'dns') {
    const rec = c.record_type || 'A'
    const dom = c.domain || ''
    return dom ? `${rec} ${dom}${c.resolver ? ` @${c.resolver}` : ''}` : '—'
  }
  if (t === 'grpc') {
    if (c.target) return String(c.target)
    if (c.host) return `${c.host}:${c.port || (c.tls ? 443 : 50051)}`
    return '—'
  }
  if (t === 'icmp') return String(c.host || '—')
  if (t === 'docker') return `${c.container || '—'} @ ${c.endpoint || 'unix:///var/run/docker.sock'}`
  if (t === 'heartbeat') {
    return m.heartbeat_token_masked ? `/api/v1/heartbeat/${m.heartbeat_token_masked}` : '被动心跳推送'
  }
  if (t === 'clash_proxy') {
    if (c.proxy && typeof c.proxy === 'object') {
      const p = c.proxy as Record<string, any>
      if (p.name) return String(p.name)
      if (p.server) return `${p.server}:${p.port || ''}`
    }
    return String(c.proxy_uri || c.test_url || 'Clash 代理节点')
  }
  if (t === 'mongodb' && c.uri) return String(c.uri)
  if ((t === 'postgres' || t === 'mysql') && c.dsn) return String(c.dsn)
  if (c.host) return c.port ? `${c.host}:${c.port}` : String(c.host)
  return m.description || '—'
}

function getSparkColor(status: MonitorStatus): string {
  if (status === 'down') return '#f43f5e'
  if (status === 'degraded') return '#f59e0b'
  if (status === 'maintenance') return '#38bdf8'
  if (status === 'paused') return '#94a3b8'
  return '#10b981'
}

function formatMs(val: number): string {
  if (!val || val <= 0) return '0 ms'
  return `${val < 10 ? val.toFixed(1) : Math.round(val)} ms`
}

function formatMetricLabel(iso: string, bucketType: 'raw' | 'hour' | 'day'): string {
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return iso
  const pad = (n: number) => String(n).padStart(2, '0')
  if (bucketType === 'day') return `${pad(d.getMonth() + 1)}-${pad(d.getDate())}`
  if (bucketType === 'hour') return `${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:00`
  return `${pad(d.getHours())}:${pad(d.getMinutes())}`
}

function getEffectiveAccess(m: Monitor, user: User): AccessLevel {
  if (user.role === 'admin' || m.owner_id === user.id) return 'manage'
  return m.my_access || 'view'
}

function buildInitialConfigDraft(cap: ProbeCapability, existing?: Record<string, any>): Record<string, any> {
  const draft: Record<string, any> = {}
  const props = (cap.config_schema?.properties || {}) as Record<string, SchemaProperty>
  for (const [key, prop] of Object.entries(props)) {
    const val = existing && key in existing ? existing[key] : prop.default
    if (prop.type === 'boolean') {
      draft[key] = Boolean(val)
    } else if (prop.type === 'object') {
      draft[key] = val && typeof val === 'object' ? JSON.stringify(val, null, 2) : ''
    } else if (prop.type === 'array') {
      draft[key] = Array.isArray(val) ? val.join(', ') : ''
    } else if (val !== undefined && val !== null) {
      draft[key] = String(val)
    } else {
      draft[key] = ''
    }
  }
  return draft
}

function serializeConfigDraft(
  cap: ProbeCapability,
  draft: Record<string, any>,
): { config: Record<string, any>; error?: string } {
  const props = (cap.config_schema?.properties || {}) as Record<string, SchemaProperty>
  const required = new Set(cap.config_schema?.required || [])
  const out: Record<string, any> = {}

  for (const [key, prop] of Object.entries(props)) {
    const raw = draft[key]
    const label = getFieldMeta(cap.type, key, prop.description).label
    if (prop.type === 'boolean') {
      out[key] = Boolean(raw)
      continue
    }
    if (prop.type === 'object') {
      const str = String(raw ?? '').trim()
      if (!str) {
        if (required.has(key)) return { config: {}, error: `「${label}」为必填 JSON 对象` }
        continue
      }
      try {
        const parsed = JSON.parse(str)
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
          return { config: {}, error: `「${label}」必须是有效的 JSON 对象 {}` }
        }
        out[key] = parsed
      } catch {
        return { config: {}, error: `「${label}」JSON 格式有误` }
      }
      continue
    }
    if (prop.type === 'array') {
      const str = String(raw ?? '').trim()
      const items = str
        ? str
            .split(/[\n,]/)
            .map((s) => s.trim())
            .filter(Boolean)
        : []
      if (items.length === 0) {
        if (required.has(key)) return { config: {}, error: `「${label}」至少填写一项` }
        continue
      }
      out[key] = items
      continue
    }
    if (prop.type === 'integer' || prop.type === 'number') {
      const str = String(raw ?? '').trim()
      if (!str) {
        if (required.has(key)) return { config: {}, error: `「${label}」为必填数字` }
        continue
      }
      const num = prop.type === 'integer' ? parseInt(str, 10) : parseFloat(str)
      if (Number.isNaN(num)) {
        return { config: {}, error: `「${label}」必须是合法数字` }
      }
      out[key] = num
      continue
    }
    const str = String(raw ?? '').trim()
    if (!str) {
      if (required.has(key)) return { config: {}, error: `「${label}」为必填项` }
      continue
    }
    out[key] = str
  }

  if (cap.type === 'http') {
    const rawUrl = String(out.url ?? '').trim()
    if (rawUrl && !/^https?:\/\//i.test(rawUrl)) {
      return { config: {}, error: '「检测网址」需要以 http:// 或 https:// 开头' }
    }
  }
  if (cap.type === 'websocket') {
    const rawUrl = String(out.url ?? '').trim()
    if (rawUrl && !/^wss?:\/\//i.test(rawUrl)) {
      return { config: {}, error: '「检测网址」需要以 ws:// 或 wss:// 开头' }
    }
  }
  if (cap.type === 'clash_proxy' && !out.proxy && !String(out.proxy_uri ?? '').trim()) {
    return { config: {}, error: '请填写「节点分享链接」或高级参数中的「节点 YAML/JSON 配置」' }
  }

  return { config: out }
}

interface MiniTooltipProps {
  active?: boolean
  label?: string
  payload?: { name?: string; value?: number; color?: string }[]
}

function DrawerMetricTooltip({ active, label, payload }: MiniTooltipProps) {
  if (!active || !payload || payload.length === 0) return null
  return (
    <div
      className="rounded-lg px-2.5 py-1.5 text-[11px] shadow-md"
      style={{
        background: 'var(--bg-elevated)',
        border: '1px solid var(--border-strong)',
        color: 'var(--ink-primary)',
      }}
    >
      <div className="font-mono-num mb-1 text-[10px]" style={{ color: 'var(--ink-muted)' }}>
        {label}
      </div>
      {payload.map((entry, idx) => (
        <div key={idx} className="flex items-center justify-between gap-3">
          <span style={{ color: 'var(--ink-secondary)' }}>{entry.name}</span>
          <span className="font-mono-num font-semibold">
            {Number(entry.value ?? 0).toFixed(Number(entry.value ?? 0) >= 10 ? 0 : 1)} ms
          </span>
        </div>
      ))}
    </div>
  )
}

export function MonitorsPage({
  globalQuery,
  user,
  liveEvents,
}: {
  globalQuery: string
  user: User
  liveEvents: SSEEvent[]
}) {
  const toast = useToast()

  const canCreateGroup = hasPerm(user, 'groups.create')
  const canCreateNode = hasPerm(user, 'nodes.create')
  const canCreateMonitor = hasPerm(user, 'monitors.create')

  const [loading, setLoading] = useState(true)
  const [groups, setGroups] = useState<Group[]>([])
  const [nodes, setNodes] = useState<NodeItem[]>([])
  const [monitors, setMonitors] = useState<Monitor[]>([])
  const [catalog, setCatalog] = useState<ProbeCapability[]>([])
  const [rowChecks, setRowChecks] = useState<Record<string, CheckResult[]>>({})

  const [selectedGroup, setSelectedGroup] = useState<string>('all')
  const [selectedNode, setSelectedNode] = useState<string>('all')
  const [selectedStatus, setSelectedStatus] = useState<StatusFilter>('all')
  const [selectedProtocol, setSelectedProtocol] = useState<string>('all')

  const [activeId, setActiveId] = useState<string | null>(null)
  const [refreshingIds, setRefreshingIds] = useState<Record<string, boolean>>({})
  const [copiedKey, setCopiedKey] = useState<string | null>(null)

  // Drawer state
  const [drawerChecks, setDrawerChecks] = useState<CheckResult[]>([])
  const [drawerLoading, setDrawerLoading] = useState(false)
  const [metricsRange, setMetricsRange] = useState<MetricsRange>('24h')
  const [metricsBucket, setMetricsBucket] = useState<'raw' | 'hour' | 'day'>('hour')
  const [metricsItems, setMetricsItems] = useState<(CheckResult | CheckRollup)[]>([])
  const [metricsLoading, setMetricsLoading] = useState(false)
  const [rotatingToken, setRotatingToken] = useState(false)

  // Confirm delete modal
  const [deleteTarget, setDeleteTarget] = useState<Monitor | null>(null)
  const [deleting, setDeleting] = useState(false)

  // One-time heartbeat URL dialog
  const [heartbeatSecret, setHeartbeatSecret] = useState<{
    monitorName: string
    token: string
    url: string
    rotated?: boolean
  } | null>(null)

  // Quick group modal
  const [groupModalOpen, setGroupModalOpen] = useState(false)
  const [groupName, setGroupName] = useState('')
  const [groupColor, setGroupColor] = useState(GROUP_COLORS[0])
  const [groupDesc, setGroupDesc] = useState('')
  const [groupShared, setGroupShared] = useState(false)
  const [savingGroup, setSavingGroup] = useState(false)

  // Quick node modal
  const [nodeModalOpen, setNodeModalOpen] = useState(false)
  const [nodeName, setNodeName] = useState('')
  const [nodeHost, setNodeHost] = useState('')
  const [nodeRegion, setNodeRegion] = useState('')
  const [nodeGroupId, setNodeGroupId] = useState('')
  const [nodeTags, setNodeTags] = useState('')
  const [nodeDesc, setNodeDesc] = useState('')
  const [nodeShared, setNodeShared] = useState(false)
  const [savingNode, setSavingNode] = useState(false)

  // Create / Edit monitor modal
  const [monitorModalOpen, setMonitorModalOpen] = useState(false)
  const [editingMonitor, setEditingMonitor] = useState<Monitor | null>(null)
  const [monName, setMonName] = useState('')
  const [monType, setMonType] = useState('http')
  const [monNodeId, setMonNodeId] = useState('')
  const [monGroupId, setMonGroupId] = useState('')
  const [monInterval, setMonInterval] = useState('60')
  const [monTimeout, setMonTimeout] = useState('10000')
  const [monRetryInterval, setMonRetryInterval] = useState('15')
  const [monMaxRetries, setMonMaxRetries] = useState('3')
  const [monRecoveryThreshold, setMonRecoveryThreshold] = useState('2')
  const [monLatencyWarn, setMonLatencyWarn] = useState('0')
  const [monTlsWarn, setMonTlsWarn] = useState('14')
  const [monGrace, setMonGrace] = useState('60')
  const [monTags, setMonTags] = useState('')
  const [monDesc, setMonDesc] = useState('')
  const [monEnabled, setMonEnabled] = useState(true)
  const [monShared, setMonShared] = useState(false)
  const [configDraft, setConfigDraft] = useState<Record<string, any>>({})
  const [revealedSecrets, setRevealedSecrets] = useState<Record<string, boolean>>({})
  const [showAllProtocols, setShowAllProtocols] = useState(false)
  const [showAdvanced, setShowAdvanced] = useState(false)
  const [savingMonitor, setSavingMonitor] = useState(false)

  const lastCheckedEventIdRef = useRef<number>(0)
  const lastNodeEventIdRef = useRef<number>(0)

  const loadAll = useCallback(
    async (silent = false) => {
      if (!silent) setLoading(true)
      try {
        const [gRes, nRes, mRes, cRes] = await Promise.all([
          api.listGroups(),
          api.listNodes(),
          api.listMonitors(),
          api.getProbesCatalog(),
        ])
        setGroups(gRes.items || [])
        setNodes(nRes.items || [])
        setMonitors(mRes.items || [])
        setCatalog(cRes.items || [])
      } catch (err: any) {
        toast.push('加载监控列表失败', err?.message || '请稍后重试', 'error')
      } finally {
        if (!silent) setLoading(false)
      }
    },
    [toast],
  )

  useEffect(() => {
    loadAll(false)
  }, [loadAll])

  // Hydrate compact recent checks (last 20) for visible monitors without blocking render
  const hydratedIdsRef = useRef<Set<string>>(new Set())
  useEffect(() => {
    const missing = monitors
      .map((m) => m.id)
      .filter((id) => !hydratedIdsRef.current.has(id))
      .slice(0, 32)
    if (missing.length === 0) return
    missing.forEach((id) => hydratedIdsRef.current.add(id))
    let cancelled = false
    const queue = [...missing]
    const workers = Array.from({ length: Math.min(4, queue.length) }, async () => {
      while (!cancelled && queue.length > 0) {
        const id = queue.shift()!
        try {
          const res = await api.getMonitorChecks(id, 20)
          if (!cancelled) {
            setRowChecks((prev) => ({ ...prev, [id]: res.items || [] }))
          }
        } catch {
          // ignore per-row hydration error
        }
      }
    })
    void Promise.all(workers)
    return () => {
      cancelled = true
    }
  }, [monitors])

  // Live SSE updates for monitors without full page flicker
  useEffect(() => {
    if (liveEvents.length === 0) return
    const newest = liveEvents[0]

    const freshChecked = liveEvents.filter(
      (ev) =>
        (ev.type === 'monitor.checked' || ev.type === 'monitor.status_changed') &&
        ev.id > lastCheckedEventIdRef.current,
    )
    if (freshChecked.length > 0) {
      lastCheckedEventIdRef.current = Math.max(...freshChecked.map((e) => e.id))
      for (const ev of [...freshChecked].reverse()) {
        const p = ev.payload || {}
        const mid = String(p.monitor_id || '')
        if (!mid) continue
        setMonitors((prev) =>
          prev.map((m) =>
            m.id !== mid
              ? m
              : {
                  ...m,
                  status: (p.status as MonitorStatus) || m.status,
                  last_latency_ms: p.latency_ms !== undefined ? Number(p.latency_ms) : m.last_latency_ms,
                  last_status_code: p.status_code !== undefined ? Number(p.status_code) : m.last_status_code,
                  last_error: p.error_msg !== undefined ? String(p.error_msg) : m.last_error,
                  tls_days_left: p.tls_days_left !== undefined ? Number(p.tls_days_left) : m.tls_days_left,
                  tls_expires_at: p.tls_expires_at ? String(p.tls_expires_at) : m.tls_expires_at,
                  last_check_at: p.checked_at ? String(p.checked_at) : ev.timestamp,
                },
          ),
        )
        if (ev.type === 'monitor.checked') {
          const item: CheckResult = {
            id: ev.id,
            monitor_id: mid,
            status: (p.status as MonitorStatus) || 'pending',
            latency_ms: Number(p.latency_ms ?? 0),
            status_code: p.status_code !== undefined ? Number(p.status_code) : undefined,
            error_msg: p.error_msg ? String(p.error_msg) : undefined,
            checked_at: p.checked_at ? String(p.checked_at) : ev.timestamp,
          }
          setRowChecks((prev) => ({
            ...prev,
            [mid]: [item, ...(prev[mid] || []).filter((c) => c.id !== item.id)].slice(0, 20),
          }))
          if (activeId === mid) {
            setDrawerChecks((prev) => [item, ...prev.filter((c) => c.id !== item.id)].slice(0, 36))
          }
        }
      }
    }

    const nodeEv = liveEvents.find((ev) => ev.type === 'node.updated' && ev.id > lastNodeEventIdRef.current)
    if (nodeEv) {
      lastNodeEventIdRef.current = nodeEv.id
      const p = nodeEv.payload || {}
      const nid = String(p.node_id || p.id || '')
      if (nid) {
        setNodes((prev) =>
          prev.map((n) =>
            n.id !== nid
              ? n
              : {
                  ...n,
                  derived_status: (p.derived_status as MonitorStatus) || n.derived_status,
                  monitor_count: p.monitor_count !== undefined ? Number(p.monitor_count) : n.monitor_count,
                  up_count: p.up_count !== undefined ? Number(p.up_count) : n.up_count,
                  degraded_count: p.degraded_count !== undefined ? Number(p.degraded_count) : n.degraded_count,
                  down_count: p.down_count !== undefined ? Number(p.down_count) : n.down_count,
                },
          ),
        )
      }
    }
    void newest
  }, [liveEvents, activeId])

  // Escape key closes topmost dialog/drawer
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key !== 'Escape') return
      if (heartbeatSecret) setHeartbeatSecret(null)
      else if (deleteTarget) setDeleteTarget(null)
      else if (monitorModalOpen) setMonitorModalOpen(false)
      else if (nodeModalOpen) setNodeModalOpen(false)
      else if (groupModalOpen) setGroupModalOpen(false)
      else if (activeId) setActiveId(null)
    }
    window.addEventListener('keydown', onKeyDown)
    return () => window.removeEventListener('keydown', onKeyDown)
  }, [heartbeatSecret, deleteTarget, monitorModalOpen, nodeModalOpen, groupModalOpen, activeId])

  // Load drawer checks on activeId change
  useEffect(() => {
    if (!activeId) {
      setDrawerChecks([])
      return
    }
    let cancelled = false
    setDrawerLoading(true)
    api
      .getMonitorChecks(activeId, 36)
      .then((res) => {
        if (!cancelled) setDrawerChecks(res.items || [])
      })
      .catch(() => {
        if (!cancelled) setDrawerChecks([])
      })
      .finally(() => {
        if (!cancelled) setDrawerLoading(false)
      })
    return () => {
      cancelled = true
    }
  }, [activeId])

  // Load drawer metrics on activeId / metricsRange change
  useEffect(() => {
    if (!activeId) {
      setMetricsItems([])
      return
    }
    let cancelled = false
    setMetricsLoading(true)
    api
      .getMonitorMetrics(activeId, metricsRange)
      .then((res) => {
        if (cancelled) return
        setMetricsBucket(res.bucket_type)
        setMetricsItems(res.items || [])
      })
      .catch(() => {
        if (!cancelled) setMetricsItems([])
      })
      .finally(() => {
        if (!cancelled) setMetricsLoading(false)
      })
    return () => {
      cancelled = true
    }
  }, [activeId, metricsRange])

  const groupMap = useMemo(() => new Map(groups.map((g) => [g.id, g])), [groups])
  const nodeMap = useMemo(() => new Map(nodes.map((n) => [n.id, n])), [nodes])
  const catalogByType = useMemo(() => new Map(catalog.map((c) => [c.type, c])), [catalog])

  const catalogByCategory = useMemo(() => {
    const map = new Map<string, ProbeCapability[]>()
    for (const cap of catalog) {
      const list = map.get(cap.category) || []
      list.push(cap)
      map.set(cap.category, list)
    }
    return Array.from(map.entries())
  }, [catalog])

  const selectedCapability = catalogByType.get(monType) || catalog[0]

  const filteredMonitors = useMemo(() => {
    const q = globalQuery.trim().toLowerCase()
    return monitors.filter((m) => {
      if (selectedGroup !== 'all' && m.group_id !== selectedGroup) return false
      if (selectedNode !== 'all' && m.node_id !== selectedNode) return false
      if (selectedStatus !== 'all' && m.status !== selectedStatus) return false
      if (selectedProtocol !== 'all' && m.type !== selectedProtocol) return false
      if (q) {
        const node = m.node_id ? nodeMap.get(m.node_id) : undefined
        const group = m.group_id ? groupMap.get(m.group_id) : undefined
        const hay = `${m.name} ${deriveMonitorTarget(m)} ${m.type} ${node?.name ?? ''} ${node?.host ?? ''} ${group?.name ?? ''} ${(m.tags || []).join(' ')}`.toLowerCase()
        if (!hay.includes(q)) return false
      }
      return true
    })
  }, [monitors, selectedGroup, selectedNode, selectedStatus, selectedProtocol, globalQuery, nodeMap, groupMap])

  const statusCounts = useMemo(() => {
    const counts: Record<StatusFilter, number> = {
      all: monitors.length,
      up: 0,
      degraded: 0,
      down: 0,
      maintenance: 0,
      paused: 0,
      pending: 0,
    }
    for (const m of monitors) {
      if (m.status in counts) counts[m.status as StatusFilter] += 1
    }
    return counts
  }, [monitors])

  const availableProtocols = useMemo(() => Array.from(new Set(monitors.map((m) => m.type))).sort(), [monitors])
  const activeMonitor = useMemo(() => monitors.find((m) => m.id === activeId) || null, [monitors, activeId])

  const copyText = (key: string, text: string, label: string) => {
    navigator.clipboard?.writeText(text).catch(() => {})
    setCopiedKey(key)
    toast.push('已复制到剪贴板', label, 'info')
    window.setTimeout(() => setCopiedKey((prev) => (prev === key ? null : prev)), 1600)
  }

  const handleTogglePause = async (m: Monitor) => {
    const isPaused = m.status === 'paused' || !m.enabled
    try {
      const updated = isPaused ? await api.resumeMonitor(m.id) : await api.pauseMonitor(m.id)
      setMonitors((prev) => prev.map((x) => (x.id === m.id ? updated : x)))
      toast.push(isPaused ? `已恢复「${m.name}」` : `已暂停「${m.name}」`, undefined, isPaused ? 'success' : 'info')
    } catch (err: any) {
      toast.push(isPaused ? '恢复失败' : '暂停失败', err?.message, 'error')
    }
  }

  const handleCheckNow = async (m: Monitor) => {
    if (m.type === 'heartbeat') {
      toast.push('被动心跳监控不支持主动探测', '请向推送 URL 发送心跳请求', 'info')
      return
    }
    if (refreshingIds[m.id]) return
    setRefreshingIds((prev) => ({ ...prev, [m.id]: true }))
    try {
      const res = await api.checkMonitorNow(m.id)
      setRowChecks((prev) => ({
        ...prev,
        [m.id]: [res, ...(prev[m.id] || []).filter((c) => c.id !== res.id)].slice(0, 20),
      }))
      if (activeId === m.id) {
        setDrawerChecks((prev) => [res, ...prev.filter((c) => c.id !== res.id)].slice(0, 36))
      }
      const fresh = await api.getMonitor(m.id).catch(() => null)
      if (fresh) {
        setMonitors((prev) => prev.map((x) => (x.id === m.id ? fresh : x)))
      }
      toast.push(
        res.status === 'down' ? `「${m.name}」探测失败` : `「${m.name}」立即探测完成`,
        res.error_msg || `${res.latency_ms.toFixed(res.latency_ms >= 10 ? 0 : 1)} ms`,
        res.status === 'down' ? 'warn' : 'success',
      )
    } catch (err: any) {
      toast.push('立即检测失败', err?.message, 'error')
    } finally {
      setRefreshingIds((prev) => ({ ...prev, [m.id]: false }))
    }
  }

  const handleConfirmDelete = async () => {
    if (!deleteTarget) return
    setDeleting(true)
    try {
      await api.deleteMonitor(deleteTarget.id)
      hydratedIdsRef.current.delete(deleteTarget.id)
      setRowChecks((prev) => {
        const next = { ...prev }
        delete next[deleteTarget.id]
        return next
      })
      setMonitors((prev) => prev.filter((x) => x.id !== deleteTarget.id))
      if (activeId === deleteTarget.id) setActiveId(null)
      toast.push(`已删除「${deleteTarget.name}」`, undefined, 'info')
      setDeleteTarget(null)
    } catch (err: any) {
      toast.push('删除失败', err?.message, 'error')
    } finally {
      setDeleting(false)
    }
  }

  const handleRotateHeartbeat = async (m: Monitor) => {
    setRotatingToken(true)
    try {
      const res = await api.rotateHeartbeatToken(m.id)
      setMonitors((prev) =>
        prev.map((x) => (x.id === m.id ? { ...x, heartbeat_token_masked: res.heartbeat_token_masked } : x)),
      )
      setHeartbeatSecret({
        monitorName: m.name,
        token: res.heartbeat_token,
        url: res.heartbeat_url,
        rotated: true,
      })
      toast.push('已重置心跳推送 Token', '旧 Token 已立即失效，请尽快更新客户端', 'warn')
    } catch (err: any) {
      toast.push('重置 Token 失败', err?.message, 'error')
    } finally {
      setRotatingToken(false)
    }
  }

  const openCreateGroupModal = () => {
    setGroupName('')
    setGroupColor(GROUP_COLORS[groups.length % GROUP_COLORS.length])
    setGroupDesc('')
    setGroupShared(false)
    setGroupModalOpen(true)
  }

  const handleCreateGroup = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!groupName.trim()) {
      toast.push('请填写分组名称', undefined, 'warn')
      return
    }
    setSavingGroup(true)
    try {
      const created = await api.createGroup({
        name: groupName.trim(),
        color: groupColor,
        description: groupDesc.trim(),
        shared: user.role === 'admin' ? groupShared : false,
      })
      setGroups((prev) => [...prev, created])
      setGroupModalOpen(false)
      toast.push(`已创建分组「${created.name}」`)
    } catch (err: any) {
      toast.push('创建分组失败', err?.message, 'error')
    } finally {
      setSavingGroup(false)
    }
  }

  const openCreateNodeModal = () => {
    setNodeName('')
    setNodeHost('')
    setNodeRegion('')
    setNodeGroupId(selectedGroup !== 'all' ? selectedGroup : groups[0]?.id || '')
    setNodeTags('')
    setNodeDesc('')
    setNodeShared(false)
    setNodeModalOpen(true)
  }

  const handleCreateNode = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!nodeName.trim()) {
      toast.push('请填写节点名称', undefined, 'warn')
      return
    }
    setSavingNode(true)
    try {
      const created = await api.createNode({
        name: nodeName.trim(),
        host: nodeHost.trim(),
        region: nodeRegion.trim(),
        group_id: nodeGroupId || undefined,
        tags: nodeTags
          .split(',')
          .map((t) => t.trim())
          .filter(Boolean),
        description: nodeDesc.trim(),
        shared: user.role === 'admin' ? nodeShared : false,
      })
      setNodes((prev) => [...prev, created])
      setNodeModalOpen(false)
      toast.push(`已创建节点「${created.name}」`)
    } catch (err: any) {
      toast.push('创建节点失败', err?.message, 'error')
    } finally {
      setSavingNode(false)
    }
  }

  const openCreateMonitorModal = () => {
    const initialCap = catalogByType.get('http') || catalog[0]
    setEditingMonitor(null)
    setMonName('')
    setMonType(initialCap?.type || 'http')
    setMonNodeId(selectedNode !== 'all' ? selectedNode : nodes[0]?.id || '')
    setMonGroupId(selectedGroup !== 'all' ? selectedGroup : groups[0]?.id || '')
    setMonInterval(String(Math.max(user.quota?.min_interval_sec || 60, 30)))
    setMonTimeout('10000')
    setMonRetryInterval('15')
    setMonMaxRetries('3')
    setMonRecoveryThreshold('2')
    setMonLatencyWarn('0')
    setMonTlsWarn('14')
    setMonGrace('60')
    setMonTags('')
    setMonDesc('')
    setMonEnabled(true)
    setMonShared(false)
    setRevealedSecrets({})
    setShowAllProtocols(false)
    setShowAdvanced(false)
    setConfigDraft(initialCap ? buildInitialConfigDraft(initialCap) : {})
    setMonitorModalOpen(true)
  }

  const openEditMonitorModal = (m: Monitor) => {
    const cap = catalogByType.get(m.type)
    setEditingMonitor(m)
    setMonName(m.name)
    setMonType(m.type)
    setMonNodeId(m.node_id || '')
    setMonGroupId(m.group_id || '')
    setMonInterval(String(m.interval_sec || 60))
    setMonTimeout(String(m.timeout_ms || 10000))
    setMonRetryInterval(String(m.retry_interval_sec || 15))
    setMonMaxRetries(String(m.max_retries || 3))
    setMonRecoveryThreshold(String(m.recovery_threshold || 2))
    setMonLatencyWarn(String(m.latency_warn_ms || 0))
    setMonTlsWarn(String(m.tls_warn_days ?? 14))
    setMonGrace(String(m.grace_period_sec ?? 60))
    setMonTags((m.tags || []).join(', '))
    setMonDesc(m.description || '')
    setMonEnabled(m.enabled)
    setMonShared(m.shared)
    setRevealedSecrets({})
    setShowAllProtocols(false)
    setShowAdvanced(false)
    setConfigDraft(cap ? buildInitialConfigDraft(cap, m.config) : { ...m.config })
    setMonitorModalOpen(true)
  }

  const handleSelectProtocol = (nextType: string) => {
    if (editingMonitor) return
    setMonType(nextType)
    const cap = catalogByType.get(nextType)
    setRevealedSecrets({})
    setConfigDraft(cap ? buildInitialConfigDraft(cap) : {})
  }

  const handleSubmitMonitor = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!monName.trim()) {
      toast.push('请填写监控名称', undefined, 'warn')
      return
    }
    const cap = catalogByType.get(monType)
    if (!cap) {
      toast.push('未知协议类型', monType, 'error')
      return
    }
    if (!cap.available) {
      toast.push('当前协议探针不可用', cap.unavailable_reason, 'warn')
      return
    }
    if (cap.requires_permission && !hasPerm(user, cap.requires_permission)) {
      toast.push('缺少协议权限', `需要权限 ${cap.requires_permission}`, 'error')
      return
    }
    const serialized = serializeConfigDraft(cap, configDraft)
    if (serialized.error) {
      toast.push('参数校验未通过', serialized.error, 'warn')
      return
    }

    const payload: Record<string, any> = {
      name: monName.trim(),
      node_id: monNodeId || '',
      group_id: monGroupId || '',
      config: serialized.config,
      interval_sec: Math.max(5, parseInt(monInterval, 10) || 60),
      timeout_ms: Math.max(500, parseInt(monTimeout, 10) || 10000),
      retry_interval_sec: Math.max(5, parseInt(monRetryInterval, 10) || 15),
      max_retries: Math.max(1, parseInt(monMaxRetries, 10) || 3),
      recovery_threshold: Math.max(1, parseInt(monRecoveryThreshold, 10) || 2),
      latency_warn_ms: Math.max(0, parseInt(monLatencyWarn, 10) || 0),
      tls_warn_days: Math.max(0, parseInt(monTlsWarn, 10) || 0),
      grace_period_sec: Math.max(0, parseInt(monGrace, 10) || 0),
      tags: monTags
        .split(',')
        .map((t) => t.trim())
        .filter(Boolean),
      description: monDesc.trim(),
      enabled: monEnabled,
    }
    if (user.role === 'admin') payload.shared = monShared

    setSavingMonitor(true)
    try {
      if (editingMonitor) {
        const updated = await api.updateMonitor(editingMonitor.id, payload)
        setMonitors((prev) => prev.map((x) => (x.id === updated.id ? updated : x)))
        setMonitorModalOpen(false)
        toast.push(`已更新「${updated.name}」`)
      } else {
        const res = await api.createMonitor({ ...payload, type: monType })
        if ('monitor' in res && 'heartbeat_url' in res) {
          setMonitors((prev) => [res.monitor, ...prev])
          setActiveId(res.monitor.id)
          setMonitorModalOpen(false)
          setHeartbeatSecret({
            monitorName: res.monitor.name,
            token: res.heartbeat_token,
            url: res.heartbeat_url,
          })
          toast.push(`已创建心跳监控「${res.monitor.name}」`, '请立即保存一次性推送 URL', 'success')
        } else {
          const created = res as Monitor
          setMonitors((prev) => [created, ...prev])
          setActiveId(created.id)
          setMonitorModalOpen(false)
          toast.push(`已创建「${created.name}」(${created.type.toUpperCase()})`)
        }
      }
      // Refresh nodes counts silently
      api.listNodes().then((nRes) => setNodes(nRes.items || [])).catch(() => {})
    } catch (err: any) {
      toast.push(editingMonitor ? '更新监控项失败' : '创建监控项失败', err?.message, 'error')
    } finally {
      setSavingMonitor(false)
    }
  }

  const resetFilters = () => {
    setSelectedGroup('all')
    setSelectedNode('all')
    setSelectedStatus('all')
    setSelectedProtocol('all')
  }

  const isFiltered =
    selectedGroup !== 'all' ||
    selectedNode !== 'all' ||
    selectedStatus !== 'all' ||
    selectedProtocol !== 'all' ||
    globalQuery.trim().length > 0

  const statusChips: { key: StatusFilter; label: string }[] = [
    { key: 'all', label: '全部' },
    { key: 'up', label: '在线' },
    { key: 'degraded', label: '降级' },
    { key: 'down', label: '离线' },
    { key: 'maintenance', label: '维护中' },
    ...(statusCounts.pending > 0 ? [{ key: 'pending' as StatusFilter, label: '待检测' }] : []),
    ...(statusCounts.paused > 0 ? [{ key: 'paused' as StatusFilter, label: '已暂停' }] : []),
  ]

  // Build real waterfall from latest check timing map
  const waterfallData = useMemo(() => {
    const latest = drawerChecks[0]
    const timing = latest?.timing || {}
    const orderedKeys: { key: string; label: string; color: string }[] = [
      { key: 'dns_ms', label: 'DNS 解析', color: 'var(--info)' },
      { key: 'tcp_ms', label: 'TCP 连接', color: 'var(--purple)' },
      { key: 'tls_ms', label: 'TLS 握手', color: 'var(--warn)' },
      { key: 'ttfb_ms', label: 'TTFB 首字节', color: 'var(--accent)' },
    ]
    const known = new Set([...orderedKeys.map((k) => k.key), 'total_ms'])
    const extraPalette = ['var(--info)', 'var(--purple)', 'var(--warn)', 'var(--accent)']
    const extras = Object.keys(timing)
      .filter((k) => !known.has(k) && Number(timing[k]) > 0)
      .map((k, idx) => ({
        key: k,
        label: k.replace(/_ms$/, '').toUpperCase(),
        color: extraPalette[idx % extraPalette.length],
      }))
    const allStages = [...orderedKeys, ...extras]
    const stageValues = allStages.map((s) => ({ ...s, value: Number(timing[s.key] || 0) }))
    const sumStages = stageValues.reduce((acc, s) => acc + s.value, 0)
    const total = Number(timing.total_ms || 0) || sumStages || Number(latest?.latency_ms || 0)
    const denom = Math.max(sumStages, total, 0.1)
    let cursor = 0
    const rows = stageValues.map((s) => {
      const startPct = (cursor / denom) * 100
      const widthPct = s.value > 0 ? Math.max((s.value / denom) * 100, 2.5) : 0
      cursor += s.value
      return { ...s, startPct, widthPct }
    })
    return {
      rows,
      total,
      hasBreakdown: sumStages > 0,
      latest,
    }
  }, [drawerChecks])

  const drawerChartData = useMemo(() => {
    if (metricsBucket === 'raw') {
      const raw = [...(metricsItems as CheckResult[])].reverse()
      return raw.map((c) => ({
        label: formatMetricLabel(c.checked_at, 'raw'),
        latency: Number((c.latency_ms || 0).toFixed(1)),
      }))
    }
    return (metricsItems as CheckRollup[]).map((r) => ({
      label: formatMetricLabel(r.bucket_start, metricsBucket),
      latency: Number((r.avg_latency_ms || 0).toFixed(1)),
      p95: Number((r.p95_latency_ms || r.avg_latency_ms || 0).toFixed(1)),
    }))
  }, [metricsItems, metricsBucket])

  const drawerHistoryAsc = useMemo(() => [...drawerChecks].reverse(), [drawerChecks])
  const latestMeta = waterfallData.latest?.meta || {}
  const activeMonitorAccess = activeMonitor ? getEffectiveAccess(activeMonitor, user) : 'view'
  const capUnavailable = selectedCapability ? !selectedCapability.available : false
  const capNoPerm = Boolean(
    selectedCapability?.requires_permission && !hasPerm(user, selectedCapability.requires_permission),
  )

  return (
    <div className="space-y-4">
      {/* Filter Toolbar */}
      <div className="surface-card space-y-3 p-4">
        {/* Group pills + Quick Create Actions */}
        <div className="flex flex-wrap items-center justify-between gap-2.5">
          <div className="flex flex-wrap items-center gap-1.5">
            <button
              type="button"
              onClick={() => setSelectedGroup('all')}
              className="inline-flex cursor-pointer items-center gap-1.5 rounded-lg px-2.5 py-1.5 text-xs font-medium transition"
              style={{
                background: selectedGroup === 'all' ? 'var(--bg-active)' : 'var(--bg-elevated)',
                color: selectedGroup === 'all' ? 'var(--accent-ink)' : 'var(--ink-secondary)',
                border: `1px solid ${selectedGroup === 'all' ? 'rgba(16,185,129,0.28)' : 'var(--border-subtle)'}`,
              }}
            >
              全部
              <span className="font-mono-num text-[10px] opacity-75">{monitors.length}</span>
            </button>
            {groups.map((g) => {
              const active = selectedGroup === g.id
              const count = monitors.filter((m) => m.group_id === g.id).length
              return (
                <button
                  key={g.id}
                  type="button"
                  onClick={() => setSelectedGroup(g.id)}
                  className="inline-flex cursor-pointer items-center gap-1.5 rounded-lg px-2.5 py-1.5 text-xs font-medium transition"
                  style={{
                    background: active ? 'var(--bg-active)' : 'var(--bg-elevated)',
                    color: active ? 'var(--accent-ink)' : 'var(--ink-secondary)',
                    border: `1px solid ${active ? 'rgba(16,185,129,0.28)' : 'var(--border-subtle)'}`,
                  }}
                >
                  <span className="h-2 w-2 rounded-full" style={{ background: g.color || '#10b981' }} />
                  {g.name}
                  {g.shared && (
                    <span
                      className="rounded px-1 text-[9px] font-semibold"
                      style={{ background: 'var(--info-soft)', color: 'var(--info)' }}
                    >
                      共享
                    </span>
                  )}
                  <span className="font-mono-num text-[10px] opacity-75">{count}</span>
                </button>
              )
            })}
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {canCreateGroup && (
              <Button variant="secondary" size="sm" onClick={openCreateGroupModal}>
                <FolderPlus className="h-3.5 w-3.5" />
                新建分组
              </Button>
            )}
            {canCreateNode && (
              <Button variant="secondary" size="sm" onClick={openCreateNodeModal}>
                <Server className="h-3.5 w-3.5" />
                新建节点
              </Button>
            )}
            {canCreateMonitor && (
              <Button variant="primary" size="sm" onClick={openCreateMonitorModal}>
                <Plus className="h-3.5 w-3.5" />
                新增监控项
              </Button>
            )}
          </div>
        </div>

        {/* Status chips + Node / Protocol select */}
        <div className="hairline-t flex flex-wrap items-center justify-between gap-2.5 pt-3">
          <div className="flex flex-wrap items-center gap-1.5">
            <span className="mr-1 inline-flex items-center gap-1 text-[11px]" style={{ color: 'var(--ink-muted)' }}>
              <Filter className="h-3 w-3" />
              状态
            </span>
            {statusChips.map((chip) => {
              const active = selectedStatus === chip.key
              const meta = chip.key === 'all' ? null : STATUS_META[chip.key]
              return (
                <button
                  key={chip.key}
                  type="button"
                  onClick={() => setSelectedStatus(chip.key)}
                  className="inline-flex cursor-pointer items-center gap-1.5 rounded-full px-2.5 py-1 text-[11px] font-medium transition"
                  style={{
                    background: active ? (meta ? meta.bg : 'var(--bg-active)') : 'transparent',
                    color: active ? (meta ? meta.color : 'var(--accent-ink)') : 'var(--ink-secondary)',
                    border: `1px solid ${active ? 'var(--border-strong)' : 'var(--border-subtle)'}`,
                  }}
                >
                  {chip.key !== 'all' && <StatusDot status={chip.key} size={6} />}
                  {chip.label}
                  <span className="font-mono-num text-[10px] opacity-75">{statusCounts[chip.key]}</span>
                </button>
              )
            })}
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {nodes.length > 0 && (
              <select
                value={selectedNode}
                onChange={(e) => setSelectedNode(e.target.value)}
                aria-label="按节点筛选"
                className="max-w-[160px] cursor-pointer rounded-lg px-2 py-1.5 text-xs outline-none"
                style={{
                  background: 'var(--bg-elevated)',
                  border: '1px solid var(--border-subtle)',
                  color: 'var(--ink-primary)',
                }}
              >
                <option value="all">全部节点 ({nodes.length})</option>
                {nodes.map((n) => (
                  <option key={n.id} value={n.id}>
                    {n.name}
                  </option>
                ))}
              </select>
            )}

            <select
              value={selectedProtocol}
              onChange={(e) => setSelectedProtocol(e.target.value)}
              aria-label="按协议筛选"
              className="cursor-pointer rounded-lg px-2 py-1.5 text-xs outline-none"
              style={{
                background: 'var(--bg-elevated)',
                border: '1px solid var(--border-subtle)',
                color: 'var(--ink-primary)',
              }}
            >
              <option value="all">全部协议 ({availableProtocols.length})</option>
              {availableProtocols.map((p) => (
                <option key={p} value={p}>
                  {p.toUpperCase().replace('_', ' ')}
                </option>
              ))}
            </select>

            <span className="font-mono-num text-[11px]" style={{ color: 'var(--ink-muted)' }}>
              {filteredMonitors.length} / {monitors.length}
            </span>

            {isFiltered && (
              <button
                type="button"
                onClick={resetFilters}
                className="inline-flex cursor-pointer items-center gap-1 rounded-lg px-2 py-1 text-[11px] font-medium transition hover:bg-[var(--bg-hover)]"
                style={{ color: 'var(--ink-secondary)' }}
              >
                <RotateCcw className="h-3 w-3" />
                重置
              </button>
            )}
          </div>
        </div>
      </div>

      {/* Monitors Table — sized cleanly to fit inside ~950px at 1440px/1280px with ZERO horizontal scroll */}
      <div className="surface-card overflow-hidden">
        {loading ? (
          <div className="flex items-center justify-center gap-2 py-16 text-sm" style={{ color: 'var(--ink-muted)' }}>
            <Loader2 className="h-4 w-4 animate-spin text-emerald-400" />
            正在加载监控项...
          </div>
        ) : monitors.length === 0 ? (
          <div className="flex flex-col items-center justify-center px-6 py-16 text-center">
            <div
              className="mb-3 flex h-11 w-11 items-center justify-center rounded-xl"
              style={{ background: 'var(--accent-soft)', color: 'var(--accent-ink)' }}
            >
              <Server className="h-5 w-5" />
            </div>
            <p className="text-sm font-medium" style={{ color: 'var(--ink-primary)' }}>
              还没有任何监控项
            </p>
            <p className="mt-1 text-xs" style={{ color: 'var(--ink-muted)' }}>
              支持 HTTP、TLS、WebSocket、TCP、UDP、ICMP、DNS、gRPC、数据库、Docker、心跳与 Clash 代理共 {catalog.length || 23} 类协议
            </p>
            {canCreateMonitor && (
              <div className="mt-4 flex flex-wrap justify-center gap-2">
                {canCreateNode && (
                  <Button variant="secondary" size="sm" onClick={openCreateNodeModal}>
                    <Server className="h-3.5 w-3.5" />
                    先建节点
                  </Button>
                )}
                <Button variant="primary" size="sm" onClick={openCreateMonitorModal}>
                  <Plus className="h-3.5 w-3.5" />
                  新增首个监控项
                </Button>
              </div>
            )}
          </div>
        ) : filteredMonitors.length === 0 ? (
          <div className="flex flex-col items-center justify-center px-6 py-16 text-center">
            <div
              className="mb-3 flex h-11 w-11 items-center justify-center rounded-xl"
              style={{ background: 'var(--bg-elevated)', color: 'var(--ink-muted)' }}
            >
              <Filter className="h-5 w-5" />
            </div>
            <p className="text-sm font-medium" style={{ color: 'var(--ink-primary)' }}>
              没有匹配的监控项
            </p>
            <p className="mt-1 text-xs" style={{ color: 'var(--ink-muted)' }}>
              请尝试切换分组、节点、状态或清空搜索关键字
            </p>
            <div className="mt-4">
              <Button variant="secondary" size="sm" onClick={resetFilters}>
                清空筛选条件
              </Button>
            </div>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full table-fixed border-collapse text-left">
              <thead>
                <tr
                  className="hairline-b text-[11px] font-medium"
                  style={{ color: 'var(--ink-muted)', background: 'var(--bg-elevated)' }}
                >
                  <th className="px-3.5 py-2.5">监控项</th>
                  <th className="w-[104px] px-2 py-2.5">协议</th>
                  <th className="w-[120px] px-2 py-2.5">状态历史</th>
                  <th className="hidden w-[84px] px-2 py-2.5 2xl:table-cell">趋势</th>
                  <th className="w-[98px] px-2 py-2.5 text-right">延迟</th>
                  <th className="w-[58px] px-2 py-2.5 text-center">TLS</th>
                  <th className="w-[64px] px-2 py-2.5 text-center">权限</th>
                  <th className="w-[120px] px-2.5 py-2.5 text-right">操作</th>
                </tr>
              </thead>
              <tbody>
                {filteredMonitors.map((m, idx) => {
                  const node = m.node_id ? nodeMap.get(m.node_id) : undefined
                  const accessLevel = getEffectiveAccess(m, user)
                  const access = ACCESS_META[accessLevel]
                  const canOperate = accessLevel === 'operate' || accessLevel === 'manage'
                  const canManage = accessLevel === 'manage'
                  const isSelected = activeId === m.id
                  const isRefreshing = Boolean(refreshingIds[m.id])
                  const checksAsc = [...(rowChecks[m.id] || [])].reverse()
                  const history = checksAsc.slice(-20).map((c) => c.status)
                  const sparkValues = checksAsc.slice(-14).map((c) => c.latency_ms || 0)
                  const warnDays = m.tls_warn_days || 14
                  const tlsTone =
                    m.tls_days_left === undefined
                      ? null
                      : m.tls_days_left <= Math.min(7, warnDays)
                        ? { color: 'var(--danger)', bg: 'var(--danger-soft)' }
                        : m.tls_days_left <= warnDays
                          ? { color: 'var(--warn)', bg: 'var(--warn-soft)' }
                          : { color: 'var(--accent-ink)', bg: 'var(--accent-soft)' }
                  const target = deriveMonitorTarget(m)
                  const isPaused = m.status === 'paused' || !m.enabled

                  return (
                    <tr
                      key={m.id}
                      onClick={() => setActiveId(m.id)}
                      className={`group cursor-pointer transition ${isSelected ? '' : 'hover:bg-[var(--bg-hover)]'} ${idx < filteredMonitors.length - 1 ? 'hairline-b' : ''}`}
                      style={{ background: isSelected ? 'var(--bg-active)' : undefined }}
                    >
                      <td className="px-3.5 py-2.5">
                        <div className="flex items-start gap-2">
                          <div className="mt-1.5 shrink-0">
                            <StatusDot status={m.status} size={7} pulse={m.status === 'up' || m.status === 'down'} />
                          </div>
                          <div className="min-w-0 flex-1">
                            <div className="flex items-center gap-1.5">
                              <span className="truncate text-[13px] font-semibold" style={{ color: 'var(--ink-primary)' }}>
                                {m.name}
                              </span>
                              {node && (
                                <span
                                  className="font-mono-num hidden shrink-0 rounded px-1 py-0.5 text-[9px] whitespace-nowrap sm:inline-block"
                                  style={{ background: 'var(--bg-hover)', color: 'var(--ink-muted)' }}
                                >
                                  {node.name}
                                </span>
                              )}
                            </div>
                            <div className="font-mono-num mt-0.5 truncate text-[11px]" style={{ color: 'var(--ink-muted)' }}>
                              {target}
                            </div>
                            {m.last_error && (m.status === 'down' || m.status === 'degraded') && (
                              <div
                                className="mt-0.5 truncate text-[10px] font-medium"
                                style={{ color: m.status === 'down' ? 'var(--danger)' : 'var(--warn)' }}
                              >
                                {m.last_error}
                              </div>
                            )}
                          </div>
                        </div>
                      </td>

                      <td className="px-2 py-2.5">
                        <ProtocolBadge type={m.type} />
                      </td>

                      <td className="px-2 py-2.5">
                        {history.length > 0 ? (
                          <UptimeBar history={history} compact />
                        ) : (
                          <span className="text-[11px]" style={{ color: 'var(--ink-muted)' }}>
                            暂无记录
                          </span>
                        )}
                      </td>

                      <td className="hidden px-2 py-2.5 2xl:table-cell">
                        {sparkValues.length >= 2 ? (
                          <LatencySparkline values={sparkValues} color={getSparkColor(m.status)} width={68} height={22} />
                        ) : (
                          <span className="font-mono-num text-[11px]" style={{ color: 'var(--ink-muted)' }}>
                            —
                          </span>
                        )}
                      </td>

                      <td className="px-2 py-2.5 text-right whitespace-nowrap">
                        <div
                          className="font-mono-num text-[12px] font-semibold"
                          style={{
                            color:
                              m.status === 'down'
                                ? 'var(--danger)'
                                : m.status === 'degraded'
                                  ? 'var(--warn)'
                                  : isPaused
                                    ? 'var(--ink-muted)'
                                    : 'var(--ink-primary)',
                          }}
                        >
                          {isPaused
                            ? '已暂停'
                            : m.status === 'down' && m.last_latency_ms === 0
                              ? '超时'
                              : m.last_check_at
                                ? `${m.last_latency_ms.toFixed(m.last_latency_ms >= 10 ? 0 : 1)} ms`
                                : '待检'}
                        </div>
                        <div className="font-mono-num truncate text-[10px]" style={{ color: 'var(--ink-muted)' }}>
                          {formatRelativeTime(m.last_check_at)}
                        </div>
                      </td>

                      <td className="px-2 py-2.5 text-center">
                        {tlsTone && m.tls_days_left !== undefined ? (
                          <span
                            className="font-mono-num inline-flex items-center rounded-full px-1.5 py-0.5 text-[10px] font-semibold whitespace-nowrap"
                            style={{ background: tlsTone.bg, color: tlsTone.color }}
                          >
                            {m.tls_days_left}d
                          </span>
                        ) : (
                          <span className="font-mono-num text-[11px]" style={{ color: 'var(--ink-muted)' }}>
                            —
                          </span>
                        )}
                      </td>

                      <td className="px-2 py-2.5 text-center">
                        <span
                          className="inline-flex items-center rounded-md px-1.5 py-0.5 text-[10px] font-medium whitespace-nowrap"
                          style={{ background: access.bg, color: access.color }}
                        >
                          {access.label}
                        </span>
                      </td>

                      <td className="px-2.5 py-2.5 text-right whitespace-nowrap" onClick={(e) => e.stopPropagation()}>
                        <div className="inline-flex items-center gap-1 whitespace-nowrap">
                          {canOperate && m.type !== 'heartbeat' && (
                            <button
                              type="button"
                              onClick={() => handleCheckNow(m)}
                              disabled={isRefreshing}
                              title="立即检测"
                              className="flex h-7 w-7 shrink-0 cursor-pointer items-center justify-center rounded-lg transition hover:brightness-110 disabled:cursor-wait disabled:opacity-65"
                              style={{
                                background: 'var(--bg-elevated)',
                                border: '1px solid var(--border-subtle)',
                                color: 'var(--ink-primary)',
                              }}
                            >
                              <RefreshCw className={`h-3 w-3 ${isRefreshing ? 'animate-spin' : ''}`} />
                            </button>
                          )}
                          {canOperate && (
                            <button
                              type="button"
                              onClick={() => handleTogglePause(m)}
                              title={isPaused ? '恢复监控' : '暂停监控'}
                              className="flex h-7 w-7 shrink-0 cursor-pointer items-center justify-center rounded-lg transition hover:brightness-110"
                              style={{
                                background: 'var(--bg-elevated)',
                                border: '1px solid var(--border-subtle)',
                                color: isPaused ? 'var(--accent-ink)' : 'var(--ink-secondary)',
                              }}
                            >
                              {isPaused ? <Play className="h-3 w-3" /> : <Pause className="h-3 w-3" />}
                            </button>
                          )}
                          {canManage && (
                            <button
                              type="button"
                              onClick={() => setDeleteTarget(m)}
                              title="删除监控项"
                              className="flex h-7 w-7 shrink-0 cursor-pointer items-center justify-center rounded-lg transition hover:bg-rose-500/15"
                              style={{
                                background: 'var(--bg-elevated)',
                                border: '1px solid var(--border-subtle)',
                                color: 'var(--danger)',
                              }}
                            >
                              <Trash2 className="h-3 w-3" />
                            </button>
                          )}
                          {!canOperate && !canManage && (
                            <span className="text-[10px]" style={{ color: 'var(--ink-muted)' }}>
                              只读
                            </span>
                          )}
                        </div>
                      </td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Right-side Detail Drawer */}
      {activeMonitor && (
        <div className="fixed inset-0 z-50 flex justify-end">
          <div className="fixed inset-0 bg-black/45 backdrop-blur-[2px]" onClick={() => setActiveId(null)} />
          <aside
            className="animate-drawer relative z-10 flex h-full w-full max-w-[510px] flex-col overflow-hidden"
            style={{
              background: 'var(--bg-surface)',
              borderLeft: '1px solid var(--border-strong)',
              boxShadow: '-12px 0 40px -16px rgba(0,0,0,0.45)',
            }}
          >
            {/* Header */}
            <div className="hairline-b flex items-start justify-between gap-3 px-5 py-4">
              <div className="min-w-0">
                <div className="flex flex-wrap items-center gap-2">
                  <StatusDot
                    status={activeMonitor.status}
                    size={9}
                    pulse={activeMonitor.status === 'up' || activeMonitor.status === 'down'}
                  />
                  <h3 className="truncate text-[16px] font-semibold tracking-tight" style={{ color: 'var(--ink-primary)' }}>
                    {activeMonitor.name}
                  </h3>
                </div>
                <div className="mt-2 flex flex-wrap items-center gap-2">
                  <StatusPill status={activeMonitor.status} />
                  <ProtocolBadge type={activeMonitor.type} />
                  <span
                    className="inline-flex items-center rounded-md px-1.5 py-0.5 text-[10px] font-medium"
                    style={{
                      background: ACCESS_META[activeMonitorAccess].bg,
                      color: ACCESS_META[activeMonitorAccess].color,
                    }}
                  >
                    {ACCESS_META[activeMonitorAccess].label} ({activeMonitorAccess})
                  </span>
                </div>
              </div>
              <button
                type="button"
                onClick={() => setActiveId(null)}
                aria-label="关闭详情"
                className="flex h-8 w-8 shrink-0 cursor-pointer items-center justify-center rounded-lg transition hover:bg-[var(--bg-hover)]"
                style={{ color: 'var(--ink-secondary)' }}
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            {/* Body */}
            <div className="flex-1 space-y-4 overflow-y-auto px-5 py-4">
              {/* Action bar */}
              <div className="flex flex-wrap items-center gap-2">
                {(activeMonitorAccess === 'operate' || activeMonitorAccess === 'manage') &&
                  activeMonitor.type !== 'heartbeat' && (
                    <Button
                      variant="primary"
                      size="sm"
                      onClick={() => handleCheckNow(activeMonitor)}
                      disabled={Boolean(refreshingIds[activeMonitor.id])}
                    >
                      <RefreshCw className={`h-3.5 w-3.5 ${refreshingIds[activeMonitor.id] ? 'animate-spin' : ''}`} />
                      立即检测
                    </Button>
                  )}
                {(activeMonitorAccess === 'operate' || activeMonitorAccess === 'manage') && (
                  <Button variant="secondary" size="sm" onClick={() => handleTogglePause(activeMonitor)}>
                    {activeMonitor.status === 'paused' || !activeMonitor.enabled ? (
                      <>
                        <Play className="h-3.5 w-3.5" />
                        恢复
                      </>
                    ) : (
                      <>
                        <Pause className="h-3.5 w-3.5" />
                        暂停
                      </>
                    )}
                  </Button>
                )}
                {activeMonitorAccess === 'manage' && (
                  <>
                    <Button variant="secondary" size="sm" onClick={() => openEditMonitorModal(activeMonitor)}>
                      <Pencil className="h-3.5 w-3.5" />
                      编辑
                    </Button>
                    <Button variant="danger" size="sm" onClick={() => setDeleteTarget(activeMonitor)}>
                      <Trash2 className="h-3.5 w-3.5" />
                      删除
                    </Button>
                  </>
                )}
                <span className="font-mono-num ml-auto flex items-center gap-1 text-[11px]" style={{ color: 'var(--ink-muted)' }}>
                  <Clock className="h-3 w-3" />
                  {formatRelativeTime(activeMonitor.last_check_at)}
                </span>
              </div>

              {/* Error alert */}
              {(activeMonitor.last_error || waterfallData.latest?.error_msg) &&
                (activeMonitor.status === 'down' || activeMonitor.status === 'degraded') && (
                  <div
                    className="flex items-start gap-2.5 rounded-xl p-3.5"
                    style={{
                      background: activeMonitor.status === 'down' ? 'var(--danger-soft)' : 'var(--warn-soft)',
                      border: `1px solid ${activeMonitor.status === 'down' ? 'rgba(244,63,94,0.3)' : 'rgba(245,158,11,0.3)'}`,
                      color: activeMonitor.status === 'down' ? 'var(--danger)' : 'var(--warn)',
                    }}
                  >
                    {activeMonitor.status === 'down' ? (
                      <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
                    ) : (
                      <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0" />
                    )}
                    <div className="min-w-0">
                      <div className="text-xs font-semibold">
                        {activeMonitor.status === 'down' ? '最近异常原因' : '性能 / 证书预警'}
                      </div>
                      <p className="mt-0.5 break-words text-xs opacity-90">
                        {activeMonitor.last_error || waterfallData.latest?.error_msg}
                      </p>
                    </div>
                  </div>
                )}

              {/* Heartbeat push section */}
              {activeMonitor.type === 'heartbeat' && (
                <div className="surface-elevated space-y-2.5 p-3.5">
                  <div className="flex items-center justify-between gap-2">
                    <span className="flex items-center gap-1.5 text-xs font-semibold" style={{ color: 'var(--ink-primary)' }}>
                      <KeyRound className="h-3.5 w-3.5 text-amber-400" />
                      被动心跳推送端点
                    </span>
                    {activeMonitorAccess === 'manage' && (
                      <Button
                        variant="secondary"
                        size="sm"
                        disabled={rotatingToken}
                        onClick={() => handleRotateHeartbeat(activeMonitor)}
                      >
                        {rotatingToken ? <Loader2 className="h-3 w-3 animate-spin" /> : <RotateCcw className="h-3 w-3" />}
                        重置推送 Token
                      </Button>
                    )}
                  </div>
                  <code
                    className="font-mono-num block truncate rounded-lg px-2.5 py-1.5 text-[11px]"
                    style={{ background: 'var(--bg-surface)', border: '1px solid var(--border-subtle)', color: 'var(--ink-secondary)' }}
                  >
                    POST /api/v1/heartbeat/{activeMonitor.heartbeat_token_masked || 'hb_****'}
                  </code>
                  <p className="text-[11px]" style={{ color: 'var(--ink-muted)' }}>
                    期望周期 {activeMonitor.interval_sec}s + 宽限期 {activeMonitor.grace_period_sec}s。明文 Token 仅在创建或重置时展示一次。
                  </p>
                </div>
              )}

              {/* Target & Metadata Grid */}
              <div className="surface-elevated space-y-3 p-3.5">
                <div>
                  <div className="mb-1 text-[10px] font-medium uppercase tracking-wider" style={{ color: 'var(--ink-muted)' }}>
                    探测目标
                  </div>
                  <div className="flex items-center gap-2">
                    <code
                      className="font-mono-num flex-1 truncate rounded-lg px-2.5 py-1.5 text-xs"
                      style={{ background: 'var(--bg-surface)', border: '1px solid var(--border-subtle)', color: 'var(--ink-primary)' }}
                    >
                      {deriveMonitorTarget(activeMonitor)}
                    </code>
                    <button
                      type="button"
                      onClick={() => copyText('target', deriveMonitorTarget(activeMonitor), '探测目标')}
                      title="复制目标地址"
                      className="flex h-8 w-8 shrink-0 cursor-pointer items-center justify-center rounded-lg transition hover:brightness-110"
                      style={{
                        background: 'var(--bg-surface)',
                        border: '1px solid var(--border-subtle)',
                        color: copiedKey === 'target' ? 'var(--accent-ink)' : 'var(--ink-secondary)',
                      }}
                    >
                      {copiedKey === 'target' ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                    </button>
                  </div>
                </div>

                <div className="grid grid-cols-2 gap-3 pt-1 text-xs sm:grid-cols-4">
                  <div>
                    <div className="text-[10px]" style={{ color: 'var(--ink-muted)' }}>当前延迟</div>
                    <div className="font-mono-num mt-0.5 font-semibold" style={{ color: 'var(--ink-primary)' }}>
                      {activeMonitor.status === 'down' && activeMonitor.last_latency_ms === 0
                        ? '超时'
                        : activeMonitor.last_check_at
                          ? `${activeMonitor.last_latency_ms.toFixed(1)} ms`
                          : '—'}
                    </div>
                  </div>
                  <div>
                    <div className="text-[10px]" style={{ color: 'var(--ink-muted)' }}>状态码</div>
                    <div className="font-mono-num mt-0.5 font-semibold" style={{ color: 'var(--ink-primary)' }}>
                      {activeMonitor.last_status_code || '—'}
                    </div>
                  </div>
                  <div>
                    <div className="text-[10px]" style={{ color: 'var(--ink-muted)' }}>探测间隔</div>
                    <div className="font-mono-num mt-0.5 font-semibold" style={{ color: 'var(--ink-primary)' }}>
                      {activeMonitor.interval_sec}s
                    </div>
                  </div>
                  <div>
                    <div className="text-[10px]" style={{ color: 'var(--ink-muted)' }}>TLS 剩余</div>
                    <div
                      className="font-mono-num mt-0.5 font-semibold"
                      style={{
                        color:
                          activeMonitor.tls_days_left === undefined
                            ? 'var(--ink-muted)'
                            : activeMonitor.tls_days_left <= (activeMonitor.tls_warn_days || 14)
                              ? 'var(--warn)'
                              : 'var(--ink-primary)',
                      }}
                    >
                      {activeMonitor.tls_days_left !== undefined ? `${activeMonitor.tls_days_left} 天` : '—'}
                    </div>
                  </div>
                </div>

                {/* TLS expiry date + check meta badges */}
                {(activeMonitor.tls_expires_at || Object.keys(latestMeta).length > 0) && (
                  <div className="hairline-t flex flex-wrap gap-1.5 pt-2.5 text-[10px]">
                    {activeMonitor.tls_expires_at && (
                      <span
                        className="font-mono-num rounded px-1.5 py-0.5"
                        style={{ background: 'var(--bg-surface)', color: 'var(--ink-secondary)', border: '1px solid var(--border-subtle)' }}
                      >
                        证书到期：{new Date(activeMonitor.tls_expires_at).toLocaleDateString('zh-CN')}
                      </span>
                    )}
                    {Object.entries(latestMeta)
                      .filter(([k, v]) => v !== '' && v !== null && v !== undefined && typeof v !== 'object' && k !== 'url')
                      .slice(0, 8)
                      .map(([k, v]) => (
                        <span
                          key={k}
                          className="font-mono-num max-w-full truncate rounded px-1.5 py-0.5"
                          style={{ background: 'var(--bg-surface)', color: 'var(--ink-muted)', border: '1px solid var(--border-subtle)' }}
                        >
                          {k}: {String(v)}
                        </span>
                      ))}
                  </div>
                )}
              </div>

              {/* Waterfall Timing Breakdown */}
              <div className="surface-elevated p-4">
                <div className="mb-3 flex items-center justify-between">
                  <h4 className="text-xs font-semibold" style={{ color: 'var(--ink-primary)' }}>
                    分段耗时瀑布图
                  </h4>
                  <span className="font-mono-num text-[11px] font-semibold" style={{ color: 'var(--ink-secondary)' }}>
                    总计 {waterfallData.total.toFixed(1)} ms
                  </span>
                </div>

                {drawerLoading ? (
                  <div className="flex items-center gap-2 py-4 text-xs" style={{ color: 'var(--ink-muted)' }}>
                    <Loader2 className="h-3.5 w-3.5 animate-spin" />
                    加载探测详情...
                  </div>
                ) : !waterfallData.latest ? (
                  <p className="py-3 text-xs" style={{ color: 'var(--ink-muted)' }}>
                    暂无探测记录
                  </p>
                ) : !waterfallData.hasBreakdown ? (
                  <p className="py-2 text-xs" style={{ color: 'var(--ink-muted)' }}>
                    当前协议仅上报总耗时 {waterfallData.total.toFixed(1)} ms（无 DNS/TCP/TLS/TTFB 分段信息）
                  </p>
                ) : (
                  <>
                    <div className="space-y-2.5">
                      {waterfallData.rows.map((row) => (
                        <div key={row.key} className="grid grid-cols-[84px_1fr_56px] items-center gap-2.5 text-xs">
                          <span className="flex items-center gap-1.5 truncate" style={{ color: 'var(--ink-secondary)' }}>
                            <span
                              className="inline-block h-2 w-2 shrink-0 rounded-sm"
                              style={{ background: row.value > 0 ? row.color : 'var(--border-strong)' }}
                            />
                            {row.label}
                          </span>
                          <div className="relative h-3.5 w-full overflow-hidden rounded-sm" style={{ background: 'var(--bg-hover)' }}>
                            {row.value > 0 && (
                              <div
                                className="absolute inset-y-0 rounded-sm transition-all duration-300"
                                style={{
                                  left: `${Math.min(row.startPct, 97.5)}%`,
                                  width: `${Math.min(row.widthPct, 100 - Math.min(row.startPct, 97.5))}%`,
                                  background: row.color,
                                  opacity: 0.9,
                                }}
                              />
                            )}
                          </div>
                          <span
                            className="font-mono-num text-right text-[11px] font-medium"
                            style={{ color: row.value > 0 ? 'var(--ink-primary)' : 'var(--ink-muted)' }}
                          >
                            {formatMs(row.value)}
                          </span>
                        </div>
                      ))}
                    </div>
                    <div className="hairline-t mt-3 pt-2.5">
                      <div className="flex h-1.5 w-full overflow-hidden rounded-full" style={{ background: 'var(--bg-hover)' }}>
                        {waterfallData.rows
                          .filter((r) => r.value > 0)
                          .map((r) => (
                            <div
                              key={r.key}
                              style={{
                                width: `${(r.value / Math.max(waterfallData.total, 0.1)) * 100}%`,
                                background: r.color,
                              }}
                            />
                          ))}
                      </div>
                    </div>
                  </>
                )}
              </div>

              {/* 36-tick UptimeBar + Metrics Curve with range selector */}
              <div className="surface-elevated space-y-3 p-4">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <h4 className="text-xs font-semibold" style={{ color: 'var(--ink-primary)' }}>
                    历史探测与延迟曲线
                  </h4>
                  <div
                    className="inline-flex rounded-lg p-0.5"
                    style={{ background: 'var(--bg-surface)', border: '1px solid var(--border-subtle)' }}
                  >
                    {METRIC_RANGES.map((r) => (
                      <button
                        key={r}
                        type="button"
                        onClick={() => setMetricsRange(r)}
                        className="font-mono-num cursor-pointer rounded-md px-1.5 py-0.5 text-[10px] font-medium transition"
                        style={{
                          background: metricsRange === r ? 'var(--bg-active)' : 'transparent',
                          color: metricsRange === r ? 'var(--accent-ink)' : 'var(--ink-muted)',
                        }}
                      >
                        {r}
                      </button>
                    ))}
                  </div>
                </div>

                {drawerHistoryAsc.length > 0 && (
                  <div className="overflow-x-auto pb-0.5">
                    <UptimeBar history={drawerHistoryAsc.map((c) => c.status)} />
                  </div>
                )}

                <div className="h-[164px] w-full min-w-0 pt-1">
                  {metricsLoading ? (
                    <div className="flex h-full items-center justify-center gap-2 text-xs" style={{ color: 'var(--ink-muted)' }}>
                      <Loader2 className="h-3.5 w-3.5 animate-spin" />
                      加载 {metricsRange} 指标...
                    </div>
                  ) : drawerChartData.length === 0 ? (
                    <div className="flex h-full items-center justify-center text-xs" style={{ color: 'var(--ink-muted)' }}>
                      该时间范围暂无数据
                    </div>
                  ) : (
                    <ResponsiveContainer width="100%" height="100%">
                      <AreaChart data={drawerChartData} margin={{ top: 6, right: 6, left: -24, bottom: 0 }}>
                        <defs>
                          <linearGradient id="drawerSparkGrad" x1="0" y1="0" x2="0" y2="1">
                            <stop offset="0%" stopColor={getSparkColor(activeMonitor.status)} stopOpacity={0.28} />
                            <stop offset="100%" stopColor={getSparkColor(activeMonitor.status)} stopOpacity={0.01} />
                          </linearGradient>
                        </defs>
                        <CartesianGrid strokeDasharray="3 3" stroke="var(--border-subtle)" vertical={false} />
                        <XAxis
                          dataKey="label"
                          tick={{ fill: 'var(--ink-muted)', fontSize: 10, fontFamily: 'JetBrains Mono, monospace' }}
                          axisLine={false}
                          tickLine={false}
                          minTickGap={26}
                        />
                        <YAxis
                          tick={{ fill: 'var(--ink-muted)', fontSize: 10, fontFamily: 'JetBrains Mono, monospace' }}
                          axisLine={false}
                          tickLine={false}
                        />
                        <Tooltip content={<DrawerMetricTooltip />} />
                        {metricsBucket !== 'raw' && (
                          <Area
                            type="monotone"
                            dataKey="p95"
                            name="P95"
                            stroke="var(--purple)"
                            strokeWidth={1.5}
                            strokeDasharray="4 3"
                            fill="transparent"
                          />
                        )}
                        <Area
                          type="monotone"
                          dataKey="latency"
                          name={metricsBucket === 'raw' ? '延迟' : '平均'}
                          stroke={getSparkColor(activeMonitor.status)}
                          strokeWidth={2}
                          fill="url(#drawerSparkGrad)"
                          activeDot={{ r: 3.5, strokeWidth: 0, fill: getSparkColor(activeMonitor.status) }}
                        />
                      </AreaChart>
                    </ResponsiveContainer>
                  )}
                </div>
              </div>
            </div>

            {/* Footer */}
            <div
              className="hairline-t flex items-center justify-between px-5 py-3 text-[11px]"
              style={{ color: 'var(--ink-muted)', background: 'var(--bg-elevated)' }}
            >
              <span className="flex items-center gap-1.5 truncate">
                <Shield className="h-3 w-3 shrink-0" />
                {activeMonitor.node_id ? nodeMap.get(activeMonitor.node_id)?.name || '—' : '无节点'} ·{' '}
                {activeMonitor.group_id ? groupMap.get(activeMonitor.group_id)?.name || '—' : '无分组'}
              </span>
              <span className="font-mono-num shrink-0">ID: {activeMonitor.id.slice(0, 8)}</span>
            </div>
          </aside>
        </div>
      )}

      {/* Quick Create Group Modal */}
      {groupModalOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4">
          <div className="fixed inset-0 bg-black/55 backdrop-blur-[2px]" onClick={() => setGroupModalOpen(false)} />
          <form
            onSubmit={handleCreateGroup}
            className="animate-fade-up relative z-10 w-full max-w-[420px] overflow-hidden rounded-2xl"
            style={{ background: 'var(--bg-surface)', border: '1px solid var(--border-strong)' }}
          >
            <div className="hairline-b flex items-center justify-between px-5 py-3.5">
              <h3 className="text-sm font-semibold" style={{ color: 'var(--ink-primary)' }}>
                新建监控分组
              </h3>
              <button
                type="button"
                onClick={() => setGroupModalOpen(false)}
                className="flex h-7 w-7 cursor-pointer items-center justify-center rounded-lg hover:bg-[var(--bg-hover)]"
                style={{ color: 'var(--ink-secondary)' }}
              >
                <X className="h-4 w-4" />
              </button>
            </div>
            <div className="space-y-3.5 p-5">
              <label className="block">
                <span className="mb-1 block text-[11px] font-medium" style={{ color: 'var(--ink-secondary)' }}>
                  分组名称 *
                </span>
                <input
                  required
                  value={groupName}
                  onChange={(e) => setGroupName(e.target.value)}
                  placeholder="例如：生产核心 / 边缘代理"
                  className="w-full rounded-lg px-3 py-2 text-xs outline-none focus:border-[var(--accent)]"
                  style={{ background: 'var(--bg-elevated)', border: '1px solid var(--border-subtle)', color: 'var(--ink-primary)' }}
                />
              </label>
              <div>
                <span className="mb-1.5 block text-[11px] font-medium" style={{ color: 'var(--ink-secondary)' }}>
                  标识色
                </span>
                <div className="flex flex-wrap gap-2">
                  {GROUP_COLORS.map((c) => (
                    <button
                      key={c}
                      type="button"
                      onClick={() => setGroupColor(c)}
                      className="h-6 w-6 cursor-pointer rounded-full transition"
                      style={{
                        background: c,
                        outline: groupColor === c ? '2px solid var(--ink-primary)' : 'none',
                        outlineOffset: 2,
                      }}
                    />
                  ))}
                </div>
              </div>
              <label className="block">
                <span className="mb-1 block text-[11px] font-medium" style={{ color: 'var(--ink-secondary)' }}>
                  备注说明
                </span>
                <input
                  value={groupDesc}
                  onChange={(e) => setGroupDesc(e.target.value)}
                  placeholder="可选说明"
                  className="w-full rounded-lg px-3 py-2 text-xs outline-none"
                  style={{ background: 'var(--bg-elevated)', border: '1px solid var(--border-subtle)', color: 'var(--ink-primary)' }}
                />
              </label>
              {user.role === 'admin' && (
                <label className="flex cursor-pointer items-center gap-2 text-xs" style={{ color: 'var(--ink-secondary)' }}>
                  <input type="checkbox" checked={groupShared} onChange={(e) => setGroupShared(e.target.checked)} />
                  共享分组（向所有成员只读可见）
                </label>
              )}
            </div>
            <div className="hairline-t flex justify-end gap-2 px-5 py-3" style={{ background: 'var(--bg-elevated)' }}>
              <Button type="button" variant="secondary" size="sm" onClick={() => setGroupModalOpen(false)}>
                取消
              </Button>
              <Button type="submit" variant="primary" size="sm" disabled={savingGroup}>
                {savingGroup && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
                创建分组
              </Button>
            </div>
          </form>
        </div>
      )}

      {/* Quick Create Node Modal */}
      {nodeModalOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4">
          <div className="fixed inset-0 bg-black/55 backdrop-blur-[2px]" onClick={() => setNodeModalOpen(false)} />
          <form
            onSubmit={handleCreateNode}
            className="animate-fade-up relative z-10 w-full max-w-[460px] overflow-hidden rounded-2xl"
            style={{ background: 'var(--bg-surface)', border: '1px solid var(--border-strong)' }}
          >
            <div className="hairline-b flex items-center justify-between px-5 py-3.5">
              <h3 className="text-sm font-semibold" style={{ color: 'var(--ink-primary)' }}>
                新建服务器 / 节点
              </h3>
              <button
                type="button"
                onClick={() => setNodeModalOpen(false)}
                className="flex h-7 w-7 cursor-pointer items-center justify-center rounded-lg hover:bg-[var(--bg-hover)]"
                style={{ color: 'var(--ink-secondary)' }}
              >
                <X className="h-4 w-4" />
              </button>
            </div>
            <div className="grid grid-cols-1 gap-3.5 p-5 sm:grid-cols-2">
              <label className="block sm:col-span-2">
                <span className="mb-1 block text-[11px] font-medium" style={{ color: 'var(--ink-secondary)' }}>
                  节点名称 *
                </span>
                <input
                  required
                  value={nodeName}
                  onChange={(e) => setNodeName(e.target.value)}
                  placeholder="例如：hk-edge-01"
                  className="w-full rounded-lg px-3 py-2 text-xs outline-none focus:border-[var(--accent)]"
                  style={{ background: 'var(--bg-elevated)', border: '1px solid var(--border-subtle)', color: 'var(--ink-primary)' }}
                />
              </label>
              <label className="block">
                <span className="mb-1 block text-[11px] font-medium" style={{ color: 'var(--ink-secondary)' }}>
                  主机 / IP
                </span>
                <input
                  value={nodeHost}
                  onChange={(e) => setNodeHost(e.target.value)}
                  placeholder="100.64.0.10"
                  className="font-mono-num w-full rounded-lg px-3 py-2 text-xs outline-none"
                  style={{ background: 'var(--bg-elevated)', border: '1px solid var(--border-subtle)', color: 'var(--ink-primary)' }}
                />
              </label>
              <label className="block">
                <span className="mb-1 block text-[11px] font-medium" style={{ color: 'var(--ink-secondary)' }}>
                  区域
                </span>
                <input
                  value={nodeRegion}
                  onChange={(e) => setNodeRegion(e.target.value)}
                  placeholder="HK / Tokyo / HomeLab"
                  className="w-full rounded-lg px-3 py-2 text-xs outline-none"
                  style={{ background: 'var(--bg-elevated)', border: '1px solid var(--border-subtle)', color: 'var(--ink-primary)' }}
                />
              </label>
              <label className="block">
                <span className="mb-1 block text-[11px] font-medium" style={{ color: 'var(--ink-secondary)' }}>
                  所属分组
                </span>
                <select
                  value={nodeGroupId}
                  onChange={(e) => setNodeGroupId(e.target.value)}
                  className="w-full cursor-pointer rounded-lg px-3 py-2 text-xs outline-none"
                  style={{ background: 'var(--bg-elevated)', border: '1px solid var(--border-subtle)', color: 'var(--ink-primary)' }}
                >
                  <option value="">不分组</option>
                  {groups.map((g) => (
                    <option key={g.id} value={g.id}>
                      {g.name}
                    </option>
                  ))}
                </select>
              </label>
              <label className="block">
                <span className="mb-1 block text-[11px] font-medium" style={{ color: 'var(--ink-secondary)' }}>
                  标签（逗号分隔）
                </span>
                <input
                  value={nodeTags}
                  onChange={(e) => setNodeTags(e.target.value)}
                  placeholder="prod, tailnet"
                  className="w-full rounded-lg px-3 py-2 text-xs outline-none"
                  style={{ background: 'var(--bg-elevated)', border: '1px solid var(--border-subtle)', color: 'var(--ink-primary)' }}
                />
              </label>
              <label className="block sm:col-span-2">
                <span className="mb-1 block text-[11px] font-medium" style={{ color: 'var(--ink-secondary)' }}>
                  备注说明
                </span>
                <input
                  value={nodeDesc}
                  onChange={(e) => setNodeDesc(e.target.value)}
                  placeholder="可选说明"
                  className="w-full rounded-lg px-3 py-2 text-xs outline-none"
                  style={{ background: 'var(--bg-elevated)', border: '1px solid var(--border-subtle)', color: 'var(--ink-primary)' }}
                />
              </label>
              {user.role === 'admin' && (
                <label className="flex cursor-pointer items-center gap-2 text-xs sm:col-span-2" style={{ color: 'var(--ink-secondary)' }}>
                  <input type="checkbox" checked={nodeShared} onChange={(e) => setNodeShared(e.target.checked)} />
                  共享节点（向所有成员只读可见）
                </label>
              )}
            </div>
            <div className="hairline-t flex justify-end gap-2 px-5 py-3" style={{ background: 'var(--bg-elevated)' }}>
              <Button type="button" variant="secondary" size="sm" onClick={() => setNodeModalOpen(false)}>
                取消
              </Button>
              <Button type="submit" variant="primary" size="sm" disabled={savingNode}>
                {savingNode && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
                创建节点
              </Button>
            </div>
          </form>
        </div>
      )}

      {/* Create / Edit Monitor Modal — simplified Chinese UI with progressive disclosure */}
      {monitorModalOpen && selectedCapability && (() => {
        const protoMeta = getProtocolMeta(selectedCapability.type, selectedCapability.name, selectedCapability.description)
        const allProps = Object.entries((selectedCapability.config_schema?.properties || {}) as Record<string, SchemaProperty>)
        const requiredSet = new Set(selectedCapability.config_schema?.required || [])
        const basicKeySet = new Set(protoMeta.basicFields)

        const visibleProps = allProps.filter(([key]) => shouldShowField(monType, key, configDraft))
        const basicProps = visibleProps.filter(([key]) => basicKeySet.has(key) || requiredSet.has(key))
        const advancedProps = visibleProps.filter(([key]) => !basicKeySet.has(key) && !requiredSet.has(key))

        const quickCaps = QUICK_PROTOCOLS.map((t) => catalogByType.get(t)).filter(Boolean) as ProbeCapability[]
        const isCustomSelected = !QUICK_PROTOCOLS.includes(monType as (typeof QUICK_PROTOCOLS)[number])

        const renderField = ([key, prop]: [string, SchemaProperty]) => {
          const isReq = requiredSet.has(key)
          const meta = getFieldMeta(monType, key, prop.description)
          const val = configDraft[key]
          const labelText = `${meta.label}${isReq ? ' *' : ''}`

          if (prop.type === 'boolean') {
            const checked = Boolean(val)
            return (
              <div
                key={`${monType}-${key}`}
                className="flex items-center justify-between gap-3 rounded-lg px-3 py-2"
                style={{ background: 'var(--bg-surface)', border: '1px solid var(--border-subtle)' }}
              >
                <div className="min-w-0">
                  <div className="text-xs font-medium" style={{ color: 'var(--ink-primary)' }}>
                    {labelText}
                  </div>
                  {meta.hint && (
                    <div className="mt-0.5 text-[10px]" style={{ color: 'var(--ink-muted)' }}>
                      {meta.hint}
                    </div>
                  )}
                </div>
                <button
                  type="button"
                  role="switch"
                  aria-checked={checked}
                  onClick={() => setConfigDraft((prev) => ({ ...prev, [key]: !checked }))}
                  className="relative inline-flex h-5 w-9 shrink-0 cursor-pointer items-center rounded-full transition"
                  style={{ background: checked ? 'var(--accent)' : 'var(--border-strong)' }}
                >
                  <span
                    className="inline-block h-3.5 w-3.5 rounded-full bg-white transition-transform"
                    style={{ transform: checked ? 'translateX(19px)' : 'translateX(3px)' }}
                  />
                </button>
              </div>
            )
          }

          if (prop.type === 'object') {
            return (
              <label key={`${monType}-${key}`} className="block sm:col-span-2">
                <span className="mb-1 block text-xs font-medium" style={{ color: 'var(--ink-secondary)' }}>
                  {labelText}
                  {meta.hint && (
                    <span className="ml-1.5 text-[10px] font-normal" style={{ color: 'var(--ink-muted)' }}>
                      {meta.hint}
                    </span>
                  )}
                </span>
                <textarea
                  rows={3}
                  value={String(val ?? '')}
                  onChange={(e) => setConfigDraft((prev) => ({ ...prev, [key]: e.target.value }))}
                  placeholder={meta.placeholder || '{\n  "key": "value"\n}'}
                  className="font-mono-num w-full rounded-lg px-3 py-2 text-[11px] outline-none focus:border-[var(--accent)]"
                  style={{ background: 'var(--bg-surface)', border: '1px solid var(--border-subtle)', color: 'var(--ink-primary)' }}
                />
              </label>
            )
          }

          if (prop.type === 'array') {
            return (
              <label key={`${monType}-${key}`} className="block sm:col-span-2">
                <span className="mb-1 block text-xs font-medium" style={{ color: 'var(--ink-secondary)' }}>
                  {labelText}
                  {meta.hint && (
                    <span className="ml-1.5 text-[10px] font-normal" style={{ color: 'var(--ink-muted)' }}>
                      {meta.hint}
                    </span>
                  )}
                </span>
                <input
                  value={String(val ?? '')}
                  onChange={(e) => setConfigDraft((prev) => ({ ...prev, [key]: e.target.value }))}
                  placeholder={meta.placeholder || '多个用逗号分隔'}
                  className="w-full rounded-lg px-3 py-2 text-xs outline-none focus:border-[var(--accent)]"
                  style={{ background: 'var(--bg-surface)', border: '1px solid var(--border-subtle)', color: 'var(--ink-primary)' }}
                />
              </label>
            )
          }

          if (Array.isArray(prop.enum) && prop.enum.length > 0) {
            return (
              <label key={`${monType}-${key}`} className="block">
                <span className="mb-1 block text-xs font-medium" style={{ color: 'var(--ink-secondary)' }}>
                  {labelText}
                </span>
                <select
                  value={String(val ?? prop.default ?? prop.enum[0])}
                  onChange={(e) => setConfigDraft((prev) => ({ ...prev, [key]: e.target.value }))}
                  className="w-full cursor-pointer rounded-lg px-3 py-2 text-xs outline-none"
                  style={{ background: 'var(--bg-surface)', border: '1px solid var(--border-subtle)', color: 'var(--ink-primary)' }}
                >
                  {prop.enum.map((opt) => (
                    <option key={opt} value={opt}>
                      {getOptionLabel(meta, opt)}
                    </option>
                  ))}
                </select>
                {meta.hint && (
                  <span className="mt-0.5 block text-[10px]" style={{ color: 'var(--ink-muted)' }}>
                    {meta.hint}
                  </span>
                )}
              </label>
            )
          }

          const isNum = prop.type === 'integer' || prop.type === 'number'
          const isSec = !isNum && isSecretKey(key)
          const revealed = Boolean(revealedSecrets[key])
          const isWide = Boolean(meta.wide || key === 'url' || key === 'dsn' || key === 'uri' || key === 'proxy_uri' || key === 'body')

          return (
            <label key={`${monType}-${key}`} className={`block ${isWide ? 'sm:col-span-2' : ''}`}>
              <span className="mb-1 block text-xs font-medium" style={{ color: 'var(--ink-secondary)' }}>
                {labelText}
              </span>
              <div className="relative flex items-center">
                <input
                  type={isNum ? 'number' : isSec && !revealed ? 'password' : 'text'}
                  step={prop.type === 'number' ? 'any' : undefined}
                  value={String(val ?? '')}
                  onChange={(e) => setConfigDraft((prev) => ({ ...prev, [key]: e.target.value }))}
                  placeholder={
                    editingMonitor && isSec
                      ? '留空或保持不变则沿用原密码'
                      : meta.placeholder || (prop.default !== undefined && prop.default !== '' ? String(prop.default) : '')
                  }
                  className={`w-full rounded-lg px-3 py-2 text-xs outline-none focus:border-[var(--accent)] ${isSec ? 'pr-9' : ''}`}
                  style={{ background: 'var(--bg-surface)', border: '1px solid var(--border-subtle)', color: 'var(--ink-primary)' }}
                />
                {isSec && (
                  <button
                    type="button"
                    onClick={() => setRevealedSecrets((prev) => ({ ...prev, [key]: !revealed }))}
                    className="absolute right-2 cursor-pointer p-1"
                    style={{ color: 'var(--ink-muted)' }}
                  >
                    {revealed ? <EyeOff className="h-3.5 w-3.5" /> : <Eye className="h-3.5 w-3.5" />}
                  </button>
                )}
              </div>
              {meta.hint && (
                <span className="mt-0.5 block text-[10px]" style={{ color: 'var(--ink-muted)' }}>
                  {meta.hint}
                </span>
              )}
            </label>
          )
        }

        const timeoutSec = Math.round((parseInt(monTimeout, 10) || 10000) / 1000)
        const summaryText = `每 ${parseInt(monInterval, 10) || 60} 秒 · 超时 ${timeoutSec} 秒 · 失败 ${parseInt(monMaxRetries, 10) || 3} 次告警`

        return (
          <div className="fixed inset-0 z-50 flex items-center justify-center p-4">
            <div className="fixed inset-0 bg-black/55 backdrop-blur-[2px]" onClick={() => setMonitorModalOpen(false)} />
            <form
              onSubmit={handleSubmitMonitor}
              className="animate-fade-up relative z-10 flex max-h-[90vh] w-full max-w-[600px] flex-col overflow-hidden rounded-2xl"
              style={{
                background: 'var(--bg-surface)',
                border: '1px solid var(--border-strong)',
                boxShadow: '0 24px 64px -20px rgba(0,0,0,0.6)',
              }}
            >
              {/* Header */}
              <div className="hairline-b flex items-center justify-between px-5 py-4">
                <div>
                  <h3 className="text-[15px] font-semibold tracking-tight" style={{ color: 'var(--ink-primary)' }}>
                    {editingMonitor ? `编辑监控 · ${editingMonitor.name}` : '新增监控'}
                  </h3>
                  <p className="mt-0.5 text-xs" style={{ color: 'var(--ink-muted)' }}>
                    {protoMeta.description}
                  </p>
                </div>
                <button
                  type="button"
                  onClick={() => setMonitorModalOpen(false)}
                  className="flex h-8 w-8 cursor-pointer items-center justify-center rounded-lg hover:bg-[var(--bg-hover)]"
                  style={{ color: 'var(--ink-secondary)' }}
                >
                  <X className="h-4 w-4" />
                </button>
              </div>

              {/* Body */}
              <div className="flex-1 space-y-4 overflow-y-auto px-5 py-4">
                {/* 1. Protocol selector (create mode only) */}
                {!editingMonitor ? (
                  <div className="space-y-2">
                    <div className="flex items-center justify-between">
                      <span className="text-xs font-medium" style={{ color: 'var(--ink-secondary)' }}>
                        监控类型
                      </span>
                      {isCustomSelected && !showAllProtocols && (
                        <span className="text-[11px]" style={{ color: 'var(--accent-ink)' }}>
                          已选：{protoMeta.name}
                        </span>
                      )}
                    </div>
                    <div className="flex flex-wrap gap-1.5">
                      {quickCaps.map((cap) => {
                        const selected = monType === cap.type
                        const pMeta = getProtocolMeta(cap.type, cap.name, cap.description)
                        return (
                          <button
                            key={cap.type}
                            type="button"
                            onClick={() => handleSelectProtocol(cap.type)}
                            className="inline-flex cursor-pointer items-center gap-1 rounded-lg px-3 py-1.5 text-xs font-medium transition"
                            style={{
                              background: selected ? 'var(--accent-soft)' : 'var(--bg-elevated)',
                              color: selected ? 'var(--accent-ink)' : 'var(--ink-secondary)',
                              border: `1px solid ${selected ? 'var(--accent)' : 'var(--border-subtle)'}`,
                            }}
                          >
                            {pMeta.shortLabel}
                            {!cap.available && <AlertTriangle className="h-3 w-3 text-amber-400" />}
                          </button>
                        )
                      })}
                      <button
                        type="button"
                        onClick={() => setShowAllProtocols((v) => !v)}
                        className="inline-flex cursor-pointer items-center gap-1 rounded-lg px-2.5 py-1.5 text-xs transition hover:bg-[var(--bg-hover)]"
                        style={{
                          color: 'var(--ink-muted)',
                          border: '1px dashed var(--border-strong)',
                        }}
                      >
                        {showAllProtocols ? '收起' : `更多 (${Math.max(catalog.length - quickCaps.length, 0)})`}
                        <ChevronDown className={`h-3.5 w-3.5 transition-transform ${showAllProtocols ? 'rotate-180' : ''}`} />
                      </button>
                    </div>

                    {showAllProtocols && (
                      <div className="surface-elevated space-y-2.5 p-3">
                        {catalogByCategory.map(([cat, caps]) => (
                          <div key={cat}>
                            <div className="mb-1 text-[10px] font-medium" style={{ color: 'var(--ink-muted)' }}>
                              {CATEGORY_LABELS_ZH[cat] || cat}
                            </div>
                            <div className="flex flex-wrap gap-1.5">
                              {caps.map((cap) => {
                                const selected = monType === cap.type
                                const pMeta = getProtocolMeta(cap.type, cap.name, cap.description)
                                const restricted = !cap.available || Boolean(cap.requires_permission && !hasPerm(user, cap.requires_permission))
                                return (
                                  <button
                                    key={cap.type}
                                    type="button"
                                    onClick={() => {
                                      handleSelectProtocol(cap.type)
                                      setShowAllProtocols(false)
                                    }}
                                    className="inline-flex cursor-pointer items-center gap-1 rounded-lg px-2.5 py-1 text-[11px] font-medium transition"
                                    style={{
                                      background: selected ? 'var(--accent-soft)' : 'var(--bg-surface)',
                                      color: selected ? 'var(--accent-ink)' : restricted ? 'var(--ink-muted)' : 'var(--ink-secondary)',
                                      border: `1px solid ${selected ? 'var(--accent)' : 'var(--border-subtle)'}`,
                                      opacity: restricted && !selected ? 0.6 : 1,
                                    }}
                                    title={pMeta.description}
                                  >
                                    {pMeta.shortLabel}
                                    {!cap.available && <AlertTriangle className="h-3 w-3 text-amber-400" />}
                                  </button>
                                )
                              })}
                            </div>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                ) : (
                  <div className="flex items-center gap-2">
                    <ProtocolBadge type={selectedCapability.type} />
                    <span className="text-xs font-medium" style={{ color: 'var(--ink-secondary)' }}>
                      {protoMeta.name}
                    </span>
                  </div>
                )}

                {/* Unavailable / permission banner */}
                {capUnavailable && (
                  <div
                    className="flex items-start gap-2 rounded-xl px-3.5 py-2.5 text-xs"
                    style={{ background: 'var(--warn-soft)', border: '1px solid rgba(245,158,11,0.35)', color: 'var(--warn)' }}
                  >
                    <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
                    <div>
                      <div className="font-semibold">当前服务端暂不可用此类型</div>
                      <div className="mt-0.5 text-[11px] opacity-90">
                        {translateUnavailableReason(selectedCapability.unavailable_reason, selectedCapability.requires_env)}
                      </div>
                    </div>
                  </div>
                )}

                {capNoPerm && (
                  <div
                    className="flex items-start gap-2 rounded-xl px-3.5 py-2.5 text-xs"
                    style={{ background: 'var(--danger-soft)', border: '1px solid rgba(244,63,94,0.3)', color: 'var(--danger)' }}
                  >
                    <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0" />
                    <div>
                      <div className="font-semibold">当前账号没有权限创建此类型</div>
                      <div className="mt-0.5 text-[11px] opacity-90">
                        请联系管理员开通权限：<code className="font-mono-num">{selectedCapability.requires_permission}</code>
                      </div>
                    </div>
                  </div>
                )}

                {/* 2. Essential fields only */}
                <div className="space-y-3">
                  <label className="block">
                    <span className="mb-1 block text-xs font-medium" style={{ color: 'var(--ink-secondary)' }}>
                      名称 *
                    </span>
                    <input
                      required
                      value={monName}
                      onChange={(e) => setMonName(e.target.value)}
                      placeholder={`例如：我的${protoMeta.shortLabel}`}
                      className="w-full rounded-lg px-3 py-2 text-xs outline-none focus:border-[var(--accent)]"
                      style={{ background: 'var(--bg-elevated)', border: '1px solid var(--border-subtle)', color: 'var(--ink-primary)' }}
                    />
                  </label>

                  {monType === 'heartbeat' ? (
                    <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                      <label className="block">
                        <span className="mb-1 block text-xs font-medium" style={{ color: 'var(--ink-secondary)' }}>
                          允许延迟上报（秒）
                        </span>
                        <input
                          type="number"
                          min={0}
                          value={monGrace}
                          onChange={(e) => setMonGrace(e.target.value)}
                          className="w-full rounded-lg px-3 py-2 text-xs outline-none"
                          style={{ background: 'var(--bg-elevated)', border: '1px solid var(--border-subtle)', color: 'var(--ink-primary)' }}
                        />
                        <span className="mt-0.5 block text-[10px]" style={{ color: 'var(--ink-muted)' }}>
                          超过“周期 + 此时间”未收到心跳则告警
                        </span>
                      </label>
                      <label className="block">
                        <span className="mb-1 block text-xs font-medium" style={{ color: 'var(--ink-secondary)' }}>
                          期望心跳周期（秒）
                        </span>
                        <input
                          type="number"
                          min={5}
                          value={monInterval}
                          onChange={(e) => setMonInterval(e.target.value)}
                          className="w-full rounded-lg px-3 py-2 text-xs outline-none"
                          style={{ background: 'var(--bg-elevated)', border: '1px solid var(--border-subtle)', color: 'var(--ink-primary)' }}
                        />
                      </label>
                    </div>
                  ) : basicProps.length > 0 ? (
                    <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                      {basicProps.map(renderField)}
                    </div>
                  ) : null}
                </div>

                {/* 3. Progressive disclosure: Advanced settings */}
                <div
                  className="overflow-hidden rounded-xl"
                  style={{ border: '1px solid var(--border-subtle)', background: 'var(--bg-elevated)' }}
                >
                  <button
                    type="button"
                    onClick={() => setShowAdvanced((v) => !v)}
                    className="flex w-full cursor-pointer items-center justify-between gap-2 px-3.5 py-2.5 text-left transition hover:bg-[var(--bg-hover)]"
                  >
                    <div className="flex min-w-0 items-center gap-2">
                      <span className="text-xs font-medium" style={{ color: 'var(--ink-primary)' }}>
                        高级设置
                      </span>
                      <span className="truncate text-[11px]" style={{ color: 'var(--ink-muted)' }}>
                        {summaryText}
                      </span>
                    </div>
                    <ChevronDown
                      className={`h-4 w-4 shrink-0 transition-transform ${showAdvanced ? 'rotate-180' : ''}`}
                      style={{ color: 'var(--ink-muted)' }}
                    />
                  </button>

                  {showAdvanced && (
                    <div className="hairline-t space-y-4 px-3.5 py-3.5">
                      {/* Detection frequency & alerts */}
                      <div className="space-y-2">
                        <div className="text-[11px] font-medium" style={{ color: 'var(--ink-muted)' }}>
                          频率与告警
                        </div>
                        <div className="grid grid-cols-2 gap-3 sm:grid-cols-3">
                          {monType !== 'heartbeat' && (
                            <label className="block">
                              <span className="mb-1 block text-[11px]" style={{ color: 'var(--ink-secondary)' }}>检测间隔（秒）</span>
                              <input
                                type="number"
                                min={5}
                                value={monInterval}
                                onChange={(e) => setMonInterval(e.target.value)}
                                className="w-full rounded-lg px-2.5 py-1.5 text-xs outline-none"
                                style={{ background: 'var(--bg-surface)', border: '1px solid var(--border-subtle)', color: 'var(--ink-primary)' }}
                              />
                            </label>
                          )}
                          <label className="block">
                            <span className="mb-1 block text-[11px]" style={{ color: 'var(--ink-secondary)' }}>超时（毫秒）</span>
                            <input
                              type="number"
                              min={500}
                              value={monTimeout}
                              onChange={(e) => setMonTimeout(e.target.value)}
                              className="w-full rounded-lg px-2.5 py-1.5 text-xs outline-none"
                              style={{ background: 'var(--bg-surface)', border: '1px solid var(--border-subtle)', color: 'var(--ink-primary)' }}
                            />
                          </label>
                          <label className="block">
                            <span className="mb-1 block text-[11px]" style={{ color: 'var(--ink-secondary)' }}>失败几次告警</span>
                            <input
                              type="number"
                              min={1}
                              value={monMaxRetries}
                              onChange={(e) => setMonMaxRetries(e.target.value)}
                              className="w-full rounded-lg px-2.5 py-1.5 text-xs outline-none"
                              style={{ background: 'var(--bg-surface)', border: '1px solid var(--border-subtle)', color: 'var(--ink-primary)' }}
                            />
                          </label>
                          <label className="block">
                            <span className="mb-1 block text-[11px]" style={{ color: 'var(--ink-secondary)' }}>恢复确认次数</span>
                            <input
                              type="number"
                              min={1}
                              value={monRecoveryThreshold}
                              onChange={(e) => setMonRecoveryThreshold(e.target.value)}
                              className="w-full rounded-lg px-2.5 py-1.5 text-xs outline-none"
                              style={{ background: 'var(--bg-surface)', border: '1px solid var(--border-subtle)', color: 'var(--ink-primary)' }}
                            />
                          </label>
                          <label className="block">
                            <span className="mb-1 block text-[11px]" style={{ color: 'var(--ink-secondary)' }}>重试间隔（秒）</span>
                            <input
                              type="number"
                              min={5}
                              value={monRetryInterval}
                              onChange={(e) => setMonRetryInterval(e.target.value)}
                              className="w-full rounded-lg px-2.5 py-1.5 text-xs outline-none"
                              style={{ background: 'var(--bg-surface)', border: '1px solid var(--border-subtle)', color: 'var(--ink-primary)' }}
                            />
                          </label>
                          <label className="block">
                            <span className="mb-1 block text-[11px]" style={{ color: 'var(--ink-secondary)' }}>延迟预警（毫秒）</span>
                            <input
                              type="number"
                              min={0}
                              value={monLatencyWarn}
                              onChange={(e) => setMonLatencyWarn(e.target.value)}
                              className="w-full rounded-lg px-2.5 py-1.5 text-xs outline-none"
                              style={{ background: 'var(--bg-surface)', border: '1px solid var(--border-subtle)', color: 'var(--ink-primary)' }}
                            />
                          </label>
                        </div>
                      </div>

                      {/* Protocol-specific advanced options */}
                      {advancedProps.length > 0 && (
                        <div className="hairline-t space-y-2 pt-3">
                          <div className="text-[11px] font-medium" style={{ color: 'var(--ink-muted)' }}>
                            {protoMeta.shortLabel} 高级参数
                          </div>
                          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                            {advancedProps.map(renderField)}
                          </div>
                        </div>
                      )}

                      {/* Organization & metadata */}
                      <div className="hairline-t space-y-2.5 pt-3">
                        <div className="text-[11px] font-medium" style={{ color: 'var(--ink-muted)' }}>
                          分类与备注
                        </div>
                        <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                          <label className="block">
                            <span className="mb-1 block text-[11px]" style={{ color: 'var(--ink-secondary)' }}>节点</span>
                            <select
                              value={monNodeId}
                              onChange={(e) => setMonNodeId(e.target.value)}
                              className="w-full cursor-pointer rounded-lg px-2.5 py-1.5 text-xs outline-none"
                              style={{ background: 'var(--bg-surface)', border: '1px solid var(--border-subtle)', color: 'var(--ink-primary)' }}
                            >
                              <option value="">不指定</option>
                              {nodes.map((n) => (
                                <option key={n.id} value={n.id}>
                                  {n.name}
                                </option>
                              ))}
                            </select>
                          </label>
                          <label className="block">
                            <span className="mb-1 block text-[11px]" style={{ color: 'var(--ink-secondary)' }}>分组</span>
                            <select
                              value={monGroupId}
                              onChange={(e) => setMonGroupId(e.target.value)}
                              className="w-full cursor-pointer rounded-lg px-2.5 py-1.5 text-xs outline-none"
                              style={{ background: 'var(--bg-surface)', border: '1px solid var(--border-subtle)', color: 'var(--ink-primary)' }}
                            >
                              <option value="">不分组</option>
                              {groups.map((g) => (
                                <option key={g.id} value={g.id}>
                                  {g.name}
                                </option>
                              ))}
                            </select>
                          </label>
                          <label className="block">
                            <span className="mb-1 block text-[11px]" style={{ color: 'var(--ink-secondary)' }}>标签</span>
                            <input
                              value={monTags}
                              onChange={(e) => setMonTags(e.target.value)}
                              placeholder="逗号分隔"
                              className="w-full rounded-lg px-2.5 py-1.5 text-xs outline-none"
                              style={{ background: 'var(--bg-surface)', border: '1px solid var(--border-subtle)', color: 'var(--ink-primary)' }}
                            />
                          </label>
                        </div>
                        <input
                          value={monDesc}
                          onChange={(e) => setMonDesc(e.target.value)}
                          placeholder="备注说明（可选）"
                          className="w-full rounded-lg px-2.5 py-1.5 text-xs outline-none"
                          style={{ background: 'var(--bg-surface)', border: '1px solid var(--border-subtle)', color: 'var(--ink-primary)' }}
                        />
                        <div className="flex flex-wrap items-center gap-4 text-xs" style={{ color: 'var(--ink-secondary)' }}>
                          <label className="flex cursor-pointer items-center gap-2">
                            <input type="checkbox" checked={monEnabled} onChange={(e) => setMonEnabled(e.target.checked)} />
                            保存后立即启用
                          </label>
                          {user.role === 'admin' && (
                            <label className="flex cursor-pointer items-center gap-2">
                              <input type="checkbox" checked={monShared} onChange={(e) => setMonShared(e.target.checked)} />
                              共享给所有成员（只读）
                            </label>
                          )}
                        </div>
                      </div>
                    </div>
                  )}
                </div>
              </div>

              {/* Footer */}
              <div
                className="hairline-t flex items-center justify-between gap-3 px-5 py-3.5"
                style={{ background: 'var(--bg-elevated)' }}
              >
                <span className="text-[11px]" style={{ color: 'var(--ink-muted)' }}>
                  {monType === 'heartbeat' && !editingMonitor
                    ? '创建后会生成专用上报链接'
                    : '保存后立即生效'}
                </span>
                <div className="flex items-center gap-2">
                  <Button type="button" variant="secondary" size="sm" onClick={() => setMonitorModalOpen(false)}>
                    取消
                  </Button>
                  <Button
                    type="submit"
                    variant="primary"
                    size="sm"
                    disabled={savingMonitor || capUnavailable || capNoPerm}
                  >
                    {savingMonitor ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Plus className="h-3.5 w-3.5" />}
                    {editingMonitor ? '保存' : '创建'}
                  </Button>
                </div>
              </div>
            </form>
          </div>
        )
      })()}

      {/* Confirm Delete Modal */}
      {deleteTarget && (
        <div className="fixed inset-0 z-[60] flex items-center justify-center p-4">
          <div className="fixed inset-0 bg-black/60 backdrop-blur-[2px]" onClick={() => setDeleteTarget(null)} />
          <div
            className="animate-fade-up relative z-10 w-full max-w-[400px] overflow-hidden rounded-2xl p-5"
            style={{ background: 'var(--bg-surface)', border: '1px solid var(--border-strong)' }}
          >
            <div className="flex items-start gap-3">
              <span
                className="flex h-9 w-9 shrink-0 items-center justify-center rounded-xl"
                style={{ background: 'var(--danger-soft)', color: 'var(--danger)' }}
              >
                <Trash2 className="h-4 w-4" />
              </span>
              <div className="min-w-0">
                <h3 className="text-sm font-semibold" style={{ color: 'var(--ink-primary)' }}>
                  确认删除监控项？
                </h3>
                <p className="mt-1 text-xs leading-relaxed" style={{ color: 'var(--ink-muted)' }}>
                  将永久删除「<span className="font-medium" style={{ color: 'var(--ink-primary)' }}>{deleteTarget.name}</span>」及其关联探测历史，此操作不可撤销。
                </p>
              </div>
            </div>
            <div className="mt-5 flex justify-end gap-2">
              <Button variant="secondary" size="sm" onClick={() => setDeleteTarget(null)}>
                取消
              </Button>
              <Button variant="danger" size="sm" disabled={deleting} onClick={handleConfirmDelete}>
                {deleting && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
                确认删除
              </Button>
            </div>
          </div>
        </div>
      )}

      {/* One-time Heartbeat URL Modal */}
      {heartbeatSecret && (
        <div className="fixed inset-0 z-[70] flex items-center justify-center p-4">
          <div className="fixed inset-0 bg-black/65 backdrop-blur-[2px]" onClick={() => setHeartbeatSecret(null)} />
          <div
            className="animate-fade-up relative z-10 w-full max-w-[540px] overflow-hidden rounded-2xl"
            style={{ background: 'var(--bg-surface)', border: '1px solid rgba(245,158,11,0.4)' }}
          >
            <div className="hairline-b flex items-center justify-between px-5 py-3.5">
              <span className="flex items-center gap-2 text-sm font-semibold" style={{ color: 'var(--warn)' }}>
                <KeyRound className="h-4 w-4" />
                {heartbeatSecret.rotated ? '心跳推送 Token 已重置' : '请保存一次性心跳推送 URL'}
              </span>
              <button
                type="button"
                onClick={() => setHeartbeatSecret(null)}
                className="flex h-7 w-7 cursor-pointer items-center justify-center rounded-lg hover:bg-[var(--bg-hover)]"
                style={{ color: 'var(--ink-secondary)' }}
              >
                <X className="h-4 w-4" />
              </button>
            </div>
            <div className="space-y-3.5 p-5">
              <p className="text-xs leading-relaxed" style={{ color: 'var(--ink-secondary)' }}>
                监控项「<span className="font-semibold" style={{ color: 'var(--ink-primary)' }}>{heartbeatSecret.monitorName}</span>」的完整 Token 仅展示这一次，关闭后无法再次查看（如需更换请点「重置推送 Token」）。
              </p>

              <div>
                <div className="mb-1 text-[10px] font-medium uppercase tracking-wider" style={{ color: 'var(--ink-muted)' }}>
                  Heartbeat Push URL
                </div>
                <div className="flex items-center gap-2">
                  <code
                    className="font-mono-num flex-1 break-all rounded-lg px-3 py-2 text-xs"
                    style={{ background: 'var(--bg-elevated)', border: '1px solid var(--border-subtle)', color: 'var(--ink-primary)' }}
                  >
                    {heartbeatSecret.url}
                  </code>
                  <Button
                    variant="primary"
                    size="sm"
                    onClick={() => copyText('hb-url', heartbeatSecret.url, 'Heartbeat URL')}
                  >
                    {copiedKey === 'hb-url' ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                    复制
                  </Button>
                </div>
              </div>

              <div>
                <div className="mb-1 text-[10px] font-medium uppercase tracking-wider" style={{ color: 'var(--ink-muted)' }}>
                  快速验证命令
                </div>
                <div className="flex items-center gap-2">
                  <code
                    className="font-mono-num flex-1 truncate rounded-lg px-3 py-2 text-[11px]"
                    style={{ background: 'var(--bg-elevated)', border: '1px solid var(--border-subtle)', color: 'var(--ink-secondary)' }}
                  >
                    curl -fsS -X POST &quot;{heartbeatSecret.url}&quot;
                  </code>
                  <Button
                    variant="secondary"
                    size="sm"
                    onClick={() => copyText('hb-curl', `curl -fsS -X POST "${heartbeatSecret.url}"`, 'curl 命令')}
                  >
                    {copiedKey === 'hb-curl' ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                  </Button>
                </div>
              </div>
            </div>
            <div className="hairline-t flex justify-end px-5 py-3" style={{ background: 'var(--bg-elevated)' }}>
              <Button variant="primary" size="sm" onClick={() => setHeartbeatSecret(null)}>
                我已安全保存
              </Button>
            </div>
          </div>
        </div>
      )}
    </div>
  )
}
