import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import {
  Activity,
  ArrowUpRight,
  ChevronRight,
  Globe2,
  Loader2,
  Plus,
  Radio,
  RefreshCw,
  Server,
  ShieldAlert,
  Siren,
  TrendingUp,
} from 'lucide-react'
import {
  Area,
  AreaChart,
  CartesianGrid,
  ReferenceLine,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts'
import {
  Button,
  LatencySparkline,
  ProtocolBadge,
  SectionHeader,
  StatusDot,
  StatusPill,
  UptimeBar,
} from '../components/UI'
import { useToast } from '../components/Toast'
import { api } from '../lib/api'
import type {
  CheckResult,
  CheckRollup,
  ClashNode,
  DashboardSummary,
  Monitor,
  MonitorStatus,
  NodeItem,
  SSEEvent,
  User,
} from '../lib/types'
import { formatRelativeTime, hasPerm } from '../lib/types'

type NavKey = 'overview' | 'monitors' | 'clash' | 'incidents' | 'bark' | 'access'
type ChartMode = 'latency' | 'uptime'

interface ChartPoint {
  label: string
  latency: number
  p95?: number
  uptime?: number
  raw?: boolean
}

interface TooltipPayloadItem {
  dataKey?: string | number
  name?: string
  value?: number
  color?: string
}

interface CustomTooltipProps {
  active?: boolean
  label?: string
  payload?: TooltipPayloadItem[]
  mode: ChartMode
}

function TrendTooltip({ active, label, payload, mode }: CustomTooltipProps) {
  if (!active || !payload || payload.length === 0) return null
  return (
    <div
      className="rounded-xl px-3 py-2.5 text-xs shadow-lg"
      style={{
        background: 'var(--bg-elevated)',
        border: '1px solid var(--border-strong)',
        color: 'var(--ink-primary)',
        backdropFilter: 'blur(8px)',
      }}
    >
      <div
        className="font-mono-num mb-1.5 pb-1 text-[11px] font-semibold"
        style={{
          color: 'var(--ink-secondary)',
          borderBottom: '1px solid var(--border-subtle)',
        }}
      >
        {label}
      </div>
      <div className="space-y-1">
        {payload.map((entry) => (
          <div key={String(entry.dataKey)} className="flex items-center justify-between gap-4">
            <span className="flex items-center gap-1.5" style={{ color: 'var(--ink-secondary)' }}>
              <span
                className="inline-block h-2 w-2 rounded-full"
                style={{ background: entry.color }}
              />
              {entry.name}
            </span>
            <span className="font-mono-num font-semibold" style={{ color: 'var(--ink-primary)' }}>
              {mode === 'latency'
                ? `${Number(entry.value ?? 0).toFixed(Number(entry.value ?? 0) >= 10 ? 0 : 1)} ms`
                : `${Number(entry.value ?? 0).toFixed(2)}%`}
            </span>
          </div>
        ))}
      </div>
    </div>
  )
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

function formatClockLabel(iso: string, bucketType: 'raw' | 'hour' | 'day'): string {
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return iso
  const pad = (n: number) => String(n).padStart(2, '0')
  if (bucketType === 'day') return `${pad(d.getMonth() + 1)}-${pad(d.getDate())}`
  if (bucketType === 'hour') return `${pad(d.getHours())}:00`
  return `${pad(d.getHours())}:${pad(d.getMinutes())}`
}

function describeSSEEvent(ev: SSEEvent): {
  text: string
  status: MonitorStatus
  color: string
  bg: string
  target: NavKey
} {
  const p = ev.payload || {}
  if (ev.type.startsWith('clash.')) {
    const ok = p.available !== false
    return {
      text:
        ev.type === 'clash.subscription_synced'
          ? `订阅同步完成：${p.name || p.subscription_id || ''}（新增 ${p.added ?? 0} / 更新 ${p.updated ?? 0}）`
          : `代理测速：${p.name || p.server || ''} ${ok ? `${Math.round(Number(p.latency_ms ?? 0))} ms` : p.error_msg || '不可用'}`,
      status: ok ? 'up' : 'down',
      color: 'var(--purple)',
      bg: 'var(--purple-soft)',
      target: 'clash',
    }
  }
  if (ev.type.startsWith('incident.')) {
    const state = String(p.state || 'open')
    const status: MonitorStatus =
      state === 'resolved' ? 'up' : p.severity === 'warning' ? 'degraded' : 'down'
    return {
      text: `${p.monitor_name || '服务'} · ${state === 'resolved' ? '故障已恢复' : state === 'acknowledged' ? '已确认故障' : '触发故障告警'}${p.summary ? `：${p.summary}` : ''}`,
      status,
      color: state === 'resolved' ? 'var(--accent-ink)' : 'var(--danger)',
      bg: state === 'resolved' ? 'var(--accent-soft)' : 'var(--danger-soft)',
      target: 'incidents',
    }
  }
  if (ev.type.startsWith('notification.')) {
    const st = String(p.status || 'sent')
    return {
      text: `Bark 通知 (${p.event_type || 'alert'})：${st === 'sent' ? '已送达' : st === 'failed' ? `发送失败 ${p.error_msg || ''}` : st}`,
      status: st === 'failed' ? 'down' : st === 'suppressed' ? 'maintenance' : 'up',
      color: 'var(--info)',
      bg: 'var(--info-soft)',
      target: 'bark',
    }
  }
  if (ev.type === 'node.updated') {
    const st = (p.derived_status as MonitorStatus) || 'pending'
    return {
      text: `节点「${p.name || p.node_id || ''}」状态更新：在线 ${p.up_count ?? 0} / 降级 ${p.degraded_count ?? 0} / 离线 ${p.down_count ?? 0}`,
      status: st,
      color: 'var(--accent-ink)',
      bg: 'var(--accent-soft)',
      target: 'monitors',
    }
  }
  if (ev.type === 'monitor.status_changed') {
    const st = (p.status as MonitorStatus) || 'pending'
    return {
      text: `「${p.name || p.monitor_id || ''}」状态 ${p.previous_status || '?'} → ${st}${p.summary ? ` · ${p.summary}` : ''}`,
      status: st,
      color: st === 'down' ? 'var(--danger)' : st === 'degraded' ? 'var(--warn)' : 'var(--accent-ink)',
      bg: st === 'down' ? 'var(--danger-soft)' : st === 'degraded' ? 'var(--warn-soft)' : 'var(--accent-soft)',
      target: 'monitors',
    }
  }
  const st = (p.status as MonitorStatus) || 'pending'
  const lat = Number(p.latency_ms ?? 0)
  return {
    text: `「${p.name || p.monitor_id || ''}」探测${st === 'up' ? '成功' : st === 'degraded' ? '降级' : '异常'}${lat > 0 ? ` · ${lat.toFixed(lat >= 10 ? 0 : 1)} ms` : ''}${p.error_msg ? ` · ${p.error_msg}` : ''}`,
    status: st,
    color: 'var(--accent-ink)',
    bg: 'var(--accent-soft)',
    target: 'monitors',
  }
}

const PRIORITY_ORDER: Record<MonitorStatus, number> = {
  down: 0,
  degraded: 1,
  maintenance: 2,
  paused: 3,
  pending: 4,
  up: 5,
}

const REFRESH_SSE_TYPES = new Set([
  'monitor.status_changed',
  'incident.updated',
  'node.updated',
])

export function OverviewPage({
  onNavigate,
  liveEvents,
  user,
}: {
  onNavigate: (k: NavKey) => void
  liveEvents: SSEEvent[]
  user: User
}) {
  const toast = useToast()
  const canClash = hasPerm(user, 'clash.manage')

  const [loading, setLoading] = useState(true)
  const [refreshing, setRefreshing] = useState(false)
  const [loadError, setLoadError] = useState<string | null>(null)

  const [summary, setSummary] = useState<DashboardSummary | null>(null)
  const [nodes, setNodes] = useState<NodeItem[]>([])
  const [monitors, setMonitors] = useState<Monitor[]>([])
  const [clashNodes, setClashNodes] = useState<ClashNode[]>([])

  const [chartMonitorId, setChartMonitorId] = useState<string>('')
  const [chartMode, setChartMode] = useState<ChartMode>('latency')
  const [chartLoading, setChartLoading] = useState(false)
  const [chartBucket, setChartBucket] = useState<'raw' | 'hour' | 'day'>('hour')
  const [chartPoints, setChartPoints] = useState<ChartPoint[]>([])
  const [rowChecks, setRowChecks] = useState<Record<string, CheckResult[]>>({})

  const lastRefreshEventIdRef = useRef<number>(0)
  const lastCheckedEventIdRef = useRef<number>(0)

  const fetchDashboard = useCallback(
    async (silent = false) => {
      if (!silent) setLoading(true)
      else setRefreshing(true)
      try {
        const [sumRes, nodesRes, monsRes, clashRes] = await Promise.all([
          api.getDashboardSummary(),
          api.listNodes(),
          api.listMonitors(),
          canClash ? api.listClashNodes().catch(() => ({ items: [] as ClashNode[] })) : Promise.resolve({ items: [] as ClashNode[] }),
        ])
        setSummary(sumRes)
        setNodes(nodesRes.items || [])
        const monItems = monsRes.items || []
        setMonitors(monItems)
        setClashNodes(clashRes.items || [])
        setChartMonitorId((prev) => {
          if (prev && monItems.some((m) => m.id === prev)) return prev
          return monItems[0]?.id || ''
        })
        setLoadError(null)
      } catch (err: any) {
        const msg = err?.message || '无法加载总览数据'
        setLoadError(msg)
        if (!silent) toast.push('加载看板失败', msg, 'error')
      } finally {
        setLoading(false)
        setRefreshing(false)
      }
    },
    [canClash, toast],
  )

  useEffect(() => {
    fetchDashboard(false)
  }, [fetchDashboard])

  // Refresh dashboard on state-changing SSE events without refetch storms
  useEffect(() => {
    if (liveEvents.length === 0) return
    const newest = liveEvents[0]

    // Patch matching monitor latency/status inline for monitor.checked
    if (newest.type === 'monitor.checked' && newest.id > lastCheckedEventIdRef.current) {
      lastCheckedEventIdRef.current = newest.id
      const p = newest.payload || {}
      const mid = String(p.monitor_id || '')
      if (mid) {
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
                  last_check_at: p.checked_at ? String(p.checked_at) : newest.timestamp,
                },
          ),
        )
        setRowChecks((prev) => {
          const existing = prev[mid]
          if (!existing) return prev
          const item: CheckResult = {
            id: newest.id,
            monitor_id: mid,
            status: (p.status as MonitorStatus) || 'pending',
            latency_ms: Number(p.latency_ms ?? 0),
            status_code: p.status_code !== undefined ? Number(p.status_code) : undefined,
            error_msg: p.error_msg ? String(p.error_msg) : undefined,
            checked_at: p.checked_at ? String(p.checked_at) : newest.timestamp,
          }
          return { ...prev, [mid]: [item, ...existing].slice(0, 24) }
        })
      }
    }

    const triggerEv = liveEvents.find(
      (ev) => REFRESH_SSE_TYPES.has(ev.type) && ev.id > lastRefreshEventIdRef.current,
    )
    if (triggerEv) {
      lastRefreshEventIdRef.current = triggerEv.id
      fetchDashboard(true)
    }
  }, [liveEvents, fetchDashboard])

  // Load trend metrics for selected monitor (falls back from 24h rollups to 6h raw checks if rollups haven't populated yet)
  useEffect(() => {
    if (!chartMonitorId) {
      setChartPoints([])
      return
    }
    let cancelled = false
    setChartLoading(true)
    ;(async () => {
      try {
        let res = await api.getMonitorMetrics(chartMonitorId, '24h')
        if (!res.items || res.items.length === 0) {
          res = await api.getMonitorMetrics(chartMonitorId, '6h')
        }
        if (cancelled) return
        setChartBucket(res.bucket_type)
        if (res.bucket_type === 'raw') {
          const raw = [...(res.items as CheckResult[])].reverse()
          const pts: ChartPoint[] = raw.slice(-48).map((c) => ({
            label: formatClockLabel(c.checked_at, 'raw'),
            latency: Number((c.latency_ms || 0).toFixed(1)),
            uptime: c.status === 'up' ? 100 : c.status === 'degraded' ? 100 : 0,
            raw: true,
          }))
          setChartPoints(pts)
        } else {
          const rollups = res.items as CheckRollup[]
          const pts: ChartPoint[] = rollups.map((r) => ({
            label: formatClockLabel(r.bucket_start, res.bucket_type),
            latency: Number((r.avg_latency_ms || 0).toFixed(1)),
            p95: Number((r.p95_latency_ms || r.avg_latency_ms || 0).toFixed(1)),
            uptime: Number((r.uptime_percent ?? 100).toFixed(2)),
          }))
          setChartPoints(pts)
        }
      } catch {
        if (!cancelled) setChartPoints([])
      } finally {
        if (!cancelled) setChartLoading(false)
      }
    })()
    return () => {
      cancelled = true
    }
  }, [chartMonitorId])

  const focusMonitors = useMemo(() => {
    return [...monitors]
      .sort((a, b) => {
        const diff = PRIORITY_ORDER[a.status] - PRIORITY_ORDER[b.status]
        if (diff !== 0) return diff
        const aTls = a.tls_days_left ?? 9999
        const bTls = b.tls_days_left ?? 9999
        const aWarn = a.tls_days_left !== undefined && a.tls_days_left <= (a.tls_warn_days || 14)
        const bWarn = b.tls_days_left !== undefined && b.tls_days_left <= (b.tls_warn_days || 14)
        if (aWarn !== bWarn) return aWarn ? -1 : 1
        return b.last_latency_ms - a.last_latency_ms || aTls - bTls
      })
      .slice(0, 7)
  }, [monitors])

  // Hydrate real recent checks for the top 7 priority monitors
  const focusIdsKey = focusMonitors.map((m) => m.id).join(',')
  useEffect(() => {
    if (!focusIdsKey) return
    let cancelled = false
    const ids = focusIdsKey.split(',').filter(Boolean)
    ;(async () => {
      const results = await Promise.all(
        ids.map(async (id) => {
          try {
            const res = await api.getMonitorChecks(id, 24)
            return [id, res.items || []] as const
          } catch {
            return [id, [] as CheckResult[]] as const
          }
        }),
      )
      if (cancelled) return
      setRowChecks((prev) => {
        const next = { ...prev }
        for (const [id, items] of results) next[id] = items
        return next
      })
    })()
    return () => {
      cancelled = true
    }
  }, [focusIdsKey])

  const nodeMap = useMemo(() => new Map(nodes.map((n) => [n.id, n])), [nodes])

  const stats = useMemo(() => {
    const total = summary?.total_monitors ?? monitors.length
    const up = summary?.up ?? monitors.filter((m) => m.status === 'up').length
    const degraded = summary?.degraded ?? monitors.filter((m) => m.status === 'degraded').length
    const down = summary?.down ?? monitors.filter((m) => m.status === 'down').length
    const maint = summary?.maintenance ?? monitors.filter((m) => m.status === 'maintenance').length
    const openInc = summary?.open_incidents ?? 0
    const uptime24h = summary?.uptime_24h ?? 0
    const tlsExpiringMons = monitors
      .filter((m) => m.tls_days_left !== undefined && m.tls_days_left <= (m.tls_warn_days || 14))
      .sort((a, b) => (a.tls_days_left ?? 999) - (b.tls_days_left ?? 999))
    const tlsCount = summary?.tls_expiring ?? tlsExpiringMons.length
    const minTlsDays = tlsExpiringMons[0]?.tls_days_left ?? 0
    const soonestTlsName = tlsExpiringMons[0]?.name ?? ''
    const clashTotal = clashNodes.length
    const clashUp = clashNodes.filter((n) => n.available === true).length
    const topSpeed = clashNodes.reduce((max, n) => Math.max(max, n.speed_mbps || 0), 0)
    const avgLatency =
      chartPoints.length > 0
        ? Math.round(chartPoints.reduce((s, d) => s + d.latency, 0) / chartPoints.length)
        : 0
    const peakP95 =
      chartPoints.length > 0
        ? Math.round(chartPoints.reduce((m, d) => Math.max(m, d.p95 ?? d.latency), 0))
        : 0
    const minUptime =
      chartPoints.length > 0
        ? chartPoints.reduce((m, d) => Math.min(m, d.uptime ?? 100), 100)
        : 100
    return {
      total,
      up,
      degraded,
      down,
      maint,
      openInc,
      uptime24h,
      tlsCount,
      minTlsDays,
      soonestTlsName,
      clashTotal,
      clashUp,
      topSpeed,
      avgLatency,
      peakP95,
      minUptime,
    }
  }, [summary, monitors, clashNodes, chartPoints])

  const upPct = stats.total > 0 ? Math.round((stats.up / stats.total) * 100) : 0
  const hasRollupUptime = chartBucket !== 'raw' && chartPoints.some((p) => p.uptime !== undefined)
  const effectiveChartMode: ChartMode = chartMode === 'uptime' && !hasRollupUptime ? 'latency' : chartMode

  if (loading) {
    return (
      <div className="flex min-h-[360px] items-center justify-center gap-2 text-sm" style={{ color: 'var(--ink-muted)' }}>
        <Loader2 className="h-5 w-5 animate-spin text-emerald-400" />
        正在加载总览监控数据...
      </div>
    )
  }

  return (
    <div className="space-y-5">
      {loadError && (
        <div
          className="surface-card flex flex-wrap items-center justify-between gap-3 px-4 py-3 text-xs"
          style={{ borderColor: 'rgba(244,63,94,0.3)', background: 'var(--danger-soft)', color: 'var(--danger)' }}
        >
          <span>部分看板数据加载失败：{loadError}</span>
          <Button variant="secondary" size="sm" onClick={() => fetchDashboard(false)}>
            <RefreshCw className="h-3 w-3" />
            重试
          </Button>
        </div>
      )}

      {/* KPI Strip */}
      <section className="grid grid-cols-1 gap-3.5 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-5">
        {/* KPI 1: Online services */}
        <button
          type="button"
          onClick={() => onNavigate('monitors')}
          className="surface-card group cursor-pointer p-4 text-left transition duration-150 hover:-translate-y-[1px] hover:outline hover:outline-1 hover:-outline-offset-1 hover:outline-[var(--border-strong)]"
        >
          <div className="flex items-center justify-between">
            <span className="text-[12px] font-medium" style={{ color: 'var(--ink-secondary)' }}>
              在线服务数
            </span>
            <span
              className="flex h-7 w-7 items-center justify-center rounded-lg"
              style={{ background: 'var(--accent-soft)', color: 'var(--accent-ink)' }}
            >
              <Server className="h-3.5 w-3.5" />
            </span>
          </div>
          <div className="mt-2.5 flex items-baseline gap-1.5">
            <span className="font-mono-num text-[26px] leading-none font-semibold tracking-tight" style={{ color: 'var(--ink-primary)' }}>
              {stats.up}
            </span>
            <span className="font-mono-num text-sm" style={{ color: 'var(--ink-muted)' }}>
              / {stats.total}
            </span>
            <span
              className="font-mono-num ml-auto rounded-full px-1.5 py-0.5 text-[10px] font-semibold"
              style={{
                background: stats.total > 0 ? 'var(--accent-soft)' : 'rgba(148,163,184,0.14)',
                color: stats.total > 0 ? 'var(--accent-ink)' : 'var(--ink-muted)',
              }}
            >
              {stats.total > 0 ? `${upPct}%` : '待添加'}
            </span>
          </div>
          {stats.total === 0 ? (
            <div className="mt-3 flex items-center justify-between">
              <span className="inline-flex items-center gap-1 rounded-md px-2 py-0.5 text-[11px] font-medium" style={{ background: 'var(--accent-soft)', color: 'var(--accent-ink)' }}>
                <Plus className="h-3 w-3" />
                添加首个监控项
              </span>
              <ArrowUpRight className="h-3 w-3" style={{ color: 'var(--ink-muted)' }} />
            </div>
          ) : (
            <>
              <div className="mt-3 h-1.5 w-full overflow-hidden rounded-full" style={{ background: 'var(--bg-hover)' }}>
                <div className="h-full rounded-full transition-all" style={{ width: `${upPct}%`, background: 'var(--accent)' }} />
              </div>
              <div className="mt-2 flex items-center justify-between text-[11px]" style={{ color: 'var(--ink-muted)' }}>
                <span className="font-mono-num">
                  降级 {stats.degraded} · 离线 {stats.down} · 维护 {stats.maint}
                </span>
                <ArrowUpRight className="h-3 w-3 opacity-0 transition group-hover:opacity-100" />
              </div>
            </>
          )}
        </button>

        {/* KPI 2: 24h uptime */}
        <div className="surface-card p-4">
          <div className="flex items-center justify-between">
            <span className="text-[12px] font-medium" style={{ color: 'var(--ink-secondary)' }}>
              24h 综合在线率
            </span>
            <span
              className="flex h-7 w-7 items-center justify-center rounded-lg"
              style={{ background: 'var(--info-soft)', color: 'var(--info)' }}
            >
              <Activity className="h-3.5 w-3.5" />
            </span>
          </div>
          <div className="mt-2.5 flex items-baseline gap-2">
            <span className="font-mono-num text-[26px] leading-none font-semibold tracking-tight" style={{ color: 'var(--ink-primary)' }}>
              {stats.total > 0 ? `${stats.uptime24h.toFixed(2)}%` : '—'}
            </span>
            {stats.total > 0 && (
              <span
                className="font-mono-num inline-flex items-center gap-0.5 rounded-full px-1.5 py-0.5 text-[10px] font-semibold"
                style={{
                  background: stats.uptime24h >= 99.5 ? 'var(--accent-soft)' : 'var(--warn-soft)',
                  color: stats.uptime24h >= 99.5 ? 'var(--accent-ink)' : 'var(--warn)',
                }}
              >
                <TrendingUp className="h-2.5 w-2.5" />
                {stats.uptime24h >= 99.5 ? '达标' : '波动'}
              </span>
            )}
          </div>
          <div className="mt-3 flex items-center gap-[3px]">
            {chartPoints.length > 0 ? (
              chartPoints.slice(-16).map((d, i) => (
                <span
                  key={`${d.label}-${i}`}
                  className="h-1.5 flex-1 rounded-[2px]"
                  style={{
                    background:
                      (d.uptime ?? 100) < 97.5
                        ? 'var(--danger)'
                        : (d.uptime ?? 100) < 99
                          ? 'var(--warn)'
                          : 'var(--accent)',
                    opacity: (d.uptime ?? 100) >= 99 ? 0.78 : 1,
                  }}
                  title={`${d.label} · ${(d.uptime ?? 100).toFixed(1)}%`}
                />
              ))
            ) : (
              <span className="h-1.5 w-full rounded-full" style={{ background: 'var(--bg-hover)' }} />
            )}
          </div>
          <div className="mt-2 flex items-center justify-between text-[11px]" style={{ color: 'var(--ink-muted)' }}>
            <span>SLA 基准 99.50%</span>
            <span className="font-mono-num">
              {chartPoints.length > 0 ? `最低 ${stats.minUptime.toFixed(1)}%` : '暂无采样'}
            </span>
          </div>
        </div>

        {/* KPI 3: Active incidents */}
        <button
          type="button"
          onClick={() => onNavigate('incidents')}
          className="surface-card group cursor-pointer p-4 text-left transition duration-150 hover:-translate-y-[1px] hover:outline hover:outline-1 hover:-outline-offset-1 hover:outline-[var(--border-strong)]"
          style={{
            borderColor: stats.openInc > 0 ? 'rgba(244,63,94,0.28)' : undefined,
          }}
        >
          <div className="flex items-center justify-between">
            <span className="text-[12px] font-medium" style={{ color: 'var(--ink-secondary)' }}>
              活跃故障
            </span>
            <span
              className="flex h-7 w-7 items-center justify-center rounded-lg"
              style={{
                background: stats.openInc > 0 ? 'var(--danger-soft)' : 'var(--accent-soft)',
                color: stats.openInc > 0 ? 'var(--danger)' : 'var(--accent-ink)',
              }}
            >
              <Siren className="h-3.5 w-3.5" />
            </span>
          </div>
          <div className="mt-2.5 flex items-baseline gap-2">
            <span
              className="font-mono-num text-[26px] leading-none font-semibold tracking-tight"
              style={{ color: stats.openInc > 0 ? 'var(--danger)' : 'var(--ink-primary)' }}
            >
              {stats.openInc}
            </span>
            <span className="text-xs font-medium" style={{ color: 'var(--ink-muted)' }}>
              {stats.openInc > 0 ? '项进行中' : '运行平稳'}
            </span>
          </div>
          <div className="mt-3 flex items-center gap-2 text-[11px]">
            <span
              className="font-mono-num rounded-md px-1.5 py-0.5 font-medium"
              style={{
                background: stats.openInc > 0 ? 'var(--danger-soft)' : 'var(--bg-hover)',
                color: stats.openInc > 0 ? 'var(--danger)' : 'var(--ink-muted)',
              }}
            >
              未关闭 {stats.openInc}
            </span>
            <span
              className="font-mono-num rounded-md px-1.5 py-0.5 font-medium"
              style={{ background: 'var(--bg-hover)', color: 'var(--ink-muted)' }}
            >
              离线项 {stats.down}
            </span>
          </div>
          <div className="mt-2 flex items-center justify-between text-[11px]" style={{ color: 'var(--ink-muted)' }}>
            <span>已联动 Bark 告警撤回</span>
            <ArrowUpRight className="h-3 w-3 opacity-0 transition group-hover:opacity-100" />
          </div>
        </button>

        {/* KPI 4: Clash available nodes */}
        {canClash ? (
          <button
            type="button"
            onClick={() => onNavigate('clash')}
            className="surface-card group cursor-pointer p-4 text-left transition duration-150 hover:-translate-y-[1px] hover:outline hover:outline-1 hover:-outline-offset-1 hover:outline-[var(--border-strong)]"
          >
            <div className="flex items-center justify-between">
              <span className="text-[12px] font-medium" style={{ color: 'var(--ink-secondary)' }}>
                Clash 可用节点
              </span>
              <span
                className="flex h-7 w-7 items-center justify-center rounded-lg"
                style={{ background: 'var(--purple-soft)', color: 'var(--purple)' }}
              >
                <Globe2 className="h-3.5 w-3.5" />
              </span>
            </div>
            <div className="mt-2.5 flex items-baseline gap-1.5">
              <span className="font-mono-num text-[26px] leading-none font-semibold tracking-tight" style={{ color: 'var(--ink-primary)' }}>
                {stats.clashUp}
              </span>
              <span className="font-mono-num text-sm" style={{ color: 'var(--ink-muted)' }}>
                / {stats.clashTotal}
              </span>
              {stats.topSpeed > 0 && (
                <span
                  className="font-mono-num ml-auto rounded-full px-1.5 py-0.5 text-[10px] font-semibold"
                  style={{ background: 'var(--purple-soft)', color: 'var(--purple)' }}
                >
                  {Math.round(stats.topSpeed)} Mbps
                </span>
              )}
            </div>
            <div className="mt-3 h-1.5 w-full overflow-hidden rounded-full" style={{ background: 'var(--bg-hover)' }}>
              <div
                className="h-full rounded-full"
                style={{
                  width: `${stats.clashTotal > 0 ? (stats.clashUp / stats.clashTotal) * 100 : 0}%`,
                  background: 'var(--purple)',
                }}
              />
            </div>
            <div className="mt-2 flex items-center justify-between text-[11px]" style={{ color: 'var(--ink-muted)' }}>
              <span>{stats.topSpeed > 0 ? `最高峰值 ${Math.round(stats.topSpeed)} Mbps` : stats.clashTotal > 0 ? '点击测速更新' : '尚未导入订阅'}</span>
              <ArrowUpRight className="h-3 w-3 opacity-0 transition group-hover:opacity-100" />
            </div>
          </button>
        ) : (
          <div className="surface-card p-4 opacity-80">
            <div className="flex items-center justify-between">
              <span className="text-[12px] font-medium" style={{ color: 'var(--ink-secondary)' }}>
                Clash 可用节点
              </span>
              <span
                className="flex h-7 w-7 items-center justify-center rounded-lg"
                style={{ background: 'rgba(148,163,184,0.14)', color: 'var(--ink-muted)' }}
              >
                <Globe2 className="h-3.5 w-3.5" />
              </span>
            </div>
            <div className="mt-2.5 flex items-baseline gap-1.5">
              <span className="font-mono-num text-[22px] leading-none font-semibold" style={{ color: 'var(--ink-muted)' }}>
                受限
              </span>
            </div>
            <div className="mt-3 h-1.5 w-full rounded-full" style={{ background: 'var(--bg-hover)' }} />
            <div className="mt-2 text-[11px]" style={{ color: 'var(--ink-muted)' }}>
              需要 clash.manage 权限
            </div>
          </div>
        )}

        {/* KPI 5: TLS Expiring */}
        <button
          type="button"
          onClick={() => onNavigate('monitors')}
          className="surface-card group cursor-pointer p-4 text-left transition duration-150 hover:-translate-y-[1px] hover:outline hover:outline-1 hover:-outline-offset-1 hover:outline-[var(--border-strong)] sm:col-span-2 lg:col-span-1"
          style={{
            borderColor: stats.tlsCount > 0 ? 'rgba(245,158,11,0.28)' : undefined,
          }}
        >
          <div className="flex items-center justify-between">
            <span className="text-[12px] font-medium" style={{ color: 'var(--ink-secondary)' }}>
              TLS 临期预警
            </span>
            <span
              className="flex h-7 w-7 items-center justify-center rounded-lg"
              style={{
                background: stats.tlsCount > 0 ? 'var(--warn-soft)' : 'var(--accent-soft)',
                color: stats.tlsCount > 0 ? 'var(--warn)' : 'var(--accent-ink)',
              }}
            >
              <ShieldAlert className="h-3.5 w-3.5" />
            </span>
          </div>
          <div className="mt-2.5 flex items-baseline gap-2">
            <span
              className="font-mono-num text-[26px] leading-none font-semibold tracking-tight"
              style={{ color: stats.tlsCount > 0 ? 'var(--warn)' : 'var(--ink-primary)' }}
            >
              {stats.tlsCount}
            </span>
            <span className="text-xs font-medium" style={{ color: 'var(--ink-secondary)' }}>
              {stats.tlsCount > 0 ? `项 · ${stats.minTlsDays}天内` : '证书健康'}
            </span>
          </div>
          <div className="mt-3 flex items-center gap-1.5 text-[11px]">
            {stats.soonestTlsName ? (
              <span
                className="truncate rounded-md px-1.5 py-0.5 font-medium"
                style={{ background: 'var(--warn-soft)', color: 'var(--warn)' }}
              >
                {stats.soonestTlsName}
              </span>
            ) : (
              <span
                className="truncate rounded-md px-1.5 py-0.5 font-medium"
                style={{ background: 'var(--bg-hover)', color: 'var(--ink-muted)' }}
              >
                暂无临期证书
              </span>
            )}
          </div>
          <div className="mt-2 flex items-center justify-between text-[11px]" style={{ color: 'var(--ink-muted)' }}>
            <span>按各监控项阈值预警</span>
            <ArrowUpRight className="h-3 w-3 opacity-0 transition group-hover:opacity-100" />
          </div>
        </button>
      </section>

      {/* Main 2-column grid: Chart (2) + Live SSE Stream (1) */}
      <section className="grid grid-cols-1 gap-4 lg:grid-cols-3">
        {/* Trend Chart */}
        <div className="surface-card flex flex-col p-5 lg:col-span-2">
          <div className="mb-4 flex flex-wrap items-start justify-between gap-3">
            <div className="min-w-0">
              <h2 className="text-[15px] font-semibold tracking-tight" style={{ color: 'var(--ink-primary)' }}>
                {effectiveChartMode === 'latency'
                  ? chartBucket === 'raw'
                    ? '近 6 小时实时响应延迟'
                    : '24 小时响应延迟 & P95 趋势'
                  : '24 小时在线率曲线'}
              </h2>
              <p className="mt-0.5 text-xs" style={{ color: 'var(--ink-muted)' }}>
                {chartPoints.length === 0
                  ? monitors.length === 0
                    ? '创建监控项并完成探测后将在此展示延迟与在线率曲线'
                    : '当前监控项暂无历史探测记录，请等待调度或点击立即检测'
                  : effectiveChartMode === 'latency'
                    ? `平均耗时 ${stats.avgLatency} ms${chartBucket !== 'raw' ? ` · P95 峰值 ${stats.peakP95} ms` : ''} · 采样点 ${chartPoints.length}`
                    : `最低时段 ${stats.minUptime.toFixed(2)}% · SLA 目标 99.50%`}
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              {monitors.length > 0 && (
                <select
                  value={chartMonitorId}
                  onChange={(e) => setChartMonitorId(e.target.value)}
                  aria-label="选择图表监控项"
                  className="max-w-[180px] cursor-pointer truncate rounded-lg px-2 py-1 text-xs outline-none"
                  style={{
                    background: 'var(--bg-elevated)',
                    border: '1px solid var(--border-subtle)',
                    color: 'var(--ink-primary)',
                  }}
                >
                  {monitors.map((m) => (
                    <option key={m.id} value={m.id}>
                      {m.name}
                    </option>
                  ))}
                </select>
              )}
              <div
                className="inline-flex rounded-lg p-0.5"
                style={{ background: 'var(--bg-elevated)', border: '1px solid var(--border-subtle)' }}
              >
                <button
                  type="button"
                  onClick={() => setChartMode('latency')}
                  className="cursor-pointer rounded-md px-2.5 py-1 text-xs font-medium transition"
                  style={{
                    background: effectiveChartMode === 'latency' ? 'var(--bg-surface)' : 'transparent',
                    color: effectiveChartMode === 'latency' ? 'var(--ink-primary)' : 'var(--ink-muted)',
                  }}
                >
                  延迟 ms
                </button>
                <button
                  type="button"
                  onClick={() => setChartMode('uptime')}
                  disabled={!hasRollupUptime}
                  title={!hasRollupUptime ? '等待小时聚合数据生成后可切换' : undefined}
                  className="cursor-pointer rounded-md px-2.5 py-1 text-xs font-medium transition disabled:cursor-not-allowed disabled:opacity-45"
                  style={{
                    background: effectiveChartMode === 'uptime' ? 'var(--bg-surface)' : 'transparent',
                    color: effectiveChartMode === 'uptime' ? 'var(--ink-primary)' : 'var(--ink-muted)',
                  }}
                >
                  在线率 %
                </button>
              </div>
            </div>
          </div>

          <div className="h-[268px] w-full min-w-0">
            {chartLoading ? (
              <div className="flex h-full items-center justify-center gap-2 text-xs" style={{ color: 'var(--ink-muted)' }}>
                <Loader2 className="h-4 w-4 animate-spin" />
                正在加载指标曲线...
              </div>
            ) : chartPoints.length === 0 ? (
              <div
                className="flex h-full flex-col items-center justify-center rounded-xl px-4 text-center"
                style={{ background: 'var(--bg-elevated)', border: '1px dashed var(--border-strong)' }}
              >
                <Activity className="mb-2.5 h-6 w-6 opacity-50" style={{ color: 'var(--ink-muted)' }} />
                <p className="text-xs font-medium" style={{ color: 'var(--ink-secondary)' }}>
                  {monitors.length === 0 ? '尚未添加任何监控项' : '暂无可用采样数据'}
                </p>
                <p className="mt-1 text-[11px]" style={{ color: 'var(--ink-muted)' }}>
                  {monitors.length === 0
                    ? '前往「节点与服务」添加你的第一个 HTTP / TCP / TLS / Clash 探针'
                    : '点击监控项「立即检测」或等待下一次周期探测'}
                </p>
                <div className="mt-3.5">
                  <Button variant="primary" size="sm" onClick={() => onNavigate('monitors')}>
                    <Plus className="h-3.5 w-3.5" />
                    {monitors.length === 0 ? '新增首个监控项' : '前往监控列表'}
                  </Button>
                </div>
              </div>
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                {effectiveChartMode === 'latency' ? (
                  <AreaChart data={chartPoints} margin={{ top: 8, right: 12, left: 2, bottom: 0 }}>
                    <defs>
                      <linearGradient id="ovLatGrad" x1="0" y1="0" x2="0" y2="1">
                        <stop offset="0%" stopColor="var(--accent)" stopOpacity={0.28} />
                        <stop offset="100%" stopColor="var(--accent)" stopOpacity={0.01} />
                      </linearGradient>
                      <linearGradient id="ovP95Grad" x1="0" y1="0" x2="0" y2="1">
                        <stop offset="0%" stopColor="var(--purple)" stopOpacity={0.2} />
                        <stop offset="100%" stopColor="var(--purple)" stopOpacity={0.01} />
                      </linearGradient>
                    </defs>
                    <CartesianGrid strokeDasharray="3 3" stroke="var(--border-subtle)" vertical={false} />
                    <XAxis
                      dataKey="label"
                      tick={{ fill: 'var(--ink-muted)', fontSize: 11, fontFamily: 'JetBrains Mono, monospace' }}
                      axisLine={false}
                      tickLine={false}
                      minTickGap={24}
                    />
                    <YAxis
                      width={54}
                      tick={{ fill: 'var(--ink-muted)', fontSize: 11, fontFamily: 'JetBrains Mono, monospace' }}
                      axisLine={false}
                      tickLine={false}
                      tickFormatter={(v: number) => `${Number.isInteger(v) ? v : v.toFixed(1)}ms`}
                    />
                    <Tooltip
                      content={<TrendTooltip mode="latency" />}
                      cursor={{ stroke: 'var(--border-strong)', strokeDasharray: '4 4' }}
                    />
                    {chartBucket !== 'raw' && (
                      <Area
                        type="monotone"
                        dataKey="p95"
                        name="P95 延迟"
                        stroke="var(--purple)"
                        strokeWidth={1.75}
                        strokeDasharray="4 3"
                        fill="url(#ovP95Grad)"
                        activeDot={{ r: 4, strokeWidth: 0, fill: 'var(--purple)' }}
                      />
                    )}
                    <Area
                      type="monotone"
                      dataKey="latency"
                      name={chartBucket === 'raw' ? '单次延迟' : '平均延迟'}
                      stroke="var(--accent)"
                      strokeWidth={2}
                      fill="url(#ovLatGrad)"
                      activeDot={{ r: 4, strokeWidth: 0, fill: 'var(--accent)' }}
                    />
                  </AreaChart>
                ) : (
                  <AreaChart data={chartPoints} margin={{ top: 8, right: 12, left: 2, bottom: 0 }}>
                    <defs>
                      <linearGradient id="ovUpGrad" x1="0" y1="0" x2="0" y2="1">
                        <stop offset="0%" stopColor="var(--info)" stopOpacity={0.28} />
                        <stop offset="100%" stopColor="var(--info)" stopOpacity={0.02} />
                      </linearGradient>
                    </defs>
                    <CartesianGrid strokeDasharray="3 3" stroke="var(--border-subtle)" vertical={false} />
                    <XAxis
                      dataKey="label"
                      tick={{ fill: 'var(--ink-muted)', fontSize: 11, fontFamily: 'JetBrains Mono, monospace' }}
                      axisLine={false}
                      tickLine={false}
                      minTickGap={24}
                    />
                    <YAxis
                      width={52}
                      domain={[Math.max(0, Math.floor(stats.minUptime - 1)), 100.1]}
                      tick={{ fill: 'var(--ink-muted)', fontSize: 11, fontFamily: 'JetBrains Mono, monospace' }}
                      axisLine={false}
                      tickLine={false}
                      tickFormatter={(v: number) => `${v}%`}
                    />
                    <ReferenceLine
                      y={99.5}
                      stroke="var(--warn)"
                      strokeDasharray="4 4"
                      label={{ value: 'SLA 99.5%', position: 'insideTopRight', fill: 'var(--warn)', fontSize: 10 }}
                    />
                    <Tooltip
                      content={<TrendTooltip mode="uptime" />}
                      cursor={{ stroke: 'var(--border-strong)', strokeDasharray: '4 4' }}
                    />
                    <Area
                      type="monotone"
                      dataKey="uptime"
                      name="在线率"
                      stroke="var(--info)"
                      strokeWidth={2}
                      fill="url(#ovUpGrad)"
                      activeDot={{ r: 4, strokeWidth: 0, fill: 'var(--info)' }}
                    />
                  </AreaChart>
                )}
              </ResponsiveContainer>
            )}
          </div>

          <div
            className="hairline-t mt-3 flex flex-wrap items-center gap-x-5 gap-y-2 pt-3 text-[11px]"
            style={{ color: 'var(--ink-muted)' }}
          >
            {effectiveChartMode === 'latency' ? (
              <>
                <span className="flex items-center gap-1.5">
                  <span className="inline-block h-0.5 w-4 rounded-full" style={{ background: 'var(--accent)' }} />
                  {chartBucket === 'raw' ? '单次耗时 (ms)' : '平均延迟 (ms)'}
                </span>
                {chartBucket !== 'raw' && (
                  <span className="flex items-center gap-1.5">
                    <span className="inline-block h-0 w-4 border-t-2 border-dashed" style={{ borderColor: 'var(--purple)' }} />
                    P95 分位延迟 (ms)
                  </span>
                )}
              </>
            ) : (
              <>
                <span className="flex items-center gap-1.5">
                  <span className="inline-block h-0.5 w-4 rounded-full" style={{ background: 'var(--info)' }} />
                  每小时在线率 (%)
                </span>
                <span className="flex items-center gap-1.5">
                  <span className="inline-block h-0 w-4 border-t-2 border-dashed" style={{ borderColor: 'var(--warn)' }} />
                  SLA 目标基准 (99.5%)
                </span>
              </>
            )}
            <span className="font-mono-num ml-auto flex items-center gap-2">
              {refreshing && <Loader2 className="h-3 w-3 animate-spin" />}
              采样点: {chartPoints.length} · {chartBucket === 'raw' ? '原始结果' : '小时聚合'}
            </span>
          </div>
        </div>

        {/* Live SSE Event Feed */}
        <div className="surface-card flex flex-col p-5">
          <div className="mb-3 flex items-center justify-between gap-2">
            <div>
              <h2 className="flex items-center gap-2 text-[15px] font-semibold tracking-tight" style={{ color: 'var(--ink-primary)' }}>
                <span className="status-pulse relative inline-flex h-2 w-2 rounded-full bg-emerald-400 text-emerald-400" />
                实时 SSE 事件流
              </h2>
              <p className="font-mono-num mt-0.5 text-[11px]" style={{ color: 'var(--ink-muted)' }}>
                /api/v1/events/stream
              </p>
            </div>
            <span
              className="font-mono-num inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-[10px] font-semibold"
              style={{ background: 'var(--accent-soft)', color: 'var(--accent-ink)' }}
            >
              <Radio className="h-3 w-3" />
              LIVE
            </span>
          </div>

          <div className="max-h-[280px] flex-1 space-y-1.5 overflow-y-auto pr-0.5">
            {liveEvents.length === 0 ? (
              <div
                className="flex h-[220px] flex-col items-center justify-center rounded-xl px-4 text-center"
                style={{ background: 'var(--bg-elevated)', border: '1px dashed var(--border-subtle)' }}
              >
                <Radio className="mb-2 h-5 w-5 animate-pulse opacity-60" style={{ color: 'var(--accent-ink)' }} />
                <p className="text-xs font-medium" style={{ color: 'var(--ink-secondary)' }}>
                  正在监听实时推送事件…
                </p>
                <p className="mt-1 text-[11px]" style={{ color: 'var(--ink-muted)' }}>
                  探测完成、故障触发、通知发送或节点测速将实时显示在这里
                </p>
              </div>
            ) : (
              liveEvents.slice(0, 20).map((ev) => {
                const desc = describeSSEEvent(ev)
                return (
                  <button
                    key={`${ev.id}-${ev.type}`}
                    type="button"
                    onClick={() => onNavigate(desc.target)}
                    className="group flex w-full cursor-pointer items-start gap-2.5 rounded-xl px-2.5 py-2 text-left transition hover:bg-[var(--bg-hover)]"
                  >
                    <div className="mt-1.5 shrink-0">
                      <StatusDot status={desc.status} size={7} pulse={desc.status === 'down'} />
                    </div>
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span
                          className="font-mono-num rounded px-1.5 py-0.5 text-[10px] font-semibold"
                          style={{ background: desc.bg, color: desc.color }}
                        >
                          {ev.type}
                        </span>
                        <span className="font-mono-num ml-auto text-[10px]" style={{ color: 'var(--ink-muted)' }}>
                          {formatRelativeTime(ev.timestamp)}
                        </span>
                      </div>
                      <p className="mt-1 break-words text-xs leading-relaxed" style={{ color: 'var(--ink-secondary)' }}>
                        {desc.text}
                      </p>
                    </div>
                    <ChevronRight
                      className="mt-1 h-3.5 w-3.5 shrink-0 opacity-0 transition group-hover:opacity-100"
                      style={{ color: 'var(--ink-muted)' }}
                    />
                  </button>
                )
              })
            )}
          </div>

          <div
            className="hairline-t mt-3 flex items-center justify-between pt-2.5 text-[11px]"
            style={{ color: 'var(--ink-muted)' }}
          >
            <span className="font-mono-num">
              {liveEvents.length > 0 ? `Seq #${liveEvents[0].id} · 已接收 ${liveEvents.length} 条` : 'ACL 过滤 · 连接就绪'}
            </span>
            <button
              type="button"
              onClick={() => onNavigate('incidents')}
              className="cursor-pointer font-medium transition hover:underline"
              style={{ color: 'var(--accent-ink)' }}
            >
              查看告警事件 →
            </button>
          </div>
        </div>
      </section>

      {/* Node Health Matrix */}
      <section>
        <SectionHeader
          title="服务器与节点健康矩阵"
          subtitle="基于所属监控项状态实时汇总 · 点击卡片跳转至对应服务监控"
          right={
            <button
              type="button"
              onClick={() => onNavigate('monitors')}
              className="inline-flex cursor-pointer items-center gap-1 text-xs font-medium transition hover:opacity-80"
              style={{ color: 'var(--accent-ink)' }}
            >
              查看全部节点 ({nodes.length})
              <ArrowUpRight className="h-3.5 w-3.5" />
            </button>
          }
        />
        {nodes.length === 0 ? (
          <div className="surface-card flex flex-wrap items-center justify-between gap-3 px-5 py-6">
            <div>
              <p className="text-sm font-medium" style={{ color: 'var(--ink-primary)' }}>
                暂无节点
              </p>
              <p className="mt-0.5 text-xs" style={{ color: 'var(--ink-muted)' }}>
                在「节点与服务」中创建主机/服务器节点并挂载监控项，即可自动聚合健康状态
              </p>
            </div>
            <Button variant="primary" size="sm" onClick={() => onNavigate('monitors')}>
              <Plus className="h-3.5 w-3.5" />
              前往创建节点
            </Button>
          </div>
        ) : (
          <div className="grid grid-cols-1 gap-3.5 sm:grid-cols-2 xl:grid-cols-4">
            {nodes.map((node) => {
              const total = node.monitor_count ?? (node.up_count ?? 0) + (node.degraded_count ?? 0) + (node.down_count ?? 0)
              const up = node.up_count ?? 0
              const deg = node.degraded_count ?? 0
              const dwn = node.down_count ?? 0
              const pct = total > 0 ? Math.round((up / total) * 100) : 0
              const barColor =
                node.derived_status === 'down'
                  ? 'var(--danger)'
                  : node.derived_status === 'degraded'
                    ? 'var(--warn)'
                    : 'var(--accent)'
              return (
                <button
                  key={node.id}
                  type="button"
                  onClick={() => onNavigate('monitors')}
                  className="surface-card group flex cursor-pointer flex-col p-4 text-left transition duration-150 hover:-translate-y-[1px] hover:outline hover:outline-1 hover:-outline-offset-1 hover:outline-[var(--border-strong)]"
                >
                  <div className="flex items-start justify-between gap-2">
                    <div className="min-w-0">
                      <div className="flex items-center gap-2">
                        <StatusDot status={node.derived_status} size={8} pulse={node.derived_status === 'down'} />
                        <span
                          className="font-mono-num truncate text-[13px] font-semibold"
                          style={{ color: 'var(--ink-primary)' }}
                        >
                          {node.name}
                        </span>
                      </div>
                      <div className="mt-1 truncate text-[11px]" style={{ color: 'var(--ink-muted)' }}>
                        {node.region || node.description || '未标注区域'}
                      </div>
                    </div>
                    <StatusPill status={node.derived_status} />
                  </div>

                  <div className="mt-3 flex flex-wrap items-center gap-1.5">
                    {node.host && (
                      <span
                        className="font-mono-num rounded-md px-1.5 py-0.5 text-[10px]"
                        style={{
                          background: 'var(--bg-elevated)',
                          border: '1px solid var(--border-subtle)',
                          color: 'var(--ink-secondary)',
                        }}
                      >
                        {node.host}
                      </span>
                    )}
                    {(node.tags || []).slice(0, 3).map((tag) => (
                      <span
                        key={tag}
                        className="rounded-md px-1.5 py-0.5 text-[10px] font-medium"
                        style={{ background: 'var(--bg-hover)', color: 'var(--ink-muted)' }}
                      >
                        {tag}
                      </span>
                    ))}
                  </div>

                  <div
                    className="mt-3.5 grid grid-cols-3 gap-2 rounded-lg p-2"
                    style={{ background: 'var(--bg-elevated)', border: '1px solid var(--border-subtle)' }}
                  >
                    <div>
                      <div className="text-[10px]" style={{ color: 'var(--ink-muted)' }}>在线</div>
                      <div className="font-mono-num text-xs font-semibold" style={{ color: 'var(--accent-ink)' }}>{up}</div>
                    </div>
                    <div>
                      <div className="text-[10px]" style={{ color: 'var(--ink-muted)' }}>降级</div>
                      <div className="font-mono-num text-xs font-semibold" style={{ color: deg > 0 ? 'var(--warn)' : 'var(--ink-secondary)' }}>{deg}</div>
                    </div>
                    <div>
                      <div className="text-[10px]" style={{ color: 'var(--ink-muted)' }}>离线</div>
                      <div className="font-mono-num text-xs font-semibold" style={{ color: dwn > 0 ? 'var(--danger)' : 'var(--ink-secondary)' }}>{dwn}</div>
                    </div>
                  </div>

                  <div className="mt-3 space-y-1.5">
                    <div className="flex items-center justify-between text-[11px]">
                      <span className="truncate" style={{ color: 'var(--ink-muted)' }}>
                        共 {total} 项监控
                      </span>
                      <span className="font-mono-num font-semibold" style={{ color: 'var(--ink-primary)' }}>
                        {total > 0 ? `${pct}%` : '—'}
                      </span>
                    </div>
                    <div className="h-1.5 w-full overflow-hidden rounded-full" style={{ background: 'var(--bg-hover)' }}>
                      <div
                        className="h-full rounded-full transition-all"
                        style={{ width: `${pct}%`, background: barColor }}
                      />
                    </div>
                  </div>
                </button>
              )
            })}
          </div>
        )}
      </section>

      {/* Priority Monitors Quick Table */}
      <section>
        <SectionHeader
          title="重点服务速览"
          subtitle="优先展示离线、降级与 TLS 临期服务 · 点击行进入完整监控视图"
          right={
            <button
              type="button"
              onClick={() => onNavigate('monitors')}
              className="inline-flex cursor-pointer items-center gap-1 text-xs font-medium transition hover:opacity-80"
              style={{ color: 'var(--accent-ink)' }}
            >
              管理全部 {monitors.length} 项
              <ArrowUpRight className="h-3.5 w-3.5" />
            </button>
          }
        />

        <div className="surface-card overflow-hidden">
          {focusMonitors.length === 0 ? (
            <div className="flex flex-col items-center justify-center px-6 py-12 text-center">
              <p className="text-sm font-medium" style={{ color: 'var(--ink-primary)' }}>
                还没有监控项
              </p>
              <p className="mt-1 text-xs" style={{ color: 'var(--ink-muted)' }}>
                添加你的第一个 HTTP / TLS / TCP / 数据库 / Clash 代理监控项
              </p>
              <div className="mt-4">
                <Button variant="primary" size="sm" onClick={() => onNavigate('monitors')}>
                  <Plus className="h-3.5 w-3.5" />
                  新增监控项
                </Button>
              </div>
            </div>
          ) : (
            <>
              <div className="overflow-x-auto">
                <table className="w-full table-fixed border-collapse text-left">
                  <thead>
                    <tr
                      className="hairline-b text-[11px] font-medium"
                      style={{ color: 'var(--ink-muted)', background: 'var(--bg-elevated)' }}
                    >
                      <th className="px-4 py-2.5">服务 / 探测目标</th>
                      <th className="w-[104px] px-2.5 py-2.5">协议</th>
                      <th className="hidden w-[112px] px-2.5 py-2.5 md:table-cell">节点</th>
                      <th className="hidden w-[124px] px-2.5 py-2.5 sm:table-cell">近期探测</th>
                      <th className="hidden w-[88px] px-2.5 py-2.5 xl:table-cell">趋势</th>
                      <th className="w-[96px] px-2.5 py-2.5 text-right">延迟</th>
                      <th className="w-[72px] px-3 py-2.5 text-right">TLS</th>
                    </tr>
                  </thead>
                  <tbody>
                    {focusMonitors.map((m, idx) => {
                      const node = m.node_id ? nodeMap.get(m.node_id) : undefined
                      const checksAsc = [...(rowChecks[m.id] || [])].reverse()
                      const history = checksAsc.slice(-20).map((c) => c.status)
                      const sparkValues = checksAsc.slice(-14).map((c) => c.latency_ms || 0)
                      const sparkColor =
                        m.status === 'down'
                          ? '#f43f5e'
                          : m.status === 'degraded'
                            ? '#f59e0b'
                            : m.status === 'maintenance'
                              ? '#38bdf8'
                              : '#10b981'
                      const tlsWarn =
                        m.tls_days_left !== undefined && m.tls_days_left <= (m.tls_warn_days || 14)
                      const target = deriveMonitorTarget(m)
                      return (
                        <tr
                          key={m.id}
                          onClick={() => onNavigate('monitors')}
                          className={`cursor-pointer transition hover:bg-[var(--bg-hover)] ${idx < focusMonitors.length - 1 ? 'hairline-b' : ''}`}
                        >
                          <td className="px-4 py-3">
                            <div className="flex items-start gap-2.5">
                              <div className="mt-1.5 shrink-0">
                                <StatusDot status={m.status} size={7} pulse={m.status === 'down'} />
                              </div>
                              <div className="min-w-0 flex-1">
                                <div className="flex items-center gap-2">
                                  <span className="truncate text-[13px] font-medium" style={{ color: 'var(--ink-primary)' }}>
                                    {m.name}
                                  </span>
                                  {(m.status === 'down' || m.status === 'degraded' || m.status === 'maintenance') && (
                                    <StatusPill status={m.status} />
                                  )}
                                </div>
                                <div className="font-mono-num mt-0.5 truncate text-[11px]" style={{ color: 'var(--ink-muted)' }}>
                                  {target}
                                </div>
                              </div>
                            </div>
                          </td>
                          <td className="px-2.5 py-3">
                            <ProtocolBadge type={m.type} />
                          </td>
                          <td className="hidden px-2.5 py-3 md:table-cell">
                            <span className="font-mono-num block truncate text-[11px]" style={{ color: 'var(--ink-secondary)' }}>
                              {node?.name || '—'}
                            </span>
                          </td>
                          <td className="hidden px-2.5 py-3 sm:table-cell">
                            {history.length > 0 ? (
                              <UptimeBar history={history} compact />
                            ) : (
                              <span className="text-[11px]" style={{ color: 'var(--ink-muted)' }}>
                                等待探测
                              </span>
                            )}
                          </td>
                          <td className="hidden px-2.5 py-3 xl:table-cell">
                            {sparkValues.length >= 2 ? (
                              <LatencySparkline values={sparkValues} color={sparkColor} width={72} height={22} />
                            ) : (
                              <span className="font-mono-num text-[11px]" style={{ color: 'var(--ink-muted)' }}>
                                —
                              </span>
                            )}
                          </td>
                          <td className="px-2.5 py-3 text-right">
                            <div
                              className="font-mono-num text-xs font-semibold"
                              style={{
                                color:
                                  m.status === 'down'
                                    ? 'var(--danger)'
                                    : m.status === 'degraded'
                                      ? 'var(--warn)'
                                      : m.status === 'paused'
                                        ? 'var(--ink-muted)'
                                        : 'var(--ink-primary)',
                              }}
                            >
                              {m.status === 'paused'
                                ? '已暂停'
                                : m.status === 'down' && m.last_latency_ms === 0
                                  ? '超时'
                                  : m.last_check_at
                                    ? `${m.last_latency_ms.toFixed(m.last_latency_ms >= 10 ? 0 : 1)} ms`
                                    : '—'}
                            </div>
                            <div className="font-mono-num text-[10px]" style={{ color: 'var(--ink-muted)' }}>
                              {formatRelativeTime(m.last_check_at)}
                            </div>
                          </td>
                          <td className="px-3 py-3 text-right">
                            {m.tls_days_left !== undefined ? (
                              <span
                                className="font-mono-num inline-flex items-center rounded-full px-1.5 py-0.5 text-[10px] font-semibold whitespace-nowrap"
                                style={{
                                  background: tlsWarn ? 'var(--warn-soft)' : 'var(--accent-soft)',
                                  color: tlsWarn ? 'var(--warn)' : 'var(--accent-ink)',
                                }}
                              >
                                {tlsWarn ? `${m.tls_days_left}天` : `${m.tls_days_left}d`}
                              </span>
                            ) : (
                              <span className="font-mono-num text-[11px]" style={{ color: 'var(--ink-muted)' }}>
                                —
                              </span>
                            )}
                          </td>
                        </tr>
                      )
                    })}
                  </tbody>
                </table>
              </div>
              <div
                className="hairline-t flex items-center justify-between px-4 py-2.5 text-[11px]"
                style={{ color: 'var(--ink-muted)', background: 'var(--bg-elevated)' }}
              >
                <span>已显示优先级最高的 {focusMonitors.length} 项（共 {monitors.length} 项监控）</span>
                <button
                  type="button"
                  onClick={() => onNavigate('monitors')}
                  className="cursor-pointer font-medium transition hover:underline"
                  style={{ color: 'var(--accent-ink)' }}
                >
                  展开全部并查看分段耗时 →
                </button>
              </div>
            </>
          )}
        </div>
      </section>
    </div>
  )
}
