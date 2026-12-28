import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import {
  AlertTriangle,
  Bell,
  BellOff,
  CalendarClock,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Clock,
  Copy,
  Loader2,
  Lock,
  Plus,
  RefreshCw,
  Repeat,
  RotateCcw,
  Server,
  ShieldCheck,
  Siren,
  Trash2,
  X,
} from 'lucide-react'
import { Button } from '../components/UI'
import { useToast } from '../components/Toast'
import { APIError, api } from '../lib/api'
import type {
  Group,
  Incident,
  MaintenanceWindow,
  Monitor,
  NodeItem,
  NotificationLog,
  ResourceType,
  SSEEvent,
  User,
} from '../lib/types'
import { formatDurationSec, formatRelativeTime, hasPerm } from '../lib/types'

type MainTab = 'incidents' | 'maintenance'
type IncidentFilter = 'all' | 'open' | 'acknowledged' | 'resolved'

const CRON_PRESETS = [
  { label: '每周日 03:00', cron: '0 3 * * 0' },
  { label: '每天 04:30', cron: '30 4 * * *' },
  { label: '每月 1 日 04:00', cron: '0 4 1 * *' },
]

function errInfo(err: unknown): { code?: string; message: string } {
  if (err instanceof APIError) return { code: err.code, message: err.message }
  if (err instanceof Error) return { message: err.message }
  return { message: String(err) }
}

function formatDateTime(iso?: string): string {
  if (!iso) return '—'
  const d = new Date(iso)
  if (Number.isNaN(d.getTime()) || d.getFullYear() <= 1970) return '—'
  return d.toLocaleString('zh-CN', {
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hour12: false,
  })
}

function toLocalInputValue(date: Date): string {
  const pad = (n: number) => String(n).padStart(2, '0')
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}T${pad(date.getHours())}:${pad(date.getMinutes())}`
}

function stateBadge(state: Incident['state']) {
  if (state === 'open') {
    return {
      label: '未处理 Open',
      color: 'var(--danger)',
      bg: 'var(--danger-soft)',
      border: 'color-mix(in srgb, var(--danger) 30%, transparent)',
    }
  }
  if (state === 'acknowledged') {
    return {
      label: '已确认 Ack',
      color: 'var(--warn)',
      bg: 'var(--warn-soft)',
      border: 'color-mix(in srgb, var(--warn) 30%, transparent)',
    }
  }
  return {
    label: '已恢复 Resolved',
    color: 'var(--accent-ink)',
    bg: 'var(--accent-soft)',
    border: 'color-mix(in srgb, var(--accent) 30%, transparent)',
  }
}

function notifStatusMeta(status: NotificationLog['status']) {
  if (status === 'sent') {
    return { label: '已送达', color: 'var(--accent-ink)', bg: 'var(--accent-soft)' }
  }
  if (status === 'failed') {
    return { label: '失败', color: 'var(--danger)', bg: 'var(--danger-soft)' }
  }
  if (status === 'suppressed') {
    return { label: '已抑制', color: 'var(--warn)', bg: 'var(--warn-soft)' }
  }
  return { label: '待发送', color: 'var(--info)', bg: 'var(--info-soft)' }
}

function isOnceWindowActive(mw: MaintenanceWindow): boolean {
  if (!mw.enabled || mw.cron_expr) return false
  const now = Date.now()
  const s = new Date(mw.starts_at).getTime()
  const e = new Date(mw.ends_at).getTime()
  if (Number.isNaN(s) || Number.isNaN(e) || s <= 0 || e <= 0) return false
  return now >= s && now <= e
}

function liveIncidentDuration(inc: Incident): number {
  if (inc.duration_sec > 0) return inc.duration_sec
  if (inc.state === 'resolved' && inc.resolved_at) {
    return Math.max(0, (new Date(inc.resolved_at).getTime() - new Date(inc.started_at).getTime()) / 1000)
  }
  const start = new Date(inc.started_at).getTime()
  if (Number.isNaN(start)) return 0
  return Math.max(0, (Date.now() - start) / 1000)
}

export function IncidentsPage({ user, liveEvents }: { user: User; liveEvents: SSEEvent[] }) {
  const { push: pushToast } = useToast()
  const canManageMaintenance = hasPerm(user, 'maintenance.manage')
  const isAdmin = user.role === 'admin'

  const [tab, setTab] = useState<MainTab>('incidents')
  const [filter, setFilter] = useState<IncidentFilter>('all')

  const [incidents, setIncidents] = useState<Incident[]>([])
  const [allIncidentsForCounts, setAllIncidentsForCounts] = useState<Incident[]>([])
  const [loadingIncidents, setLoadingIncidents] = useState(true)
  const [incidentLoadError, setIncidentLoadError] = useState<string | null>(null)
  const [actingIncidentIds, setActingIncidentIds] = useState<Record<string, boolean>>({})

  // Per-incident Bark notification logs
  const [expandedLogs, setExpandedLogs] = useState<Record<string, boolean>>({})
  const [logsByIncident, setLogsByIncident] = useState<Record<string, NotificationLog[]>>({})
  const [logsLoading, setLogsLoading] = useState<Record<string, boolean>>({})
  const [logsError, setLogsError] = useState<Record<string, string>>({})
  const [retryingLogIds, setRetryingLogIds] = useState<Record<string, boolean>>({})
  const [copiedId, setCopiedId] = useState<string | null>(null)

  // Maintenance Windows
  const [windows, setWindows] = useState<MaintenanceWindow[]>([])
  const [loadingWindows, setLoadingWindows] = useState(false)
  const [windowsLoadError, setWindowsLoadError] = useState<string | null>(null)
  const [togglingWindowIds, setTogglingWindowIds] = useState<Record<string, boolean>>({})
  const [deletingWindow, setDeletingWindow] = useState<MaintenanceWindow | null>(null)
  const [deletingWindowBusy, setDeletingWindowBusy] = useState(false)

  // Scope lookup entities
  const [groups, setGroups] = useState<Group[]>([])
  const [nodes, setNodes] = useState<NodeItem[]>([])
  const [monitors, setMonitors] = useState<Monitor[]>([])

  // Create Maintenance Modal
  const [showCreateModal, setShowCreateModal] = useState(false)
  const [mwName, setMwName] = useState('')
  const [mwDescription, setMwDescription] = useState('')
  const [mwMode, setMwMode] = useState<'once' | 'cron'>('once')
  const [mwStartsAt, setMwStartsAt] = useState(() => toLocalInputValue(new Date(Date.now() + 30 * 60 * 1000)))
  const [mwEndsAt, setMwEndsAt] = useState(() => toLocalInputValue(new Date(Date.now() + 90 * 60 * 1000)))
  const [mwCron, setMwCron] = useState('0 3 * * 0')
  const [mwDuration, setMwDuration] = useState('60')
  const [mwTimezone, setMwTimezone] = useState(
    user.timezone || Intl.DateTimeFormat().resolvedOptions().timeZone || 'Asia/Shanghai',
  )
  const [mwScopeType, setMwScopeType] = useState<ResourceType>(isAdmin ? 'global' : 'group')
  const [mwScopeId, setMwScopeId] = useState('')
  const [mwSuppress, setMwSuppress] = useState(true)
  const [mwEnabled, setMwEnabled] = useState(true)
  const [mwBusy, setMwBusy] = useState(false)
  const [mwError, setMwError] = useState<{ code?: string; message: string } | null>(null)

  const lastEventIdRef = useRef<number>(
    liveEvents.length > 0 ? Math.max(...liveEvents.map((e) => e.id)) : 0,
  )
  const expandedLogsRef = useRef<Record<string, boolean>>({})
  expandedLogsRef.current = expandedLogs
  const copyTimerRef = useRef<number | null>(null)

  useEffect(() => {
    return () => {
      if (copyTimerRef.current !== null) window.clearTimeout(copyTimerRef.current)
    }
  }, [])

  const loadIncidents = useCallback(
    async (targetFilter: IncidentFilter = filter, refreshAllCounts = false) => {
      setLoadingIncidents(true)
      try {
        const res = await api.listIncidents({
          state: targetFilter === 'all' ? undefined : targetFilter,
          limit: 100,
        })
        const list = res.items ?? []
        setIncidents(list)
        if (targetFilter === 'all') {
          setAllIncidentsForCounts(list)
        } else if (refreshAllCounts) {
          const allRes = await api.listIncidents({ limit: 100 })
          setAllIncidentsForCounts(allRes.items ?? [])
        }
        setIncidentLoadError(null)
      } catch (err) {
        const info = errInfo(err)
        setIncidentLoadError(info.message)
        pushToast('加载故障事件失败', info.message, 'error')
      } finally {
        setLoadingIncidents(false)
      }
    },
    [filter, pushToast],
  )

  const loadIncidentLogs = useCallback(async (incidentId: string) => {
    setLogsLoading((prev) => ({ ...prev, [incidentId]: true }))
    setLogsError((prev) => {
      const next = { ...prev }
      delete next[incidentId]
      return next
    })
    try {
      const res = await api.getIncidentNotifications(incidentId)
      setLogsByIncident((prev) => ({ ...prev, [incidentId]: res.items ?? [] }))
    } catch (err) {
      const info = errInfo(err)
      setLogsError((prev) => ({ ...prev, [incidentId]: info.message }))
    } finally {
      setLogsLoading((prev) => ({ ...prev, [incidentId]: false }))
    }
  }, [])

  const loadMaintenanceData = useCallback(async () => {
    if (!canManageMaintenance) return
    setLoadingWindows(true)
    try {
      const [mwRes, gRes, nRes, mRes] = await Promise.allSettled([
        api.listMaintenance(),
        api.listGroups(),
        api.listNodes(),
        api.listMonitors(),
      ])
      if (mwRes.status === 'fulfilled') {
        setWindows(mwRes.value.items ?? [])
        setWindowsLoadError(null)
      } else {
        const info = errInfo(mwRes.reason)
        setWindowsLoadError(info.message)
      }
      if (gRes.status === 'fulfilled') setGroups(gRes.value.items ?? [])
      if (nRes.status === 'fulfilled') setNodes(nRes.value.items ?? [])
      if (mRes.status === 'fulfilled') setMonitors(mRes.value.items ?? [])
    } finally {
      setLoadingWindows(false)
    }
  }, [canManageMaintenance])

  useEffect(() => {
    loadIncidents(filter, filter !== 'all')
  }, [filter, loadIncidents])

  useEffect(() => {
    if (canManageMaintenance) {
      loadMaintenanceData()
    }
  }, [canManageMaintenance, loadMaintenanceData])

  // Real-time SSE updates on incident.updated
  useEffect(() => {
    if (liveEvents.length === 0) return
    const fresh = liveEvents
      .filter((ev) => ev.id > lastEventIdRef.current)
      .sort((a, b) => a.id - b.id)
    if (fresh.length === 0) return
    lastEventIdRef.current = fresh[fresh.length - 1].id

    const updatedIds = new Set<string>()
    let hasIncidentUpdate = false
    for (const ev of fresh) {
      if (ev.type === 'incident.updated') {
        hasIncidentUpdate = true
        const inc = ev.payload?.incident as Incident | undefined
        if (inc?.id) updatedIds.add(inc.id)
      }
    }

    if (hasIncidentUpdate) {
      loadIncidents(filter, true)
      updatedIds.forEach((id) => {
        if (expandedLogsRef.current[id]) {
          loadIncidentLogs(id)
        }
      })
    }
  }, [liveEvents, filter, loadIncidents, loadIncidentLogs])

  const counts = useMemo(() => {
    const src = allIncidentsForCounts.length > 0 || filter === 'all' ? allIncidentsForCounts : incidents
    return {
      all: src.length,
      open: src.filter((i) => i.state === 'open').length,
      acknowledged: src.filter((i) => i.state === 'acknowledged').length,
      resolved: src.filter((i) => i.state === 'resolved').length,
      activeWindows: windows.filter((w) => isOnceWindowActive(w)).length,
      enabledWindows: windows.filter((w) => w.enabled).length,
    }
  }, [allIncidentsForCounts, incidents, filter, windows])

  const groupMap = useMemo(() => new Map(groups.map((g) => [g.id, g.name])), [groups])
  const nodeMap = useMemo(() => new Map(nodes.map((n) => [n.id, n.name])), [nodes])
  const monitorMap = useMemo(() => new Map(monitors.map((m) => [m.id, m.name])), [monitors])

  const resolveScopeLabel = (mw: MaintenanceWindow): string => {
    if (mw.scope_type === 'global') return '全局所有监控'
    if (mw.scope_type === 'group') return `分组 · ${groupMap.get(mw.scope_id || '') || mw.scope_id || '未知'}`
    if (mw.scope_type === 'node') return `节点 · ${nodeMap.get(mw.scope_id || '') || mw.scope_id || '未知'}`
    return `监控 · ${monitorMap.get(mw.scope_id || '') || mw.scope_id || '未知'}`
  }

  const scopeChoices = useMemo(() => {
    if (mwScopeType === 'group') return groups.map((g) => ({ id: g.id, name: g.name }))
    if (mwScopeType === 'node') return nodes.map((n) => ({ id: n.id, name: n.name }))
    if (mwScopeType === 'monitor') return monitors.map((m) => ({ id: m.id, name: m.name }))
    return []
  }, [mwScopeType, groups, nodes, monitors])

  useEffect(() => {
    if (mwScopeType === 'global') {
      setMwScopeId('')
      return
    }
    if (scopeChoices.length > 0 && !scopeChoices.some((c) => c.id === mwScopeId)) {
      setMwScopeId(scopeChoices[0].id)
    } else if (scopeChoices.length === 0) {
      setMwScopeId('')
    }
  }, [mwScopeType, scopeChoices, mwScopeId])

  const handleToggleLogs = (incidentId: string) => {
    const nextOpen = !expandedLogs[incidentId]
    setExpandedLogs((prev) => ({ ...prev, [incidentId]: nextOpen }))
    if (nextOpen && !logsByIncident[incidentId] && !logsLoading[incidentId]) {
      loadIncidentLogs(incidentId)
    }
  }

  const handleAck = async (inc: Incident) => {
    if (inc.state !== 'open' || actingIncidentIds[inc.id]) return
    setActingIncidentIds((prev) => ({ ...prev, [inc.id]: true }))
    try {
      const updated = await api.ackIncident(inc.id)
      setIncidents((prev) => {
        const mapped = prev.map((item) => (item.id === inc.id ? updated : item))
        return filter === 'all' ? mapped : mapped.filter((item) => item.state === filter)
      })
      setAllIncidentsForCounts((prev) => prev.map((item) => (item.id === inc.id ? updated : item)))
      pushToast(`已确认故障 · ${inc.monitor_name || inc.monitor_id.slice(0, 8)}`, '升级提醒已暂停', 'info')
    } catch (err) {
      const info = errInfo(err)
      pushToast('确认故障失败', info.message, 'error')
    } finally {
      setActingIncidentIds((prev) => {
        const next = { ...prev }
        delete next[inc.id]
        return next
      })
    }
  }

  const handleResolve = async (inc: Incident) => {
    if (inc.state === 'resolved' || actingIncidentIds[inc.id]) return
    setActingIncidentIds((prev) => ({ ...prev, [inc.id]: true }))
    try {
      const updated = await api.resolveIncident(inc.id)
      setIncidents((prev) => {
        const mapped = prev.map((item) => (item.id === inc.id ? updated : item))
        return filter === 'all' ? mapped : mapped.filter((item) => item.state === filter)
      })
      setAllIncidentsForCounts((prev) => prev.map((item) => (item.id === inc.id ? updated : item)))
      pushToast(`已手动恢复 · ${inc.monitor_name || inc.monitor_id.slice(0, 8)}`, '故障状态已更新为 resolved', 'success')
      if (expandedLogs[inc.id]) {
        loadIncidentLogs(inc.id)
      }
    } catch (err) {
      const info = errInfo(err)
      pushToast('恢复故障失败', info.message, 'error')
    } finally {
      setActingIncidentIds((prev) => {
        const next = { ...prev }
        delete next[inc.id]
        return next
      })
    }
  }

  const handleRetryLog = async (incidentId: string, log: NotificationLog) => {
    if (retryingLogIds[log.id]) return
    setRetryingLogIds((prev) => ({ ...prev, [log.id]: true }))
    try {
      const updated = await api.retryNotification(log.id)
      setLogsByIncident((prev) => ({
        ...prev,
        [incidentId]: (prev[incidentId] ?? []).map((item) => (item.id === log.id ? updated : item)),
      }))
      pushToast(
        updated.status === 'sent' ? '通知重试成功' : '已重新投递通知',
        updated.error_msg || `当前状态：${updated.status}`,
        updated.status === 'sent' ? 'success' : 'warn',
      )
    } catch (err) {
      const info = errInfo(err)
      pushToast('重试推送失败', info.message, 'error')
    } finally {
      setRetryingLogIds((prev) => {
        const next = { ...prev }
        delete next[log.id]
        return next
      })
    }
  }

  const handleCopyId = (id: string) => {
    navigator.clipboard?.writeText(id).catch(() => {})
    setCopiedId(id)
    pushToast('已复制 bark_message_id', id, 'info')
    if (copyTimerRef.current !== null) window.clearTimeout(copyTimerRef.current)
    copyTimerRef.current = window.setTimeout(() => setCopiedId((curr) => (curr === id ? null : curr)), 1500)
  }

  const handleToggleWindow = async (mw: MaintenanceWindow) => {
    if (togglingWindowIds[mw.id]) return
    setTogglingWindowIds((prev) => ({ ...prev, [mw.id]: true }))
    try {
      const updated = await api.updateMaintenance(mw.id, { enabled: !mw.enabled })
      setWindows((prev) => prev.map((item) => (item.id === mw.id ? updated : item)))
      pushToast(`${updated.enabled ? '已启用' : '已停用'}维护窗口`, mw.name, updated.enabled ? 'success' : 'warn')
    } catch (err) {
      const info = errInfo(err)
      pushToast('更新维护窗口失败', info.message, 'error')
    } finally {
      setTogglingWindowIds((prev) => {
        const next = { ...prev }
        delete next[mw.id]
        return next
      })
    }
  }

  const handleConfirmDeleteWindow = async () => {
    if (!deletingWindow) return
    setDeletingWindowBusy(true)
    try {
      await api.deleteMaintenance(deletingWindow.id)
      setWindows((prev) => prev.filter((item) => item.id !== deletingWindow.id))
      pushToast('已删除维护窗口', deletingWindow.name, 'info')
      setDeletingWindow(null)
    } catch (err) {
      const info = errInfo(err)
      pushToast('删除维护窗口失败', info.message, 'error')
    } finally {
      setDeletingWindowBusy(false)
    }
  }

  const handleOpenCreateModal = () => {
    setMwName('')
    setMwDescription('')
    setMwMode('once')
    setMwStartsAt(toLocalInputValue(new Date(Date.now() + 30 * 60 * 1000)))
    setMwEndsAt(toLocalInputValue(new Date(Date.now() + 90 * 60 * 1000)))
    setMwCron('0 3 * * 0')
    setMwDuration('60')
    setMwTimezone(user.timezone || Intl.DateTimeFormat().resolvedOptions().timeZone || 'Asia/Shanghai')
    setMwScopeType(isAdmin ? 'global' : 'group')
    setMwSuppress(true)
    setMwEnabled(true)
    setMwError(null)
    setShowCreateModal(true)
  }

  const handleCreateWindow = async (e: React.FormEvent) => {
    e.preventDefault()
    setMwError(null)
    if (!mwName.trim()) {
      setMwError({ code: 'invalid_input', message: '请填写维护窗口名称' })
      return
    }
    if (mwScopeType !== 'global' && !mwScopeId) {
      setMwError({ code: 'invalid_input', message: '请选择作用范围目标资源' })
      return
    }

    const payload: Record<string, any> = {
      name: mwName.trim(),
      description: mwDescription.trim(),
      scope_type: mwScopeType,
      scope_id: mwScopeType === 'global' ? '' : mwScopeId,
      timezone: mwTimezone.trim() || 'Asia/Shanghai',
      suppress_notifications: mwSuppress,
      enabled: mwEnabled,
    }

    if (mwMode === 'once') {
      const startDate = new Date(mwStartsAt)
      const endDate = new Date(mwEndsAt)
      if (Number.isNaN(startDate.getTime()) || Number.isNaN(endDate.getTime())) {
        setMwError({ code: 'invalid_input', message: '请选择有效的开始与结束时间' })
        return
      }
      if (endDate.getTime() <= startDate.getTime()) {
        setMwError({ code: 'invalid_input', message: '结束时间必须晚于开始时间' })
        return
      }
      payload.starts_at = startDate.toISOString()
      payload.ends_at = endDate.toISOString()
    } else {
      if (!mwCron.trim()) {
        setMwError({ code: 'invalid_input', message: '请填写 Cron 表达式' })
        return
      }
      const durationMin = Number(mwDuration)
      if (!Number.isFinite(durationMin) || durationMin < 1) {
        setMwError({ code: 'invalid_input', message: '持续时长须为正整数分钟' })
        return
      }
      payload.cron_expr = mwCron.trim()
      payload.duration_min = Math.round(durationMin)
    }

    setMwBusy(true)
    try {
      const created = await api.createMaintenance(payload)
      setWindows((prev) => [created, ...prev])
      setShowCreateModal(false)
      pushToast('已创建维护窗口', created.name, 'success')
    } catch (err) {
      setMwError(errInfo(err))
    } finally {
      setMwBusy(false)
    }
  }

  return (
    <div className="space-y-5">
      {/* Summary KPIs */}
      <div className={`grid grid-cols-2 gap-3 ${canManageMaintenance ? 'lg:grid-cols-4' : 'lg:grid-cols-3'}`}>
        <KpiCard
          label="未处理 Open"
          value={counts.open}
          sub="等待人工确认或自动恢复"
          color={counts.open > 0 ? 'var(--danger)' : 'var(--accent-ink)'}
          icon={Siren}
        />
        <KpiCard
          label="已确认 Ack"
          value={counts.acknowledged}
          sub="已暂停升级提醒"
          color={counts.acknowledged > 0 ? 'var(--warn)' : 'var(--ink-secondary)'}
          icon={AlertTriangle}
        />
        <KpiCard
          label="已恢复 Resolved"
          value={counts.resolved}
          sub="已闭环历史事件"
          color="var(--accent-ink)"
          icon={CheckCircle2}
        />
        {canManageMaintenance && (
          <KpiCard
            label="生效维护窗口"
            value={counts.activeWindows}
            sub={`共启用 ${counts.enabledWindows} / ${windows.length} 个规则`}
            color="var(--info)"
            icon={CalendarClock}
          />
        )}
      </div>

      {/* Segmented Tabs Row */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div
          className="inline-flex items-center gap-1 rounded-xl p-1"
          style={{ background: 'var(--bg-surface)', border: '1px solid var(--border-subtle)' }}
        >
          <button
            type="button"
            onClick={() => setTab('incidents')}
            className="inline-flex cursor-pointer items-center gap-2 rounded-lg px-3.5 py-2 text-xs font-medium whitespace-nowrap transition sm:text-[13px]"
            style={{
              background: tab === 'incidents' ? 'var(--bg-active)' : 'transparent',
              color: tab === 'incidents' ? 'var(--accent-ink)' : 'var(--ink-secondary)',
              border:
                tab === 'incidents'
                  ? '1px solid color-mix(in srgb, var(--accent) 26%, transparent)'
                  : '1px solid transparent',
            }}
          >
            <Siren className="h-3.5 w-3.5" />
            <span>故障事件 (Incidents)</span>
            {counts.open + counts.acknowledged > 0 && (
              <span
                className="font-mono-num rounded-full px-1.5 py-0.5 text-[10px] font-semibold"
                style={{ background: 'var(--danger-soft)', color: 'var(--danger)' }}
              >
                {counts.open + counts.acknowledged}
              </span>
            )}
          </button>

          {canManageMaintenance && (
            <button
              type="button"
              onClick={() => setTab('maintenance')}
              className="inline-flex cursor-pointer items-center gap-2 rounded-lg px-3.5 py-2 text-xs font-medium whitespace-nowrap transition sm:text-[13px]"
              style={{
                background: tab === 'maintenance' ? 'var(--bg-active)' : 'transparent',
                color: tab === 'maintenance' ? 'var(--accent-ink)' : 'var(--ink-secondary)',
                border:
                  tab === 'maintenance'
                    ? '1px solid color-mix(in srgb, var(--accent) 26%, transparent)'
                    : '1px solid transparent',
              }}
            >
              <CalendarClock className="h-3.5 w-3.5" />
              <span>维护窗口 (Maintenance)</span>
              <span
                className="font-mono-num rounded-full px-1.5 py-0.5 text-[10px] font-semibold"
                style={{ background: 'var(--info-soft)', color: 'var(--info)' }}
              >
                {windows.length}
              </span>
            </button>
          )}
        </div>

        <div className="flex items-center gap-2">
          <Button
            variant="ghost"
            size="sm"
            onClick={() => {
              if (tab === 'incidents') loadIncidents(filter, true)
              else loadMaintenanceData()
            }}
            disabled={tab === 'incidents' ? loadingIncidents : loadingWindows}
            className="whitespace-nowrap"
          >
            <RefreshCw
              className={`h-3.5 w-3.5 ${(tab === 'incidents' ? loadingIncidents : loadingWindows) ? 'animate-spin' : ''}`}
            />
            刷新
          </Button>
          {tab === 'maintenance' && canManageMaintenance && (
            <Button variant="primary" size="sm" onClick={handleOpenCreateModal} className="whitespace-nowrap">
              <Plus className="h-3.5 w-3.5" />
              新建维护窗口
            </Button>
          )}
        </div>
      </div>

      {/* Incidents Tab */}
      {tab === 'incidents' && (
        <div className="space-y-4">
          {/* Status Filter Chips */}
          <div className="flex flex-wrap items-center gap-2">
            {(
              [
                { key: 'all', label: '全部', count: counts.all },
                { key: 'open', label: '未处理 Open', count: counts.open },
                { key: 'acknowledged', label: '已确认 Ack', count: counts.acknowledged },
                { key: 'resolved', label: '已恢复 Resolved', count: counts.resolved },
              ] as { key: IncidentFilter; label: string; count: number }[]
            ).map((chip) => {
              const active = filter === chip.key
              return (
                <button
                  key={chip.key}
                  type="button"
                  onClick={() => setFilter(chip.key)}
                  className="inline-flex cursor-pointer items-center gap-1.5 rounded-full px-3 py-1.5 text-xs font-medium whitespace-nowrap transition"
                  style={{
                    background: active ? 'var(--bg-surface)' : 'var(--bg-elevated)',
                    color: active ? 'var(--ink-primary)' : 'var(--ink-secondary)',
                    border: active ? '1px solid var(--border-strong)' : '1px solid var(--border-subtle)',
                  }}
                >
                  <span>{chip.label}</span>
                  <span
                    className="font-mono-num rounded-full px-1.5 py-0.5 text-[10px]"
                    style={{
                      background:
                        chip.key === 'open' && chip.count > 0
                          ? 'var(--danger-soft)'
                          : chip.key === 'acknowledged' && chip.count > 0
                            ? 'var(--warn-soft)'
                            : chip.key === 'resolved'
                              ? 'var(--accent-soft)'
                              : 'rgba(148,163,184,0.14)',
                      color:
                        chip.key === 'open' && chip.count > 0
                          ? 'var(--danger)'
                          : chip.key === 'acknowledged' && chip.count > 0
                            ? 'var(--warn)'
                            : chip.key === 'resolved'
                              ? 'var(--accent-ink)'
                              : 'var(--ink-muted)',
                    }}
                  >
                    {chip.count}
                  </span>
                </button>
              )
            })}
          </div>

          {incidentLoadError && (
            <div
              className="surface-card flex flex-wrap items-center justify-between gap-2 px-4 py-3 text-xs"
              style={{
                background: 'var(--danger-soft)',
                color: 'var(--danger)',
                borderColor: 'color-mix(in srgb, var(--danger) 30%, transparent)',
              }}
            >
              <span className="flex items-center gap-2">
                <AlertTriangle className="h-4 w-4 shrink-0" />
                {incidentLoadError}
              </span>
              <Button variant="secondary" size="sm" onClick={() => loadIncidents(filter, true)}>
                重试
              </Button>
            </div>
          )}

          {/* Timeline Cards */}
          {loadingIncidents && incidents.length === 0 ? (
            <div className="surface-card flex items-center justify-center gap-2 py-14 text-xs" style={{ color: 'var(--ink-muted)' }}>
              <Loader2 className="h-4 w-4 animate-spin text-emerald-400" />
              正在加载故障事件...
            </div>
          ) : incidents.length === 0 ? (
            <div className="surface-card flex flex-col items-center justify-center py-14 text-center">
              <div
                className="flex h-11 w-11 items-center justify-center rounded-2xl"
                style={{ background: 'var(--accent-soft)', color: 'var(--accent-ink)' }}
              >
                <ShieldCheck className="h-5 w-5" />
              </div>
              <div className="mt-3 text-sm font-semibold" style={{ color: 'var(--ink-primary)' }}>
                {filter === 'all' ? '系统运行平稳，暂无故障事件' : '当前筛选条件下暂无故障事件'}
              </div>
              <p className="mt-1 text-xs" style={{ color: 'var(--ink-muted)' }}>
                新产生的告警与恢复事件将通过 SSE 实时推送至此。
              </p>
            </div>
          ) : (
            <div className="relative space-y-3.5 sm:pl-6">
              <div
                className="pointer-events-none absolute top-4 bottom-4 left-[9px] hidden w-px sm:block"
                style={{ background: 'var(--border-subtle)' }}
              />

              {incidents.map((inc) => {
                const stripColor =
                  inc.state === 'resolved'
                    ? 'var(--accent)'
                    : inc.severity === 'critical'
                      ? 'var(--danger)'
                      : 'var(--warn)'
                const st = stateBadge(inc.state)
                const isActing = Boolean(actingIncidentIds[inc.id])
                const isLogOpen = Boolean(expandedLogs[inc.id])
                const logs = logsByIncident[inc.id] ?? []
                const isLogLoading = Boolean(logsLoading[inc.id])
                const logErr = logsError[inc.id]
                const duration = liveIncidentDuration(inc)

                return (
                  <div key={inc.id} className="relative">
                    <span
                      className={`absolute top-6 -left-[21px] hidden h-3 w-3 rounded-full ring-4 sm:block ${
                        inc.state === 'open' ? 'status-pulse' : ''
                      }`}
                      style={{
                        background: stripColor,
                        color: stripColor,
                        boxShadow: '0 0 0 4px var(--bg-canvas)',
                      }}
                    />

                    <div className="surface-card overflow-hidden">
                      <div className="flex">
                        <div className="w-1 shrink-0" style={{ background: stripColor }} />

                        <div className="min-w-0 flex-1 p-4 sm:p-5">
                          {/* Header row */}
                          <div className="flex flex-wrap items-start justify-between gap-3">
                            <div className="min-w-0 flex-1">
                              <div className="flex flex-wrap items-center gap-2">
                                <span
                                  className="text-[15px] font-semibold tracking-tight"
                                  style={{ color: 'var(--ink-primary)' }}
                                >
                                  {inc.monitor_name || inc.monitor_id}
                                </span>
                                {(inc.node_name || inc.node_id) && (
                                  <span
                                    className="font-mono-num inline-flex items-center gap-1 rounded-md px-2 py-0.5 text-[10px] font-medium"
                                    style={{
                                      background: 'var(--bg-elevated)',
                                      color: 'var(--ink-secondary)',
                                      border: '1px solid var(--border-subtle)',
                                    }}
                                  >
                                    <Server className="h-2.5 w-2.5" />
                                    {inc.node_name || inc.node_id}
                                  </span>
                                )}
                                <span
                                  className="font-mono-num rounded-md px-1.5 py-0.5 text-[10px] font-semibold uppercase"
                                  style={{
                                    background:
                                      inc.severity === 'critical' ? 'var(--danger-soft)' : 'var(--warn-soft)',
                                    color: inc.severity === 'critical' ? 'var(--danger)' : 'var(--warn)',
                                  }}
                                >
                                  {inc.severity}
                                </span>
                                <span
                                  className="rounded-full px-2.5 py-0.5 text-[11px] font-medium whitespace-nowrap"
                                  style={{
                                    background: st.bg,
                                    color: st.color,
                                    border: `1px solid ${st.border}`,
                                  }}
                                >
                                  {st.label}
                                </span>
                                {inc.escalated && (
                                  <span
                                    className="rounded-full px-2 py-0.5 text-[10px] font-semibold"
                                    style={{ background: 'var(--danger-soft)', color: 'var(--danger)' }}
                                  >
                                    已升级
                                  </span>
                                )}
                              </div>

                              <p className="mt-2 text-[13px] leading-relaxed" style={{ color: 'var(--ink-secondary)' }}>
                                {inc.summary || '监控项探测异常触发故障事件'}
                              </p>

                              {inc.last_error && inc.last_error !== inc.summary && (
                                <div
                                  className="font-mono-num mt-2 rounded-lg px-2.5 py-1.5 text-[11px] break-words"
                                  style={{ background: 'var(--bg-elevated)', color: 'var(--danger)' }}
                                >
                                  {inc.last_error}
                                </div>
                              )}
                            </div>

                            {/* Action Buttons */}
                            <div className="flex shrink-0 flex-wrap items-center gap-2 whitespace-nowrap">
                              {inc.state === 'open' && (
                                <Button
                                  variant="secondary"
                                  size="sm"
                                  disabled={isActing}
                                  onClick={() => handleAck(inc)}
                                  className="whitespace-nowrap"
                                >
                                  {isActing ? (
                                    <Loader2 className="h-3.5 w-3.5 animate-spin" />
                                  ) : (
                                    <Check className="h-3.5 w-3.5" style={{ color: 'var(--warn)' }} />
                                  )}
                                  确认故障 (Ack)
                                </Button>
                              )}
                              {inc.state !== 'resolved' ? (
                                <Button
                                  variant="primary"
                                  size="sm"
                                  disabled={isActing}
                                  onClick={() => handleResolve(inc)}
                                  className="whitespace-nowrap"
                                >
                                  {isActing ? (
                                    <Loader2 className="h-3.5 w-3.5 animate-spin" />
                                  ) : (
                                    <CheckCircle2 className="h-3.5 w-3.5" />
                                  )}
                                  手动恢复 (Resolve)
                                </Button>
                              ) : (
                                <span
                                  className="inline-flex items-center gap-1.5 rounded-lg px-2.5 py-1.5 text-xs font-medium whitespace-nowrap"
                                  style={{ background: 'var(--accent-soft)', color: 'var(--accent-ink)' }}
                                >
                                  <ShieldCheck className="h-3.5 w-3.5" />
                                  已恢复 · {formatRelativeTime(inc.resolved_at)}
                                </span>
                              )}
                            </div>
                          </div>

                          {/* Metadata chips row */}
                          <div className="mt-3.5 flex flex-wrap items-center justify-between gap-2.5">
                            <div
                              className="flex flex-wrap items-center gap-x-4 gap-y-1.5 text-[11px]"
                              style={{ color: 'var(--ink-muted)' }}
                            >
                              <span className="inline-flex items-center gap-1">
                                <Clock className="h-3 w-3" />
                                开始：
                                <strong className="font-mono-num font-medium" style={{ color: 'var(--ink-secondary)' }}>
                                  {formatDateTime(inc.started_at)}
                                </strong>
                              </span>
                              <span className="inline-flex items-center gap-1">
                                持续：
                                <strong className="font-mono-num font-medium" style={{ color: 'var(--ink-secondary)' }}>
                                  {formatDurationSec(duration)}
                                </strong>
                              </span>
                              {inc.bark_message_id && (
                                <button
                                  type="button"
                                  onClick={() => handleCopyId(inc.bark_message_id)}
                                  className="font-mono-num inline-flex cursor-pointer items-center gap-1 rounded-md px-2 py-0.5 text-[10px] transition hover:brightness-125"
                                  style={{
                                    background: 'var(--bg-elevated)',
                                    color: 'var(--ink-secondary)',
                                    border: '1px solid var(--border-subtle)',
                                  }}
                                  title="点击复制 bark_message_id"
                                >
                                  <Lock className="h-2.5 w-2.5" style={{ color: 'var(--accent-ink)' }} />
                                  bark_id: {inc.bark_message_id}
                                  {copiedId === inc.bark_message_id ? (
                                    <Check className="h-2.5 w-2.5" style={{ color: 'var(--accent-ink)' }} />
                                  ) : (
                                    <Copy className="h-2.5 w-2.5 opacity-70" />
                                  )}
                                </button>
                              )}
                              <span className="inline-flex items-center gap-1">
                                <Bell className="h-3 w-3" />
                                重复通知{' '}
                                <strong className="font-mono-num font-medium" style={{ color: 'var(--ink-secondary)' }}>
                                  {inc.repeat_count}
                                </strong>{' '}
                                次
                              </span>
                              {inc.acknowledged_by && (
                                <span className="inline-flex items-center gap-1">
                                  已确认：
                                  <strong className="font-mono-num font-medium" style={{ color: 'var(--ink-secondary)' }}>
                                    {inc.acknowledged_by.slice(0, 8)}
                                  </strong>
                                </span>
                              )}
                            </div>

                            <button
                              type="button"
                              onClick={() => handleToggleLogs(inc.id)}
                              className="inline-flex cursor-pointer items-center gap-1 rounded-lg px-2 py-1 text-[11px] font-medium whitespace-nowrap transition hover:brightness-125"
                              style={{
                                background: isLogOpen ? 'var(--bg-elevated)' : 'transparent',
                                color: 'var(--info)',
                              }}
                            >
                              查看 Bark 推送记录
                              {logsByIncident[inc.id] ? ` (${logsByIncident[inc.id].length})` : ''}
                              {isLogOpen ? <ChevronUp className="h-3.5 w-3.5" /> : <ChevronDown className="h-3.5 w-3.5" />}
                            </button>
                          </div>

                          {/* Expandable Bark Notification Delivery Logs */}
                          {isLogOpen && (
                            <div
                              className="surface-elevated mt-3.5 overflow-hidden"
                              style={{ borderColor: 'var(--border-subtle)' }}
                            >
                              <div
                                className="hairline-b flex flex-wrap items-center justify-between gap-2 px-3.5 py-2 text-[11px]"
                                style={{ color: 'var(--ink-muted)' }}
                              >
                                <span className="inline-flex items-center gap-1.5 font-medium" style={{ color: 'var(--ink-secondary)' }}>
                                  <Lock className="h-3 w-3" style={{ color: 'var(--accent-ink)' }} />
                                  Bark 投递记录
                                </span>
                                <div className="flex items-center gap-2">
                                  {inc.bark_message_id && (
                                    <span className="font-mono-num text-[10px]">id={inc.bark_message_id}</span>
                                  )}
                                  <button
                                    type="button"
                                    onClick={() => loadIncidentLogs(inc.id)}
                                    disabled={isLogLoading}
                                    className="inline-flex cursor-pointer items-center gap-1 rounded px-1.5 py-0.5 text-[10px] hover:brightness-125 disabled:opacity-50"
                                    style={{ color: 'var(--info)' }}
                                  >
                                    <RefreshCw className={`h-3 w-3 ${isLogLoading ? 'animate-spin' : ''}`} />
                                    刷新
                                  </button>
                                </div>
                              </div>

                              {isLogLoading && logs.length === 0 ? (
                                <div className="flex items-center justify-center gap-2 py-6 text-xs" style={{ color: 'var(--ink-muted)' }}>
                                  <Loader2 className="h-3.5 w-3.5 animate-spin text-emerald-400" />
                                  正在加载推送记录...
                                </div>
                              ) : logErr ? (
                                <div className="px-3.5 py-4 text-xs" style={{ color: 'var(--danger)' }}>
                                  加载推送记录失败：{logErr}
                                </div>
                              ) : logs.length === 0 ? (
                                <div className="px-3.5 py-5 text-center text-xs" style={{ color: 'var(--ink-muted)' }}>
                                  暂无关联的 Bark 通知投递记录。
                                </div>
                              ) : (
                                <div>
                                  {logs.map((entry, idx) => {
                                    const nm = notifStatusMeta(entry.status)
                                    const isRetrying = Boolean(retryingLogIds[entry.id])
                                    return (
                                      <div
                                        key={entry.id}
                                        className="space-y-2 px-3.5 py-3 text-[11px]"
                                        style={{
                                          borderTop: idx > 0 ? '1px solid var(--border-subtle)' : undefined,
                                        }}
                                      >
                                        <div className="flex flex-wrap items-center justify-between gap-2">
                                          <div className="flex min-w-0 flex-wrap items-center gap-2">
                                            <span className="font-mono-num shrink-0" style={{ color: 'var(--ink-muted)' }}>
                                              {formatDateTime(entry.sent_at || entry.created_at)}
                                            </span>
                                            <span
                                              className="font-mono-num rounded px-1.5 py-0.5 text-[10px] font-semibold"
                                              style={{ background: nm.bg, color: nm.color }}
                                            >
                                              {nm.label} ({entry.status})
                                            </span>
                                            <span className="font-mono-num font-medium" style={{ color: 'var(--ink-primary)' }}>
                                              {entry.event_type}
                                            </span>
                                            <span
                                              className="inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-[10px]"
                                              style={{
                                                background: entry.encrypted ? 'var(--accent-soft)' : 'rgba(148,163,184,0.14)',
                                                color: entry.encrypted ? 'var(--accent-ink)' : 'var(--ink-muted)',
                                              }}
                                            >
                                              <Lock className="h-2.5 w-2.5" />
                                              {entry.encrypted ? '已加密' : '明文'}
                                            </span>
                                          </div>

                                          <div className="flex flex-wrap items-center gap-1.5">
                                            {typeof entry.http_status === 'number' && entry.http_status > 0 && (
                                              <span
                                                className="font-mono-num rounded px-1.5 py-0.5 text-[10px] font-semibold"
                                                style={{
                                                  background:
                                                    entry.http_status >= 200 && entry.http_status < 300
                                                      ? 'var(--accent-soft)'
                                                      : 'var(--danger-soft)',
                                                  color:
                                                    entry.http_status >= 200 && entry.http_status < 300
                                                      ? 'var(--accent-ink)'
                                                      : 'var(--danger)',
                                                }}
                                              >
                                                HTTP {entry.http_status}
                                              </span>
                                            )}
                                            <span
                                              className="font-mono-num rounded px-1.5 py-0.5 text-[10px]"
                                              style={{
                                                background: 'var(--bg-surface)',
                                                color: 'var(--ink-muted)',
                                                border: '1px solid var(--border-subtle)',
                                              }}
                                            >
                                              尝试 {entry.attempts}/{entry.max_attempts}
                                            </span>
                                            {(entry.status === 'failed' || entry.status === 'suppressed') && (
                                              <Button
                                                variant="secondary"
                                                size="sm"
                                                disabled={isRetrying}
                                                onClick={() => handleRetryLog(inc.id, entry)}
                                                className="whitespace-nowrap"
                                              >
                                                {isRetrying ? (
                                                  <Loader2 className="h-3 w-3 animate-spin" />
                                                ) : (
                                                  <RotateCcw className="h-3 w-3" />
                                                )}
                                                重试
                                              </Button>
                                            )}
                                          </div>
                                        </div>

                                        {entry.error_msg && (
                                          <div
                                            className="font-mono-num rounded-lg px-2.5 py-1.5 text-[10px] break-words"
                                            style={{ background: 'var(--danger-soft)', color: 'var(--danger)' }}
                                          >
                                            错误：{entry.error_msg}
                                          </div>
                                        )}

                                        {entry.response_body && (
                                          <pre
                                            className="font-mono-num overflow-x-auto rounded-lg px-2.5 py-1.5 text-[10px] leading-relaxed"
                                            style={{
                                              background: 'var(--bg-surface)',
                                              color: 'var(--ink-secondary)',
                                              border: '1px solid var(--border-subtle)',
                                              margin: 0,
                                            }}
                                          >
                                            {entry.response_body}
                                          </pre>
                                        )}
                                      </div>
                                    )
                                  })}
                                </div>
                              )}
                            </div>
                          )}
                        </div>
                      </div>
                    </div>
                  </div>
                )
              })}
            </div>
          )}
        </div>
      )}

      {/* Maintenance Tab */}
      {tab === 'maintenance' && canManageMaintenance && (
        <div className="space-y-3.5">
          {windowsLoadError && (
            <div
              className="surface-card flex flex-wrap items-center justify-between gap-2 px-4 py-3 text-xs"
              style={{
                background: 'var(--danger-soft)',
                color: 'var(--danger)',
                borderColor: 'color-mix(in srgb, var(--danger) 30%, transparent)',
              }}
            >
              <span className="flex items-center gap-2">
                <AlertTriangle className="h-4 w-4 shrink-0" />
                加载维护窗口失败：{windowsLoadError}
              </span>
              <Button variant="secondary" size="sm" onClick={loadMaintenanceData}>
                重试
              </Button>
            </div>
          )}

          {loadingWindows && windows.length === 0 ? (
            <div className="surface-card flex items-center justify-center gap-2 py-14 text-xs" style={{ color: 'var(--ink-muted)' }}>
              <Loader2 className="h-4 w-4 animate-spin text-emerald-400" />
              正在加载维护窗口...
            </div>
          ) : windows.length === 0 ? (
            <div className="surface-card flex flex-col items-center justify-center py-14 text-center">
              <div
                className="flex h-11 w-11 items-center justify-center rounded-2xl"
                style={{ background: 'var(--info-soft)', color: 'var(--info)' }}
              >
                <CalendarClock className="h-5 w-5" />
              </div>
              <div className="mt-3 text-sm font-semibold" style={{ color: 'var(--ink-primary)' }}>
                暂未配置维护窗口
              </div>
              <p className="mt-1 text-xs" style={{ color: 'var(--ink-muted)' }}>
                点击右上角「新建维护窗口」添加一次性或 Cron 周期抑制规则。
              </p>
            </div>
          ) : (
            windows.map((mw) => {
              const isCron = Boolean(mw.cron_expr)
              const activeNow = isOnceWindowActive(mw)
              const isToggling = Boolean(togglingWindowIds[mw.id])
              const borderAccent =
                mw.enabled && activeNow
                  ? 'var(--info)'
                  : mw.enabled
                    ? 'var(--accent)'
                    : 'var(--ink-muted)'
              const scopeLabel = resolveScopeLabel(mw)

              return (
                <div key={mw.id} className="surface-card overflow-hidden">
                  <div className="flex">
                    <div
                      className="w-1 shrink-0"
                      style={{ background: borderAccent, opacity: mw.enabled ? 1 : 0.45 }}
                    />
                    <div className="min-w-0 flex-1 p-4 sm:p-5">
                      <div className="flex flex-wrap items-start justify-between gap-3">
                        <div className="min-w-0 flex-1">
                          <div className="flex flex-wrap items-center gap-2">
                            <span
                              className="text-[15px] font-semibold tracking-tight"
                              style={{ color: mw.enabled ? 'var(--ink-primary)' : 'var(--ink-muted)' }}
                            >
                              {mw.name}
                            </span>

                            <span
                              className="font-mono-num inline-flex items-center gap-1 rounded-md px-2 py-0.5 text-[10px] font-semibold"
                              style={{
                                background: isCron ? 'var(--purple-soft)' : 'var(--info-soft)',
                                color: isCron ? 'var(--purple)' : 'var(--info)',
                              }}
                            >
                              {isCron ? <Repeat className="h-2.5 w-2.5" /> : <CalendarClock className="h-2.5 w-2.5" />}
                              {isCron ? 'Cron 周期' : '单次窗口'}
                            </span>

                            {mw.enabled && activeNow ? (
                              <span
                                className="inline-flex items-center gap-1.5 rounded-full px-2.5 py-0.5 text-[11px] font-medium"
                                style={{ background: 'var(--info-soft)', color: 'var(--info)' }}
                              >
                                <span
                                  className="status-pulse relative h-1.5 w-1.5 rounded-full"
                                  style={{ background: 'var(--info)', color: 'var(--info)' }}
                                />
                                维护生效中
                              </span>
                            ) : mw.enabled ? (
                              <span
                                className="rounded-full px-2.5 py-0.5 text-[11px] font-medium"
                                style={{ background: 'var(--accent-soft)', color: 'var(--accent-ink)' }}
                              >
                                已启用
                              </span>
                            ) : (
                              <span
                                className="rounded-full px-2.5 py-0.5 text-[11px] font-medium"
                                style={{ background: 'rgba(148,163,184,0.14)', color: 'var(--ink-muted)' }}
                              >
                                已停用
                              </span>
                            )}
                          </div>

                          <div className="mt-2.5 flex flex-wrap items-center gap-2 text-xs">
                            <code
                              className="font-mono-num rounded-md px-2 py-0.5 text-[11px] font-semibold"
                              style={{
                                background: 'var(--bg-elevated)',
                                color: 'var(--ink-primary)',
                                border: '1px solid var(--border-subtle)',
                              }}
                            >
                              {isCron
                                ? mw.cron_expr
                                : `${formatDateTime(mw.starts_at)} — ${formatDateTime(mw.ends_at)}`}
                            </code>
                            <span style={{ color: 'var(--ink-secondary)' }}>
                              {isCron && mw.duration_min ? `持续 ${mw.duration_min} 分钟 · ` : ''}
                              {mw.timezone || 'UTC'} · {scopeLabel}
                            </span>
                          </div>

                          {mw.description && (
                            <p className="mt-2 text-xs leading-relaxed" style={{ color: 'var(--ink-muted)' }}>
                              {mw.description}
                            </p>
                          )}
                        </div>

                        {/* Enable/Disable Toggle + Delete */}
                        <div className="flex shrink-0 items-center gap-3 whitespace-nowrap">
                          <label className="inline-flex cursor-pointer items-center gap-2 text-xs">
                            <span style={{ color: 'var(--ink-muted)' }}>{mw.enabled ? '启用' : '停用'}</span>
                            <button
                              type="button"
                              role="switch"
                              disabled={isToggling}
                              aria-checked={mw.enabled}
                              onClick={() => handleToggleWindow(mw)}
                              className="relative h-5 w-9 cursor-pointer rounded-full transition disabled:opacity-50"
                              style={{
                                background: mw.enabled ? 'var(--accent)' : 'rgba(148, 163, 184, 0.28)',
                              }}
                            >
                              <span
                                className="absolute top-0.5 h-4 w-4 rounded-full bg-white shadow transition-all"
                                style={{ left: mw.enabled ? '18px' : '2px' }}
                              />
                            </button>
                          </label>

                          <button
                            type="button"
                            onClick={() => setDeletingWindow(mw)}
                            title="删除维护窗口"
                            className="flex h-8 w-8 cursor-pointer items-center justify-center rounded-lg transition hover:brightness-125"
                            style={{
                              background: 'var(--bg-elevated)',
                              color: 'var(--ink-muted)',
                              border: '1px solid var(--border-subtle)',
                            }}
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                          </button>
                        </div>
                      </div>

                      <div
                        className="hairline-t mt-3.5 flex flex-wrap items-center gap-x-4 gap-y-1.5 pt-3 text-[11px]"
                        style={{ color: 'var(--ink-muted)' }}
                      >
                        <span className="inline-flex items-center gap-1">
                          <Clock className="h-3 w-3" />
                          更新于：{formatRelativeTime(mw.updated_at)}
                        </span>
                        <span className="inline-flex items-center gap-1">
                          <Server className="h-3 w-3" />
                          作用范围：<strong className="font-medium" style={{ color: 'var(--ink-secondary)' }}>{scopeLabel}</strong>
                        </span>
                        <span className="inline-flex items-center gap-1">
                          {mw.suppress_notifications ? (
                            <BellOff className="h-3 w-3" style={{ color: 'var(--warn)' }} />
                          ) : (
                            <Bell className="h-3 w-3" />
                          )}
                          {mw.suppress_notifications ? '静默 Bark 通知推送' : '保持正常推送'}
                        </span>
                      </div>
                    </div>
                  </div>
                </div>
              )
            })
          )}
        </div>
      )}

      {/* Create Maintenance Window Modal */}
      {showCreateModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4">
          <div
            className="fixed inset-0 bg-black/60 backdrop-blur-[2px]"
            onClick={() => {
              if (!mwBusy) setShowCreateModal(false)
            }}
          />
          <div
            className="animate-fade-up relative z-10 w-full max-w-lg overflow-hidden rounded-2xl shadow-2xl"
            style={{
              background: 'var(--bg-surface)',
              border: '1px solid var(--border-strong)',
            }}
          >
            <div className="hairline-b flex items-start justify-between gap-3 px-5 py-4">
              <div>
                <h3 className="text-[15px] font-semibold tracking-tight" style={{ color: 'var(--ink-primary)' }}>
                  新建维护窗口
                </h3>
                <p className="mt-0.5 text-xs" style={{ color: 'var(--ink-muted)' }}>
                  支持一次性计划维护与 Cron 周期抑制规则，避免预期内重启误报
                </p>
              </div>
              <button
                type="button"
                onClick={() => {
                  if (!mwBusy) setShowCreateModal(false)
                }}
                className="flex h-8 w-8 shrink-0 cursor-pointer items-center justify-center rounded-lg"
                style={{ background: 'var(--bg-elevated)', color: 'var(--ink-secondary)' }}
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <form onSubmit={handleCreateWindow} className="max-h-[78vh] space-y-4 overflow-y-auto px-5 py-4">
              <div>
                <label className="mb-1.5 block text-xs font-medium" style={{ color: 'var(--ink-secondary)' }}>
                  窗口名称 *
                </label>
                <input
                  value={mwName}
                  onChange={(e) => setMwName(e.target.value)}
                  placeholder="例如：每周日凌晨核心集群例行升级"
                  className="w-full rounded-lg px-3 py-2 text-xs outline-none"
                  style={{
                    background: 'var(--bg-elevated)',
                    border: '1px solid var(--border-strong)',
                    color: 'var(--ink-primary)',
                  }}
                />
              </div>

              <div
                className="grid grid-cols-2 gap-1 rounded-xl p-1"
                style={{ background: 'var(--bg-elevated)', border: '1px solid var(--border-subtle)' }}
              >
                {(
                  [
                    { key: 'once', label: '单次时间窗口' },
                    { key: 'cron', label: 'Cron 周期规则' },
                  ] as { key: 'once' | 'cron'; label: string }[]
                ).map((item) => {
                  const active = mwMode === item.key
                  return (
                    <button
                      key={item.key}
                      type="button"
                      onClick={() => {
                        setMwMode(item.key)
                        setMwError(null)
                      }}
                      className="cursor-pointer rounded-lg py-1.5 text-xs font-medium transition"
                      style={{
                        background: active ? 'var(--bg-surface)' : 'transparent',
                        color: active ? 'var(--ink-primary)' : 'var(--ink-muted)',
                        border: active ? '1px solid var(--border-subtle)' : '1px solid transparent',
                      }}
                    >
                      {item.label}
                    </button>
                  )
                })}
              </div>

              {mwMode === 'once' ? (
                <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                  <div>
                    <label className="mb-1.5 block text-xs font-medium" style={{ color: 'var(--ink-secondary)' }}>
                      开始时间 *
                    </label>
                    <input
                      type="datetime-local"
                      value={mwStartsAt}
                      onChange={(e) => setMwStartsAt(e.target.value)}
                      className="font-mono-num w-full rounded-lg px-3 py-2 text-xs outline-none"
                      style={{
                        background: 'var(--bg-elevated)',
                        border: '1px solid var(--border-strong)',
                        color: 'var(--ink-primary)',
                      }}
                    />
                  </div>
                  <div>
                    <label className="mb-1.5 block text-xs font-medium" style={{ color: 'var(--ink-secondary)' }}>
                      结束时间 *
                    </label>
                    <input
                      type="datetime-local"
                      value={mwEndsAt}
                      onChange={(e) => setMwEndsAt(e.target.value)}
                      className="font-mono-num w-full rounded-lg px-3 py-2 text-xs outline-none"
                      style={{
                        background: 'var(--bg-elevated)',
                        border: '1px solid var(--border-strong)',
                        color: 'var(--ink-primary)',
                      }}
                    />
                  </div>
                </div>
              ) : (
                <>
                  <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                    <div className="sm:col-span-2">
                      <label className="mb-1.5 block text-xs font-medium" style={{ color: 'var(--ink-secondary)' }}>
                        Cron 表达式 *
                      </label>
                      <input
                        value={mwCron}
                        onChange={(e) => setMwCron(e.target.value)}
                        placeholder="0 3 * * 0"
                        className="font-mono-num w-full rounded-lg px-3 py-2 text-xs outline-none"
                        style={{
                          background: 'var(--bg-elevated)',
                          border: '1px solid var(--border-strong)',
                          color: 'var(--ink-primary)',
                        }}
                      />
                    </div>
                    <div>
                      <label className="mb-1.5 block text-xs font-medium" style={{ color: 'var(--ink-secondary)' }}>
                        持续时长（分） *
                      </label>
                      <input
                        type="number"
                        min={1}
                        max={1440}
                        value={mwDuration}
                        onChange={(e) => setMwDuration(e.target.value)}
                        className="font-mono-num w-full rounded-lg px-3 py-2 text-xs outline-none"
                        style={{
                          background: 'var(--bg-elevated)',
                          border: '1px solid var(--border-strong)',
                          color: 'var(--ink-primary)',
                        }}
                      />
                    </div>
                  </div>
                  <div className="flex flex-wrap gap-1.5">
                    {CRON_PRESETS.map((p) => (
                      <button
                        key={p.cron}
                        type="button"
                        onClick={() => setMwCron(p.cron)}
                        className="font-mono-num cursor-pointer rounded-md px-2 py-0.5 text-[10px] transition hover:brightness-125"
                        style={{
                          background: mwCron === p.cron ? 'var(--purple-soft)' : 'var(--bg-elevated)',
                          color: mwCron === p.cron ? 'var(--purple)' : 'var(--ink-secondary)',
                          border: '1px solid var(--border-subtle)',
                        }}
                      >
                        {p.label} ({p.cron})
                      </button>
                    ))}
                  </div>
                </>
              )}

              <div>
                <label className="mb-1.5 block text-[11px] font-medium" style={{ color: 'var(--ink-muted)' }}>
                  时区
                </label>
                <input
                  value={mwTimezone}
                  onChange={(e) => setMwTimezone(e.target.value)}
                  placeholder="Asia/Shanghai"
                  className="font-mono-num w-full rounded-lg px-3 py-1.5 text-xs outline-none"
                  style={{
                    background: 'var(--bg-elevated)',
                    border: '1px solid var(--border-subtle)',
                    color: 'var(--ink-primary)',
                  }}
                />
              </div>

              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <div>
                  <label className="mb-1.5 block text-xs font-medium" style={{ color: 'var(--ink-secondary)' }}>
                    作用范围类型
                  </label>
                  <select
                    value={mwScopeType}
                    onChange={(e) => setMwScopeType(e.target.value as ResourceType)}
                    className="w-full rounded-lg px-3 py-2 text-xs outline-none"
                    style={{
                      background: 'var(--bg-elevated)',
                      border: '1px solid var(--border-strong)',
                      color: 'var(--ink-primary)',
                    }}
                  >
                    {isAdmin && <option value="global">全局 (global)</option>}
                    <option value="group">分组 (group)</option>
                    <option value="node">节点 (node)</option>
                    <option value="monitor">监控项 (monitor)</option>
                  </select>
                </div>

                {mwScopeType !== 'global' && (
                  <div>
                    <label className="mb-1.5 block text-xs font-medium" style={{ color: 'var(--ink-secondary)' }}>
                      目标资源 *
                    </label>
                    <select
                      value={mwScopeId}
                      onChange={(e) => setMwScopeId(e.target.value)}
                      className="w-full rounded-lg px-3 py-2 text-xs outline-none"
                      style={{
                        background: 'var(--bg-elevated)',
                        border: '1px solid var(--border-strong)',
                        color: 'var(--ink-primary)',
                      }}
                    >
                      {scopeChoices.length === 0 ? (
                        <option value="">暂无可选资源</option>
                      ) : (
                        scopeChoices.map((c) => (
                          <option key={c.id} value={c.id}>
                            {c.name}
                          </option>
                        ))
                      )}
                    </select>
                  </div>
                )}
              </div>

              <div className="space-y-2">
                <label
                  className="surface-elevated flex cursor-pointer items-center justify-between px-3 py-2.5 text-xs"
                  style={{ color: 'var(--ink-primary)' }}
                >
                  <span className="flex items-center gap-2">
                    <BellOff className="h-3.5 w-3.5" style={{ color: 'var(--warn)' }} />
                    维护期内抑制告警通知（仍记录探测曲线）
                  </span>
                  <input
                    type="checkbox"
                    checked={mwSuppress}
                    onChange={(e) => setMwSuppress(e.target.checked)}
                    className="h-4 w-4 accent-emerald-500"
                  />
                </label>

                <label
                  className="surface-elevated flex cursor-pointer items-center justify-between px-3 py-2.5 text-xs"
                  style={{ color: 'var(--ink-primary)' }}
                >
                  <span>创建后立即启用</span>
                  <input
                    type="checkbox"
                    checked={mwEnabled}
                    onChange={(e) => setMwEnabled(e.target.checked)}
                    className="h-4 w-4 accent-emerald-500"
                  />
                </label>
              </div>

              <div>
                <label className="mb-1.5 block text-xs font-medium" style={{ color: 'var(--ink-secondary)' }}>
                  备注说明（可选）
                </label>
                <textarea
                  rows={2}
                  value={mwDescription}
                  onChange={(e) => setMwDescription(e.target.value)}
                  placeholder="说明变更原因或值班联系人..."
                  className="w-full rounded-lg px-3 py-2 text-xs outline-none"
                  style={{
                    background: 'var(--bg-elevated)',
                    border: '1px solid var(--border-subtle)',
                    color: 'var(--ink-primary)',
                  }}
                />
              </div>

              {mwError && (
                <div
                  className="flex items-start gap-2 rounded-xl px-3 py-2.5 text-xs"
                  style={{
                    background: 'var(--danger-soft)',
                    color: 'var(--danger)',
                    border: '1px solid color-mix(in srgb, var(--danger) 30%, transparent)',
                  }}
                >
                  <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                  <div className="min-w-0 break-words">
                    {mwError.code && (
                      <span
                        className="font-mono-num mr-1.5 rounded px-1.5 py-0.5 text-[10px] font-semibold"
                        style={{ background: 'rgba(244,63,94,0.16)' }}
                      >
                        {mwError.code}
                      </span>
                    )}
                    <span>{mwError.message}</span>
                  </div>
                </div>
              )}

              <div className="flex items-center justify-end gap-2 pt-1">
                <Button type="button" variant="ghost" disabled={mwBusy} onClick={() => setShowCreateModal(false)}>
                  取消
                </Button>
                <Button type="submit" variant="primary" disabled={mwBusy}>
                  {mwBusy ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Plus className="h-3.5 w-3.5" />}
                  {mwBusy ? '创建中...' : '创建维护窗口'}
                </Button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Delete Maintenance Window Confirmation */}
      {deletingWindow && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4">
          <div
            className="fixed inset-0 bg-black/60 backdrop-blur-[2px]"
            onClick={() => {
              if (!deletingWindowBusy) setDeletingWindow(null)
            }}
          />
          <div
            className="animate-fade-up relative z-10 w-full max-w-md overflow-hidden rounded-2xl shadow-2xl"
            style={{ background: 'var(--bg-surface)', border: '1px solid var(--border-strong)' }}
          >
            <div className="hairline-b px-5 py-4">
              <h3 className="text-[15px] font-semibold tracking-tight" style={{ color: 'var(--ink-primary)' }}>
                删除维护窗口
              </h3>
              <p className="mt-0.5 text-xs" style={{ color: 'var(--ink-muted)' }}>
                确认永久删除「{deletingWindow.name}」？
              </p>
            </div>
            <div className="flex items-center justify-end gap-2 px-5 py-4">
              <Button
                type="button"
                variant="ghost"
                disabled={deletingWindowBusy}
                onClick={() => setDeletingWindow(null)}
              >
                取消
              </Button>
              <Button
                type="button"
                variant="danger"
                disabled={deletingWindowBusy}
                onClick={handleConfirmDeleteWindow}
              >
                {deletingWindowBusy ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin" />
                ) : (
                  <Trash2 className="h-3.5 w-3.5" />
                )}
                确认删除
              </Button>
            </div>
          </div>
        </div>
      )}
    </div>
  )
}

function KpiCard({
  label,
  value,
  sub,
  color,
  icon: Icon,
}: {
  label: string
  value: number
  sub: string
  color: string
  icon: typeof Siren
}) {
  return (
    <div className="surface-card flex items-start justify-between gap-2 p-3.5 sm:p-4">
      <div className="min-w-0">
        <div className="text-[11px] font-medium" style={{ color: 'var(--ink-muted)' }}>
          {label}
        </div>
        <div className="font-mono-num mt-1 text-2xl font-bold tracking-tight" style={{ color }}>
          {value}
        </div>
        <div className="mt-0.5 truncate text-[10px]" style={{ color: 'var(--ink-muted)' }}>
          {sub}
        </div>
      </div>
      <div
        className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg"
        style={{ background: 'var(--bg-elevated)', color }}
      >
        <Icon className="h-4 w-4" />
      </div>
    </div>
  )
}
