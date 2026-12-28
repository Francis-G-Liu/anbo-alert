import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import {
  Activity,
  AlertCircle,
  AlertTriangle,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Clock,
  Copy,
  Download,
  Gauge,
  Globe2,
  KeyRound,
  Link2,
  Loader2,
  Plus,
  RefreshCw,
  Search,
  Shield,
  SlidersHorizontal,
  Sparkles,
  Square,
  Timer,
  Trash2,
  Upload,
  X,
  Zap,
} from 'lucide-react'
import { Button, ProtocolBadge } from '../components/UI'
import { useToast } from '../components/Toast'
import { APIError, api } from '../lib/api'
import type {
  ClashNode,
  ClashNodeTestResult,
  ClashSubscription,
  Group,
  NodeItem,
  SSEEvent,
  User,
} from '../lib/types'
import { formatBytes, formatRelativeTime, hasPerm } from '../lib/types'

type SortKey = 'default' | 'speed' | 'latency'
type ImportTab = 'url' | 'yaml' | 'uri_list'
type ScanMode = 'latency' | 'speed' | 'both'

interface ProtocolCatalog {
  protocols: string[]
  default_test_url: string
  default_speed_test_url: string
  default_speed_max_bytes: number
  default_speed_max_sec: number
  default_exit_ip_url: string
  default_user_agent: string
}

function errInfo(err: unknown): { code?: string; message: string } {
  if (err instanceof APIError) {
    return { code: err.code, message: err.message }
  }
  if (err instanceof Error) {
    return { message: err.message }
  }
  return { message: String(err) }
}

function latencyColor(ms: number, available?: boolean | null): string {
  if (available === false) return 'var(--danger)'
  if (available === null || available === undefined || ms <= 0) return 'var(--ink-muted)'
  if (ms < 60) return 'var(--accent-ink)'
  if (ms <= 150) return 'var(--warn)'
  return 'var(--danger)'
}

function formatLatency(ms: number, available?: boolean | null): string {
  if (available === false) return '超时'
  if (ms <= 0) return '—'
  return ms < 10 ? `${ms.toFixed(1)}ms` : `${Math.round(ms)}ms`
}

function sourceBadgeMeta(sourceType: ClashSubscription['source_type']) {
  if (sourceType === 'url') {
    return { label: 'URL', color: 'var(--info)', bg: 'var(--info-soft)' }
  }
  if (sourceType === 'yaml') {
    return { label: 'YAML', color: 'var(--purple)', bg: 'var(--purple-soft)' }
  }
  return { label: 'URI', color: 'var(--warn)', bg: 'var(--warn-soft)' }
}

function rankStyle(rank: number): { color: string; bg: string; border: string } {
  if (rank === 1) {
    return {
      color: 'var(--warn)',
      bg: 'var(--warn-soft)',
      border: 'color-mix(in srgb, var(--warn) 38%, transparent)',
    }
  }
  if (rank === 2) {
    return {
      color: 'var(--ink-primary)',
      bg: 'rgba(148, 163, 184, 0.16)',
      border: 'color-mix(in srgb, var(--ink-secondary) 32%, transparent)',
    }
  }
  return {
    color: 'var(--info)',
    bg: 'var(--info-soft)',
    border: 'color-mix(in srgb, var(--info) 30%, transparent)',
  }
}

function formatExpireDate(iso?: string): string {
  if (!iso) return '长期有效'
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return iso
  return d.toLocaleDateString('zh-CN', { year: 'numeric', month: '2-digit', day: '2-digit' })
}

function parseHeadersInput(raw: string): { headers?: Record<string, string>; error?: string } {
  const lines = raw
    .split('\n')
    .map((l) => l.trim())
    .filter(Boolean)
  if (lines.length === 0) return {}
  const out: Record<string, string> = {}
  for (const line of lines) {
    const idx = line.indexOf(':')
    if (idx <= 0) {
      return { error: `自定义 Header 格式无效：「${line}」（应为 Key: Value）` }
    }
    const key = line.slice(0, idx).trim()
    const val = line.slice(idx + 1).trim()
    if (!key) {
      return { error: `自定义 Header 键名不能为空：「${line}」` }
    }
    out[key] = val
  }
  return { headers: out }
}

function formatConfigObject(config: Record<string, any> | undefined | null): string {
  if (!config) return '{}'
  try {
    return JSON.stringify(config, null, 2)
  } catch {
    return '{}'
  }
}

function applyTestResultToNode(node: ClashNode, res: ClashNodeTestResult): ClashNode {
  const hasSpeed = typeof res.speed_mbps === 'number' && (res.speed_mbps > 0 || (res.speed_bytes ?? 0) > 0)
  return {
    ...node,
    available: res.available,
    latency_ms: res.latency_ms ?? 0,
    status_code: res.status_code,
    speed_mbps: hasSpeed ? (res.speed_mbps ?? 0) : res.available ? node.speed_mbps : 0,
    speed_bytes: hasSpeed ? (res.speed_bytes ?? 0) : res.available ? node.speed_bytes : 0,
    speed_duration_sec: hasSpeed ? (res.speed_duration_sec ?? 0) : res.available ? node.speed_duration_sec : 0,
    exit_ip: res.exit_ip ?? (res.available ? node.exit_ip : ''),
    last_error: res.error_msg || res.speed_error || '',
    last_test_at: res.tested_at || new Date().toISOString(),
    last_speed_at: hasSpeed ? (res.tested_at || new Date().toISOString()) : node.last_speed_at,
  }
}

export function ClashPage({ user, liveEvents }: { user: User; liveEvents: SSEEvent[] }) {
  const { push: pushToast } = useToast()
  const canCreateMonitor = hasPerm(user, 'monitors.create')

  const [protocolsInfo, setProtocolsInfo] = useState<ProtocolCatalog | null>(null)
  const [subs, setSubs] = useState<ClashSubscription[]>([])
  const [nodes, setNodes] = useState<ClashNode[]>([])
  const [loadingSubs, setLoadingSubs] = useState(true)
  const [loadingNodes, setLoadingNodes] = useState(true)
  const [loadError, setLoadError] = useState<string | null>(null)

  // Filters & sort
  const [subFilter, setSubFilter] = useState<string>('all')
  const [protocolFilter, setProtocolFilter] = useState<string>('all')
  const [searchQuery, setSearchQuery] = useState<string>('')
  const [debouncedQuery, setDebouncedQuery] = useState<string>('')
  const [onlyAvailable, setOnlyAvailable] = useState<boolean>(false)
  const [sortBy, setSortBy] = useState<SortKey>('speed')

  // Interactive UI states
  const [expandedNodeId, setExpandedNodeId] = useState<string | null>(null)
  const [copiedId, setCopiedId] = useState<string | null>(null)
  const [syncingSubIds, setSyncingSubIds] = useState<Record<string, boolean>>({})
  const [testingNodeIds, setTestingNodeIds] = useState<Record<string, boolean>>({})
  const [deletingSub, setDeletingSub] = useState<ClashSubscription | null>(null)
  const [deletingSubBusy, setDeletingSubBusy] = useState(false)
  const [deletingNode, setDeletingNode] = useState<ClashNode | null>(null)
  const [deletingNodeBusy, setDeletingNodeBusy] = useState(false)

  // Re-sync pasted subscription modal (yaml / uri_list)
  const [resyncSub, setResyncSub] = useState<ClashSubscription | null>(null)
  const [resyncContent, setResyncContent] = useState('')
  const [resyncError, setResyncError] = useState<{ code?: string; message: string } | null>(null)
  const [resyncBusy, setResyncBusy] = useState(false)

  // Batch scan state
  const [scanState, setScanState] = useState<{
    active: boolean
    mode: ScanMode
    label: string
    done: number
    total: number
    currentName: string
    subIds: string[]
  }>({ active: false, mode: 'both', label: '', done: 0, total: 0, currentName: '', subIds: [] })
  const stopQueueRef = useRef(false)
  const seenScanNodeIdsRef = useRef<Set<string>>(new Set())

  // Import Subscription Modal
  const [showImportModal, setShowImportModal] = useState(false)
  const [importTab, setImportTab] = useState<ImportTab>('url')
  const [importName, setImportName] = useState('')
  const [importUrl, setImportUrl] = useState('')
  const [importYaml, setImportYaml] = useState('')
  const [importUriList, setImportUriList] = useState('')
  const [importHeaders, setImportHeaders] = useState('')
  const [importUserAgent, setImportUserAgent] = useState('clash.meta/1.19')
  const [importInterval, setImportInterval] = useState('60')
  const [importTestUrl, setImportTestUrl] = useState('')
  const [importSpeedUrl, setImportSpeedUrl] = useState('')
  const [importSpeedMaxMB, setImportSpeedMaxMB] = useState('')
  const [importSpeedMaxSec, setImportSpeedMaxSec] = useState('')
  const [importBusy, setImportBusy] = useState(false)
  const [importError, setImportError] = useState<{ code?: string; message: string } | null>(null)

  // Quick Ad-hoc Test Modal
  const [showQuickModal, setShowQuickModal] = useState(false)
  const [quickMode, setQuickMode] = useState<'uri' | 'json'>('uri')
  const [quickInput, setQuickInput] = useState('')
  const [quickTestUrl, setQuickTestUrl] = useState('')
  const [quickCheckSpeed, setQuickCheckSpeed] = useState(true)
  const [quickCheckExitIP, setQuickCheckExitIP] = useState(true)
  const [quickTesting, setQuickTesting] = useState(false)
  const [quickError, setQuickError] = useState<{ code?: string; message: string } | null>(null)
  const [quickResult, setQuickResult] = useState<ClashNodeTestResult | null>(null)

  // Promote to Monitor Modal
  const [promoteNode, setPromoteNode] = useState<ClashNode | null>(null)
  const [promoteGroups, setPromoteGroups] = useState<Group[]>([])
  const [promoteHostNodes, setPromoteHostNodes] = useState<NodeItem[]>([])
  const [promoteName, setPromoteName] = useState('')
  const [promoteInterval, setPromoteInterval] = useState('120')
  const [promoteMaxLatency, setPromoteMaxLatency] = useState('500')
  const [promoteCheckSpeed, setPromoteCheckSpeed] = useState(false)
  const [promoteMinSpeed, setPromoteMinSpeed] = useState('5')
  const [promoteFailOnSlow, setPromoteFailOnSlow] = useState(false)
  const [promoteCheckExitIP, setPromoteCheckExitIP] = useState(true)
  const [promoteGroupId, setPromoteGroupId] = useState('')
  const [promoteHostNodeId, setPromoteHostNodeId] = useState('')
  const [promoteBusy, setPromoteBusy] = useState(false)
  const [promoteError, setPromoteError] = useState<{ code?: string; message: string } | null>(null)

  const lastEventIdRef = useRef<number>(
    liveEvents.length > 0 ? Math.max(...liveEvents.map((e) => e.id)) : 0,
  )
  const copyTimerRef = useRef<number | null>(null)

  useEffect(() => {
    return () => {
      if (copyTimerRef.current !== null) window.clearTimeout(copyTimerRef.current)
    }
  }, [])

  // Debounce search query
  useEffect(() => {
    const t = window.setTimeout(() => setDebouncedQuery(searchQuery.trim()), 250)
    return () => window.clearTimeout(t)
  }, [searchQuery])

  const loadProtocols = useCallback(async () => {
    try {
      const info = await api.getClashProtocols()
      setProtocolsInfo(info)
      setImportUserAgent((curr) => curr || info.default_user_agent || 'clash.meta/1.19')
    } catch {
      // non-fatal; UI degrades gracefully
    }
  }, [])

  const loadSubscriptions = useCallback(async () => {
    setLoadingSubs(true)
    try {
      const res = await api.listClashSubscriptions()
      setSubs(res.items ?? [])
      setLoadError(null)
    } catch (err) {
      const info = errInfo(err)
      setLoadError(info.message)
      pushToast('加载订阅列表失败', info.message, 'error')
    } finally {
      setLoadingSubs(false)
    }
  }, [pushToast])

  const loadNodes = useCallback(async () => {
    setLoadingNodes(true)
    try {
      const res = await api.listClashNodes({
        subscription_id: subFilter !== 'all' ? subFilter : undefined,
        protocol: protocolFilter !== 'all' ? protocolFilter : undefined,
        q: debouncedQuery || undefined,
        available: onlyAvailable ? true : undefined,
      })
      setNodes(res.items ?? [])
      setLoadError(null)
    } catch (err) {
      const info = errInfo(err)
      setLoadError(info.message)
      pushToast('加载代理节点失败', info.message, 'error')
    } finally {
      setLoadingNodes(false)
    }
  }, [subFilter, protocolFilter, debouncedQuery, onlyAvailable, pushToast])

  useEffect(() => {
    loadProtocols()
    loadSubscriptions()
  }, [loadProtocols, loadSubscriptions])

  useEffect(() => {
    loadNodes()
  }, [loadNodes])

  // Real-time SSE updates
  useEffect(() => {
    if (liveEvents.length === 0) return
    const fresh = liveEvents
      .filter((ev) => ev.id > lastEventIdRef.current)
      .sort((a, b) => a.id - b.id)
    if (fresh.length === 0) return
    lastEventIdRef.current = fresh[fresh.length - 1].id

    let shouldRefreshSubs = false
    let shouldRefreshNodes = false
    const nodeResults: ClashNodeTestResult[] = []

    for (const ev of fresh) {
      if (ev.type === 'clash.node_tested') {
        const res = ev.payload?.result as ClashNodeTestResult | undefined
        const sid = ev.payload?.subscription_id as string | undefined
        if (res?.node_id) {
          nodeResults.push(res)
          if (sid && !seenScanNodeIdsRef.current.has(res.node_id)) {
            seenScanNodeIdsRef.current.add(res.node_id)
            setScanState((prev) => {
              if (!prev.active || !prev.subIds.includes(sid)) return prev
              const nextDone = Math.min(prev.total, prev.done + 1)
              return {
                ...prev,
                done: nextDone,
                currentName: res.name || prev.currentName,
              }
            })
          }
        }
      } else if (ev.type === 'clash.subscription_synced') {
        shouldRefreshSubs = true
        shouldRefreshNodes = true
      }
    }

    if (nodeResults.length > 0) {
      const byId = new Map<string, ClashNodeTestResult>()
      nodeResults.forEach((r) => {
        if (r.node_id) byId.set(r.node_id, r)
      })
      setNodes((prev) =>
        prev.map((n) => {
          const hit = byId.get(n.id)
          return hit ? applyTestResultToNode(n, hit) : n
        }),
      )
      setTestingNodeIds((prev) => {
        let changed = false
        const next = { ...prev }
        byId.forEach((_, nid) => {
          if (next[nid]) {
            delete next[nid]
            changed = true
          }
        })
        return changed ? next : prev
      })
    }

    if (shouldRefreshSubs) loadSubscriptions()
    if (shouldRefreshNodes) loadNodes()
  }, [liveEvents, loadSubscriptions, loadNodes])

  const subMap = useMemo(() => {
    const map = new Map<string, ClashSubscription>()
    subs.forEach((s) => map.set(s.id, s))
    return map
  }, [subs])

  const protocolOptions = useMemo(() => {
    const set = new Set<string>(protocolsInfo?.protocols ?? [])
    nodes.forEach((n) => set.add(n.protocol))
    return Array.from(set).sort()
  }, [protocolsInfo, nodes])

  const sortedNodes = useMemo(() => {
    if (sortBy === 'speed') {
      return [...nodes].sort((a, b) => {
        if (Boolean(a.available) !== Boolean(b.available)) return a.available === true ? -1 : 1
        return (b.speed_mbps || 0) - (a.speed_mbps || 0)
      })
    }
    if (sortBy === 'latency') {
      return [...nodes].sort((a, b) => {
        if (Boolean(a.available) !== Boolean(b.available)) return a.available === true ? -1 : 1
        const la = a.latency_ms > 0 ? a.latency_ms : Number.MAX_SAFE_INTEGER
        const lb = b.latency_ms > 0 ? b.latency_ms : Number.MAX_SAFE_INTEGER
        return la - lb
      })
    }
    return nodes
  }, [nodes, sortBy])

  const topRanks = useMemo(() => {
    const candidates = nodes.filter((n) => n.available === true)
    const ranked =
      sortBy === 'latency'
        ? [...candidates].sort((a, b) => (a.latency_ms || 9999) - (b.latency_ms || 9999))
        : [...candidates].sort((a, b) => (b.speed_mbps || 0) - (a.speed_mbps || 0))
    const map = new Map<string, number>()
    ranked.slice(0, 3).forEach((node, idx) => map.set(node.id, idx + 1))
    return map
  }, [nodes, sortBy])

  const maxSpeedMbps = useMemo(() => {
    const max = nodes.reduce((acc, n) => Math.max(acc, n.speed_mbps || 0), 0)
    return Math.max(max, 100)
  }, [nodes])

  const totalNodesSummary = useMemo(
    () => subs.reduce((acc, s) => acc + (s.node_count || 0), 0),
    [subs],
  )
  const availableNodesSummary = useMemo(
    () => subs.reduce((acc, s) => acc + (s.available_count || 0), 0),
    [subs],
  )
  const monitoredNodes = useMemo(
    () => nodes.filter((n) => Boolean(n.monitor_id)).length,
    [nodes],
  )

  const handleCopy = (id: string, text: string, label: string) => {
    navigator.clipboard?.writeText(text).catch(() => {})
    setCopiedId(id)
    pushToast(`已复制${label}`, undefined, 'info')
    if (copyTimerRef.current !== null) window.clearTimeout(copyTimerRef.current)
    copyTimerRef.current = window.setTimeout(() => {
      setCopiedId((curr) => (curr === id ? null : curr))
    }, 1600)
  }

  const runBatchTest = async (
    groups: { subscriptionId: string; nodeIds?: string[]; totalHint: number }[],
    mode: ScanMode,
    label: string,
  ) => {
    const total = groups.reduce((acc, g) => acc + g.totalHint, 0)
    if (groups.length === 0 || total === 0) {
      pushToast('没有可测速的节点', '请先导入订阅或调整筛选条件', 'warn')
      return
    }
    if (scanState.active) return

    stopQueueRef.current = false
    seenScanNodeIdsRef.current = new Set()
    const subIds = groups.map((g) => g.subscriptionId)
    setScanState({
      active: true,
      mode,
      label,
      done: 0,
      total,
      currentName: '正在启动 Mihomo 探测队列...',
      subIds,
    })

    const checkSpeed = mode === 'speed' || mode === 'both'
    const concurrency = mode === 'latency' ? 10 : 4
    let testedTotal = 0
    let availTotal = 0
    let failedBatches = 0

    try {
      for (const grp of groups) {
        if (stopQueueRef.current) break
        if (grp.nodeIds && grp.nodeIds.length > 0) {
          setTestingNodeIds((prev) => {
            const next = { ...prev }
            grp.nodeIds!.forEach((nid) => {
              next[nid] = true
            })
            return next
          })
        }
        try {
          const res = await api.testClashSubscription(grp.subscriptionId, {
            node_ids: grp.nodeIds && grp.nodeIds.length > 0 ? grp.nodeIds : undefined,
            check_speed: checkSpeed,
            check_exit_ip: true,
            concurrency,
          })
          testedTotal += res.total ?? 0
          availTotal += res.available ?? 0
          const byId = new Map<string, ClashNodeTestResult>()
          ;(res.items ?? []).forEach((item) => {
            if (item.node_id) {
              byId.set(item.node_id, item)
              seenScanNodeIdsRef.current.add(item.node_id)
            }
          })
          setNodes((prev) =>
            prev.map((n) => {
              const hit = byId.get(n.id)
              return hit ? applyTestResultToNode(n, hit) : n
            }),
          )
          setScanState((prev) => ({
            ...prev,
            done: Math.min(prev.total, Math.max(prev.done, seenScanNodeIdsRef.current.size)),
          }))
        } catch (err) {
          failedBatches += 1
          const info = errInfo(err)
          pushToast(`${label}部分失败`, info.message, 'error')
        } finally {
          if (grp.nodeIds && grp.nodeIds.length > 0) {
            setTestingNodeIds((prev) => {
              const next = { ...prev }
              grp.nodeIds!.forEach((nid) => {
                delete next[nid]
              })
              return next
            })
          }
        }
      }

      if (stopQueueRef.current) {
        pushToast('已停止后续订阅批次', `已完成 ${testedTotal} 个节点，可用 ${availTotal} 个`, 'info')
      } else if (failedBatches === 0) {
        pushToast(
          `${label}已完成`,
          `共测速 ${testedTotal} 个节点 · 可用 ${availTotal} 个`,
          'success',
        )
      }
      await loadSubscriptions()
    } finally {
      setTestingNodeIds({})
      setScanState({ active: false, mode, label: '', done: 0, total: 0, currentName: '', subIds: [] })
    }
  }

  const handleBatchFiltered = (mode: ScanMode, label: string) => {
    const bySub = new Map<string, string[]>()
    sortedNodes.forEach((n) => {
      const list = bySub.get(n.subscription_id) ?? []
      list.push(n.id)
      bySub.set(n.subscription_id, list)
    })
    const groups = Array.from(bySub.entries()).map(([subscriptionId, nodeIds]) => ({
      subscriptionId,
      nodeIds,
      totalHint: nodeIds.length,
    }))
    runBatchTest(groups, mode, label)
  }

  const handleSyncSub = async (sub: ClashSubscription) => {
    if (sub.source_type !== 'url') {
      setResyncSub(sub)
      setResyncContent('')
      setResyncError(null)
      return
    }
    if (syncingSubIds[sub.id]) return
    setSyncingSubIds((prev) => ({ ...prev, [sub.id]: true }))
    try {
      const res = await api.syncClashSubscription(sub.id)
      if (res.subscription) {
        setSubs((prev) => prev.map((s) => (s.id === sub.id ? res.subscription : s)))
      } else {
        await loadSubscriptions()
      }
      await loadNodes()
      pushToast(
        `订阅「${sub.name}」同步成功`,
        `新增 ${res.added} · 更新 ${res.updated} · 移除 ${res.removed}`,
        'success',
      )
    } catch (err) {
      const info = errInfo(err)
      pushToast(
        `同步「${sub.name}」失败`,
        info.code ? `[${info.code}] ${info.message}` : info.message,
        'error',
      )
      await loadSubscriptions()
    } finally {
      setSyncingSubIds((prev) => {
        const next = { ...prev }
        delete next[sub.id]
        return next
      })
    }
  }

  const handleResyncPastedSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!resyncSub) return
    if (!resyncContent.trim()) {
      setResyncError({ message: '请粘贴最新 YAML 或 URI 列表内容' })
      return
    }
    setResyncBusy(true)
    setResyncError(null)
    try {
      const res = await api.syncClashSubscription(resyncSub.id, resyncContent.trim())
      if (res.subscription) {
        setSubs((prev) => prev.map((s) => (s.id === resyncSub.id ? res.subscription : s)))
      } else {
        await loadSubscriptions()
      }
      await loadNodes()
      pushToast(
        `订阅「${resyncSub.name}」已更新`,
        `新增 ${res.added} · 更新 ${res.updated} · 移除 ${res.removed}`,
        'success',
      )
      setResyncSub(null)
      setResyncContent('')
    } catch (err) {
      const info = errInfo(err)
      setResyncError(info)
    } finally {
      setResyncBusy(false)
    }
  }

  const handleConfirmDeleteSub = async () => {
    if (!deletingSub) return
    setDeletingSubBusy(true)
    try {
      await api.deleteClashSubscription(deletingSub.id)
      const removedId = deletingSub.id
      setSubs((prev) => prev.filter((s) => s.id !== removedId))
      setNodes((prev) => prev.filter((n) => n.subscription_id !== removedId))
      if (subFilter === removedId) setSubFilter('all')
      pushToast('已删除订阅', deletingSub.name, 'info')
      setDeletingSub(null)
    } catch (err) {
      const info = errInfo(err)
      pushToast('删除订阅失败', info.message, 'error')
    } finally {
      setDeletingSubBusy(false)
    }
  }

  const handleConfirmDeleteNode = async () => {
    if (!deletingNode) return
    setDeletingNodeBusy(true)
    try {
      await api.deleteClashNode(deletingNode.id)
      setNodes((prev) => prev.filter((n) => n.id !== deletingNode.id))
      if (expandedNodeId === deletingNode.id) setExpandedNodeId(null)
      await loadSubscriptions()
      pushToast('已删除节点', deletingNode.name, 'info')
      setDeletingNode(null)
    } catch (err) {
      const info = errInfo(err)
      pushToast('删除节点失败', info.message, 'error')
    } finally {
      setDeletingNodeBusy(false)
    }
  }

  const handleSingleTest = async (node: ClashNode) => {
    if (testingNodeIds[node.id]) return
    setTestingNodeIds((prev) => ({ ...prev, [node.id]: true }))
    try {
      const res = await api.testClashNode(node.id, {
        check_speed: true,
        check_exit_ip: true,
      })
      setNodes((prev) => prev.map((item) => (item.id === node.id ? applyTestResultToNode(item, res) : item)))
      await loadSubscriptions()
      if (res.available) {
        const speedPart = typeof res.speed_mbps === 'number' && res.speed_mbps > 0
          ? ` · 下行 ${res.speed_mbps.toFixed(1)} Mbps`
          : res.speed_error
            ? ` · 测速失败: ${res.speed_error}`
            : ''
        pushToast(
          `${node.name} 测速完成`,
          `延迟 ${formatLatency(res.latency_ms, true)}${speedPart}${res.exit_ip ? ` · 出口 ${res.exit_ip}` : ''}`,
          'success',
        )
      } else {
        pushToast(`${node.name} 探测不可用`, res.error_msg || '握手或连通性探测超时', 'warn')
      }
    } catch (err) {
      const info = errInfo(err)
      pushToast(`${node.name} 测速请求失败`, info.message, 'error')
    } finally {
      setTestingNodeIds((prev) => {
        const next = { ...prev }
        delete next[node.id]
        return next
      })
    }
  }

  const openPromoteModal = async (node: ClashNode) => {
    setPromoteNode(node)
    setPromoteName(node.name)
    setPromoteInterval('120')
    setPromoteMaxLatency('500')
    setPromoteCheckSpeed(false)
    setPromoteMinSpeed('5')
    setPromoteFailOnSlow(false)
    setPromoteCheckExitIP(true)
    setPromoteGroupId('')
    setPromoteHostNodeId('')
    setPromoteError(null)
    try {
      const [gRes, nRes] = await Promise.allSettled([api.listGroups(), api.listNodes()])
      if (gRes.status === 'fulfilled') setPromoteGroups(gRes.value.items ?? [])
      if (nRes.status === 'fulfilled') setPromoteHostNodes(nRes.value.items ?? [])
    } catch {
      // ignore dropdown preload error
    }
  }

  const handlePromoteSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!promoteNode) return
    setPromoteBusy(true)
    setPromoteError(null)
    try {
      const payload: Record<string, any> = {
        name: promoteName.trim() || promoteNode.name,
        interval_sec: Math.max(10, Number(promoteInterval) || 120),
        max_latency_ms: Math.max(0, Number(promoteMaxLatency) || 500),
        check_speed: promoteCheckSpeed,
        check_exit_ip: promoteCheckExitIP,
      }
      if (promoteCheckSpeed) {
        payload.min_speed_mbps = Math.max(0, Number(promoteMinSpeed) || 0)
        payload.fail_on_slow = promoteFailOnSlow
      }
      if (promoteGroupId) payload.group_id = promoteGroupId
      if (promoteHostNodeId) payload.node_id = promoteHostNodeId

      const monitor = await api.promoteClashNode(promoteNode.id, payload)
      setNodes((prev) =>
        prev.map((n) => (n.id === promoteNode.id ? { ...n, monitor_id: monitor.id } : n)),
      )
      pushToast(
        `已转为持续监控 · ${monitor.name}`,
        `周期 ${monitor.interval_sec}s · 监控项 ID ${monitor.id.slice(0, 8)}`,
        'success',
      )
      setPromoteNode(null)
    } catch (err) {
      setPromoteError(errInfo(err))
    } finally {
      setPromoteBusy(false)
    }
  }

  const handleImportSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    setImportError(null)
    const name = importName.trim()
    if (!name) {
      setImportError({ code: 'invalid_input', message: '请填写订阅名称' })
      return
    }

    const payload: Record<string, any> = {
      name,
      source_type: importTab,
    }

    if (importTab === 'url') {
      const url = importUrl.trim()
      if (!url) {
        setImportError({ code: 'invalid_input', message: '请填写远程订阅地址 URL' })
        return
      }
      payload.url = url
      if (importUserAgent.trim()) payload.user_agent = importUserAgent.trim()
      payload.sync_interval_min = Math.max(0, Number(importInterval) || 0)
      const parsedHeaders = parseHeadersInput(importHeaders)
      if (parsedHeaders.error) {
        setImportError({ code: 'invalid_input', message: parsedHeaders.error })
        return
      }
      if (parsedHeaders.headers) payload.headers = parsedHeaders.headers
    } else if (importTab === 'yaml') {
      if (!importYaml.trim()) {
        setImportError({ code: 'invalid_input', message: '请粘贴 Clash YAML 内容' })
        return
      }
      payload.content = importYaml.trim()
    } else {
      if (!importUriList.trim()) {
        setImportError({ code: 'invalid_input', message: '请粘贴 Base64 或节点 URI 列表' })
        return
      }
      payload.content = importUriList.trim()
    }

    if (importTestUrl.trim()) payload.test_url = importTestUrl.trim()
    if (importSpeedUrl.trim()) payload.speed_test_url = importSpeedUrl.trim()
    if (importSpeedMaxMB.trim()) {
      const mb = Number(importSpeedMaxMB)
      if (Number.isFinite(mb) && mb > 0) {
        payload.speed_max_bytes = Math.round(mb * 1024 * 1024)
      }
    }
    if (importSpeedMaxSec.trim()) {
      const sec = Number(importSpeedMaxSec)
      if (Number.isFinite(sec) && sec > 0) {
        payload.speed_max_duration_sec = Math.round(sec)
      }
    }

    setImportBusy(true)
    try {
      const res = await api.createClashSubscription(payload)
      setShowImportModal(false)
      setImportName('')
      setImportUrl('')
      setImportYaml('')
      setImportUriList('')
      setImportHeaders('')
      setImportError(null)
      await loadSubscriptions()
      if (res.subscription?.id) {
        setSubFilter(res.subscription.id)
      } else {
        await loadNodes()
      }
      pushToast(
        `已导入订阅「${res.subscription?.name || name}」`,
        `新增 ${res.added} 个节点 · 更新 ${res.updated} · 移除 ${res.removed}`,
        'success',
      )
    } catch (err) {
      const info = errInfo(err)
      setImportError(info)
    } finally {
      setImportBusy(false)
    }
  }

  const handleQuickTestSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    setQuickError(null)
    setQuickResult(null)
    const raw = quickInput.trim()
    if (!raw) {
      setQuickError({ code: 'invalid_input', message: '请输入节点 share URI 或代理 JSON 配置' })
      return
    }

    const payload: Record<string, any> = {
      check_speed: quickCheckSpeed,
      check_exit_ip: quickCheckExitIP,
    }
    if (quickTestUrl.trim()) payload.test_url = quickTestUrl.trim()

    if (quickMode === 'json' || raw.startsWith('{')) {
      try {
        const obj = JSON.parse(raw)
        if (!obj || typeof obj !== 'object' || Array.isArray(obj)) {
          setQuickError({ code: 'invalid_proxy', message: 'JSON 代理配置必须为对象（如 {"type":"vless",...}）' })
          return
        }
        payload.proxy = obj
      } catch (err) {
        setQuickError({
          code: 'invalid_json',
          message: `JSON 解析失败：${err instanceof Error ? err.message : String(err)}`,
        })
        return
      }
    } else {
      payload.proxy_uri = raw
    }

    setQuickTesting(true)
    try {
      const res = await api.testClashAdHoc(payload)
      setQuickResult(res)
    } catch (err) {
      setQuickError(errInfo(err))
    } finally {
      setQuickTesting(false)
    }
  }

  const scanPercent = scanState.total > 0 ? Math.round((scanState.done / scanState.total) * 100) : 0
  const isInitialEmpty = !loadingSubs && subs.length === 0 && !loadError
  const defaultSpeedMB = protocolsInfo?.default_speed_max_bytes
    ? Math.round(protocolsInfo.default_speed_max_bytes / (1024 * 1024))
    : undefined

  return (
    <div className="space-y-5">
      {/* Top Action Strip */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2">
          <div className="surface-elevated inline-flex items-center gap-2 px-3 py-1.5 text-xs">
            <span style={{ color: 'var(--ink-muted)' }}>订阅源</span>
            <span className="font-mono-num font-semibold" style={{ color: 'var(--ink-primary)' }}>
              {subs.length}
            </span>
          </div>
          <div className="surface-elevated inline-flex items-center gap-2 px-3 py-1.5 text-xs">
            <span style={{ color: 'var(--ink-muted)' }}>可用节点</span>
            <span className="font-mono-num font-semibold" style={{ color: 'var(--accent-ink)' }}>
              {availableNodesSummary}
            </span>
            <span className="font-mono-num" style={{ color: 'var(--ink-muted)' }}>
              / {totalNodesSummary}
            </span>
          </div>
          <div className="surface-elevated inline-flex items-center gap-2 px-3 py-1.5 text-xs">
            <span style={{ color: 'var(--ink-muted)' }}>当前列表已监控</span>
            <span className="font-mono-num font-semibold" style={{ color: 'var(--purple)' }}>
              {monitoredNodes}
            </span>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <Button
            variant="ghost"
            size="sm"
            onClick={() => {
              loadSubscriptions()
              loadNodes()
            }}
            disabled={loadingSubs || loadingNodes}
            className="whitespace-nowrap"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loadingSubs || loadingNodes ? 'animate-spin' : ''}`} />
            刷新
          </Button>
          <Button
            variant="secondary"
            size="sm"
            onClick={() => {
              setQuickError(null)
              setQuickResult(null)
              setShowQuickModal(true)
            }}
            className="whitespace-nowrap"
          >
            <Zap className="h-3.5 w-3.5" style={{ color: 'var(--warn)' }} />
            免保存快速测速
          </Button>
          <Button
            variant="primary"
            size="sm"
            onClick={() => {
              setImportError(null)
              setShowImportModal(true)
            }}
            className="whitespace-nowrap"
          >
            <Plus className="h-3.5 w-3.5" />
            导入订阅
          </Button>
        </div>
      </div>

      {/* Load error banner */}
      {loadError && (
        <div
          className="surface-card flex flex-wrap items-center justify-between gap-3 px-4 py-3 text-xs"
          style={{
            borderColor: 'color-mix(in srgb, var(--danger) 35%, transparent)',
            background: 'var(--danger-soft)',
            color: 'var(--danger)',
          }}
        >
          <div className="flex items-center gap-2">
            <AlertTriangle className="h-4 w-4 shrink-0" />
            <span>加载 Clash 数据失败：{loadError}</span>
          </div>
          <Button
            variant="secondary"
            size="sm"
            onClick={() => {
              loadSubscriptions()
              loadNodes()
            }}
          >
            重试
          </Button>
        </div>
      )}

      {/* Initial Loading State */}
      {loadingSubs && subs.length === 0 ? (
        <div className="surface-card flex items-center justify-center gap-2 py-16 text-xs" style={{ color: 'var(--ink-muted)' }}>
          <Loader2 className="h-4 w-4 animate-spin text-emerald-400" />
          正在加载 Clash 订阅与节点...
        </div>
      ) : isInitialEmpty ? (
        /* Crisp Empty State */
        <div className="surface-card flex flex-col items-center justify-center px-6 py-16 text-center">
          <div
            className="flex h-12 w-12 items-center justify-center rounded-2xl"
            style={{ background: 'var(--purple-soft)', color: 'var(--purple)' }}
          >
            <Globe2 className="h-6 w-6" />
          </div>
          <h3 className="mt-4 text-[15px] font-semibold tracking-tight" style={{ color: 'var(--ink-primary)' }}>
            尚未导入任何 Clash / Mihomo 订阅
          </h3>
          <p className="mt-1.5 max-w-md text-xs leading-relaxed" style={{ color: 'var(--ink-muted)' }}>
            支持导入远程订阅链接（自动解析 <code className="font-mono-num">subscription-userinfo</code> 流量与到期时间）、直接粘贴 Clash YAML 或 Base64 / 协议 URI 列表，也可直接进行免保存单节点测速。
          </p>
          <div className="mt-5 flex flex-wrap items-center justify-center gap-2.5">
            <Button
              variant="primary"
              size="sm"
              onClick={() => {
                setImportError(null)
                setShowImportModal(true)
              }}
            >
              <Plus className="h-3.5 w-3.5" />
              导入第一个订阅
            </Button>
            <Button
              variant="secondary"
              size="sm"
              onClick={() => {
                setQuickError(null)
                setQuickResult(null)
                setShowQuickModal(true)
              }}
            >
              <Zap className="h-3.5 w-3.5" style={{ color: 'var(--warn)' }} />
              免保存快速测速
            </Button>
          </div>
        </div>
      ) : (
        <>
          {/* Subscription Cards Row */}
          {subs.length > 0 && (
            <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
              {subs.map((sub) => {
                const badge = sourceBadgeMeta(sub.source_type)
                const usedBytes = (sub.upload_bytes || 0) + (sub.download_bytes || 0)
                const hasQuota = (sub.total_bytes || 0) > 0
                const usedPct = hasQuota ? Math.min(100, (usedBytes / sub.total_bytes) * 100) : 0
                const upPct = hasQuota ? Math.min(100, ((sub.upload_bytes || 0) / sub.total_bytes) * 100) : 0
                const downPct = hasQuota ? Math.min(100 - upPct, ((sub.download_bytes || 0) / sub.total_bytes) * 100) : 0
                const isSyncing = Boolean(syncingSubIds[sub.id])
                const isSelected = subFilter === sub.id
                const syncFailed = sub.last_sync_status === 'failed'

                return (
                  <div
                    key={sub.id}
                    className="surface-card flex flex-col justify-between p-4 transition sm:p-5"
                    style={{
                      borderColor: isSelected ? 'color-mix(in srgb, var(--accent) 45%, transparent)' : undefined,
                    }}
                  >
                    <div>
                      <div className="flex flex-wrap items-start justify-between gap-2">
                        <div className="min-w-0 flex-1">
                          <div className="flex flex-wrap items-center gap-2">
                            <button
                              type="button"
                              onClick={() => setSubFilter((curr) => (curr === sub.id ? 'all' : sub.id))}
                              className="cursor-pointer truncate text-[15px] font-semibold tracking-tight hover:underline"
                              style={{ color: 'var(--ink-primary)' }}
                              title="点击筛选此订阅下的节点"
                            >
                              {sub.name}
                            </button>
                            <span
                              className="font-mono-num rounded-md px-1.5 py-0.5 text-[10px] font-semibold tracking-wide"
                              style={{ color: badge.color, background: badge.bg }}
                            >
                              {badge.label}
                            </span>
                            {isSelected && (
                              <span
                                className="rounded-full px-2 py-0.5 text-[10px] font-medium"
                                style={{ background: 'var(--accent-soft)', color: 'var(--accent-ink)' }}
                              >
                                已筛选
                              </span>
                            )}
                            {syncFailed && (
                              <span
                                className="rounded-full px-2 py-0.5 text-[10px] font-medium"
                                style={{ background: 'var(--danger-soft)', color: 'var(--danger)' }}
                                title={sub.last_sync_error || '上次同步失败'}
                              >
                                同步异常
                              </span>
                            )}
                          </div>
                          <div
                            className="font-mono-num mt-1 flex items-center gap-1.5 truncate text-[11px]"
                            style={{ color: 'var(--ink-muted)' }}
                          >
                            <Link2 className="h-3 w-3 shrink-0" />
                            <span className="truncate">
                              {sub.source_type === 'url'
                                ? sub.url_masked || '远程订阅 URL'
                                : sub.source_type === 'yaml'
                                  ? '本地粘贴 Clash YAML'
                                  : '本地粘贴 URI / Base64 列表'}
                            </span>
                          </div>
                        </div>

                        <div className="text-right">
                          <div className="font-mono-num text-[15px] font-semibold" style={{ color: 'var(--ink-primary)' }}>
                            <span style={{ color: 'var(--accent-ink)' }}>{sub.available_count ?? 0}</span>
                            <span className="mx-0.5 text-xs font-normal" style={{ color: 'var(--ink-muted)' }}>
                              /
                            </span>
                            <span>{sub.node_count ?? 0}</span>
                          </div>
                          <div className="text-[10px]" style={{ color: 'var(--ink-muted)' }}>
                            可用 / 节点数
                          </div>
                        </div>
                      </div>

                      {/* Real subscription-userinfo segmented traffic bar */}
                      {hasQuota ? (
                        <div className="surface-elevated mt-3.5 p-3">
                          <div className="flex flex-wrap items-center justify-between gap-2 text-[11px]">
                            <span className="font-medium" style={{ color: 'var(--ink-secondary)' }}>
                              流量使用进度
                            </span>
                            <span className="font-mono-num font-semibold" style={{ color: 'var(--ink-primary)' }}>
                              {formatBytes(usedBytes)} / {formatBytes(sub.total_bytes)} ·{' '}
                              <span style={{ color: usedPct > 85 ? 'var(--danger)' : 'var(--accent-ink)' }}>
                                {usedPct.toFixed(1)}%
                              </span>
                            </span>
                          </div>
                          <div
                            className="mt-2 flex h-2 w-full overflow-hidden rounded-full"
                            style={{ background: 'rgba(148, 163, 184, 0.16)' }}
                          >
                            <div
                              className="h-full transition-all duration-500"
                              style={{ width: `${upPct}%`, background: 'var(--info)' }}
                              title={`上行 ${formatBytes(sub.upload_bytes || 0)}`}
                            />
                            <div
                              className="h-full transition-all duration-500"
                              style={{ width: `${downPct}%`, background: 'var(--accent)' }}
                              title={`下行 ${formatBytes(sub.download_bytes || 0)}`}
                            />
                          </div>
                          <div
                            className="mt-2 flex flex-wrap items-center gap-x-4 gap-y-1 text-[10px]"
                            style={{ color: 'var(--ink-muted)' }}
                          >
                            <span className="inline-flex items-center gap-1.5">
                              <span className="h-1.5 w-1.5 rounded-full" style={{ background: 'var(--info)' }} />
                              <Upload className="h-2.5 w-2.5" />
                              上行{' '}
                              <strong className="font-mono-num font-medium" style={{ color: 'var(--ink-secondary)' }}>
                                {formatBytes(sub.upload_bytes || 0)}
                              </strong>
                            </span>
                            <span className="inline-flex items-center gap-1.5">
                              <span className="h-1.5 w-1.5 rounded-full" style={{ background: 'var(--accent)' }} />
                              <Download className="h-2.5 w-2.5" />
                              下行{' '}
                              <strong className="font-mono-num font-medium" style={{ color: 'var(--ink-secondary)' }}>
                                {formatBytes(sub.download_bytes || 0)}
                              </strong>
                            </span>
                            <span className="font-mono-num ml-auto">
                              剩余 {formatBytes(Math.max(0, sub.total_bytes - usedBytes))}
                            </span>
                          </div>
                        </div>
                      ) : (
                        <div
                          className="surface-elevated mt-3.5 flex items-center justify-between gap-2 px-3 py-2.5 text-[11px]"
                          style={{ color: 'var(--ink-muted)' }}
                        >
                          <span className="inline-flex items-center gap-1.5">
                            <Shield className="h-3.5 w-3.5 shrink-0" style={{ color: 'var(--purple)' }} />
                            {sub.source_type === 'url'
                              ? '未返回 subscription-userinfo 流量头'
                              : '本地托管静态节点配置 · 无流量配额头'}
                          </span>
                          <span className="font-mono-num shrink-0 font-medium" style={{ color: 'var(--ink-secondary)' }}>
                            {sub.source_type.toUpperCase()}
                          </span>
                        </div>
                      )}

                      {syncFailed && sub.last_sync_error && (
                        <div
                          className="mt-2.5 rounded-lg px-2.5 py-1.5 text-[11px]"
                          style={{ background: 'var(--danger-soft)', color: 'var(--danger)' }}
                        >
                          {sub.last_sync_error}
                        </div>
                      )}
                    </div>

                    <div className="hairline-t mt-3.5 flex flex-wrap items-center justify-between gap-2 pt-3">
                      <div
                        className="flex flex-wrap items-center gap-x-3.5 gap-y-1 text-[11px]"
                        style={{ color: 'var(--ink-muted)' }}
                      >
                        <span className="inline-flex items-center gap-1">
                          <Clock className="h-3 w-3" />
                          同步：{formatRelativeTime(sub.last_sync_at)}
                        </span>
                        <span className="inline-flex items-center gap-1">
                          <RefreshCw className="h-3 w-3" />
                          {sub.sync_interval_min > 0 ? `每 ${sub.sync_interval_min} 分钟` : '手动同步'}
                        </span>
                        <span className="font-mono-num inline-flex items-center gap-1">
                          <Timer className="h-3 w-3" />
                          到期：{formatExpireDate(sub.expire_at)}
                        </span>
                      </div>

                      <div className="flex items-center gap-1.5 whitespace-nowrap">
                        <Button
                          variant="secondary"
                          size="sm"
                          onClick={() => handleSyncSub(sub)}
                          disabled={isSyncing}
                          className="whitespace-nowrap"
                        >
                          <RefreshCw className={`h-3 w-3 ${isSyncing ? 'animate-spin' : ''}`} />
                          {isSyncing ? '同步中' : sub.source_type === 'url' ? '同步' : '更新内容'}
                        </Button>
                        <Button
                          variant="ghost"
                          size="sm"
                          disabled={scanState.active || (sub.node_count ?? 0) === 0}
                          onClick={() =>
                            runBatchTest(
                              [{ subscriptionId: sub.id, totalHint: sub.node_count || 0 }],
                              'both',
                              `${sub.name} 全部测速`,
                            )
                          }
                          className="whitespace-nowrap"
                          style={{
                            background: 'var(--accent-soft)',
                            color: 'var(--accent-ink)',
                            border: '1px solid color-mix(in srgb, var(--accent) 26%, transparent)',
                          }}
                        >
                          <Gauge className="h-3 w-3" />
                          全部测速
                        </Button>
                        <button
                          type="button"
                          onClick={() => setDeletingSub(sub)}
                          title="删除订阅"
                          className="flex h-7 w-7 shrink-0 cursor-pointer items-center justify-center rounded-lg transition hover:brightness-125"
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
                  </div>
                )
              })}
            </div>
          )}

          {/* Supported Protocols Ribbon */}
          {protocolsInfo?.protocols && protocolsInfo.protocols.length > 0 && (
            <div className="surface-card flex flex-wrap items-center gap-1.5 px-3.5 py-2.5">
              <span
                className="font-mono-num mr-1.5 inline-flex items-center gap-1.5 rounded-md px-2 py-0.5 text-[10px] font-semibold tracking-wide"
                style={{
                  background: 'var(--purple-soft)',
                  color: 'var(--purple)',
                  border: '1px solid color-mix(in srgb, var(--purple) 26%, transparent)',
                }}
              >
                <Sparkles className="h-3 w-3" />
                Mihomo · {protocolsInfo.protocols.length} 协议
              </span>
              {protocolsInfo.protocols.map((proto) => (
                <button
                  key={proto}
                  type="button"
                  onClick={() => setProtocolFilter((curr) => (curr === proto ? 'all' : proto))}
                  className="font-mono-num cursor-pointer rounded-md px-1.5 py-0.5 text-[10px] font-medium uppercase transition hover:brightness-125"
                  style={{
                    background: protocolFilter === proto ? 'var(--purple-soft)' : 'var(--bg-elevated)',
                    color: protocolFilter === proto ? 'var(--purple)' : 'var(--ink-secondary)',
                    border:
                      protocolFilter === proto
                        ? '1px solid color-mix(in srgb, var(--purple) 36%, transparent)'
                        : '1px solid var(--border-subtle)',
                  }}
                >
                  {proto}
                </button>
              ))}
            </div>
          )}

          {/* Filter & Sort Toolbar + Table Card */}
          <div className="surface-card overflow-hidden">
            <div className="hairline-b space-y-3 p-3.5 sm:p-4">
              <div className="flex flex-wrap items-center justify-between gap-2.5">
                <div className="flex flex-wrap items-center gap-2">
                  <div
                    className="flex items-center gap-1.5 rounded-lg px-2.5 py-1.5"
                    style={{ background: 'var(--bg-elevated)', border: '1px solid var(--border-subtle)' }}
                  >
                    <Search className="h-3.5 w-3.5 shrink-0" style={{ color: 'var(--ink-muted)' }} />
                    <input
                      value={searchQuery}
                      onChange={(e) => setSearchQuery(e.target.value)}
                      placeholder="搜索节点名、域名、出口 IP..."
                      className="w-40 bg-transparent text-xs outline-none placeholder:text-slate-500 sm:w-48"
                      style={{ color: 'var(--ink-primary)' }}
                    />
                    {searchQuery && (
                      <button
                        type="button"
                        onClick={() => setSearchQuery('')}
                        className="cursor-pointer opacity-70 hover:opacity-100"
                        style={{ color: 'var(--ink-muted)' }}
                      >
                        <X className="h-3 w-3" />
                      </button>
                    )}
                  </div>

                  <select
                    value={subFilter}
                    onChange={(e) => setSubFilter(e.target.value)}
                    className="cursor-pointer rounded-lg px-2.5 py-1.5 text-xs outline-none"
                    style={{
                      background: 'var(--bg-elevated)',
                      border: '1px solid var(--border-subtle)',
                      color: 'var(--ink-primary)',
                    }}
                  >
                    <option value="all">全部订阅 ({subs.length})</option>
                    {subs.map((s) => (
                      <option key={s.id} value={s.id}>
                        {s.name}
                      </option>
                    ))}
                  </select>

                  <select
                    value={protocolFilter}
                    onChange={(e) => setProtocolFilter(e.target.value)}
                    className="font-mono-num cursor-pointer rounded-lg px-2.5 py-1.5 text-xs outline-none"
                    style={{
                      background: 'var(--bg-elevated)',
                      border: '1px solid var(--border-subtle)',
                      color: 'var(--ink-primary)',
                    }}
                  >
                    <option value="all">全部协议</option>
                    {protocolOptions.map((p) => (
                      <option key={p} value={p}>
                        {p.toUpperCase()}
                      </option>
                    ))}
                  </select>

                  <button
                    type="button"
                    onClick={() => setOnlyAvailable((v) => !v)}
                    className="inline-flex cursor-pointer items-center gap-1.5 rounded-lg px-2.5 py-1.5 text-xs font-medium whitespace-nowrap transition"
                    style={{
                      background: onlyAvailable ? 'var(--accent-soft)' : 'var(--bg-elevated)',
                      color: onlyAvailable ? 'var(--accent-ink)' : 'var(--ink-secondary)',
                      border: onlyAvailable
                        ? '1px solid color-mix(in srgb, var(--accent) 32%, transparent)'
                        : '1px solid var(--border-subtle)',
                    }}
                  >
                    <CheckCircle2 className="h-3.5 w-3.5" />
                    仅看可用
                  </button>
                </div>

                <div className="flex flex-wrap items-center gap-2">
                  {scanState.active ? (
                    scanState.subIds.length > 1 ? (
                      <Button
                        variant="danger"
                        size="sm"
                        onClick={() => {
                          stopQueueRef.current = true
                        }}
                        className="whitespace-nowrap"
                      >
                        <Square className="h-3 w-3 fill-current" />
                        停止后续批次
                      </Button>
                    ) : (
                      <span
                        className="inline-flex items-center gap-1.5 rounded-lg px-2.5 py-1.5 text-xs font-medium whitespace-nowrap"
                        style={{ background: 'var(--info-soft)', color: 'var(--info)' }}
                      >
                        <Loader2 className="h-3 w-3 animate-spin" />
                        探测中...
                      </span>
                    )
                  ) : (
                    <>
                      <Button
                        variant="secondary"
                        size="sm"
                        disabled={sortedNodes.length === 0}
                        onClick={() => handleBatchFiltered('latency', '批量测延迟')}
                        className="whitespace-nowrap"
                      >
                        <Activity className="h-3.5 w-3.5" style={{ color: 'var(--info)' }} />
                        批量测延迟
                      </Button>
                      <Button
                        variant="primary"
                        size="sm"
                        disabled={sortedNodes.length === 0}
                        onClick={() => handleBatchFiltered('speed', '批量测下载速度')}
                        className="whitespace-nowrap"
                      >
                        <Download className="h-3.5 w-3.5" />
                        批量测下载速度
                      </Button>
                    </>
                  )}
                </div>
              </div>

              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-1.5">
                  <span className="mr-1 inline-flex items-center gap-1 text-[11px]" style={{ color: 'var(--ink-muted)' }}>
                    <SlidersHorizontal className="h-3 w-3" />
                    排序：
                  </span>
                  {(
                    [
                      { key: 'speed', label: '按速度 Mbps' },
                      { key: 'latency', label: '按延迟 ms' },
                      { key: 'default', label: '默认' },
                    ] as { key: SortKey; label: string }[]
                  ).map((opt) => {
                    const active = sortBy === opt.key
                    return (
                      <button
                        key={opt.key}
                        type="button"
                        onClick={() => setSortBy(opt.key)}
                        className="cursor-pointer rounded-md px-2.5 py-1 text-[11px] font-medium transition"
                        style={{
                          background: active ? 'var(--bg-active)' : 'transparent',
                          color: active ? 'var(--accent-ink)' : 'var(--ink-secondary)',
                          border: active
                            ? '1px solid color-mix(in srgb, var(--accent) 28%, transparent)'
                            : '1px solid transparent',
                        }}
                      >
                        {opt.label}
                      </button>
                    )
                  })}
                </div>

                <div className="font-mono-num text-[11px]" style={{ color: 'var(--ink-muted)' }}>
                  当前展示 {sortedNodes.length} 个节点
                  {subFilter !== 'all' || protocolFilter !== 'all' || debouncedQuery || onlyAvailable
                    ? `（已筛选，总计 ${totalNodesSummary}）`
                    : ''}
                </div>
              </div>

              {/* Animated Real-time Batch Scan Progress Bar fed by SSE */}
              {scanState.active && (
                <div
                  className="rounded-xl p-3"
                  style={{
                    background: 'var(--accent-soft)',
                    border: '1px solid color-mix(in srgb, var(--accent) 28%, transparent)',
                  }}
                >
                  <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                    <div className="flex min-w-0 items-center gap-2 font-medium" style={{ color: 'var(--accent-ink)' }}>
                      <Loader2 className="h-3.5 w-3.5 shrink-0 animate-spin" />
                      <span className="shrink-0">{scanState.label}进行中</span>
                      {scanState.currentName && (
                        <span className="truncate font-normal" style={{ color: 'var(--ink-secondary)' }}>
                          · {scanState.currentName}
                        </span>
                      )}
                    </div>
                    <span className="font-mono-num shrink-0 font-semibold" style={{ color: 'var(--accent-ink)' }}>
                      {scanState.done} / {scanState.total} ({scanPercent}%)
                    </span>
                  </div>
                  <div
                    className="mt-2 h-1.5 w-full overflow-hidden rounded-full"
                    style={{ background: 'color-mix(in srgb, var(--accent) 18%, transparent)' }}
                  >
                    <div
                      className="h-full rounded-full transition-all duration-200"
                      style={{ width: `${scanPercent}%`, background: 'var(--accent)' }}
                    />
                  </div>
                </div>
              )}
            </div>

            {/* Leaderboard Table */}
            <div className="overflow-x-auto">
              <table className="w-full min-w-[960px] border-collapse text-left">
                <thead>
                  <tr
                    className="hairline-b text-[11px] font-medium"
                    style={{ background: 'var(--bg-elevated)', color: 'var(--ink-muted)' }}
                  >
                    <th className="w-12 py-2.5 pl-4 pr-2 text-center">#</th>
                    <th className="py-2.5 px-3">节点名称 / 地址</th>
                    <th className="py-2.5 px-3">协议 / UDP</th>
                    <th className="py-2.5 px-3">状态</th>
                    <th className="py-2.5 px-3 text-right">延迟</th>
                    <th className="w-[210px] py-2.5 px-3">下载速度</th>
                    <th className="py-2.5 px-3">出口 IP</th>
                    <th className="py-2.5 pl-3 pr-4 text-right">操作</th>
                  </tr>
                </thead>
                <tbody>
                  {loadingNodes && sortedNodes.length === 0 ? (
                    <tr>
                      <td colSpan={8} className="py-12 text-center text-xs" style={{ color: 'var(--ink-muted)' }}>
                        <Loader2 className="mr-2 inline h-4 w-4 animate-spin text-emerald-400" />
                        正在加载节点列表...
                      </td>
                    </tr>
                  ) : sortedNodes.length === 0 ? (
                    <tr>
                      <td colSpan={8} className="py-12 text-center text-xs" style={{ color: 'var(--ink-muted)' }}>
                        未找到匹配的代理节点，请调整筛选条件或导入新订阅。
                      </td>
                    </tr>
                  ) : (
                    sortedNodes.map((node, index) => {
                      const rank = topRanks.get(node.id)
                      const rs = rank ? rankStyle(rank) : null
                      const isTesting = Boolean(testingNodeIds[node.id])
                      const isExpanded = expandedNodeId === node.id
                      const speedPct =
                        node.available === true && node.speed_mbps > 0
                          ? Math.min(100, (node.speed_mbps / maxSpeedMbps) * 100)
                          : 0
                      const latCol = latencyColor(node.latency_ms, node.available)
                      const subName = subMap.get(node.subscription_id)?.name

                      return (
                        <NodeRow
                          key={node.id}
                          node={node}
                          index={index}
                          rank={rank}
                          rs={rs}
                          isTesting={isTesting}
                          isExpanded={isExpanded}
                          speedPct={speedPct}
                          latCol={latCol}
                          subName={subName}
                          copiedId={copiedId}
                          canCreateMonitor={canCreateMonitor}
                          onToggleExpand={() =>
                            setExpandedNodeId((curr) => (curr === node.id ? null : node.id))
                          }
                          onTest={() => handleSingleTest(node)}
                          onPromote={() => openPromoteModal(node)}
                          onDelete={() => setDeletingNode(node)}
                          onCopy={handleCopy}
                        />
                      )
                    })
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </>
      )}

      {/* Quick Ad-hoc Test Modal */}
      {showQuickModal && (
        <ModalShell
          title="免保存快速测速"
          subtitle="粘贴单条 share URI（vless / ss / hy2 / trojan 等）或代理 JSON 对象，直接调用 Mihomo 探测"
          onClose={() => setShowQuickModal(false)}
        >
          <form onSubmit={handleQuickTestSubmit} className="space-y-4">
            <div
              className="grid grid-cols-2 gap-1 rounded-xl p-1"
              style={{ background: 'var(--bg-elevated)', border: '1px solid var(--border-subtle)' }}
            >
              {(
                [
                  { key: 'uri', label: '协议 URI' },
                  { key: 'json', label: 'Proxy JSON 对象' },
                ] as { key: 'uri' | 'json'; label: string }[]
              ).map((t) => {
                const active = quickMode === t.key
                return (
                  <button
                    key={t.key}
                    type="button"
                    onClick={() => {
                      setQuickMode(t.key)
                      setQuickError(null)
                    }}
                    className="cursor-pointer rounded-lg px-2 py-1.5 text-xs font-medium transition"
                    style={{
                      background: active ? 'var(--bg-surface)' : 'transparent',
                      color: active ? 'var(--ink-primary)' : 'var(--ink-muted)',
                      border: active ? '1px solid var(--border-subtle)' : '1px solid transparent',
                    }}
                  >
                    {t.label}
                  </button>
                )
              })}
            </div>

            <div>
              <label className="mb-1.5 block text-xs font-medium" style={{ color: 'var(--ink-secondary)' }}>
                {quickMode === 'uri' ? '单条节点 URI' : 'Clash Proxy JSON Mapping'}
              </label>
              <textarea
                value={quickInput}
                onChange={(e) => setQuickInput(e.target.value)}
                rows={4}
                placeholder={
                  quickMode === 'uri'
                    ? 'vless://uuid@host:443?security=reality&sni=example.com#Node'
                    : '{"name":"Test","type":"ss","server":"example.com","port":443,"cipher":"aes-128-gcm","password":"secret"}'
                }
                className="font-mono-num w-full rounded-xl p-3 text-xs leading-relaxed outline-none"
                style={{
                  background: 'var(--bg-elevated)',
                  border: '1px solid var(--border-strong)',
                  color: 'var(--ink-primary)',
                }}
              />
            </div>

            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div className="sm:col-span-2">
                <label className="mb-1.5 block text-[11px] font-medium" style={{ color: 'var(--ink-muted)' }}>
                  测速目标 URL（可选，默认 {protocolsInfo?.default_test_url || 'gstatic generate_204'}）
                </label>
                <input
                  value={quickTestUrl}
                  onChange={(e) => setQuickTestUrl(e.target.value)}
                  placeholder={protocolsInfo?.default_test_url || 'https://www.gstatic.com/generate_204'}
                  className="font-mono-num w-full rounded-lg px-3 py-1.5 text-xs outline-none"
                  style={{
                    background: 'var(--bg-elevated)',
                    border: '1px solid var(--border-subtle)',
                    color: 'var(--ink-primary)',
                  }}
                />
              </div>
              <label
                className="surface-elevated flex cursor-pointer items-center justify-between px-3 py-2 text-xs"
                style={{ color: 'var(--ink-primary)' }}
              >
                <span>同时测试下载速度</span>
                <input
                  type="checkbox"
                  checked={quickCheckSpeed}
                  onChange={(e) => setQuickCheckSpeed(e.target.checked)}
                  className="h-4 w-4 accent-emerald-500"
                />
              </label>
              <label
                className="surface-elevated flex cursor-pointer items-center justify-between px-3 py-2 text-xs"
                style={{ color: 'var(--ink-primary)' }}
              >
                <span>探测出口 IP</span>
                <input
                  type="checkbox"
                  checked={quickCheckExitIP}
                  onChange={(e) => setQuickCheckExitIP(e.target.checked)}
                  className="h-4 w-4 accent-emerald-500"
                />
              </label>
            </div>

            {quickError && <ErrorBox code={quickError.code} message={quickError.message} />}

            {quickResult && (
              <div
                className="surface-elevated space-y-3 p-3.5"
                style={{
                  borderColor: quickResult.available
                    ? 'color-mix(in srgb, var(--accent) 32%, transparent)'
                    : 'color-mix(in srgb, var(--danger) 32%, transparent)',
                }}
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    {quickResult.available ? (
                      <CheckCircle2 className="h-4 w-4" style={{ color: 'var(--accent-ink)' }} />
                    ) : (
                      <AlertCircle className="h-4 w-4" style={{ color: 'var(--danger)' }} />
                    )}
                    <span className="text-xs font-semibold" style={{ color: 'var(--ink-primary)' }}>
                      {quickResult.available ? `探测成功 · ${quickResult.name}` : `探测失败 · ${quickResult.name}`}
                    </span>
                    <ProtocolBadge type={quickResult.protocol} />
                  </div>
                  {typeof quickResult.status_code === 'number' && quickResult.status_code > 0 && (
                    <span className="font-mono-num text-[10px]" style={{ color: 'var(--ink-muted)' }}>
                      HTTP {quickResult.status_code}
                    </span>
                  )}
                </div>
                <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-4">
                  <MetricTile
                    label="延迟 RTT"
                    value={formatLatency(quickResult.latency_ms, quickResult.available)}
                    color={latencyColor(quickResult.latency_ms, quickResult.available)}
                  />
                  <MetricTile
                    label="下载速率"
                    value={
                      typeof quickResult.speed_mbps === 'number' && quickResult.speed_mbps > 0
                        ? `${quickResult.speed_mbps.toFixed(1)} Mbps`
                        : '—'
                    }
                    color="var(--info)"
                  />
                  <MetricTile
                    label="TTFB"
                    value={
                      typeof quickResult.ttfb_ms === 'number' && quickResult.ttfb_ms > 0
                        ? `${Math.round(quickResult.ttfb_ms)} ms`
                        : '—'
                    }
                    color="var(--purple)"
                  />
                  <MetricTile
                    label="出口 IP"
                    value={quickResult.exit_ip || '—'}
                    color="var(--ink-primary)"
                  />
                </div>
                <div className="font-mono-num flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px]" style={{ color: 'var(--ink-muted)' }}>
                  <span>目标：{quickResult.server}:{quickResult.port}</span>
                  {(quickResult.speed_bytes ?? 0) > 0 && (
                    <span>
                      采样：{formatBytes(quickResult.speed_bytes || 0)} / {(quickResult.speed_duration_sec || 0).toFixed(2)}s
                    </span>
                  )}
                </div>
                {(quickResult.error_msg || quickResult.speed_error) && (
                  <div
                    className="rounded-lg px-2.5 py-1.5 text-[11px]"
                    style={{ background: 'var(--danger-soft)', color: 'var(--danger)' }}
                  >
                    {quickResult.error_msg || `测速异常：${quickResult.speed_error}`}
                  </div>
                )}
              </div>
            )}

            <div className="flex items-center justify-end gap-2 pt-1">
              <Button type="button" variant="ghost" onClick={() => setShowQuickModal(false)}>
                关闭
              </Button>
              <Button type="submit" variant="primary" disabled={quickTesting || !quickInput.trim()}>
                {quickTesting ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Zap className="h-3.5 w-3.5" />}
                {quickTesting ? '正在通过 Mihomo 探测...' : '立即测速'}
              </Button>
            </div>
          </form>
        </ModalShell>
      )}

      {/* Import Subscription Modal */}
      {showImportModal && (
        <ModalShell
          title="导入 Clash / Mihomo 订阅"
          subtitle="支持远程订阅链接、直接粘贴 Clash YAML 或 Base64 / 协议 URI 批量解析"
          onClose={() => {
            if (!importBusy) setShowImportModal(false)
          }}
        >
          <form onSubmit={handleImportSubmit} className="space-y-4">
            <div
              className="grid grid-cols-3 gap-1 rounded-xl p-1"
              style={{ background: 'var(--bg-elevated)', border: '1px solid var(--border-subtle)' }}
            >
              {(
                [
                  { key: 'url', label: '订阅链接 URL' },
                  { key: 'yaml', label: '粘贴 Clash YAML' },
                  { key: 'uri_list', label: 'Base64 / URI 列表' },
                ] as { key: ImportTab; label: string }[]
              ).map((tab) => {
                const active = importTab === tab.key
                return (
                  <button
                    key={tab.key}
                    type="button"
                    onClick={() => {
                      setImportTab(tab.key)
                      setImportError(null)
                    }}
                    className="cursor-pointer rounded-lg px-2 py-1.5 text-xs font-medium transition"
                    style={{
                      background: active ? 'var(--bg-surface)' : 'transparent',
                      color: active ? 'var(--ink-primary)' : 'var(--ink-muted)',
                      border: active ? '1px solid var(--border-subtle)' : '1px solid transparent',
                    }}
                  >
                    {tab.label}
                  </button>
                )
              })}
            </div>

            <div>
              <label className="mb-1.5 block text-xs font-medium" style={{ color: 'var(--ink-secondary)' }}>
                订阅名称 *
              </label>
              <input
                value={importName}
                onChange={(e) => setImportName(e.target.value)}
                placeholder="例如：亚太 BGP 节点池"
                className="w-full rounded-lg px-3 py-2 text-xs outline-none"
                style={{
                  background: 'var(--bg-elevated)',
                  border: '1px solid var(--border-strong)',
                  color: 'var(--ink-primary)',
                }}
              />
            </div>

            {importTab === 'url' && (
              <>
                <div>
                  <label className="mb-1.5 block text-xs font-medium" style={{ color: 'var(--ink-secondary)' }}>
                    订阅地址 URL *
                  </label>
                  <input
                    value={importUrl}
                    onChange={(e) => setImportUrl(e.target.value)}
                    placeholder="https://sub.example.net/api/v1/client/subscribe?token=..."
                    className="font-mono-num w-full rounded-lg px-3 py-2 text-xs outline-none"
                    style={{
                      background: 'var(--bg-elevated)',
                      border: '1px solid var(--border-strong)',
                      color: 'var(--ink-primary)',
                    }}
                  />
                </div>
                <div>
                  <label className="mb-1.5 block text-[11px] font-medium" style={{ color: 'var(--ink-muted)' }}>
                    自定义请求头（可选，每行一条 Key: Value）
                  </label>
                  <textarea
                    value={importHeaders}
                    onChange={(e) => setImportHeaders(e.target.value)}
                    rows={2}
                    placeholder="Authorization: Bearer ..."
                    className="font-mono-num w-full rounded-lg px-3 py-2 text-xs outline-none"
                    style={{
                      background: 'var(--bg-elevated)',
                      border: '1px solid var(--border-subtle)',
                      color: 'var(--ink-primary)',
                    }}
                  />
                </div>
              </>
            )}

            {importTab === 'yaml' && (
              <div>
                <label className="mb-1.5 block text-xs font-medium" style={{ color: 'var(--ink-secondary)' }}>
                  Clash YAML 内容 *
                </label>
                <textarea
                  value={importYaml}
                  onChange={(e) => setImportYaml(e.target.value)}
                  rows={6}
                  placeholder={'proxies:\n  - name: Tokyo-01\n    type: vless\n    server: ...'}
                  className="font-mono-num w-full rounded-lg p-3 text-xs leading-relaxed outline-none"
                  style={{
                    background: 'var(--bg-elevated)',
                    border: '1px solid var(--border-strong)',
                    color: 'var(--ink-primary)',
                  }}
                />
              </div>
            )}

            {importTab === 'uri_list' && (
              <div>
                <label className="mb-1.5 block text-xs font-medium" style={{ color: 'var(--ink-secondary)' }}>
                  Base64 文本或每行一条节点 URI *
                </label>
                <textarea
                  value={importUriList}
                  onChange={(e) => setImportUriList(e.target.value)}
                  rows={6}
                  placeholder={'vless://...\nhy2://...\ntrojan://...'}
                  className="font-mono-num w-full rounded-lg p-3 text-xs leading-relaxed outline-none"
                  style={{
                    background: 'var(--bg-elevated)',
                    border: '1px solid var(--border-strong)',
                    color: 'var(--ink-primary)',
                  }}
                />
              </div>
            )}

            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div>
                <label className="mb-1.5 block text-[11px] font-medium" style={{ color: 'var(--ink-muted)' }}>
                  User-Agent（可选）
                </label>
                <input
                  value={importUserAgent}
                  onChange={(e) => setImportUserAgent(e.target.value)}
                  disabled={importTab !== 'url'}
                  placeholder={protocolsInfo?.default_user_agent || 'clash.meta/1.19'}
                  className="font-mono-num w-full rounded-lg px-3 py-1.5 text-xs outline-none disabled:opacity-50"
                  style={{
                    background: 'var(--bg-elevated)',
                    border: '1px solid var(--border-subtle)',
                    color: 'var(--ink-primary)',
                  }}
                />
              </div>
              <div>
                <label className="mb-1.5 block text-[11px] font-medium" style={{ color: 'var(--ink-muted)' }}>
                  自动同步周期
                </label>
                <select
                  value={importInterval}
                  onChange={(e) => setImportInterval(e.target.value)}
                  disabled={importTab !== 'url'}
                  className="w-full rounded-lg px-3 py-1.5 text-xs outline-none disabled:opacity-50"
                  style={{
                    background: 'var(--bg-elevated)',
                    border: '1px solid var(--border-subtle)',
                    color: 'var(--ink-primary)',
                  }}
                >
                  <option value="0">仅手动同步（或遵循订阅头）</option>
                  <option value="30">每 30 分钟</option>
                  <option value="60">每 60 分钟</option>
                  <option value="360">每 6 小时</option>
                  <option value="1440">每 24 小时</option>
                </select>
              </div>
            </div>

            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div>
                <label className="mb-1.5 block text-[11px] font-medium" style={{ color: 'var(--ink-muted)' }}>
                  自定义测延迟 URL（可选）
                </label>
                <input
                  value={importTestUrl}
                  onChange={(e) => setImportTestUrl(e.target.value)}
                  placeholder={protocolsInfo?.default_test_url || 'https://www.gstatic.com/generate_204'}
                  className="font-mono-num w-full rounded-lg px-3 py-1.5 text-xs outline-none"
                  style={{
                    background: 'var(--bg-elevated)',
                    border: '1px solid var(--border-subtle)',
                    color: 'var(--ink-primary)',
                  }}
                />
              </div>
              <div>
                <label className="mb-1.5 block text-[11px] font-medium" style={{ color: 'var(--ink-muted)' }}>
                  自定义下载测速 URL（可选）
                </label>
                <input
                  value={importSpeedUrl}
                  onChange={(e) => setImportSpeedUrl(e.target.value)}
                  placeholder={protocolsInfo?.default_speed_test_url || 'https://speed.cloudflare.com/__down?...'}
                  className="font-mono-num w-full rounded-lg px-3 py-1.5 text-xs outline-none"
                  style={{
                    background: 'var(--bg-elevated)',
                    border: '1px solid var(--border-subtle)',
                    color: 'var(--ink-primary)',
                  }}
                />
              </div>
              <div>
                <label className="mb-1.5 block text-[11px] font-medium" style={{ color: 'var(--ink-muted)' }}>
                  单节点测速流量上限 MB（可选）
                </label>
                <input
                  type="number"
                  min={1}
                  max={200}
                  value={importSpeedMaxMB}
                  onChange={(e) => setImportSpeedMaxMB(e.target.value)}
                  placeholder={defaultSpeedMB ? `默认 ${defaultSpeedMB} MB` : '例如 20'}
                  className="font-mono-num w-full rounded-lg px-3 py-1.5 text-xs outline-none"
                  style={{
                    background: 'var(--bg-elevated)',
                    border: '1px solid var(--border-subtle)',
                    color: 'var(--ink-primary)',
                  }}
                />
              </div>
              <div>
                <label className="mb-1.5 block text-[11px] font-medium" style={{ color: 'var(--ink-muted)' }}>
                  单节点测速时长上限 秒（可选）
                </label>
                <input
                  type="number"
                  min={2}
                  max={60}
                  value={importSpeedMaxSec}
                  onChange={(e) => setImportSpeedMaxSec(e.target.value)}
                  placeholder={
                    protocolsInfo?.default_speed_max_sec
                      ? `默认 ${protocolsInfo.default_speed_max_sec} 秒`
                      : '例如 10'
                  }
                  className="font-mono-num w-full rounded-lg px-3 py-1.5 text-xs outline-none"
                  style={{
                    background: 'var(--bg-elevated)',
                    border: '1px solid var(--border-subtle)',
                    color: 'var(--ink-primary)',
                  }}
                />
              </div>
            </div>

            {importError && <ErrorBox code={importError.code} message={importError.message} />}

            <div className="flex items-center justify-end gap-2 pt-1">
              <Button
                type="button"
                variant="ghost"
                disabled={importBusy}
                onClick={() => setShowImportModal(false)}
              >
                取消
              </Button>
              <Button type="submit" variant="primary" disabled={importBusy}>
                {importBusy ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Plus className="h-3.5 w-3.5" />}
                {importBusy ? '正在拉取并解析...' : '解析并导入'}
              </Button>
            </div>
          </form>
        </ModalShell>
      )}

      {/* Re-sync Pasted Subscription Modal */}
      {resyncSub && (
        <ModalShell
          title={`更新订阅内容 · ${resyncSub.name}`}
          subtitle="本地粘贴的 YAML 或 URI 订阅需要提供最新内容以重新同步节点"
          onClose={() => {
            if (!resyncBusy) setResyncSub(null)
          }}
        >
          <form onSubmit={handleResyncPastedSubmit} className="space-y-4">
            <textarea
              value={resyncContent}
              onChange={(e) => setResyncContent(e.target.value)}
              rows={7}
              placeholder="粘贴最新的 Clash YAML、Base64 或每行一条节点 URI..."
              className="font-mono-num w-full rounded-lg p-3 text-xs leading-relaxed outline-none"
              style={{
                background: 'var(--bg-elevated)',
                border: '1px solid var(--border-strong)',
                color: 'var(--ink-primary)',
              }}
            />
            {resyncError && <ErrorBox code={resyncError.code} message={resyncError.message} />}
            <div className="flex items-center justify-end gap-2">
              <Button type="button" variant="ghost" disabled={resyncBusy} onClick={() => setResyncSub(null)}>
                取消
              </Button>
              <Button type="submit" variant="primary" disabled={resyncBusy}>
                {resyncBusy ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <RefreshCw className="h-3.5 w-3.5" />}
                {resyncBusy ? '同步中...' : '解析并同步'}
              </Button>
            </div>
          </form>
        </ModalShell>
      )}

      {/* Promote Node to Monitor Modal */}
      {promoteNode && (
        <ModalShell
          title="转为持续监控"
          subtitle={`将代理节点「${promoteNode.name}」创建为 clash_proxy 监控项并加入后台调度`}
          onClose={() => {
            if (!promoteBusy) setPromoteNode(null)
          }}
        >
          <form onSubmit={handlePromoteSubmit} className="space-y-4">
            <div>
              <label className="mb-1.5 block text-xs font-medium" style={{ color: 'var(--ink-secondary)' }}>
                监控项名称
              </label>
              <input
                value={promoteName}
                onChange={(e) => setPromoteName(e.target.value)}
                className="w-full rounded-lg px-3 py-2 text-xs outline-none"
                style={{
                  background: 'var(--bg-elevated)',
                  border: '1px solid var(--border-strong)',
                  color: 'var(--ink-primary)',
                }}
              />
            </div>

            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div>
                <label className="mb-1.5 block text-xs font-medium" style={{ color: 'var(--ink-secondary)' }}>
                  检测周期（秒）
                </label>
                <input
                  type="number"
                  min={10}
                  max={86400}
                  value={promoteInterval}
                  onChange={(e) => setPromoteInterval(e.target.value)}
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
                  最大延迟阈值（ms）
                </label>
                <input
                  type="number"
                  min={0}
                  max={60000}
                  value={promoteMaxLatency}
                  onChange={(e) => setPromoteMaxLatency(e.target.value)}
                  className="font-mono-num w-full rounded-lg px-3 py-2 text-xs outline-none"
                  style={{
                    background: 'var(--bg-elevated)',
                    border: '1px solid var(--border-strong)',
                    color: 'var(--ink-primary)',
                  }}
                />
              </div>
            </div>

            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div>
                <label className="mb-1.5 block text-[11px] font-medium" style={{ color: 'var(--ink-muted)' }}>
                  所属分组（可选）
                </label>
                <select
                  value={promoteGroupId}
                  onChange={(e) => setPromoteGroupId(e.target.value)}
                  className="w-full rounded-lg px-3 py-2 text-xs outline-none"
                  style={{
                    background: 'var(--bg-elevated)',
                    border: '1px solid var(--border-subtle)',
                    color: 'var(--ink-primary)',
                  }}
                >
                  <option value="">不指定分组</option>
                  {promoteGroups.map((g) => (
                    <option key={g.id} value={g.id}>
                      {g.name}
                    </option>
                  ))}
                </select>
              </div>
              <div>
                <label className="mb-1.5 block text-[11px] font-medium" style={{ color: 'var(--ink-muted)' }}>
                  关联主机节点（可选）
                </label>
                <select
                  value={promoteHostNodeId}
                  onChange={(e) => setPromoteHostNodeId(e.target.value)}
                  className="w-full rounded-lg px-3 py-2 text-xs outline-none"
                  style={{
                    background: 'var(--bg-elevated)',
                    border: '1px solid var(--border-subtle)',
                    color: 'var(--ink-primary)',
                  }}
                >
                  <option value="">不关联节点</option>
                  {promoteHostNodes.map((n) => (
                    <option key={n.id} value={n.id}>
                      {n.name}
                    </option>
                  ))}
                </select>
              </div>
            </div>

            <div className="space-y-2">
              <label
                className="surface-elevated flex cursor-pointer items-center justify-between px-3 py-2.5 text-xs"
                style={{ color: 'var(--ink-primary)' }}
              >
                <span>每次探测同时执行下载测速</span>
                <input
                  type="checkbox"
                  checked={promoteCheckSpeed}
                  onChange={(e) => setPromoteCheckSpeed(e.target.checked)}
                  className="h-4 w-4 accent-emerald-500"
                />
              </label>

              {promoteCheckSpeed && (
                <div className="surface-elevated grid grid-cols-1 gap-3 p-3 sm:grid-cols-2">
                  <div>
                    <label className="mb-1 block text-[11px] font-medium" style={{ color: 'var(--ink-muted)' }}>
                      最低速度阈值（Mbps）
                    </label>
                    <input
                      type="number"
                      min={0}
                      step="0.5"
                      value={promoteMinSpeed}
                      onChange={(e) => setPromoteMinSpeed(e.target.value)}
                      className="font-mono-num w-full rounded-lg px-3 py-1.5 text-xs outline-none"
                      style={{
                        background: 'var(--bg-surface)',
                        border: '1px solid var(--border-subtle)',
                        color: 'var(--ink-primary)',
                      }}
                    />
                  </div>
                  <label
                    className="flex cursor-pointer items-center justify-between pt-4 text-xs"
                    style={{ color: 'var(--ink-secondary)' }}
                  >
                    <span>低于阈值直接判定离线</span>
                    <input
                      type="checkbox"
                      checked={promoteFailOnSlow}
                      onChange={(e) => setPromoteFailOnSlow(e.target.checked)}
                      className="h-4 w-4 accent-emerald-500"
                    />
                  </label>
                </div>
              )}

              <label
                className="surface-elevated flex cursor-pointer items-center justify-between px-3 py-2.5 text-xs"
                style={{ color: 'var(--ink-primary)' }}
              >
                <span>采集出口 IP 信息</span>
                <input
                  type="checkbox"
                  checked={promoteCheckExitIP}
                  onChange={(e) => setPromoteCheckExitIP(e.target.checked)}
                  className="h-4 w-4 accent-emerald-500"
                />
              </label>
            </div>

            {promoteError && <ErrorBox code={promoteError.code} message={promoteError.message} />}

            <div className="flex items-center justify-end gap-2 pt-1">
              <Button
                type="button"
                variant="ghost"
                disabled={promoteBusy}
                onClick={() => setPromoteNode(null)}
              >
                取消
              </Button>
              <Button type="submit" variant="primary" disabled={promoteBusy}>
                {promoteBusy ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Globe2 className="h-3.5 w-3.5" />}
                {promoteBusy ? '创建中...' : '创建监控项'}
              </Button>
            </div>
          </form>
        </ModalShell>
      )}

      {/* Delete Subscription Confirmation */}
      {deletingSub && (
        <ModalShell
          title="删除订阅源"
          subtitle={`确认删除订阅「${deletingSub.name}」及其关联的 ${deletingSub.node_count ?? 0} 个缓存节点？`}
          onClose={() => {
            if (!deletingSubBusy) setDeletingSub(null)
          }}
        >
          <div className="space-y-4">
            <p className="text-xs leading-relaxed" style={{ color: 'var(--ink-secondary)' }}>
              此操作不可撤销；已经转为持续监控的独立监控项会保留。
            </p>
            <div className="flex items-center justify-end gap-2">
              <Button
                type="button"
                variant="ghost"
                disabled={deletingSubBusy}
                onClick={() => setDeletingSub(null)}
              >
                取消
              </Button>
              <Button
                type="button"
                variant="danger"
                disabled={deletingSubBusy}
                onClick={handleConfirmDeleteSub}
              >
                {deletingSubBusy ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Trash2 className="h-3.5 w-3.5" />}
                确认删除
              </Button>
            </div>
          </div>
        </ModalShell>
      )}

      {/* Delete Node Confirmation */}
      {deletingNode && (
        <ModalShell
          title="删除代理节点"
          subtitle={`确认从缓存列表移除节点「${deletingNode.name}」？`}
          onClose={() => {
            if (!deletingNodeBusy) setDeletingNode(null)
          }}
        >
          <div className="space-y-4">
            <p className="text-xs leading-relaxed" style={{ color: 'var(--ink-secondary)' }}>
              若该节点仍在远程订阅中，下次同步时将重新出现。
            </p>
            <div className="flex items-center justify-end gap-2">
              <Button
                type="button"
                variant="ghost"
                disabled={deletingNodeBusy}
                onClick={() => setDeletingNode(null)}
              >
                取消
              </Button>
              <Button
                type="button"
                variant="danger"
                disabled={deletingNodeBusy}
                onClick={handleConfirmDeleteNode}
              >
                {deletingNodeBusy ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Trash2 className="h-3.5 w-3.5" />}
                确认删除
              </Button>
            </div>
          </div>
        </ModalShell>
      )}
    </div>
  )
}

function NodeRow({
  node,
  index,
  rank,
  rs,
  isTesting,
  isExpanded,
  speedPct,
  latCol,
  subName,
  copiedId,
  canCreateMonitor,
  onToggleExpand,
  onTest,
  onPromote,
  onDelete,
  onCopy,
}: {
  node: ClashNode
  index: number
  rank: number | undefined
  rs: { color: string; bg: string; border: string } | null
  isTesting: boolean
  isExpanded: boolean
  speedPct: number
  latCol: string
  subName?: string
  copiedId: string | null
  canCreateMonitor: boolean
  onToggleExpand: () => void
  onTest: () => void
  onPromote: () => void
  onDelete: () => void
  onCopy: (id: string, text: string, label: string) => void
}) {
  const formattedJson = useMemo(() => formatConfigObject(node.config), [node.config])

  return (
    <>
      <tr
        className="hairline-b transition-colors"
        style={{
          background: isTesting
            ? 'var(--accent-soft)'
            : isExpanded
              ? 'var(--bg-elevated)'
              : 'transparent',
        }}
      >
        {/* Rank */}
        <td className="py-3 pl-4 pr-2 text-center">
          {rank && rs ? (
            <span
              className="font-mono-num inline-flex h-5 w-5 items-center justify-center rounded-md text-[10px] font-bold"
              style={{
                background: rs.bg,
                color: rs.color,
                border: `1px solid ${rs.border}`,
              }}
              title={`可用节点 Top ${rank}`}
            >
              {index + 1}
            </span>
          ) : (
            <span className="font-mono-num text-[11px]" style={{ color: 'var(--ink-muted)' }}>
              {index + 1}
            </span>
          )}
        </td>

        {/* Name + Server + Config expand */}
        <td className="py-3 px-3">
          <div className="flex items-start gap-2">
            <button
              type="button"
              onClick={onToggleExpand}
              className="mt-0.5 flex h-5 w-5 shrink-0 cursor-pointer items-center justify-center rounded transition hover:brightness-125"
              style={{
                background: 'var(--bg-elevated)',
                color: 'var(--ink-muted)',
                border: '1px solid var(--border-subtle)',
              }}
              title="展开脱敏节点配置预览"
            >
              {isExpanded ? <ChevronUp className="h-3 w-3" /> : <ChevronDown className="h-3 w-3" />}
            </button>
            <div className="min-w-0">
              <div className="flex items-center gap-1.5">
                <button
                  type="button"
                  onClick={onToggleExpand}
                  className="cursor-pointer truncate text-[13px] font-medium hover:underline"
                  style={{ color: 'var(--ink-primary)' }}
                >
                  {node.name}
                </button>
              </div>
              <div
                className="font-mono-num mt-0.5 flex flex-wrap items-center gap-1.5 text-[11px]"
                style={{ color: 'var(--ink-muted)' }}
              >
                <span className="truncate">
                  {node.server}:{node.port}
                </span>
                {subName && (
                  <>
                    <span className="opacity-40">·</span>
                    <span className="truncate font-sans text-[10px]">{subName}</span>
                  </>
                )}
              </div>
            </div>
          </div>
        </td>

        {/* Protocol + UDP */}
        <td className="py-3 px-3">
          <div className="flex items-center gap-1.5">
            <ProtocolBadge type={node.protocol} />
            <span
              className="font-mono-num rounded px-1.5 py-0.5 text-[9px] font-semibold tracking-wider"
              style={{
                background: node.udp ? 'var(--accent-soft)' : 'rgba(148,163,184,0.1)',
                color: node.udp ? 'var(--accent-ink)' : 'var(--ink-muted)',
              }}
            >
              {node.udp ? 'UDP' : 'TCP'}
            </span>
          </div>
        </td>

        {/* Status */}
        <td className="py-3 px-3">
          {isTesting ? (
            <span
              className="inline-flex items-center gap-1.5 rounded-full px-2 py-0.5 text-[11px] font-medium whitespace-nowrap"
              style={{ background: 'var(--info-soft)', color: 'var(--info)' }}
            >
              <Loader2 className="h-3 w-3 animate-spin" />
              测速中
            </span>
          ) : node.available === true ? (
            <span
              className="inline-flex items-center gap-1.5 rounded-full px-2 py-0.5 text-[11px] font-medium whitespace-nowrap"
              style={{ background: 'var(--accent-soft)', color: 'var(--accent-ink)' }}
            >
              <span className="h-1.5 w-1.5 rounded-full" style={{ background: 'var(--accent)' }} />
              可用
            </span>
          ) : node.available === false ? (
            <span
              className="inline-flex items-center gap-1.5 rounded-full px-2 py-0.5 text-[11px] font-medium whitespace-nowrap"
              style={{ background: 'var(--danger-soft)', color: 'var(--danger)' }}
              title={node.last_error || undefined}
            >
              <AlertCircle className="h-3 w-3" />
              不可用
            </span>
          ) : (
            <span
              className="inline-flex items-center gap-1.5 rounded-full px-2 py-0.5 text-[11px] font-medium whitespace-nowrap"
              style={{ background: 'rgba(148,163,184,0.14)', color: 'var(--ink-muted)' }}
            >
              <span className="h-1.5 w-1.5 rounded-full" style={{ background: 'var(--ink-muted)' }} />
              未测
            </span>
          )}
        </td>

        {/* Latency */}
        <td className="py-3 px-3 text-right">
          <span className="font-mono-num text-[13px] font-semibold" style={{ color: latCol }}>
            {formatLatency(node.latency_ms, node.available)}
          </span>
        </td>

        {/* Download Speed bar */}
        <td className="py-3 px-3">
          {node.available === true && node.speed_mbps > 0 ? (
            <div
              className="flex items-center gap-2.5"
              title={
                node.speed_bytes > 0
                  ? `${formatBytes(node.speed_bytes)} / ${(node.speed_duration_sec || 0).toFixed(2)}s`
                  : undefined
              }
            >
              <div
                className="h-1.5 flex-1 overflow-hidden rounded-full"
                style={{ background: 'rgba(148,163,184,0.16)' }}
              >
                <div
                  className="h-full rounded-full transition-all duration-500"
                  style={{
                    width: `${speedPct}%`,
                    background:
                      node.speed_mbps >= 350
                        ? 'var(--accent)'
                        : node.speed_mbps >= 180
                          ? 'var(--info)'
                          : 'var(--purple)',
                  }}
                />
              </div>
              <span
                className="font-mono-num w-[76px] shrink-0 text-right text-xs font-semibold"
                style={{ color: 'var(--ink-primary)' }}
              >
                {node.speed_mbps.toFixed(1)}
                <span className="ml-0.5 text-[10px] font-normal" style={{ color: 'var(--ink-muted)' }}>
                  Mbps
                </span>
              </span>
            </div>
          ) : (
            <span className="font-mono-num text-xs" style={{ color: 'var(--ink-muted)' }}>
              {node.available === false ? '0.0 Mbps' : '—'}
            </span>
          )}
        </td>

        {/* Exit IP */}
        <td className="py-3 px-3">
          <span className="font-mono-num text-xs" style={{ color: 'var(--ink-secondary)' }}>
            {node.exit_ip || '—'}
          </span>
          <div className="mt-0.5 text-[10px]" style={{ color: 'var(--ink-muted)' }}>
            {node.last_test_at ? formatRelativeTime(node.last_test_at) : '未测'}
          </div>
        </td>

        {/* Actions */}
        <td className="py-3 pl-3 pr-4 whitespace-nowrap">
          <div className="flex items-center justify-end gap-1.5 whitespace-nowrap">
            <Button
              variant="secondary"
              size="sm"
              onClick={onTest}
              disabled={isTesting}
              className="shrink-0 whitespace-nowrap"
            >
              {isTesting ? <Loader2 className="h-3 w-3 animate-spin" /> : <Gauge className="h-3 w-3" />}
              测速
            </Button>
            {node.monitor_id ? (
              <span
                className="inline-flex shrink-0 items-center gap-1 rounded-lg px-2.5 py-1.5 text-xs font-medium whitespace-nowrap"
                style={{
                  background: 'var(--accent-soft)',
                  color: 'var(--accent-ink)',
                  border: '1px solid color-mix(in srgb, var(--accent) 26%, transparent)',
                }}
                title={`已绑定监控项 ${node.monitor_id}`}
              >
                <Check className="h-3 w-3" />
                已监控
              </span>
            ) : (
              canCreateMonitor && (
                <Button
                  variant="ghost"
                  size="sm"
                  onClick={onPromote}
                  className="shrink-0 whitespace-nowrap"
                >
                  <Globe2 className="h-3 w-3" style={{ color: 'var(--purple)' }} />
                  转持续监控
                </Button>
              )
            )}
            <button
              type="button"
              onClick={onDelete}
              title="删除节点"
              className="flex h-7 w-7 shrink-0 cursor-pointer items-center justify-center rounded-lg transition hover:brightness-125"
              style={{
                background: 'var(--bg-elevated)',
                color: 'var(--ink-muted)',
                border: '1px solid var(--border-subtle)',
              }}
            >
              <Trash2 className="h-3 w-3" />
            </button>
          </div>
        </td>
      </tr>

      {/* Expanded Redacted JSON Preview Drawer */}
      {isExpanded && (
        <tr className="hairline-b" style={{ background: 'var(--bg-elevated)' }}>
          <td colSpan={8} className="px-4 py-3 sm:pl-14">
            <div
              className="flex flex-col gap-3 rounded-xl p-3 sm:flex-row sm:items-start sm:justify-between"
              style={{
                background: 'var(--bg-surface)',
                border: '1px solid var(--border-subtle)',
              }}
            >
              <div className="min-w-0 flex-1 space-y-2">
                {node.last_error && (
                  <div
                    className="rounded-lg px-2.5 py-1.5 text-[11px]"
                    style={{ background: 'var(--danger-soft)', color: 'var(--danger)' }}
                  >
                    最近异常：{node.last_error}
                  </div>
                )}
                <div className="flex items-center gap-2 text-[11px] font-medium" style={{ color: 'var(--ink-secondary)' }}>
                  <KeyRound className="h-3.5 w-3.5" style={{ color: 'var(--purple)' }} />
                  脱敏节点参数预览（敏感密钥已由服务端掩码）
                </div>
                <pre
                  className="font-mono-num overflow-x-auto rounded-lg p-2.5 text-[11px] leading-relaxed"
                  style={{
                    background: 'var(--bg-elevated)',
                    color: 'var(--ink-secondary)',
                    border: '1px solid var(--border-subtle)',
                    margin: 0,
                  }}
                >
                  {formattedJson}
                </pre>
              </div>
              <div className="flex shrink-0 items-center gap-2">
                <Button
                  variant="secondary"
                  size="sm"
                  onClick={() => onCopy(node.id, formattedJson, '脱敏配置')}
                  className="whitespace-nowrap"
                >
                  {copiedId === node.id ? (
                    <Check className="h-3 w-3" style={{ color: 'var(--accent-ink)' }} />
                  ) : (
                    <Copy className="h-3 w-3" />
                  )}
                  {copiedId === node.id ? '已复制' : '复制配置'}
                </Button>
              </div>
            </div>
          </td>
        </tr>
      )}
    </>
  )
}

function MetricTile({ label, value, color }: { label: string; value: string; color: string }) {
  return (
    <div
      className="rounded-lg p-2.5"
      style={{ background: 'var(--bg-surface)', border: '1px solid var(--border-subtle)' }}
    >
      <div className="text-[10px]" style={{ color: 'var(--ink-muted)' }}>
        {label}
      </div>
      <div className="font-mono-num mt-0.5 truncate text-sm font-semibold" style={{ color }}>
        {value}
      </div>
    </div>
  )
}

function ErrorBox({ code, message }: { code?: string; message: string }) {
  return (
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
        {code && (
          <span
            className="font-mono-num mr-1.5 rounded px-1.5 py-0.5 text-[10px] font-semibold"
            style={{ background: 'rgba(244,63,94,0.16)' }}
          >
            {code}
          </span>
        )}
        <span>{message}</span>
      </div>
    </div>
  )
}

function ModalShell({
  title,
  subtitle,
  onClose,
  children,
}: {
  title: string
  subtitle?: string
  onClose: () => void
  children: React.ReactNode
}) {
  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4">
      <div className="fixed inset-0 bg-black/60 backdrop-blur-[2px]" onClick={onClose} />
      <div
        className="animate-fade-up relative z-10 w-full max-w-xl overflow-hidden rounded-2xl shadow-2xl"
        style={{
          background: 'var(--bg-surface)',
          border: '1px solid var(--border-strong)',
        }}
      >
        <div className="hairline-b flex items-start justify-between gap-3 px-5 py-4">
          <div>
            <h3 className="text-[15px] font-semibold tracking-tight" style={{ color: 'var(--ink-primary)' }}>
              {title}
            </h3>
            {subtitle && (
              <p className="mt-0.5 text-xs" style={{ color: 'var(--ink-muted)' }}>
                {subtitle}
              </p>
            )}
          </div>
          <button
            type="button"
            onClick={onClose}
            className="flex h-8 w-8 shrink-0 cursor-pointer items-center justify-center rounded-lg transition hover:brightness-125"
            style={{ background: 'var(--bg-elevated)', color: 'var(--ink-secondary)' }}
          >
            <X className="h-4 w-4" />
          </button>
        </div>
        <div className="max-h-[78vh] overflow-y-auto px-5 py-4">{children}</div>
      </div>
    </div>
  )
}
