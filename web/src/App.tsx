import { Suspense, lazy, useCallback, useEffect, useMemo, useRef, useState } from 'react'
import {
  Activity,
  Bell,
  Globe2,
  LayoutDashboard,
  Loader2,
  LogOut,
  Menu,
  Moon,
  Radio,
  Search,
  Server,
  Settings,
  ShieldCheck,
  Siren,
  Sun,
  X,
} from 'lucide-react'
import { api, getAccessToken, refreshSession, setOnAuthExpired, withBasePath } from './lib/api'
import type { DashboardSummary, SSEEvent, ServerMeta, User } from './lib/types'
import { hasPerm } from './lib/types'
import { ForcePasswordChange, LoginScreen } from './components/AuthGate'
import { AccountModal } from './components/AccountModal'
const OverviewPage = lazy(() => import('./pages/OverviewPage').then((m) => ({ default: m.OverviewPage })))
const MonitorsPage = lazy(() => import('./pages/MonitorsPage').then((m) => ({ default: m.MonitorsPage })))
const ClashPage = lazy(() => import('./pages/ClashPage').then((m) => ({ default: m.ClashPage })))
const IncidentsPage = lazy(() => import('./pages/IncidentsPage').then((m) => ({ default: m.IncidentsPage })))
const BarkPage = lazy(() => import('./pages/BarkPage').then((m) => ({ default: m.BarkPage })))
const AccessPage = lazy(() => import('./pages/AccessPage').then((m) => ({ default: m.AccessPage })))

export type NavKey = 'overview' | 'monitors' | 'clash' | 'incidents' | 'bark' | 'access'

const PAGE_TITLES: Record<NavKey, { title: string; desc: string }> = {
  overview: { title: '总览看板', desc: '实时聚合服务器、节点、23 类协议与 Clash 代理出口健康状态' },
  monitors: { title: '节点与服务监控', desc: '按分组与协议检索监控项，查看分段耗时瀑布与 TLS 到期预警' },
  clash: { title: 'Clash / Mihomo 订阅与测速', desc: '内置 Mihomo v1.19 协议栈 · 批量延迟检测 · 流式下载测速 · 一键转持续监控' },
  incidents: { title: '故障事件与维护窗口', desc: '防抖确认的故障生命周期管理、Bark 撤回联动与计划维护抑制' },
  bark: { title: 'Bark 通知配置与加密测试台', desc: '完整适配 POST /push 全参数、AES-128/192/256 端到端加密与告警规则' },
  access: { title: '内部用户、授权矩阵与系统', desc: '仅管理员创建内部账号 · group → node → monitor 级联授权与审计日志' },
}

export default function App() {
  const [nav, setNav] = useState<NavKey>('overview')
  const [theme, setTheme] = useState<'dark' | 'light'>('dark')
  const [mobileOpen, setMobileOpen] = useState(false)
  const [query, setQuery] = useState('')
  const [booting, setBooting] = useState(true)
  const [user, setUser] = useState<User | null>(null)
  const [meta, setMeta] = useState<ServerMeta | null>(null)
  const [summary, setSummary] = useState<DashboardSummary | null>(null)
  const [sseState, setSseState] = useState<'connecting' | 'connected' | 'offline'>('offline')
  const [events, setEvents] = useState<SSEEvent[]>([])
  const [accountOpen, setAccountOpen] = useState(false)
  const mainRef = useRef<HTMLElement>(null)
  const lastEventIdRef = useRef<number>(0)

  useEffect(() => {
    document.documentElement.setAttribute('data-theme', theme)
  }, [theme])

  useEffect(() => {
    mainRef.current?.scrollTo({ top: 0 })
  }, [nav])

  useEffect(() => {
    setOnAuthExpired(() => setUser(null))
    ;(async () => {
      try {
        const m = await api.getMeta()
        setMeta(m)
      } catch {
        // ignore meta fetch error while booting
      }
      const session = await refreshSession()
      if (session?.user) {
        setUser(session.user)
      }
      setBooting(false)
    })()
    return () => setOnAuthExpired(null)
  }, [])

  const loadSummary = useCallback(async () => {
    if (!user) return
    try {
      const s = await api.getDashboardSummary()
      setSummary(s)
    } catch {
      // handled silently
    }
  }, [user])

  useEffect(() => {
    loadSummary()
    if (!user) return
    const timer = window.setInterval(loadSummary, 30000)
    return () => window.clearInterval(timer)
  }, [user, loadSummary])

  // Real-time ACL-filtered SSE connection
  useEffect(() => {
    if (!user || user.must_change_password) {
      setSseState('offline')
      return
    }
    let es: EventSource | null = null
    let closed = false
    let retryTimer: number | undefined

    const connect = () => {
      if (closed) return
      const token = getAccessToken()
      if (!token) return
      setSseState('connecting')
      const since = lastEventIdRef.current > 0 ? `&since_id=${lastEventIdRef.current}` : ''
      es = new EventSource(withBasePath(`/api/v1/events/stream?access_token=${encodeURIComponent(token)}${since}`))
      es.onopen = () => setSseState('connected')
      es.onerror = () => {
        setSseState('offline')
        es?.close()
        if (!closed) {
          retryTimer = window.setTimeout(connect, 4000)
        }
      }
      const handleMsg = (ev: MessageEvent) => {
        try {
          const parsed = JSON.parse(ev.data) as SSEEvent
          if (parsed.id > lastEventIdRef.current) lastEventIdRef.current = parsed.id
          setEvents((prev) => [parsed, ...prev].slice(0, 60))
          if (
            parsed.type === 'monitor.status_changed' ||
            parsed.type === 'incident.updated' ||
            parsed.type === 'node.updated'
          ) {
            loadSummary()
          }
        } catch {
          // ignore malformed SSE packet
        }
      }
      for (const t of [
        'monitor.checked',
        'monitor.status_changed',
        'incident.updated',
        'node.updated',
        'notification.sent',
        'clash.node_tested',
        'clash.subscription_synced',
      ]) {
        es.addEventListener(t, handleMsg)
      }
    }

    connect()
    return () => {
      closed = true
      if (retryTimer) window.clearTimeout(retryTimer)
      es?.close()
    }
  }, [user, loadSummary])

  const navItems = useMemo(() => {
    const items: { key: NavKey; label: string; icon: typeof LayoutDashboard; badge?: string; badgeTone?: 'danger' | 'accent'; show: boolean }[] = [
      { key: 'overview', label: '总览看板', icon: LayoutDashboard, show: true },
      { key: 'monitors', label: '节点与服务', icon: Server, badge: summary ? `${summary.total_monitors}` : undefined, show: true },
      { key: 'clash', label: 'Clash 订阅与测速', icon: Globe2, badgeTone: 'accent', show: hasPerm(user, 'clash.manage') },
      {
        key: 'incidents',
        label: '故障与维护',
        icon: Siren,
        badge: summary && summary.open_incidents > 0 ? `${summary.open_incidents}` : undefined,
        badgeTone: 'danger',
        show: true,
      },
      { key: 'bark', label: 'Bark 通知中心', icon: Bell, show: hasPerm(user, 'bark.manage') || hasPerm(user, 'alerts.manage') },
      {
        key: 'access',
        label: '权限与系统',
        icon: ShieldCheck,
        show:
          user?.role === 'admin' ||
          hasPerm(user, 'users.read') ||
          hasPerm(user, 'grants.manage') ||
          hasPerm(user, 'audit.read'),
      },
    ]
    return items.filter((i) => i.show)
  }, [user, summary])

  if (booting) {
    return (
      <div className="flex min-h-screen items-center justify-center gap-2 text-sm" style={{ color: 'var(--ink-muted)' }}>
        <Loader2 className="h-5 w-5 animate-spin text-emerald-400" />
        正在连接 Anbo Alert 服务端...
      </div>
    )
  }

  if (!user) {
    return <LoginScreen onSuccess={(u) => setUser(u)} />
  }

  if (user.must_change_password) {
    return (
      <ForcePasswordChange
        user={user}
        onChanged={async () => {
          const fresh = await api.getMe()
          setUser(fresh)
        }}
      />
    )
  }

  const pageMeta = PAGE_TITLES[nav]
  const initials = (user.display_name || user.username || 'U').slice(0, 2).toUpperCase()
  const publicHost = (meta?.public_base_url || window.location.origin).replace(/^https?:\/\//, '')

  const renderSidebar = () => (
    <div className="flex h-full flex-col">
      <div className="hairline-b flex h-16 items-center gap-3 px-4">
        <div
          className="flex h-9 w-9 items-center justify-center rounded-xl shadow-sm"
          style={{ background: 'linear-gradient(135deg, #10b981 0%, #0ea5e9 100%)' }}
        >
          <Activity className="h-5 w-5 text-white" strokeWidth={2.4} />
        </div>
        <div className="min-w-0">
          <div className="flex items-center gap-1.5 text-[14px] font-bold tracking-tight" style={{ color: 'var(--ink-primary)' }}>
            Anbo Alert
            <span className="rounded px-1.5 py-0.5 text-[9px] font-semibold uppercase tracking-wider" style={{ background: 'var(--accent-soft)', color: 'var(--accent-ink)' }}>
              v{meta?.version || '1.0'}
            </span>
          </div>
          <div className="truncate text-[11px]" style={{ color: 'var(--ink-muted)' }}>
            内部监控 · Tailnet
          </div>
        </div>
        {mobileOpen && (
          <button className="ml-auto rounded-lg p-1 lg:hidden" style={{ color: 'var(--ink-secondary)' }} onClick={() => setMobileOpen(false)}>
            <X className="h-5 w-5" />
          </button>
        )}
      </div>

      <nav className="flex-1 space-y-1 overflow-y-auto px-3 py-4">
        <div className="mb-2 px-2.5 text-[10px] font-semibold uppercase tracking-widest" style={{ color: 'var(--ink-muted)' }}>
          控制台导航
        </div>
        {navItems.map((item) => {
          const Icon = item.icon
          const active = nav === item.key
          return (
            <button
              key={item.key}
              onClick={() => {
                setNav(item.key)
                setMobileOpen(false)
              }}
              className="flex w-full cursor-pointer items-center gap-2.5 rounded-xl px-3 py-2.5 text-left text-[13px] font-medium transition"
              style={{
                background: active ? 'var(--bg-active)' : 'transparent',
                color: active ? 'var(--accent-ink)' : 'var(--ink-secondary)',
                border: active ? '1px solid rgba(16,185,129,0.22)' : '1px solid transparent',
              }}
            >
              <Icon className="h-[17px] w-[17px] shrink-0" strokeWidth={active ? 2.2 : 1.8} />
              <span className="truncate">{item.label}</span>
              {item.badge && (
                <span
                  className="font-mono-num ml-auto rounded-full px-1.5 py-0.5 text-[10px] font-semibold"
                  style={{
                    background: item.badgeTone === 'danger' ? 'var(--danger-soft)' : 'rgba(148,163,184,0.14)',
                    color: item.badgeTone === 'danger' ? 'var(--danger)' : 'var(--ink-muted)',
                  }}
                >
                  {item.badge}
                </span>
              )}
            </button>
          )
        })}
      </nav>

      <div className="hairline-t space-y-2.5 p-3">
        <div className="surface-elevated p-3">
          <div className="flex items-center justify-between text-[11px]">
            <span className="flex items-center gap-1.5 font-medium" style={{ color: 'var(--ink-primary)' }}>
              <Radio className="h-3.5 w-3.5 text-emerald-400" />
              服务端状态
            </span>
            <span className="font-mono-num text-[10px]" style={{ color: 'var(--accent-ink)' }}>
              {meta?.protocols_count ?? 23} 协议
            </span>
          </div>
          <div className="font-mono-num mt-1.5 truncate text-[10px]" style={{ color: 'var(--ink-muted)' }}>
            {publicHost}
          </div>
          <div className="mt-2 flex items-center justify-between text-[10px]" style={{ color: 'var(--ink-muted)' }}>
            <span>ICMP</span>
            <span className="font-mono-num font-semibold" style={{ color: meta?.icmp_available ? 'var(--accent-ink)' : 'var(--warn)' }}>
              {meta?.icmp_available ? '可用' : '受限 (推荐 TCP)'}
            </span>
          </div>
        </div>

        <div className="flex items-center gap-2 rounded-xl px-2 py-1.5">
          <button onClick={() => setAccountOpen(true)} className="flex min-w-0 flex-1 cursor-pointer items-center gap-2.5 text-left">
            <div
              className="flex h-8 w-8 shrink-0 items-center justify-center rounded-full text-xs font-bold text-white"
              style={{ background: 'linear-gradient(135deg,#6366f1,#0ea5e9)' }}
            >
              {initials}
            </div>
            <div className="min-w-0 flex-1">
              <div className="truncate text-xs font-semibold" style={{ color: 'var(--ink-primary)' }}>
                {user.display_name || user.username}
              </div>
              <div className="truncate text-[10px]" style={{ color: 'var(--ink-muted)' }}>
                {user.role} · 个人设置
              </div>
            </div>
          </button>
          <button
            onClick={() => setAccountOpen(true)}
            title="个人设置与设备会话"
            className="cursor-pointer rounded-lg p-1.5 hover:bg-white/5"
            style={{ color: 'var(--ink-muted)' }}
          >
            <Settings className="h-3.5 w-3.5" />
          </button>
          <button
            onClick={async () => {
              await api.logout()
              setUser(null)
              setEvents([])
            }}
            title="退出登录"
            className="cursor-pointer rounded-lg p-1.5 hover:bg-rose-500/10"
            style={{ color: 'var(--ink-muted)' }}
          >
            <LogOut className="h-3.5 w-3.5" />
          </button>
        </div>
      </div>
    </div>
  )

  return (
    <div className="flex h-screen overflow-hidden">
      <aside className="hairline-r hidden w-[248px] shrink-0 lg:block" style={{ background: 'var(--bg-sidebar)' }}>
        {renderSidebar()}
      </aside>

      {mobileOpen && (
        <div className="fixed inset-0 z-50 flex lg:hidden">
          <div className="fixed inset-0 bg-black/60 backdrop-blur-[2px]" onClick={() => setMobileOpen(false)} />
          <aside className="relative z-10 w-[264px]" style={{ background: 'var(--bg-sidebar)' }}>
            {renderSidebar()}
          </aside>
        </div>
      )}

      <div className="flex min-w-0 flex-1 flex-col overflow-hidden">
        <header
          className="hairline-b flex h-16 shrink-0 items-center justify-between gap-3 px-4 sm:px-6"
          style={{ background: 'color-mix(in srgb, var(--bg-surface) 88%, transparent)', backdropFilter: 'blur(10px)' }}
        >
          <div className="flex min-w-0 items-center gap-3">
            <button
              className="flex h-9 w-9 cursor-pointer items-center justify-center rounded-lg lg:hidden"
              style={{ border: '1px solid var(--border-subtle)', color: 'var(--ink-primary)' }}
              onClick={() => setMobileOpen(true)}
            >
              <Menu className="h-4 w-4" />
            </button>
            <div className="min-w-0">
              <h1 className="truncate text-[15px] font-semibold tracking-tight sm:text-base" style={{ color: 'var(--ink-primary)' }}>
                {pageMeta.title}
              </h1>
              <p className="hidden truncate text-[11px] sm:block" style={{ color: 'var(--ink-muted)' }}>
                {pageMeta.desc}
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2 sm:gap-2.5">
            <div
              className="hidden items-center gap-2 rounded-lg px-2.5 py-1.5 md:flex"
              style={{ background: 'var(--bg-elevated)', border: '1px solid var(--border-subtle)' }}
            >
              <Search className="h-3.5 w-3.5" style={{ color: 'var(--ink-muted)' }} />
              <input
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="搜索节点 / 协议 / IP..."
                className="w-40 bg-transparent text-xs outline-none placeholder:text-slate-500"
                style={{ color: 'var(--ink-primary)' }}
              />
            </div>

            <div
              className="hidden items-center gap-1.5 rounded-full px-2.5 py-1 text-[11px] font-medium whitespace-nowrap sm:flex"
              style={{
                background: sseState === 'connected' ? 'var(--accent-soft)' : 'var(--warn-soft)',
                color: sseState === 'connected' ? 'var(--accent-ink)' : 'var(--warn)',
              }}
            >
              <span
                className={`relative inline-flex h-2 w-2 rounded-full ${sseState === 'connected' ? 'status-pulse bg-emerald-400 text-emerald-400' : 'bg-amber-400'}`}
              />
              {sseState === 'connected' ? 'SSE 实时连接' : sseState === 'connecting' ? 'SSE 连接中' : 'SSE 重连中'}
            </div>

            <button
              onClick={() => setTheme((t) => (t === 'dark' ? 'light' : 'dark'))}
              title={theme === 'dark' ? '切换浅色主题' : '切换深色主题'}
              className="flex h-9 w-9 cursor-pointer items-center justify-center rounded-lg transition hover:brightness-110"
              style={{ background: 'var(--bg-elevated)', border: '1px solid var(--border-subtle)', color: 'var(--ink-secondary)' }}
            >
              {theme === 'dark' ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
            </button>
          </div>
        </header>

        <main ref={mainRef} className="flex-1 overflow-y-auto px-4 py-5 sm:px-6">
          <div className="animate-fade-up mx-auto max-w-[1440px]">
            <Suspense
              fallback={
                <div className="flex items-center justify-center py-20 text-xs" style={{ color: 'var(--ink-muted)' }}>
                  <Loader2 className="mr-2 h-4 w-4 animate-spin text-emerald-400" />
                  加载页面模块中...
                </div>
              }
            >
              {nav === 'overview' && <OverviewPage onNavigate={setNav} liveEvents={events} user={user} />}
              {nav === 'monitors' && <MonitorsPage globalQuery={query} user={user} liveEvents={events} />}
              {nav === 'clash' && <ClashPage user={user} liveEvents={events} />}
              {nav === 'incidents' && <IncidentsPage user={user} liveEvents={events} />}
              {nav === 'bark' && <BarkPage user={user} />}
              {nav === 'access' && <AccessPage user={user} />}
            </Suspense>
          </div>
        </main>
      </div>

      {accountOpen && (
        <AccountModal user={user} onClose={() => setAccountOpen(false)} onUserUpdated={(u) => setUser(u)} />
      )}
    </div>
  )
}
