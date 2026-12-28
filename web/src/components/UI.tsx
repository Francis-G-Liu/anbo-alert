import React from 'react'

export type MonitorStatus = 'up' | 'degraded' | 'down' | 'paused' | 'maintenance' | 'pending'

export const STATUS_META: Record<
  MonitorStatus,
  { label: string; color: string; bg: string; dotClass: string }
> = {
  up: { label: '在线', color: 'var(--accent-ink)', bg: 'var(--accent-soft)', dotClass: 'text-emerald-400 bg-emerald-400' },
  degraded: { label: '降级 / 慢', color: 'var(--warn)', bg: 'var(--warn-soft)', dotClass: 'text-amber-400 bg-amber-400' },
  down: { label: '离线', color: 'var(--danger)', bg: 'var(--danger-soft)', dotClass: 'text-rose-500 bg-rose-500' },
  maintenance: { label: '维护中', color: 'var(--info)', bg: 'var(--info-soft)', dotClass: 'text-sky-400 bg-sky-400' },
  paused: { label: '已暂停', color: 'var(--ink-muted)', bg: 'rgba(148,163,184,0.14)', dotClass: 'text-slate-400 bg-slate-400' },
  pending: { label: '待检测', color: 'var(--purple)', bg: 'var(--purple-soft)', dotClass: 'text-indigo-400 bg-indigo-400' },
}

export function StatusDot({
  status,
  pulse = false,
  size = 8,
}: {
  status: MonitorStatus
  pulse?: boolean
  size?: number
}) {
  const m = STATUS_META[status] ?? STATUS_META.pending
  return (
    <span
      className={`relative inline-flex shrink-0 rounded-full ${pulse && (status === 'up' || status === 'down') ? 'status-pulse' : ''} ${m.dotClass}`}
      style={{ width: size, height: size }}
    />
  )
}

export function StatusPill({ status, label }: { status: MonitorStatus; label?: string }) {
  const m = STATUS_META[status] ?? STATUS_META.pending
  return (
    <span
      className="inline-flex items-center gap-1.5 rounded-full px-2.5 py-0.5 text-[11px] font-medium whitespace-nowrap"
      style={{ background: m.bg, color: m.color }}
    >
      <StatusDot status={status} size={6} pulse={status === 'down'} />
      {label ?? m.label}
    </span>
  )
}

export function ProtocolBadge({ type }: { type: string }) {
  const upper = type.toUpperCase().replace('_', ' ')
  let color = 'var(--ink-secondary)'
  let bg = 'rgba(148,163,184,0.12)'
  const t = type.toLowerCase()
  if (['http', 'https', 'tls', 'websocket'].includes(t)) {
    color = 'var(--info)'
    bg = 'var(--info-soft)'
  } else if (['clash_proxy', 'vless', 'vmess', 'trojan', 'hysteria2', 'hysteria', 'tuic', 'ss', 'ssr', 'wireguard', 'anytls', 'snell', 'mieru'].includes(t)) {
    color = 'var(--purple)'
    bg = 'var(--purple-soft)'
  } else if (['postgres', 'mysql', 'redis', 'mongodb'].includes(t)) {
    color = 'var(--accent-ink)'
    bg = 'var(--accent-soft)'
  } else if (['docker', 'heartbeat', 'snmp'].includes(t)) {
    color = 'var(--warn)'
    bg = 'var(--warn-soft)'
  }
  return (
    <span
      className="font-mono-num inline-flex shrink-0 items-center rounded-md px-1.5 py-0.5 text-[10px] font-semibold tracking-wide whitespace-nowrap"
      style={{ color, background: bg }}
    >
      {upper}
    </span>
  )
}

export function UptimeBar({
  history,
  compact = false,
}: {
  history: MonitorStatus[]
  compact?: boolean
}) {
  return (
    <div className="flex items-center gap-[2px]" title={`最近 ${history.length} 次探测`}>
      {history.map((s, idx) => {
        const bg =
          s === 'up'
            ? '#10b981'
            : s === 'degraded'
              ? '#f59e0b'
              : s === 'down'
                ? '#f43f5e'
                : s === 'maintenance'
                  ? '#38bdf8'
                  : 'rgba(148,163,184,0.28)'
        return (
          <span
            key={idx}
            className="rounded-[2px] transition-transform hover:scale-y-125"
            style={{
              width: compact ? 3 : 4,
              height: compact ? 14 : 20,
              background: bg,
              opacity: s === 'up' ? 0.82 : 1,
            }}
          />
        )
      })}
    </div>
  )
}

export function LatencySparkline({
  values,
  color = '#10b981',
  width = 88,
  height = 24,
}: {
  values: number[]
  color?: string
  width?: number
  height?: number
}) {
  if (values.length < 2) return null
  const min = Math.min(...values)
  const max = Math.max(...values)
  const range = Math.max(max - min, 1)
  const pts = values
    .map((v, i) => {
      const x = (i / (values.length - 1)) * width
      const y = height - 3 - ((v - min) / range) * (height - 6)
      return `${x.toFixed(1)},${y.toFixed(1)}`
    })
    .join(' ')
  return (
    <svg width={width} height={height} viewBox={`0 0 ${width} ${height}`} className="overflow-visible">
      <polyline
        fill="none"
        stroke={color}
        strokeWidth="1.6"
        strokeLinecap="round"
        strokeLinejoin="round"
        points={pts}
      />
    </svg>
  )
}

export function Button({
  children,
  variant = 'secondary',
  size = 'md',
  className = '',
  ...props
}: React.ButtonHTMLAttributes<HTMLButtonElement> & {
  variant?: 'primary' | 'secondary' | 'ghost' | 'danger'
  size?: 'sm' | 'md'
}) {
  const sizeCls = size === 'sm' ? 'px-2.5 py-1.5 text-xs gap-1.5' : 'px-3.5 py-2 text-[13px] gap-2'
  let style: React.CSSProperties = {}
  if (variant === 'primary') {
    style = { background: 'var(--accent)', color: '#fff', border: '1px solid transparent' }
  } else if (variant === 'danger') {
    style = { background: 'var(--danger-soft)', color: 'var(--danger)', border: '1px solid rgba(244,63,94,0.28)' }
  } else if (variant === 'ghost') {
    style = { background: 'transparent', color: 'var(--ink-secondary)', border: '1px solid transparent' }
  } else {
    style = { background: 'var(--bg-elevated)', color: 'var(--ink-primary)', border: '1px solid var(--border-strong)' }
  }
  return (
    <button
      {...props}
      className={`inline-flex cursor-pointer items-center justify-center rounded-lg font-medium transition hover:brightness-110 active:scale-[0.98] disabled:cursor-not-allowed disabled:opacity-50 ${sizeCls} ${className}`}
      style={style}
    >
      {children}
    </button>
  )
}

export function SectionHeader({
  title,
  subtitle,
  right,
}: {
  title: string
  subtitle?: string
  right?: React.ReactNode
}) {
  return (
    <div className="mb-4 flex flex-wrap items-end justify-between gap-3">
      <div>
        <h2 className="text-[15px] font-semibold tracking-tight" style={{ color: 'var(--ink-primary)' }}>
          {title}
        </h2>
        {subtitle && (
          <p className="mt-0.5 text-xs" style={{ color: 'var(--ink-muted)' }}>
            {subtitle}
          </p>
        )}
      </div>
      {right}
    </div>
  )
}
