import React, { useCallback, useEffect, useMemo, useState } from 'react'
import {
  AlertTriangle,
  Archive,
  BatteryCharging,
  Bell,
  BellOff,
  BellRing,
  Camera,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Clipboard,
  Code2,
  Copy,
  Edit3,
  ExternalLink,
  Eye,
  EyeOff,
  FileText,
  Flashlight,
  KeyRound,
  Layers,
  Lock,
  PhoneCall,
  Plus,
  RefreshCw,
  RotateCcw,
  Save,
  Send,
  Shield,
  ShieldAlert,
  ShieldCheck,
  SlidersHorizontal,
  Sparkles,
  Trash2,
  Unlock,
  Volume2,
  VolumeX,
  Wifi,
  X,
  XCircle,
} from 'lucide-react'
import { api } from '../lib/api'
import {
  formatRelativeTime,
  hasPerm,
  type AlertRule,
  type AlertTemplate,
  type BarkChannel,
  type BarkDefaults,
  type Group,
  type Monitor,
  type NodeItem,
  type NotificationLog,
  type ResourceType,
  type User,
} from '../lib/types'
import { Button, StatusPill } from '../components/UI'
import { useToast } from '../components/Toast'

type BarkTab = 'channels' | 'rules' | 'logs'
type BarkLevel = 'passive' | 'active' | 'timeSensitive' | 'critical'
type BadgeMode = 'open_incidents' | 'fixed' | 'none'
type PayloadViewMode = 'compare' | 'plain' | 'encrypted'

interface AlgoInfo {
  name: string
  mode: string
  key_len: number
  iv_len: number
  label: string
}

interface OptionItem {
  value: string
  label: string
  description?: string
}

interface SoundItem {
  name: string
  label: string
  description?: string
}

interface VarItem {
  key: string
  placeholder: string
  description: string
  example?: string
}

interface RawBarkCatalog {
  sounds?: Array<SoundItem | string>
  levels?: Array<OptionItem | string>
  encryption_algorithms?: AlgoInfo[]
  algorithms?: Array<{ name: string; key_bytes?: number; iv_bytes?: number; key_len?: number; iv_len?: number; mode: string; label?: string }>
  iv_modes?: Array<OptionItem | string>
  badge_modes?: Array<OptionItem | string>
  actions?: Array<OptionItem | string>
  template_variables?: Array<VarItem | { name: string; description: string } | string>
  event_types?: Array<OptionItem | { type: string; description: string } | string>
}

interface NormalizedCatalog {
  sounds: SoundItem[]
  levels: OptionItem[]
  algorithms: AlgoInfo[]
  ivModes: OptionItem[]
  badgeModes: OptionItem[]
  actions: OptionItem[]
  variables: VarItem[]
  eventTypes: OptionItem[]
}

interface TestReceipt {
  kind: 'push' | 'recall'
  ok: boolean
  http_status: number
  encrypted?: boolean
  retryable?: boolean
  response_body: string
  error_msg: string
  request_summary?: Record<string, any>
  bark_message_id?: string
  at: string
}

interface ChannelFormState {
  name: string
  server_url: string
  device_keys: string
  is_self_hosted: boolean
  batch_size: number
  timeout_ms: number
  auth_headers_json: string
  tls_skip_verify: boolean
  enabled: boolean
  enc_enabled: boolean
  enc_algorithm: string
  enc_key: string
  enc_iv_mode: 'random' | 'fixed'
  enc_fixed_iv: string
}

interface RuleFormState {
  name: string
  scope_type: ResourceType
  scope_id: string
  events: string[]
  channel_ids: string[]
  cooldown_sec: number
  repeat_interval_sec: number
  max_repeats: number
  escalate_after_sec: number
  quiet_enabled: boolean
  quiet_start: string
  quiet_end: string
  quiet_timezone: string
  quiet_allow_critical: boolean
  enabled: boolean
  preview_event: string
  templates: Record<string, AlertTemplate>
}

const FALLBACK_SOUNDS: string[] = [
  'alarm', 'anticipate', 'bell', 'birdsong', 'bloom', 'calypso', 'chime', 'choo',
  'descent', 'electronic', 'fanfare', 'glass', 'gotosleep', 'healthnotification', 'horn',
  'ladder', 'minuet', 'multiwayinvitation', 'newmail', 'newsflash', 'noir',
  'paymentsuccess', 'shake', 'sherwoodforest', 'silence', 'spell', 'suspense',
  'telegraph', 'tiptoes', 'typewriters', 'update',
]

const FALLBACK_ALGOS: AlgoInfo[] = [
  { name: 'AES-128-CBC', mode: 'CBC', key_len: 16, iv_len: 16, label: 'AES-128-CBC (16B key / 16B IV)' },
  { name: 'AES-192-CBC', mode: 'CBC', key_len: 24, iv_len: 16, label: 'AES-192-CBC (24B key / 16B IV)' },
  { name: 'AES-256-CBC', mode: 'CBC', key_len: 32, iv_len: 16, label: 'AES-256-CBC (32B key / 16B IV)' },
  { name: 'AES-128-ECB', mode: 'ECB', key_len: 16, iv_len: 0, label: 'AES-128-ECB (16B key / no IV)' },
  { name: 'AES-192-ECB', mode: 'ECB', key_len: 24, iv_len: 0, label: 'AES-192-ECB (24B key / no IV)' },
  { name: 'AES-256-ECB', mode: 'ECB', key_len: 32, iv_len: 0, label: 'AES-256-ECB (32B key / no IV)' },
  { name: 'AES-128-GCM', mode: 'GCM', key_len: 16, iv_len: 12, label: 'AES-128-GCM (16B key / 12B IV)' },
  { name: 'AES-192-GCM', mode: 'GCM', key_len: 24, iv_len: 12, label: 'AES-192-GCM (24B key / 12B IV)' },
  { name: 'AES-256-GCM', mode: 'GCM', key_len: 32, iv_len: 12, label: 'AES-256-GCM (32B key / 12B IV)' },
]

const FALLBACK_EVENTS: OptionItem[] = [
  { value: 'DOWN', label: 'Down', description: '监控项连续失败确认离线' },
  { value: 'DEGRADED', label: 'Degraded', description: '探测可达但延迟或阈值降级' },
  { value: 'TLS_EXPIRING', label: 'TLS Expiring', description: 'TLS 证书即将到期' },
  { value: 'RECOVERED', label: 'Recovered', description: '监控项恢复健康状态' },
  { value: 'ESCALATED', label: 'Escalated', description: '故障超时未恢复触发升级' },
  { value: 'REPEAT', label: 'Repeat Reminder', description: '未恢复故障周期性提醒' },
  { value: 'HEARTBEAT_MISSED', label: 'Heartbeat Missed', description: '被动心跳超时未上报' },
]

const LEVEL_OPTIONS: { value: BarkLevel; label: string; hint: string; tone: string; soft: string }[] = [
  { value: 'passive', label: 'passive', hint: '静默入列', tone: 'var(--ink-secondary)', soft: 'rgba(148,163,184,0.14)' },
  { value: 'active', label: 'active', hint: '默认亮屏', tone: 'var(--info)', soft: 'var(--info-soft)' },
  { value: 'timeSensitive', label: 'timeSensitive', hint: '即时通知', tone: 'var(--warn)', soft: 'var(--warn-soft)' },
  { value: 'critical', label: 'critical', hint: '穿透静音', tone: 'var(--danger)', soft: 'var(--danger-soft)' },
]

const inputStyle: React.CSSProperties = {
  background: 'var(--bg-elevated)',
  border: '1px solid var(--border-subtle)',
  color: 'var(--ink-primary)',
}

function normalizeCatalog(raw?: RawBarkCatalog | null): NormalizedCatalog {
  const sounds: SoundItem[] = (raw?.sounds?.length ? raw.sounds : FALLBACK_SOUNDS).map((s) =>
    typeof s === 'string' ? { name: s, label: s } : { name: s.name, label: s.label || s.name, description: s.description }
  )
  const rawAlgos = raw?.encryption_algorithms?.length ? raw.encryption_algorithms : raw?.algorithms
  const algorithms: AlgoInfo[] = (rawAlgos?.length ? rawAlgos : FALLBACK_ALGOS).map((a: any) => ({
    name: a.name,
    mode: a.mode || getAlgoMode(a.name),
    key_len: a.key_len ?? a.key_bytes ?? (a.name.includes('256') ? 32 : a.name.includes('192') ? 24 : 16),
    iv_len: a.iv_len ?? a.iv_bytes ?? (getAlgoMode(a.name) === 'GCM' ? 12 : getAlgoMode(a.name) === 'CBC' ? 16 : 0),
    label: a.label || a.name,
  }))
  const levels: OptionItem[] = (raw?.levels ?? []).map((l) =>
    typeof l === 'string' ? { value: l, label: l } : { value: l.value, label: l.label || l.value, description: l.description }
  )
  const ivModes: OptionItem[] = (raw?.iv_modes ?? [{ value: 'random', label: '随机 IV' }, { value: 'fixed', label: '固定 IV' }]).map((m) =>
    typeof m === 'string' ? { value: m, label: m } : { value: m.value, label: m.label || m.value, description: m.description }
  )
  const badgeModes: OptionItem[] = (raw?.badge_modes ?? []).map((m) =>
    typeof m === 'string' ? { value: m, label: m } : { value: m.value, label: m.label || m.value, description: m.description }
  )
  const actions: OptionItem[] = (raw?.actions ?? [{ value: '', label: '默认动作' }, { value: 'none', label: 'none（不弹窗）' }]).map((m) =>
    typeof m === 'string' ? { value: m, label: m } : { value: m.value, label: m.label || m.value, description: m.description }
  )
  const variables: VarItem[] = (raw?.template_variables ?? []).map((v: any) => {
    if (typeof v === 'string') return { key: v, placeholder: `{{${v}}}`, description: '' }
    const key = v.key || v.name || ''
    return { key, placeholder: v.placeholder || `{{${key}}}`, description: v.description || '', example: v.example }
  })
  const eventTypes: OptionItem[] = (raw?.event_types?.length ? raw.event_types : FALLBACK_EVENTS).map((e: any) => {
    if (typeof e === 'string') return { value: e, label: e }
    const value = e.value || e.type || ''
    return { value, label: e.label || value, description: e.description }
  })
  return { sounds, levels, algorithms, ivModes, badgeModes, actions, variables, eventTypes }
}

function getAlgoMode(algo: string): 'GCM' | 'CBC' | 'ECB' {
  const upper = (algo || '').toUpperCase()
  if (upper.endsWith('GCM')) return 'GCM'
  if (upper.endsWith('CBC')) return 'CBC'
  return 'ECB'
}

function formatMaskedKey(raw?: string): string {
  if (!raw) return '••••'
  const trimmed = raw.trim()
  if (trimmed.length <= 4) return `••••${trimmed}`
  return `••••${trimmed.slice(-4)}`
}

function utf8ByteLength(str: string): number {
  return new TextEncoder().encode(str).length
}

function extractHost(url: string): string {
  try {
    return new URL(url).host || url.replace(/^https?:\/\//, '').replace(/\/.*$/, '')
  } catch {
    return url.replace(/^https?:\/\//, '').replace(/\/.*$/, '') || 'api.day.app'
  }
}

function encodeBase64(bytes: number[]): string {
  let binary = ''
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i] & 0xff)
  }
  return btoa(binary)
}

function generateDeterministicBytes(seed: string, length: number): number[] {
  let h1 = 0x811c9dc5
  let h2 = 0x9e3779b1
  for (let i = 0; i < seed.length; i += 1) {
    const ch = seed.charCodeAt(i)
    h1 ^= ch
    h1 = Math.imul(h1, 0x01000193)
    h2 ^= ch + i * 17
    h2 = Math.imul(h2, 0x85ebca6b)
  }
  const out: number[] = []
  let state = (h1 ^ h2) >>> 0
  for (let i = 0; i < length; i += 1) {
    state = (Math.imul(state, 1664525) + 1013904223 + h2 + i * 31) >>> 0
    out.push((state >>> 16) & 0xff)
  }
  return out
}

function formatNowHMS(): string {
  const now = new Date()
  return `${String(now.getHours()).padStart(2, '0')}:${String(now.getMinutes()).padStart(2, '0')}:${String(now.getSeconds()).padStart(2, '0')}`
}

function formatClockHM(d: Date): string {
  return `${String(d.getHours()).padStart(2, '0')}:${String(d.getMinutes()).padStart(2, '0')}`
}

function formatClockDate(d: Date): string {
  const weekdays = ['星期日', '星期一', '星期二', '星期三', '星期四', '星期五', '星期六']
  return `${d.getMonth() + 1}月${d.getDate()}日 ${weekdays[d.getDay()]}`
}

function renderInlineMarkdown(text: string): React.ReactNode[] {
  const parts: React.ReactNode[] = []
  const regex = /(\*\*[^*]+\*\*|`[^`]+`)/g
  let lastIndex = 0
  let match: RegExpExecArray | null = regex.exec(text)
  let key = 0
  while (match !== null) {
    if (match.index > lastIndex) {
      parts.push(text.slice(lastIndex, match.index))
    }
    const token = match[0]
    if (token.startsWith('**') && token.endsWith('**')) {
      parts.push(
        <strong key={key++} className="font-semibold text-white">
          {token.slice(2, -2)}
        </strong>
      )
    } else if (token.startsWith('`') && token.endsWith('`')) {
      parts.push(
        <code key={key++} className="font-mono-num rounded bg-white/15 px-1 py-[1px] text-[10.5px] text-emerald-200">
          {token.slice(1, -1)}
        </code>
      )
    }
    lastIndex = match.index + token.length
    match = regex.exec(text)
  }
  if (lastIndex < text.length) {
    parts.push(text.slice(lastIndex))
  }
  return parts
}

function ToggleSwitch({
  checked,
  onChange,
  label,
  hint,
  accent = 'var(--accent)',
  disabled = false,
}: {
  checked: boolean
  onChange: (next: boolean) => void
  label: string
  hint?: string
  accent?: string
  disabled?: boolean
}) {
  return (
    <button
      type="button"
      role="switch"
      disabled={disabled}
      aria-checked={checked}
      onClick={() => onChange(!checked)}
      className="flex w-full cursor-pointer items-center justify-between gap-3 rounded-xl px-3 py-2.5 text-left transition hover:brightness-105 disabled:cursor-not-allowed disabled:opacity-50"
      style={{
        background: checked ? 'color-mix(in srgb, var(--bg-elevated) 80%, transparent)' : 'var(--bg-elevated)',
        border: `1px solid ${checked ? 'var(--border-strong)' : 'var(--border-subtle)'}`,
      }}
    >
      <div className="min-w-0">
        <div className="truncate text-[12.5px] font-medium" style={{ color: 'var(--ink-primary)' }}>
          {label}
        </div>
        {hint && (
          <div className="mt-0.5 truncate text-[11px]" style={{ color: 'var(--ink-muted)' }}>
            {hint}
          </div>
        )}
      </div>
      <span
        className="relative inline-flex h-5 w-9 shrink-0 items-center rounded-full p-0.5 transition-colors duration-200"
        style={{ background: checked ? accent : 'rgba(148, 163, 184, 0.28)' }}
      >
        <span
          className="h-4 w-4 rounded-full bg-white shadow-sm transition-transform duration-200"
          style={{ transform: checked ? 'translateX(16px)' : 'translateX(0px)' }}
        />
      </span>
    </button>
  )
}

function FieldLabel({ label, mono, right }: { label: string; mono?: string; right?: React.ReactNode }) {
  return (
    <div className="mb-1.5 flex items-center justify-between gap-2">
      <div className="flex items-center gap-1.5">
        <span className="text-[11.5px] font-medium" style={{ color: 'var(--ink-secondary)' }}>
          {label}
        </span>
        {mono && (
          <span
            className="font-mono-num rounded px-1.5 py-[1px] text-[10px]"
            style={{ background: 'rgba(148,163,184,0.12)', color: 'var(--ink-muted)' }}
          >
            {mono}
          </span>
        )}
      </div>
      {right}
    </div>
  )
}

function buildDefaultsFromChannel(ch?: BarkChannel | null): BarkDefaults {
  const d = ch?.defaults ?? {}
  return {
    level: (d.level as BarkLevel) || 'active',
    volume: typeof d.volume === 'number' ? d.volume : 5,
    call: d.call ? 1 : 0,
    sound: d.sound || 'alarm',
    soundUrl: d.soundUrl || '',
    icon: d.icon || '',
    image: d.image || '',
    group: d.group || 'anbo-alert',
    badge_mode: (d.badge_mode as BadgeMode) || 'open_incidents',
    badge: typeof d.badge === 'number' ? d.badge : 1,
    url: d.url || '',
    action: d.action || '',
    copy: d.copy || '',
    autoCopy: d.autoCopy ? 1 : 0,
    isArchive: d.isArchive === 0 ? 0 : 1,
    ttl: typeof d.ttl === 'number' ? d.ttl : undefined,
    use_markdown: Boolean(d.use_markdown),
    recall_on_recovery: Boolean(d.recall_on_recovery),
    update_same_id: Boolean(d.update_same_id),
  }
}

function cleanDefaultsPayload(d: BarkDefaults): BarkDefaults {
  const out: BarkDefaults = {
    level: d.level || 'active',
    volume: typeof d.volume === 'number' ? Math.max(0, Math.min(10, Math.round(d.volume))) : 5,
    call: d.call ? 1 : 0,
    sound: d.sound?.trim() || undefined,
    soundUrl: d.soundUrl?.trim() || undefined,
    icon: d.icon?.trim() || undefined,
    image: d.image?.trim() || undefined,
    group: d.group?.trim() || undefined,
    badge_mode: d.badge_mode || 'none',
    badge: d.badge_mode === 'fixed' ? Math.max(0, Math.round(d.badge ?? 0)) : undefined,
    url: d.url?.trim() || undefined,
    action: d.action?.trim() || undefined,
    copy: d.copy?.trim() || undefined,
    autoCopy: d.autoCopy ? 1 : 0,
    isArchive: d.isArchive === 0 ? 0 : 1,
    ttl: typeof d.ttl === 'number' && d.ttl > 0 ? Math.round(d.ttl) : undefined,
    use_markdown: Boolean(d.use_markdown),
    recall_on_recovery: Boolean(d.recall_on_recovery),
    update_same_id: Boolean(d.update_same_id),
  }
  return Object.fromEntries(Object.entries(out).filter(([, v]) => v !== undefined)) as BarkDefaults
}

function parseDeviceKeys(raw: string): string[] {
  return Array.from(
    new Set(
      raw
        .split(/[\n,;]+/)
        .map((s) => s.trim())
        .filter(Boolean)
    )
  )
}

function emptyChannelForm(): ChannelFormState {
  return {
    name: '',
    server_url: 'https://api.day.app',
    device_keys: '',
    is_self_hosted: false,
    batch_size: 10,
    timeout_ms: 10000,
    auth_headers_json: '',
    tls_skip_verify: false,
    enabled: true,
    enc_enabled: false,
    enc_algorithm: 'AES-256-GCM',
    enc_key: '',
    enc_iv_mode: 'random',
    enc_fixed_iv: '',
  }
}

function emptyRuleForm(timezone: string, defaultChannelId?: string): RuleFormState {
  return {
    name: '',
    scope_type: 'global',
    scope_id: '',
    events: ['DOWN', 'DEGRADED', 'TLS_EXPIRING', 'RECOVERED'],
    channel_ids: defaultChannelId ? [defaultChannelId] : [],
    cooldown_sec: 300,
    repeat_interval_sec: 900,
    max_repeats: 3,
    escalate_after_sec: 600,
    quiet_enabled: false,
    quiet_start: '23:00',
    quiet_end: '07:00',
    quiet_timezone: timezone || 'Asia/Shanghai',
    quiet_allow_critical: true,
    enabled: true,
    preview_event: 'DOWN',
    templates: {},
  }
}

export function BarkPage({ user }: { user: User }) {
  const toast = useToast()
  const isAdmin = user.role === 'admin'
  const canBark = hasPerm(user, 'bark.manage')
  const canAlerts = hasPerm(user, 'alerts.manage')

  const defaultTab: BarkTab = canBark ? 'channels' : canAlerts ? 'rules' : 'logs'
  const [tab, setTab] = useState<BarkTab>(defaultTab)
  const [showAll, setShowAll] = useState(isAdmin)

  // Shared backend data
  const [catalog, setCatalog] = useState<NormalizedCatalog>(() => normalizeCatalog(null))
  const [channels, setChannels] = useState<BarkChannel[]>([])
  const [customSoundMode, setCustomSoundMode] = useState(false)
  const [rules, setRules] = useState<AlertRule[]>([])
  const [logs, setLogs] = useState<NotificationLog[]>([])
  const [groups, setGroups] = useState<Group[]>([])
  const [nodes, setNodes] = useState<NodeItem[]>([])
  const [monitors, setMonitors] = useState<Monitor[]>([])

  const [loadingChannels, setLoadingChannels] = useState(false)
  const [loadingRules, setLoadingRules] = useState(false)
  const [loadingLogs, setLoadingLogs] = useState(false)

  // Active channel & live studio state
  const [activeChannelId, setActiveChannelId] = useState<string>('')
  const [defaults, setDefaults] = useState<BarkDefaults>(() => buildDefaultsFromChannel(null))
  const [defaultsDirty, setDefaultsDirty] = useState(false)
  const [savingDefaults, setSavingDefaults] = useState(false)

  // Preview copy fields (purely for live iPhone lockscreen preview & simulated JSON)
  const [previewTitle, setPreviewTitle] = useState('Anbo Alert Test')
  const [previewSubtitle, setPreviewSubtitle] = useState('prod-sg-01 · HTTP 探测校验')
  const [previewBody, setPreviewBody] = useState(
    'Your Bark notification channel is configured correctly.\n支持 **Markdown** 与 `行内代码` 实时预览。'
  )
  const [recallMsgId, setRecallMsgId] = useState('')
  const [showAdvancedFields, setShowAdvancedFields] = useState(false)

  // Payload inspector & preview animations
  const [showInspector, setShowInspector] = useState(true)
  const [payloadView, setPayloadView] = useState<PayloadViewMode>('compare')
  const [ivNonce, setIvNonce] = useState(1)
  const [copiedJson, setCopiedJson] = useState(false)
  const [sendingState, setSendingState] = useState<'idle' | 'pushing' | 'recalling'>('idle')
  const [receipt, setReceipt] = useState<TestReceipt | null>(null)
  const [recalled, setRecalled] = useState(false)
  const [bannerPulseKey, setBannerPulseKey] = useState(0)
  const [nowClock, setNowClock] = useState(() => new Date())

  // Channel Create/Edit/Delete modal state
  const [channelModalOpen, setChannelModalOpen] = useState(false)
  const [editingChannel, setEditingChannel] = useState<BarkChannel | null>(null)
  const [channelForm, setChannelForm] = useState<ChannelFormState>(emptyChannelForm)
  const [revealEncKey, setRevealEncKey] = useState(false)
  const [savingChannel, setSavingChannel] = useState(false)
  const [deleteChannelTarget, setDeleteChannelTarget] = useState<BarkChannel | null>(null)

  // Alert Rule Create/Edit/Delete modal state
  const [ruleModalOpen, setRuleModalOpen] = useState(false)
  const [editingRule, setEditingRule] = useState<AlertRule | null>(null)
  const [ruleForm, setRuleForm] = useState<RuleFormState>(() => emptyRuleForm(user.timezone || 'Asia/Shanghai'))
  const [savingRule, setSavingRule] = useState(false)
  const [previewingTpl, setPreviewingTpl] = useState(false)
  const [tplPreviewResult, setTplPreviewResult] = useState<{ rendered: AlertTemplate; variables: Record<string, string> } | null>(null)
  const [deleteRuleTarget, setDeleteRuleTarget] = useState<AlertRule | null>(null)

  // Notification Logs state
  const [logStatusFilter, setLogStatusFilter] = useState<'all' | 'sent' | 'failed' | 'pending' | 'suppressed'>('all')
  const [retryingId, setRetryingId] = useState<string>('')
  const [expandedLogId, setExpandedLogId] = useState<number | string>('')

  useEffect(() => {
    const t = window.setInterval(() => setNowClock(new Date()), 30000)
    return () => window.clearInterval(t)
  }, [])

  const loadCatalog = useCallback(async () => {
    try {
      const res = (await api.getBarkCatalog()) as unknown as RawBarkCatalog
      setCatalog(normalizeCatalog(res))
    } catch {
      // keep fallback catalog so UI remains functional
    }
  }, [])

  const loadChannels = useCallback(async () => {
    if (!canBark) return
    setLoadingChannels(true)
    try {
      const res = await api.listBarkChannels(isAdmin && showAll)
      const list = res.items ?? []
      setChannels(list)
      setActiveChannelId((prev) => {
        if (prev && list.some((c) => c.id === prev)) return prev
        return list[0]?.id ?? ''
      })
    } catch (err: any) {
      toast.push('加载 Bark 渠道失败', err?.message, 'error')
    } finally {
      setLoadingChannels(false)
    }
  }, [canBark, isAdmin, showAll, toast])

  const loadRules = useCallback(async () => {
    if (!canAlerts) return
    setLoadingRules(true)
    try {
      const [rulesRes, grpRes, nodeRes, monRes] = await Promise.all([
        api.listAlertRules(isAdmin && showAll),
        api.listGroups().catch(() => ({ items: [] as Group[] })),
        api.listNodes().catch(() => ({ items: [] as NodeItem[] })),
        api.listMonitors().catch(() => ({ items: [] as Monitor[] })),
      ])
      setRules(rulesRes.items ?? [])
      setGroups(grpRes.items ?? [])
      setNodes(nodeRes.items ?? [])
      setMonitors(monRes.items ?? [])
    } catch (err: any) {
      toast.push('加载告警规则失败', err?.message, 'error')
    } finally {
      setLoadingRules(false)
    }
  }, [canAlerts, isAdmin, showAll, toast])

  const loadLogs = useCallback(async () => {
    setLoadingLogs(true)
    try {
      const res = await api.listNotifications({
        status: logStatusFilter === 'all' ? undefined : logStatusFilter,
        limit: 100,
        all: isAdmin && showAll,
      })
      setLogs(res.items ?? [])
    } catch (err: any) {
      toast.push('加载投递日志失败', err?.message, 'error')
    } finally {
      setLoadingLogs(false)
    }
  }, [logStatusFilter, isAdmin, showAll, toast])

  useEffect(() => {
    loadCatalog()
  }, [loadCatalog])

  useEffect(() => {
    loadChannels()
    loadRules()
  }, [loadChannels, loadRules])

  useEffect(() => {
    loadLogs()
  }, [loadLogs])

  const activeChannel = useMemo(
    () => channels.find((c) => c.id === activeChannelId) ?? channels[0] ?? null,
    [channels, activeChannelId]
  )

  // Sync studio defaults when switching channel
  useEffect(() => {
    setDefaults(buildDefaultsFromChannel(activeChannel))
    setDefaultsDirty(false)
    setReceipt(null)
    setRecalled(false)
  }, [activeChannel?.id])

  const updateDefault = <K extends keyof BarkDefaults>(key: K, value: BarkDefaults[K]) => {
    setDefaults((prev) => ({ ...prev, [key]: value }))
    setDefaultsDirty(true)
    if (recalled && key === 'level') setRecalled(false)
  }

  const activeAlgo = activeChannel?.enc_algorithm || 'AES-256-GCM'
  const algoMode = getAlgoMode(activeAlgo)
  const levelVal = (defaults.level || 'active') as BarkLevel
  const levelMeta = LEVEL_OPTIONS.find((l) => l.value === levelVal) ?? LEVEL_OPTIONS[1]
  const volumeVal = typeof defaults.volume === 'number' ? defaults.volume : 5
  const badgeMode = (defaults.badge_mode || 'none') as BadgeMode
  const computedBadge = badgeMode === 'open_incidents' ? 1 : badgeMode === 'fixed' ? (defaults.badge ?? 0) : undefined
  const bodyLines = useMemo(() => previewBody.split('\n').filter((line) => line.trim().length > 0), [previewBody])

  const maskedKeyChips = useMemo(() => {
    if (!activeChannel) return ['••••']
    return (activeChannel.device_keys_masked ?? []).map((k) => formatMaskedKey(k))
  }, [activeChannel])

  const isBatchChannel = maskedKeyChips.length > 1
  const channelHost = activeChannel ? extractHost(activeChannel.server_url) : 'api.day.app'
  const channelEndpoint = activeChannel ? `${activeChannel.server_url.replace(/\/+$/, '')}/push` : 'https://api.day.app/push'

  const matchingRules = useMemo(() => {
    if (!activeChannel) return []
    return rules.filter((r) => r.enabled && (r.channel_ids ?? []).includes(activeChannel.id))
  }, [rules, activeChannel])

  // Simulated wire preview JSON (clearly labeled as local structure preview)
  const plainPayload = useMemo(() => {
    const base: Record<string, unknown> = {
      title: previewTitle || 'Anbo Alert Test',
      subtitle: previewSubtitle || undefined,
      ...(defaults.use_markdown ? { markdown: previewBody } : { body: previewBody }),
      level: levelVal,
      volume: volumeVal,
      sound: defaults.sound || undefined,
      soundUrl: defaults.soundUrl?.trim() || undefined,
      icon: defaults.icon?.trim() || undefined,
      image: defaults.image?.trim() || undefined,
      group: defaults.group?.trim() || undefined,
      url: defaults.url?.trim() || undefined,
      action: defaults.action?.trim() || undefined,
      copy: defaults.copy?.trim() || undefined,
      autoCopy: defaults.autoCopy ? 1 : undefined,
      call: defaults.call ? 1 : undefined,
      badge: computedBadge,
      isArchive: defaults.isArchive === 0 ? 0 : 1,
      ttl: defaults.ttl && defaults.ttl > 0 ? defaults.ttl : undefined,
      id: defaults.update_same_id ? (recallMsgId.trim() || 'inc_preview_id') : undefined,
    }
    if (isBatchChannel) {
      base.device_keys = maskedKeyChips
    } else {
      base.device_key = maskedKeyChips[0] ?? '••••'
    }
    return Object.fromEntries(Object.entries(base).filter(([, v]) => v !== undefined))
  }, [previewTitle, previewSubtitle, previewBody, defaults, levelVal, volumeVal, computedBadge, recallMsgId, isBatchChannel, maskedKeyChips])

  const plainJson = useMemo(() => JSON.stringify(plainPayload, null, 2), [plainPayload])

  const cryptoSim = useMemo(() => {
    const ivLen = algoMode === 'GCM' ? 12 : 16
    const ivValue =
      algoMode === 'ECB'
        ? ''
        : activeChannel?.enc_iv_mode === 'fixed'
          ? formatMaskedKey(activeChannel.enc_fixed_iv_masked || 'fixed')
          : encodeBase64(generateDeterministicBytes(`${activeAlgo}:iv:${ivNonce}:${activeChannel?.id ?? 'demo'}`, ivLen)).slice(
              0,
              ivLen === 12 ? 16 : 24
            )
    const cipherRaw = generateDeterministicBytes(`${activeAlgo}:${ivValue}:${plainJson}`, 96)
    const ciphertext = encodeBase64(cipherRaw)
    const wirePayload: Record<string, unknown> = {
      ...(isBatchChannel ? { device_keys: maskedKeyChips } : { device_key: maskedKeyChips[0] ?? '••••' }),
      ciphertext,
      ...(algoMode !== 'ECB' ? { iv: ivValue } : {}),
    }
    return {
      iv: ivValue,
      ciphertext,
      wireJson: JSON.stringify(wirePayload, null, 2),
      shortCipher: `${ciphertext.slice(0, 26)}…${ciphertext.slice(-8)}`,
    }
  }, [algoMode, activeAlgo, activeChannel, ivNonce, plainJson, isBatchChannel, maskedKeyChips])

  const activeJsonText = payloadView === 'plain' ? plainJson : activeChannel?.enc_enabled ? cryptoSim.wireJson : plainJson

  const handleCopyText = async (text: string, label = '已复制') => {
    try {
      await navigator.clipboard.writeText(text)
      toast.push(label, undefined, 'info')
    } catch {
      toast.push('无法写入剪贴板', '请手动选择复制', 'warn')
    }
  }

  const handleCopyJson = async () => {
    try {
      await navigator.clipboard.writeText(activeJsonText)
    } catch {
      // ignore
    }
    setCopiedJson(true)
    window.setTimeout(() => setCopiedJson(false), 1600)
  }

  // --- Bark Channel CRUD ---

  const openCreateChannel = () => {
    setEditingChannel(null)
    setChannelForm(emptyChannelForm())
    setRevealEncKey(false)
    setChannelModalOpen(true)
  }

  const openEditChannel = (ch: BarkChannel) => {
    setEditingChannel(ch)
    setChannelForm({
      name: ch.name,
      server_url: ch.server_url,
      device_keys: '',
      is_self_hosted: ch.is_self_hosted,
      batch_size: ch.batch_size || (ch.is_self_hosted ? 100 : 10),
      timeout_ms: ch.timeout_ms || 10000,
      auth_headers_json: '',
      tls_skip_verify: ch.tls_skip_verify,
      enabled: ch.enabled,
      enc_enabled: ch.enc_enabled,
      enc_algorithm: ch.enc_algorithm || 'AES-256-GCM',
      enc_key: '',
      enc_iv_mode: (ch.enc_iv_mode === 'fixed' ? 'fixed' : 'random'),
      enc_fixed_iv: '',
    })
    setRevealEncKey(false)
    setChannelModalOpen(true)
  }

  const selectedFormAlgo = useMemo(
    () => catalog.algorithms.find((a) => a.name === channelForm.enc_algorithm) ?? FALLBACK_ALGOS[8],
    [catalog.algorithms, channelForm.enc_algorithm]
  )

  const handleSaveChannel = async (e: React.FormEvent) => {
    e.preventDefault()
    if (savingChannel) return

    const name = channelForm.name.trim()
    const serverURL = channelForm.server_url.trim().replace(/\/+$/, '') || 'https://api.day.app'
    if (!name) {
      toast.push('请输入渠道名称', undefined, 'warn')
      return
    }

    const keys = parseDeviceKeys(channelForm.device_keys)
    if (!editingChannel && keys.length === 0) {
      toast.push('请至少填写一个 Device Key', '支持逗号或换行分隔', 'warn')
      return
    }

    let authHeaders: Record<string, string> | undefined
    const rawHeaders = channelForm.auth_headers_json.trim()
    if (rawHeaders) {
      try {
        const parsed = JSON.parse(rawHeaders)
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
          throw new Error('必须是 JSON 对象格式')
        }
        authHeaders = {}
        for (const [k, v] of Object.entries(parsed)) {
          authHeaders[k] = String(v)
        }
      } catch (err: any) {
        toast.push('Auth Headers JSON 无效', err?.message, 'error')
        return
      }
    }

    if (channelForm.enc_enabled) {
      const needNewKey = !editingChannel || !editingChannel.enc_key_masked || channelForm.enc_algorithm !== editingChannel.enc_algorithm
      const encKeyTrim = channelForm.enc_key
      if (encKeyTrim) {
        const len = utf8ByteLength(encKeyTrim)
        if (len !== selectedFormAlgo.key_len) {
          toast.push(
            '加密密钥长度不匹配',
            `${selectedFormAlgo.name} 需要恰好 ${selectedFormAlgo.key_len} 字节，当前为 ${len} 字节`,
            'warn'
          )
          return
        }
      } else if (needNewKey) {
        toast.push('请填写加密密钥', `${selectedFormAlgo.name} 需要 ${selectedFormAlgo.key_len} 字节密钥`, 'warn')
        return
      }

      if (selectedFormAlgo.iv_len > 0 && channelForm.enc_iv_mode === 'fixed') {
        const needNewIV =
          !editingChannel ||
          !editingChannel.enc_fixed_iv_masked ||
          channelForm.enc_algorithm !== editingChannel.enc_algorithm ||
          editingChannel.enc_iv_mode !== 'fixed'
        if (channelForm.enc_fixed_iv) {
          const ivLen = utf8ByteLength(channelForm.enc_fixed_iv)
          if (ivLen !== selectedFormAlgo.iv_len) {
            toast.push(
              '固定 IV 长度不匹配',
              `${selectedFormAlgo.name} 需要恰好 ${selectedFormAlgo.iv_len} 字节，当前为 ${ivLen} 字节`,
              'warn'
            )
            return
          }
        } else if (needNewIV) {
          toast.push('请填写固定 IV', `${selectedFormAlgo.name} 需要 ${selectedFormAlgo.iv_len} 字节 IV`, 'warn')
          return
        }
      }
    }

    const payload: Record<string, any> = {
      name,
      server_url: serverURL,
      is_self_hosted: channelForm.is_self_hosted,
      batch_size: Math.max(1, Math.round(channelForm.batch_size || 10)),
      timeout_ms: Math.max(1000, Math.round(channelForm.timeout_ms || 10000)),
      tls_skip_verify: channelForm.tls_skip_verify,
      enabled: channelForm.enabled,
      enc_enabled: channelForm.enc_enabled,
      enc_algorithm: channelForm.enc_algorithm,
      enc_iv_mode: selectedFormAlgo.iv_len === 0 ? 'random' : channelForm.enc_iv_mode,
    }
    if (keys.length > 0) payload.device_keys = keys
    if (authHeaders !== undefined) payload.auth_headers = authHeaders
    if (channelForm.enc_key) payload.enc_key = channelForm.enc_key
    if (channelForm.enc_fixed_iv) payload.enc_fixed_iv = channelForm.enc_fixed_iv
    if (!editingChannel) {
      payload.defaults = cleanDefaultsPayload(defaults)
    }

    setSavingChannel(true)
    try {
      const saved = editingChannel
        ? await api.updateBarkChannel(editingChannel.id, payload)
        : await api.createBarkChannel(payload)
      setChannelModalOpen(false)
      await loadChannels()
      setActiveChannelId(saved.id)
      toast.push(editingChannel ? 'Bark 渠道已更新' : 'Bark 渠道已创建', saved.name)
    } catch (err: any) {
      toast.push(editingChannel ? '更新渠道失败' : '创建渠道失败', err?.message, 'error')
    } finally {
      setSavingChannel(false)
    }
  }

  const handleDeleteChannel = async () => {
    if (!deleteChannelTarget) return
    try {
      await api.deleteBarkChannel(deleteChannelTarget.id)
      toast.push('Bark 渠道已删除', deleteChannelTarget.name, 'info')
      const deletedId = deleteChannelTarget.id
      setDeleteChannelTarget(null)
      if (activeChannelId === deletedId) setActiveChannelId('')
      await loadChannels()
    } catch (err: any) {
      toast.push('删除渠道失败', err?.message, 'error')
    }
  }

  const handleSaveDefaults = async () => {
    if (!activeChannel || savingDefaults) return
    setSavingDefaults(true)
    try {
      const cleaned = cleanDefaultsPayload(defaults)
      const updated = await api.updateBarkChannel(activeChannel.id, { defaults: cleaned })
      setChannels((prev) => prev.map((c) => (c.id === updated.id ? updated : c)))
      setDefaultsDirty(false)
      toast.push('渠道默认参数已保存', updated.name)
    } catch (err: any) {
      toast.push('保存默认参数失败', err?.message, 'error')
    } finally {
      setSavingDefaults(false)
    }
  }

  const handleSendTest = async () => {
    if (!activeChannel || sendingState !== 'idle') return
    setSendingState('pushing')
    setReceipt(null)
    try {
      const cleaned = cleanDefaultsPayload(defaults)
      const res = await api.testBarkChannel(activeChannel.id, cleaned)
      setReceipt({
        kind: 'push',
        ok: res.ok,
        http_status: res.http_status,
        encrypted: res.encrypted,
        retryable: res.retryable,
        response_body: res.response_body || '',
        error_msg: res.error_msg || '',
        request_summary: res.request_summary,
        at: formatNowHMS(),
      })
      setRecalled(false)
      if (res.ok) {
        setBannerPulseKey((k) => k + 1)
        toast.push('测试推送已发出', `HTTP ${res.http_status} · encrypted=${String(res.encrypted)}`)
      } else {
        toast.push('测试推送失败', res.error_msg || `HTTP ${res.http_status}`, 'error')
      }
      loadChannels()
    } catch (err: any) {
      setReceipt({
        kind: 'push',
        ok: false,
        http_status: err?.status || 0,
        response_body: '',
        error_msg: err?.message || '请求失败',
        at: formatNowHMS(),
      })
      toast.push('测试推送请求异常', err?.message, 'error')
    } finally {
      setSendingState('idle')
    }
  }

  const handleRecallTest = async () => {
    if (!activeChannel || sendingState !== 'idle') return
    const msgId = recallMsgId.trim()
    if (!msgId) {
      toast.push('请输入要撤回的 bark_message_id', '可在投递日志或故障事件中复制', 'warn')
      return
    }
    setSendingState('recalling')
    try {
      const res = await api.recallBarkMessage(activeChannel.id, msgId)
      setReceipt({
        kind: 'recall',
        ok: res.ok,
        http_status: res.http_status,
        response_body: res.response_body || '',
        error_msg: res.error_msg || '',
        bark_message_id: msgId,
        at: formatNowHMS(),
      })
      if (res.ok) {
        setRecalled(true)
        toast.push('撤回指令已下发', `id=${msgId} · delete=1`)
      } else {
        toast.push('撤回失败', res.error_msg || `HTTP ${res.http_status}`, 'error')
      }
    } catch (err: any) {
      setReceipt({
        kind: 'recall',
        ok: false,
        http_status: err?.status || 0,
        response_body: '',
        error_msg: err?.message || '请求失败',
        bark_message_id: msgId,
        at: formatNowHMS(),
      })
      toast.push('撤回请求异常', err?.message, 'error')
    } finally {
      setSendingState('idle')
    }
  }

  // --- Alert Rules CRUD ---

  const scopeChoices = useMemo(() => {
    if (ruleForm.scope_type === 'group') return groups.map((g) => ({ id: g.id, name: g.name }))
    if (ruleForm.scope_type === 'node') return nodes.map((n) => ({ id: n.id, name: `${n.name} (${n.host})` }))
    if (ruleForm.scope_type === 'monitor') return monitors.map((m) => ({ id: m.id, name: `${m.name} [${m.type}]` }))
    return []
  }, [ruleForm.scope_type, groups, nodes, monitors])

  const resolveScopeLabel = (type: ResourceType, id?: string) => {
    if (type === 'global' || !id) return '全局所有授权资源'
    if (type === 'group') return groups.find((g) => g.id === id)?.name || id
    if (type === 'node') return nodes.find((n) => n.id === id)?.name || id
    return monitors.find((m) => m.id === id)?.name || id
  }

  const resolveChannelName = (id: string) => channels.find((c) => c.id === id)?.name || `${id.slice(0, 8)}…`

  const openCreateRule = () => {
    setEditingRule(null)
    setRuleForm(emptyRuleForm(user.timezone || 'Asia/Shanghai', channels[0]?.id))
    setTplPreviewResult(null)
    setRuleModalOpen(true)
  }

  const openEditRule = (rule: AlertRule) => {
    setEditingRule(rule)
    setRuleForm({
      name: rule.name,
      scope_type: rule.scope_type || 'global',
      scope_id: rule.scope_id || '',
      events: [...(rule.events ?? [])],
      channel_ids: [...(rule.channel_ids ?? [])],
      cooldown_sec: rule.cooldown_sec ?? 300,
      repeat_interval_sec: rule.repeat_interval_sec ?? 0,
      max_repeats: rule.max_repeats ?? 0,
      escalate_after_sec: rule.escalate_after_sec ?? 0,
      quiet_enabled: Boolean(rule.quiet_hours?.enabled),
      quiet_start: rule.quiet_hours?.start || '23:00',
      quiet_end: rule.quiet_hours?.end || '07:00',
      quiet_timezone: rule.quiet_hours?.timezone || user.timezone || 'Asia/Shanghai',
      quiet_allow_critical: rule.quiet_hours?.allow_critical_bypass ?? true,
      enabled: rule.enabled,
      preview_event: rule.events?.[0] || 'DOWN',
      templates: rule.templates ? JSON.parse(JSON.stringify(rule.templates)) : {},
    })
    setTplPreviewResult(null)
    setRuleModalOpen(true)
  }

  const currentTpl: AlertTemplate = ruleForm.templates[ruleForm.preview_event] ?? {}

  const updateCurrentTpl = (field: keyof AlertTemplate, value: string) => {
    setRuleForm((prev) => ({
      ...prev,
      templates: {
        ...prev.templates,
        [prev.preview_event]: {
          ...(prev.templates[prev.preview_event] ?? {}),
          [field]: value,
        },
      },
    }))
  }

  const handlePreviewTemplate = async () => {
    setPreviewingTpl(true)
    try {
      const res = await api.previewAlertTemplate(ruleForm.preview_event, currentTpl)
      setTplPreviewResult(res)
    } catch (err: any) {
      toast.push('模板预览失败', err?.message, 'error')
    } finally {
      setPreviewingTpl(false)
    }
  }

  const handleSaveRule = async (e: React.FormEvent) => {
    e.preventDefault()
    if (savingRule) return
    if (!ruleForm.name.trim()) {
      toast.push('请输入规则名称', undefined, 'warn')
      return
    }
    if (ruleForm.events.length === 0) {
      toast.push('请至少选择一个触发事件', undefined, 'warn')
      return
    }
    if (ruleForm.channel_ids.length === 0) {
      toast.push('请至少选择一个 Bark 渠道', undefined, 'warn')
      return
    }
    if (ruleForm.scope_type !== 'global' && !ruleForm.scope_id) {
      toast.push('请选择目标作用域资源', undefined, 'warn')
      return
    }

    const cleanedTemplates: Record<string, AlertTemplate> = {}
    for (const [ev, tpl] of Object.entries(ruleForm.templates)) {
      const entry: AlertTemplate = {}
      if (tpl.title?.trim()) entry.title = tpl.title.trim()
      if (tpl.subtitle?.trim()) entry.subtitle = tpl.subtitle.trim()
      if (tpl.body?.trim()) entry.body = tpl.body
      if (tpl.markdown?.trim()) entry.markdown = tpl.markdown
      if (tpl.group?.trim()) entry.group = tpl.group.trim()
      if (tpl.url?.trim()) entry.url = tpl.url.trim()
      if (tpl.copy?.trim()) entry.copy = tpl.copy.trim()
      if (Object.keys(entry).length > 0) cleanedTemplates[ev] = entry
    }

    const payload: Record<string, any> = {
      name: ruleForm.name.trim(),
      scope_type: ruleForm.scope_type,
      scope_id: ruleForm.scope_type === 'global' ? '' : ruleForm.scope_id,
      events: ruleForm.events,
      channel_ids: ruleForm.channel_ids,
      cooldown_sec: Math.max(0, Math.round(ruleForm.cooldown_sec || 0)),
      repeat_interval_sec: Math.max(0, Math.round(ruleForm.repeat_interval_sec || 0)),
      max_repeats: Math.max(0, Math.round(ruleForm.max_repeats || 0)),
      escalate_after_sec: Math.max(0, Math.round(ruleForm.escalate_after_sec || 0)),
      quiet_hours: {
        enabled: ruleForm.quiet_enabled,
        start: ruleForm.quiet_start || '23:00',
        end: ruleForm.quiet_end || '07:00',
        timezone: ruleForm.quiet_timezone || user.timezone || 'Asia/Shanghai',
        allow_critical_bypass: ruleForm.quiet_allow_critical,
      },
      templates: cleanedTemplates,
      enabled: ruleForm.enabled,
    }

    setSavingRule(true)
    try {
      if (editingRule) {
        await api.updateAlertRule(editingRule.id, payload)
        toast.push('告警规则已更新', ruleForm.name.trim())
      } else {
        await api.createAlertRule(payload)
        toast.push('告警规则已创建', ruleForm.name.trim())
      }
      setRuleModalOpen(false)
      await loadRules()
    } catch (err: any) {
      toast.push(editingRule ? '更新规则失败' : '创建规则失败', err?.message, 'error')
    } finally {
      setSavingRule(false)
    }
  }

  const handleToggleRule = async (rule: AlertRule) => {
    try {
      const updated = await api.updateAlertRule(rule.id, { enabled: !rule.enabled })
      setRules((prev) => prev.map((r) => (r.id === updated.id ? updated : r)))
      toast.push(updated.enabled ? '规则已启用' : '规则已停用', updated.name, 'info')
    } catch (err: any) {
      toast.push('切换规则状态失败', err?.message, 'error')
    }
  }

  const handleDeleteRule = async () => {
    if (!deleteRuleTarget) return
    try {
      await api.deleteAlertRule(deleteRuleTarget.id)
      toast.push('告警规则已删除', deleteRuleTarget.name, 'info')
      setDeleteRuleTarget(null)
      await loadRules()
    } catch (err: any) {
      toast.push('删除规则失败', err?.message, 'error')
    }
  }

  // --- Notification Retry ---

  const handleRetryLog = async (log: NotificationLog) => {
    if (retryingId) return
    setRetryingId(log.id)
    try {
      const updated = await api.retryNotification(log.id)
      setLogs((prev) => prev.map((x) => (x.id === updated.id ? updated : x)))
      toast.push(
        updated.status === 'sent' ? '重发成功' : '已加入重试队列',
        updated.http_status ? `HTTP ${updated.http_status}` : updated.error_msg || undefined,
        updated.status === 'failed' ? 'error' : 'success'
      )
    } catch (err: any) {
      toast.push('重发失败', err?.message, 'error')
    } finally {
      setRetryingId('')
    }
  }

  const tabs: { key: BarkTab; label: string; icon: typeof Bell; count?: string; show: boolean }[] = [
    { key: 'channels', label: '渠道与测试台', icon: Bell, count: `${channels.length}`, show: canBark },
    { key: 'rules', label: '告警规则', icon: SlidersHorizontal, count: `${rules.length}`, show: canAlerts },
    { key: 'logs', label: '投递日志', icon: FileText, count: `${logs.length}`, show: true },
  ]
  const visibleTabs = tabs.filter((t) => t.show)

  return (
    <div className="space-y-5 pb-8">
      {/* Top Segmented Tabs + Admin Scope Toggle */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div
          className="inline-flex max-w-full flex-wrap gap-1 rounded-xl p-1"
          style={{ background: 'var(--bg-surface)', border: '1px solid var(--border-subtle)', boxShadow: 'var(--shadow-card)' }}
        >
          {visibleTabs.map((t) => {
            const Icon = t.icon
            const active = tab === t.key
            return (
              <button
                key={t.key}
                type="button"
                onClick={() => setTab(t.key)}
                className="flex cursor-pointer items-center gap-2 rounded-lg px-3.5 py-2 text-[12.5px] font-medium transition"
                style={{
                  background: active ? 'var(--bg-active)' : 'transparent',
                  color: active ? 'var(--accent-ink)' : 'var(--ink-secondary)',
                  border: active ? '1px solid rgba(16,185,129,0.24)' : '1px solid transparent',
                }}
              >
                <Icon className="h-3.5 w-3.5" />
                <span>{t.label}</span>
                {t.count !== undefined && (
                  <span
                    className="font-mono-num rounded-full px-1.5 py-[1px] text-[10px] font-semibold"
                    style={{
                      background: active ? 'rgba(16,185,129,0.18)' : 'rgba(148,163,184,0.14)',
                      color: active ? 'var(--accent-ink)' : 'var(--ink-muted)',
                    }}
                  >
                    {t.count}
                  </span>
                )}
              </button>
            )
          })}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {isAdmin && (
            <button
              type="button"
              onClick={() => setShowAll((v) => !v)}
              className="inline-flex cursor-pointer items-center gap-1.5 rounded-lg px-2.5 py-1.5 text-[11.5px] font-medium transition"
              style={{
                background: showAll ? 'var(--purple-soft)' : 'var(--bg-surface)',
                color: showAll ? 'var(--purple)' : 'var(--ink-secondary)',
                border: `1px solid ${showAll ? 'rgba(129,140,248,0.3)' : 'var(--border-subtle)'}`,
              }}
            >
              <Layers className="h-3.5 w-3.5" />
              {showAll ? '全部用户视图' : '仅我的资源'}
            </button>
          )}
          {tab === 'channels' && canBark && (
            <Button variant="primary" size="sm" onClick={openCreateChannel}>
              <Plus className="h-3.5 w-3.5" />
              新增 Bark 渠道
            </Button>
          )}
          {tab === 'rules' && canAlerts && (
            <Button variant="primary" size="sm" onClick={openCreateRule}>
              <Plus className="h-3.5 w-3.5" />
              新建告警规则
            </Button>
          )}
          {tab === 'logs' && (
            <Button variant="secondary" size="sm" onClick={loadLogs} disabled={loadingLogs}>
              <RefreshCw className={`h-3.5 w-3.5 ${loadingLogs ? 'animate-spin' : ''}`} />
              刷新日志
            </Button>
          )}
        </div>
      </div>

      {/* TAB 1: 渠道与测试台 */}
      {tab === 'channels' && canBark && (
        <div className="space-y-5">
          {/* Channel Selector Pills */}
          <div className="flex flex-wrap items-center gap-2">
            {channels.map((ch) => {
              const active = ch.id === activeChannel?.id
              const count = ch.device_keys_masked?.length ?? 0
              return (
                <button
                  key={ch.id}
                  type="button"
                  onClick={() => setActiveChannelId(ch.id)}
                  className="group flex cursor-pointer items-center gap-2 rounded-full px-3.5 py-2 text-[12.5px] font-medium transition"
                  style={{
                    background: active ? 'var(--accent-soft)' : 'var(--bg-surface)',
                    color: active ? 'var(--accent-ink)' : 'var(--ink-secondary)',
                    border: `1px solid ${active ? 'rgba(16,185,129,0.38)' : 'var(--border-subtle)'}`,
                    boxShadow: active ? '0 0 0 1px rgba(16,185,129,0.08) inset' : 'var(--shadow-card)',
                    opacity: ch.enabled ? 1 : 0.6,
                  }}
                >
                  <span
                    className="inline-flex h-2 w-2 rounded-full"
                    style={{
                      background: !ch.enabled
                        ? 'var(--ink-muted)'
                        : ch.last_test_status === 'failed'
                          ? 'var(--danger)'
                          : active
                            ? 'var(--accent)'
                            : 'var(--ink-muted)',
                    }}
                  />
                  <span>{ch.name}</span>
                  <span className="font-mono-num hidden text-[10.5px] opacity-70 sm:inline">
                    {extractHost(ch.server_url)}
                  </span>
                  {count > 1 && (
                    <span
                      className="font-mono-num rounded-full px-1.5 py-[1px] text-[10px] font-semibold"
                      style={{
                        background: active ? 'rgba(16,185,129,0.18)' : 'rgba(148,163,184,0.14)',
                        color: active ? 'var(--accent-ink)' : 'var(--ink-muted)',
                      }}
                    >
                      ×{count}
                    </span>
                  )}
                  {ch.enc_enabled && <Lock className="h-3 w-3 shrink-0 opacity-80" />}
                </button>
              )
            })}

            <button
              type="button"
              onClick={openCreateChannel}
              className="inline-flex cursor-pointer items-center gap-1.5 rounded-full px-3.5 py-2 text-[12.5px] font-medium transition hover:brightness-110"
              style={{
                background: 'var(--bg-elevated)',
                color: 'var(--ink-primary)',
                border: '1px dashed var(--border-strong)',
              }}
            >
              <Plus className="h-3.5 w-3.5" style={{ color: 'var(--accent-ink)' }} />
              新增渠道
            </button>

            {loadingChannels && (
              <RefreshCw className="h-3.5 w-3.5 animate-spin" style={{ color: 'var(--ink-muted)' }} />
            )}

            {activeChannel && (
              <div className="ml-auto flex items-center gap-1.5">
                <Button variant="secondary" size="sm" onClick={() => openEditChannel(activeChannel)}>
                  <Edit3 className="h-3.5 w-3.5" />
                  编辑渠道
                </Button>
                <Button variant="danger" size="sm" onClick={() => setDeleteChannelTarget(activeChannel)}>
                  <Trash2 className="h-3.5 w-3.5" />
                  删除
                </Button>
              </div>
            )}
          </div>

          {/* Main Split Grid: 7 cols Configurator + 5 cols Sticky iPhone Preview */}
          <div className="grid grid-cols-1 items-start gap-6 lg:grid-cols-12">
            {/* LEFT COLUMN */}
            <div className="space-y-5 lg:col-span-7">
              {!activeChannel && !loadingChannels ? (
                <section className="surface-card flex flex-col items-center justify-center px-6 py-16 text-center">
                  <div
                    className="mb-4 flex h-14 w-14 items-center justify-center rounded-2xl"
                    style={{ background: 'var(--accent-soft)', color: 'var(--accent-ink)' }}
                  >
                    <BellRing className="h-7 w-7" />
                  </div>
                  <h2 className="text-[16px] font-semibold" style={{ color: 'var(--ink-primary)' }}>
                    尚未配置 Bark 推送渠道
                  </h2>
                  <p className="mt-2 max-w-md text-[12.5px] leading-relaxed" style={{ color: 'var(--ink-muted)' }}>
                    添加官方 <code className="font-mono-num">https://api.day.app</code> 或自建{' '}
                    <code className="font-mono-num">bark-server</code> 渠道，支持多设备{' '}
                    <code className="font-mono-num">device_keys</code> 批量推送与 9 种 AES-CBC/ECB/GCM 端到端加密模式。
                  </p>
                  <Button variant="primary" className="mt-5" onClick={openCreateChannel}>
                    <Plus className="h-4 w-4" />
                    新增 Bark 渠道
                  </Button>
                  <div className="mt-6 grid w-full max-w-lg grid-cols-3 gap-2.5 text-[11px]">
                    {[
                      { label: '内置铃声', val: `${catalog.sounds.length} 种` },
                      { label: 'AES 加密模式', val: `${catalog.algorithms.length} 种` },
                      { label: '恢复自动撤回', val: 'id + delete=1' },
                    ].map((s) => (
                      <div key={s.label} className="surface-elevated p-2.5">
                        <div className="font-mono-num text-[12px] font-semibold" style={{ color: 'var(--ink-primary)' }}>
                          {s.val}
                        </div>
                        <div className="mt-0.5" style={{ color: 'var(--ink-muted)' }}>
                          {s.label}
                        </div>
                      </div>
                    ))}
                  </div>
                </section>
              ) : (
                <>
                  {/* Card 1: Message Content & Links */}
                  <section className="surface-card p-5">
                    <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2.5">
                        <div
                          className="flex h-8 w-8 items-center justify-center rounded-lg"
                          style={{ background: 'var(--info-soft)', color: 'var(--info)' }}
                        >
                          <Bell className="h-4 w-4" />
                        </div>
                        <div>
                          <h2 className="text-[14px] font-semibold" style={{ color: 'var(--ink-primary)' }}>
                            消息载荷参数与预览文案
                          </h2>
                          <p className="font-mono-num text-[11px]" style={{ color: 'var(--ink-muted)' }}>
                            POST {channelEndpoint}
                          </p>
                        </div>
                      </div>
                      <button
                        type="button"
                        onClick={() => updateDefault('use_markdown', !defaults.use_markdown)}
                        className="inline-flex cursor-pointer items-center gap-1.5 rounded-lg px-2.5 py-1.5 text-[11.5px] font-medium transition"
                        style={{
                          background: defaults.use_markdown ? 'var(--purple-soft)' : 'var(--bg-elevated)',
                          color: defaults.use_markdown ? 'var(--purple)' : 'var(--ink-secondary)',
                          border: `1px solid ${defaults.use_markdown ? 'rgba(129,140,248,0.34)' : 'var(--border-subtle)'}`,
                        }}
                      >
                        <Sparkles className="h-3.5 w-3.5" />
                        {defaults.use_markdown ? 'Markdown 正文已启用' : '纯文本 body 模式'}
                      </button>
                    </div>

                    <div className="grid grid-cols-1 gap-3.5 sm:grid-cols-2">
                      <div>
                        <FieldLabel label="预览主标题" mono="title" />
                        <input
                          value={previewTitle}
                          onChange={(e) => {
                            setPreviewTitle(e.target.value)
                            setRecalled(false)
                          }}
                          placeholder="告警标题预览"
                          className="w-full rounded-lg px-3 py-2 text-[13px] outline-none transition focus:ring-2 focus:ring-emerald-500/30"
                          style={inputStyle}
                        />
                      </div>
                      <div>
                        <FieldLabel label="预览副标题" mono="subtitle" />
                        <input
                          value={previewSubtitle}
                          onChange={(e) => {
                            setPreviewSubtitle(e.target.value)
                            setRecalled(false)
                          }}
                          placeholder="节点或摘要信息"
                          className="w-full rounded-lg px-3 py-2 text-[13px] outline-none transition focus:ring-2 focus:ring-emerald-500/30"
                          style={inputStyle}
                        />
                      </div>
                    </div>

                    <div className="mt-3.5">
                      <FieldLabel
                        label={defaults.use_markdown ? '预览正文（支持 Markdown）' : '预览正文'}
                        mono={defaults.use_markdown ? 'markdown' : 'body'}
                        right={
                          <span className="font-mono-num text-[10.5px]" style={{ color: 'var(--ink-muted)' }}>
                            {previewBody.length} 字符 · 真实测试推送发送标准探测文案
                          </span>
                        }
                      />
                      <textarea
                        rows={3}
                        value={previewBody}
                        onChange={(e) => {
                          setPreviewBody(e.target.value)
                          setRecalled(false)
                        }}
                        className="w-full resize-none rounded-lg px-3 py-2 text-[13px] leading-relaxed outline-none transition focus:ring-2 focus:ring-emerald-500/30"
                        style={inputStyle}
                      />
                    </div>

                    <div className="mt-3.5 grid grid-cols-1 gap-3.5 sm:grid-cols-3">
                      <div>
                        <FieldLabel label="折叠分组" mono="group" />
                        <input
                          value={defaults.group ?? ''}
                          onChange={(e) => updateDefault('group', e.target.value)}
                          placeholder="anbo-alert"
                          className="font-mono-num w-full rounded-lg px-3 py-2 text-[12.5px] outline-none transition focus:ring-2 focus:ring-emerald-500/30"
                          style={inputStyle}
                        />
                      </div>
                      <div className="sm:col-span-2">
                        <FieldLabel label="点击跳转 URL" mono="url" />
                        <div className="relative">
                          <input
                            value={defaults.url ?? ''}
                            onChange={(e) => updateDefault('url', e.target.value)}
                            placeholder="anboalert://incidents/..."
                            className="font-mono-num w-full rounded-lg py-2 pr-8 pl-3 text-[12.5px] outline-none transition focus:ring-2 focus:ring-emerald-500/30"
                            style={inputStyle}
                          />
                          <ExternalLink
                            className="pointer-events-none absolute top-1/2 right-2.5 h-3.5 w-3.5 -translate-y-1/2"
                            style={{ color: 'var(--ink-muted)' }}
                          />
                        </div>
                      </div>
                    </div>

                    <div className="mt-3.5 grid grid-cols-1 gap-3.5 sm:grid-cols-12">
                      <div className="sm:col-span-7">
                        <FieldLabel label="复制文本" mono="copy" />
                        <div className="relative">
                          <input
                            value={defaults.copy ?? ''}
                            onChange={(e) => updateDefault('copy', e.target.value)}
                            placeholder="长按或自动写入剪贴板的内容"
                            className="font-mono-num w-full rounded-lg py-2 pr-8 pl-3 text-[12.5px] outline-none transition focus:ring-2 focus:ring-emerald-500/30"
                            style={inputStyle}
                          />
                          <Clipboard
                            className="pointer-events-none absolute top-1/2 right-2.5 h-3.5 w-3.5 -translate-y-1/2"
                            style={{ color: 'var(--ink-muted)' }}
                          />
                        </div>
                      </div>
                      <div className="sm:col-span-5 sm:pt-[22px]">
                        <ToggleSwitch
                          checked={Boolean(defaults.autoCopy)}
                          onChange={(v) => updateDefault('autoCopy', v ? 1 : 0)}
                          label="自动复制 autoCopy"
                          hint="到达即写入 iOS 剪贴板"
                        />
                      </div>
                    </div>

                    {/* Advanced optional URL/Media params */}
                    <button
                      type="button"
                      onClick={() => setShowAdvancedFields((v) => !v)}
                      className="mt-3 inline-flex cursor-pointer items-center gap-1 text-[11.5px] font-medium"
                      style={{ color: 'var(--ink-muted)' }}
                    >
                      {showAdvancedFields ? <ChevronUp className="h-3.5 w-3.5" /> : <ChevronDown className="h-3.5 w-3.5" />}
                      高级可选参数（icon / image / soundUrl / action / ttl）
                    </button>
                    {showAdvancedFields && (
                      <div className="mt-3 grid grid-cols-1 gap-3 sm:grid-cols-2">
                        <div>
                          <FieldLabel label="自定义图标 URL" mono="icon" />
                          <input
                            value={defaults.icon ?? ''}
                            onChange={(e) => updateDefault('icon', e.target.value)}
                            placeholder="https://.../icon.png"
                            className="font-mono-num w-full rounded-lg px-3 py-1.5 text-[12px] outline-none"
                            style={inputStyle}
                          />
                        </div>
                        <div>
                          <FieldLabel label="推送配图 URL" mono="image" />
                          <input
                            value={defaults.image ?? ''}
                            onChange={(e) => updateDefault('image', e.target.value)}
                            placeholder="https://.../banner.png"
                            className="font-mono-num w-full rounded-lg px-3 py-1.5 text-[12px] outline-none"
                            style={inputStyle}
                          />
                        </div>
                        <div>
                          <FieldLabel label="自定义铃声 URL" mono="soundUrl" />
                          <input
                            value={defaults.soundUrl ?? ''}
                            onChange={(e) => updateDefault('soundUrl', e.target.value)}
                            placeholder="https://.../alert.caf"
                            className="font-mono-num w-full rounded-lg px-3 py-1.5 text-[12px] outline-none"
                            style={inputStyle}
                          />
                        </div>
                        <div className="grid grid-cols-2 gap-2">
                          <div>
                            <FieldLabel label="点击动作" mono="action" />
                            <select
                              value={defaults.action ?? ''}
                              onChange={(e) => updateDefault('action', e.target.value)}
                              className="font-mono-num h-[34px] w-full cursor-pointer rounded-lg px-2 text-[12px] outline-none"
                              style={inputStyle}
                            >
                              {catalog.actions.map((a) => (
                                <option key={a.value || 'default'} value={a.value}>
                                  {a.label}
                                </option>
                              ))}
                            </select>
                          </div>
                          <div>
                            <FieldLabel label="TTL（秒）" mono="ttl" />
                            <input
                              type="number"
                              min={0}
                              value={defaults.ttl ?? ''}
                              onChange={(e) => updateDefault('ttl', e.target.value ? Number(e.target.value) : undefined)}
                              placeholder="可选"
                              className="font-mono-num h-[34px] w-full rounded-lg px-2 text-[12px] outline-none"
                              style={inputStyle}
                            />
                          </div>
                        </div>
                      </div>
                    )}
                  </section>

                  {/* Card 2: Priority & Audio */}
                  <section className="surface-card p-5">
                    <div className="mb-4 flex items-center gap-2.5">
                      <div
                        className="flex h-8 w-8 items-center justify-center rounded-lg"
                        style={{ background: 'var(--danger-soft)', color: 'var(--danger)' }}
                      >
                        <Volume2 className="h-4 w-4" />
                      </div>
                      <div>
                        <h2 className="text-[14px] font-semibold" style={{ color: 'var(--ink-primary)' }}>
                          优先级、音量与生命周期策略
                        </h2>
                        <p className="text-[11px]" style={{ color: 'var(--ink-muted)' }}>
                          控制 iOS 中断级别、全部 {catalog.sounds.length} 种内置铃声、角标以及故障恢复撤回联动
                        </p>
                      </div>
                    </div>

                    <div>
                      <FieldLabel
                        label="中断级别"
                        mono="level"
                        right={
                          <span className="text-[11px]" style={{ color: levelMeta.tone }}>
                            {levelMeta.hint}
                          </span>
                        }
                      />
                      <div
                        className="grid grid-cols-2 gap-1.5 rounded-xl p-1 sm:grid-cols-4"
                        style={{ background: 'var(--bg-elevated)', border: '1px solid var(--border-subtle)' }}
                      >
                        {LEVEL_OPTIONS.map((opt) => {
                          const selected = levelVal === opt.value
                          return (
                            <button
                              key={opt.value}
                              type="button"
                              onClick={() => updateDefault('level', opt.value)}
                              className="cursor-pointer rounded-lg px-2 py-2 text-center transition"
                              style={{
                                background: selected ? opt.soft : 'transparent',
                                color: selected ? opt.tone : 'var(--ink-secondary)',
                                border: `1px solid ${selected ? 'color-mix(in srgb, currentColor 28%, transparent)' : 'transparent'}`,
                              }}
                            >
                              <div className="font-mono-num text-[11.5px] font-semibold">{opt.label}</div>
                              <div className="mt-0.5 text-[10px] opacity-80">{opt.hint}</div>
                            </button>
                          )
                        })}
                      </div>
                    </div>

                    <div className="mt-4 grid grid-cols-1 gap-4 sm:grid-cols-12">
                      <div className="sm:col-span-6">
                        <FieldLabel
                          label="告警音量"
                          mono="volume"
                          right={
                            <span
                              className="font-mono-num inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-[11px] font-bold"
                              style={{
                                background:
                                  volumeVal >= 8
                                    ? 'var(--danger-soft)'
                                    : volumeVal === 0
                                      ? 'rgba(148,163,184,0.14)'
                                      : 'var(--accent-soft)',
                                color:
                                  volumeVal >= 8
                                    ? 'var(--danger)'
                                    : volumeVal === 0
                                      ? 'var(--ink-muted)'
                                      : 'var(--accent-ink)',
                              }}
                            >
                              {volumeVal === 0 ? <VolumeX className="h-3 w-3" /> : <Volume2 className="h-3 w-3" />}
                              {volumeVal} / 10
                            </span>
                          }
                        />
                        <div
                          className="flex h-[42px] items-center gap-3 rounded-lg px-3"
                          style={{ background: 'var(--bg-elevated)', border: '1px solid var(--border-subtle)' }}
                        >
                          <span className="font-mono-num text-[10px]" style={{ color: 'var(--ink-muted)' }}>
                            0
                          </span>
                          <input
                            type="range"
                            min={0}
                            max={10}
                            step={1}
                            value={volumeVal}
                            onChange={(e) => updateDefault('volume', Number(e.target.value))}
                            className="h-1.5 flex-1 cursor-pointer appearance-none rounded-full"
                            style={{
                              background: `linear-gradient(to right, ${levelVal === 'critical' ? 'var(--danger)' : 'var(--accent)'} ${volumeVal * 10}%, rgba(148,163,184,0.28) ${volumeVal * 10}%)`,
                              accentColor: levelVal === 'critical' ? 'var(--danger)' : 'var(--accent)',
                            }}
                          />
                          <span className="font-mono-num text-[10px]" style={{ color: 'var(--ink-muted)' }}>
                            10
                          </span>
                        </div>
                      </div>

                      <div className="sm:col-span-6">
                        <FieldLabel label={`提示铃声（共 ${catalog.sounds.length} 种 + 自定义）`} mono="sound" />
                        {(() => {
                          const currentSound = defaults.sound || 'alarm'
                          const isPreset = catalog.sounds.some((s) => s.name === currentSound)
                          const showCustom = customSoundMode || !isPreset
                          return (
                            <div className="space-y-2">
                              <select
                                value={showCustom ? '__custom__' : currentSound}
                                onChange={(e) => {
                                  const v = e.target.value
                                  if (v === '__custom__') {
                                    setCustomSoundMode(true)
                                    if (isPreset) updateDefault('sound', '')
                                  } else {
                                    setCustomSoundMode(false)
                                    updateDefault('sound', v)
                                  }
                                }}
                                className="font-mono-num h-[42px] w-full cursor-pointer rounded-lg px-3 text-[12.5px] outline-none"
                                style={inputStyle}
                              >
                                {catalog.sounds.map((s) => (
                                  <option key={s.name} value={s.name}>
                                    {s.name} {s.label && s.label.toLowerCase() !== s.name.toLowerCase() ? `· ${s.label}` : ''}
                                  </option>
                                ))}
                                <option value="__custom__">自定义音色…</option>
                              </select>
                              {showCustom && (
                                <input
                                  value={defaults.sound ?? ''}
                                  onChange={(e) => updateDefault('sound', e.target.value)}
                                  placeholder="输入自定义音色名，如 my_alert 或 my_alert.caf（需先在 Bark App 上传）"
                                  className="font-mono-num w-full rounded-lg px-3 py-2 text-[12px] outline-none focus:border-[var(--accent)]"
                                  style={inputStyle}
                                />
                              )}
                            </div>
                          )
                        })()}
                      </div>
                    </div>

                    <div className="mt-4 grid grid-cols-1 gap-4 sm:grid-cols-12">
                      <div className="sm:col-span-7">
                        <FieldLabel label="应用角标策略" mono="badge_mode" />
                        <div className="flex items-center gap-2">
                          <div
                            className="grid flex-1 grid-cols-3 gap-1 rounded-lg p-1"
                            style={{ background: 'var(--bg-elevated)', border: '1px solid var(--border-subtle)' }}
                          >
                            {(
                              [
                                { v: 'open_incidents', l: '未恢复数' },
                                { v: 'fixed', l: '固定值' },
                                { v: 'none', l: '不修改' },
                              ] as const
                            ).map((item) => {
                              const active = badgeMode === item.v
                              return (
                                <button
                                  key={item.v}
                                  type="button"
                                  onClick={() => updateDefault('badge_mode', item.v)}
                                  className="cursor-pointer rounded-md px-2 py-1.5 text-[11.5px] font-medium transition"
                                  style={{
                                    background: active ? 'var(--bg-active)' : 'transparent',
                                    color: active ? 'var(--accent-ink)' : 'var(--ink-secondary)',
                                  }}
                                >
                                  {item.l}
                                </button>
                              )
                            })}
                          </div>
                          {badgeMode === 'fixed' && (
                            <input
                              type="number"
                              min={0}
                              max={999}
                              value={defaults.badge ?? 1}
                              onChange={(e) => updateDefault('badge', Math.max(0, Number(e.target.value)))}
                              className="font-mono-num h-[38px] w-16 rounded-lg px-2 text-center text-[13px] outline-none"
                              style={inputStyle}
                            />
                          )}
                        </div>
                      </div>

                      <div className="sm:col-span-5">
                        <FieldLabel label="撤回通知 ID" mono="bark_message_id" />
                        <input
                          value={recallMsgId}
                          onChange={(e) => setRecallMsgId(e.target.value)}
                          placeholder="输入已发消息 ID"
                          className="font-mono-num h-[38px] w-full rounded-lg px-3 text-[12px] outline-none"
                          style={inputStyle}
                        />
                      </div>
                    </div>

                    <div className="mt-4 grid grid-cols-1 gap-2.5 sm:grid-cols-2">
                      <ToggleSwitch
                        checked={Boolean(defaults.call)}
                        onChange={(v) => updateDefault('call', v ? 1 : 0)}
                        label="call=1 · 持续响铃 30 秒"
                        hint="模拟来电级强提醒，适合夜间 P0"
                        accent="var(--danger)"
                      />
                      <ToggleSwitch
                        checked={defaults.isArchive !== 0}
                        onChange={(v) => updateDefault('isArchive', v ? 1 : 0)}
                        label="isArchive · 写入历史列表"
                        hint="在 Bark App 内保留可回溯记录"
                      />
                      <ToggleSwitch
                        checked={Boolean(defaults.update_same_id)}
                        onChange={(v) => updateDefault('update_same_id', v)}
                        label="update_same_id · 同 ID 原地更新"
                        hint="持续升级时刷新原横幅，避免刷屏"
                        accent="var(--info)"
                      />
                      <ToggleSwitch
                        checked={Boolean(defaults.recall_on_recovery)}
                        onChange={(v) => updateDefault('recall_on_recovery', v)}
                        label="recall_on_recovery · 恢复自动撤回"
                        hint="故障恢复时发送 id + delete=1"
                        accent="var(--purple)"
                      />
                    </div>
                  </section>

                  {/* Card 3: Channel E2E Encryption Summary + Wire Inspector */}
                  <section className="surface-card overflow-hidden">
                    <div className="p-5">
                      <div className="flex flex-wrap items-center justify-between gap-3">
                        <div className="flex items-center gap-2.5">
                          <div
                            className="flex h-8 w-8 items-center justify-center rounded-lg"
                            style={{
                              background: activeChannel?.enc_enabled ? 'var(--accent-soft)' : 'var(--warn-soft)',
                              color: activeChannel?.enc_enabled ? 'var(--accent-ink)' : 'var(--warn)',
                            }}
                          >
                            {activeChannel?.enc_enabled ? (
                              <ShieldCheck className="h-4 w-4" />
                            ) : (
                              <ShieldAlert className="h-4 w-4" />
                            )}
                          </div>
                          <div>
                            <div className="flex items-center gap-2">
                              <h2 className="text-[14px] font-semibold" style={{ color: 'var(--ink-primary)' }}>
                                端到端加密（E2E Encryption）
                              </h2>
                              <span
                                className="font-mono-num rounded-full px-2 py-0.5 text-[10px] font-semibold"
                                style={{
                                  background: activeChannel?.enc_enabled ? 'var(--accent-soft)' : 'var(--warn-soft)',
                                  color: activeChannel?.enc_enabled ? 'var(--accent-ink)' : 'var(--warn)',
                                }}
                              >
                                {activeChannel?.enc_enabled ? activeChannel.enc_algorithm : '明文传输'}
                              </span>
                            </div>
                            <p className="text-[11px]" style={{ color: 'var(--ink-muted)' }}>
                              密钥与 Device Key 在 SQLite 中以主密钥加密存储，服务端发送前完成 AES 加密
                            </p>
                          </div>
                        </div>

                        {activeChannel && (
                          <Button variant="secondary" size="sm" onClick={() => openEditChannel(activeChannel)}>
                            <KeyRound className="h-3.5 w-3.5" />
                            配置加密 / 密钥
                          </Button>
                        )}
                      </div>

                      {activeChannel && (
                        <div className="mt-4 grid grid-cols-1 gap-2.5 sm:grid-cols-3">
                          <div className="surface-elevated px-3 py-2.5">
                            <div className="text-[10.5px]" style={{ color: 'var(--ink-muted)' }}>
                              Device Keys ({maskedKeyChips.length})
                            </div>
                            <div className="font-mono-num mt-1 flex flex-wrap gap-1 text-[11.5px] font-semibold" style={{ color: 'var(--ink-primary)' }}>
                              {maskedKeyChips.slice(0, 3).map((mk, i) => (
                                <span
                                  key={`${mk}-${i}`}
                                  className="rounded px-1.5 py-[1px]"
                                  style={{ background: 'var(--bg-surface)', border: '1px solid var(--border-subtle)' }}
                                >
                                  {mk}
                                </span>
                              ))}
                              {maskedKeyChips.length > 3 && (
                                <span className="text-[10.5px]" style={{ color: 'var(--ink-muted)' }}>
                                  +{maskedKeyChips.length - 3}
                                </span>
                              )}
                            </div>
                          </div>

                          <div className="surface-elevated px-3 py-2.5">
                            <div className="text-[10.5px]" style={{ color: 'var(--ink-muted)' }}>
                              加密密钥指纹
                            </div>
                            <div className="font-mono-num mt-1 flex items-center gap-1.5 text-[12px] font-semibold" style={{ color: 'var(--accent-ink)' }}>
                              <KeyRound className="h-3.5 w-3.5 shrink-0" />
                              {activeChannel.enc_enabled
                                ? formatMaskedKey(activeChannel.enc_key_masked)
                                : '未启用'}
                            </div>
                          </div>

                          <div className="surface-elevated px-3 py-2.5">
                            <div className="text-[10.5px]" style={{ color: 'var(--ink-muted)' }}>
                              IV 模式 / 批量上限
                            </div>
                            <div className="font-mono-num mt-1 text-[12px] font-semibold" style={{ color: 'var(--ink-primary)' }}>
                              {activeChannel.enc_enabled
                                ? algoMode === 'ECB'
                                  ? 'no-iv (ECB)'
                                  : `${activeChannel.enc_iv_mode}`
                                : 'plain'}{' '}
                              · batch {activeChannel.batch_size}
                            </div>
                          </div>
                        </div>
                      )}

                      {/* Inspector Toggle Bar */}
                      <div className="hairline-t mt-4 flex flex-wrap items-center justify-between gap-2 pt-3.5">
                        <button
                          type="button"
                          onClick={() => setShowInspector((v) => !v)}
                          className="inline-flex cursor-pointer items-center gap-1.5 text-[12px] font-medium transition hover:opacity-85"
                          style={{ color: 'var(--accent-ink)' }}
                        >
                          <Code2 className="h-3.5 w-3.5" />
                          {showInspector ? '收起' : '展开'}本地载荷结构预览（明文 vs 加密 ciphertext 对比）
                        </button>

                        {showInspector && (
                          <div className="flex items-center gap-1.5">
                            {activeChannel?.enc_enabled && algoMode !== 'ECB' && activeChannel.enc_iv_mode !== 'fixed' && (
                              <button
                                type="button"
                                onClick={() => setIvNonce((n) => n + 1)}
                                className="inline-flex cursor-pointer items-center gap-1 rounded-md px-2 py-1 text-[11px] font-medium transition hover:brightness-110"
                                style={{
                                  background: 'var(--bg-elevated)',
                                  color: 'var(--ink-secondary)',
                                  border: '1px solid var(--border-subtle)',
                                }}
                              >
                                <RefreshCw className="h-3 w-3" />
                                刷新示例 IV
                              </button>
                            )}
                            <button
                              type="button"
                              onClick={handleCopyJson}
                              className="inline-flex cursor-pointer items-center gap-1 rounded-md px-2 py-1 text-[11px] font-medium transition hover:brightness-110"
                              style={{
                                background: 'var(--bg-elevated)',
                                color: 'var(--ink-secondary)',
                                border: '1px solid var(--border-subtle)',
                              }}
                            >
                              {copiedJson ? <Check className="h-3 w-3 text-emerald-400" /> : <Copy className="h-3 w-3" />}
                              {copiedJson ? '已复制' : '复制 JSON'}
                            </button>
                          </div>
                        )}
                      </div>
                    </div>

                    {showInspector && (
                      <div
                        className="hairline-t px-5 pt-3 pb-5"
                        style={{ background: 'color-mix(in srgb, var(--bg-elevated) 60%, transparent)' }}
                      >
                        <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
                          <div
                            className="flex items-center gap-1 rounded-lg p-0.5"
                            style={{ background: 'var(--bg-surface)', border: '1px solid var(--border-subtle)' }}
                          >
                            {(
                              [
                                { v: 'compare', l: '对比视图' },
                                { v: 'plain', l: '明文载荷' },
                                { v: 'encrypted', l: '加密 ciphertext' },
                              ] as const
                            ).map((t) => (
                              <button
                                key={t.v}
                                type="button"
                                onClick={() => setPayloadView(t.v)}
                                className="cursor-pointer rounded-md px-2.5 py-1 text-[11px] font-medium transition"
                                style={{
                                  background: payloadView === t.v ? 'var(--bg-active)' : 'transparent',
                                  color: payloadView === t.v ? 'var(--accent-ink)' : 'var(--ink-secondary)',
                                }}
                              >
                                {t.l}
                              </button>
                            ))}
                          </div>
                          <span className="font-mono-num text-[10.5px]" style={{ color: 'var(--ink-muted)' }}>
                            示例结构 · 真实加密在服务端执行
                          </span>
                        </div>

                        <div className={`grid grid-cols-1 gap-3 ${payloadView === 'compare' ? 'md:grid-cols-2' : ''}`}>
                          {(payloadView === 'compare' || payloadView === 'plain') && (
                            <div
                              className="overflow-hidden rounded-xl"
                              style={{ background: 'var(--bg-canvas)', border: '1px solid var(--border-subtle)' }}
                            >
                              <div className="hairline-b flex items-center justify-between px-3 py-1.5 text-[10.5px]">
                                <span className="flex items-center gap-1.5 font-medium" style={{ color: 'var(--warn)' }}>
                                  <Unlock className="h-3 w-3" />
                                  明文 JSON（加密前）
                                </span>
                                <span className="font-mono-num" style={{ color: 'var(--ink-muted)' }}>
                                  {plainJson.length} B
                                </span>
                              </div>
                              <pre
                                className="font-mono-num max-h-[210px] overflow-auto p-3 text-[11px] leading-relaxed"
                                style={{ color: 'var(--ink-secondary)' }}
                              >
                                {plainJson}
                              </pre>
                            </div>
                          )}

                          {(payloadView === 'compare' || payloadView === 'encrypted') && (
                            <div
                              className="overflow-hidden rounded-xl"
                              style={{
                                background: 'var(--bg-canvas)',
                                border: `1px solid ${activeChannel?.enc_enabled ? 'rgba(16,185,129,0.28)' : 'var(--border-subtle)'}`,
                              }}
                            >
                              <div className="hairline-b flex items-center justify-between px-3 py-1.5 text-[10.5px]">
                                <span
                                  className="flex items-center gap-1.5 font-medium"
                                  style={{ color: activeChannel?.enc_enabled ? 'var(--accent-ink)' : 'var(--ink-muted)' }}
                                >
                                  <Lock className="h-3 w-3" />
                                  {activeChannel?.enc_enabled
                                    ? `加密示例 · ${activeChannel.enc_algorithm}`
                                    : '未启用加密（将直发明文）'}
                                </span>
                                <span className="font-mono-num" style={{ color: 'var(--ink-muted)' }}>
                                  {activeChannel?.enc_enabled ? `${cryptoSim.wireJson.length} B` : `${plainJson.length} B`}
                                </span>
                              </div>
                              <pre
                                className="font-mono-num max-h-[210px] overflow-auto p-3 text-[11px] leading-relaxed break-all whitespace-pre-wrap"
                                style={{ color: activeChannel?.enc_enabled ? 'var(--accent-ink)' : 'var(--ink-secondary)' }}
                              >
                                {activeChannel?.enc_enabled ? cryptoSim.wireJson : plainJson}
                              </pre>
                            </div>
                          )}
                        </div>
                      </div>
                    )}
                  </section>

                  {/* Real Action Bar + Receipt */}
                  <section className="surface-card space-y-3 p-4">
                    <div className="flex flex-wrap items-center gap-2.5">
                      <Button
                        variant="primary"
                        onClick={handleSendTest}
                        disabled={!activeChannel || sendingState !== 'idle'}
                      >
                        {sendingState === 'pushing' ? (
                          <RefreshCw className="h-4 w-4 animate-spin" />
                        ) : (
                          <Send className="h-4 w-4" />
                        )}
                        {sendingState === 'pushing' ? '正在发送真实推送…' : '发送真实测试推送'}
                      </Button>

                      <Button
                        variant="secondary"
                        onClick={handleSaveDefaults}
                        disabled={!activeChannel || savingDefaults}
                      >
                        {savingDefaults ? (
                          <RefreshCw className="h-4 w-4 animate-spin" />
                        ) : (
                          <Save className="h-4 w-4" />
                        )}
                        {defaultsDirty ? '保存默认参数 *' : '保存默认参数'}
                      </Button>

                      <Button
                        variant="danger"
                        onClick={handleRecallTest}
                        disabled={!activeChannel || sendingState !== 'idle'}
                      >
                        {sendingState === 'recalling' ? (
                          <RefreshCw className="h-4 w-4 animate-spin" />
                        ) : (
                          <Trash2 className="h-4 w-4" />
                        )}
                        撤回测试通知 (id + delete=1)
                      </Button>
                    </div>

                    {receipt && (
                      <div
                        className="animate-fade-up space-y-2.5 rounded-xl p-3.5 text-[12px]"
                        style={{
                          background: receipt.ok ? 'var(--accent-soft)' : 'var(--danger-soft)',
                          border: `1px solid ${receipt.ok ? 'rgba(16,185,129,0.32)' : 'rgba(244,63,94,0.32)'}`,
                        }}
                      >
                        <div
                          className="flex flex-wrap items-center gap-2"
                          style={{ color: receipt.ok ? 'var(--accent-ink)' : 'var(--danger)' }}
                        >
                          {receipt.ok ? (
                            <CheckCircle2 className="h-4 w-4 shrink-0" />
                          ) : (
                            <XCircle className="h-4 w-4 shrink-0" />
                          )}
                          <span className="font-mono-num font-semibold">
                            {receipt.kind === 'push' ? 'POST /push' : `RECALL id=${receipt.bark_message_id}`} · HTTP{' '}
                            {receipt.http_status || 'ERR'}
                            {receipt.kind === 'push' && ` · encrypted=${String(Boolean(receipt.encrypted))}`}
                          </span>
                          {receipt.retryable && (
                            <span className="font-mono-num rounded bg-amber-500/20 px-1.5 py-[1px] text-[10px] text-amber-300">
                              retryable
                            </span>
                          )}
                          <span className="font-mono-num ml-auto text-[10.5px] opacity-80">{receipt.at}</span>
                        </div>

                        {receipt.error_msg && (
                          <div
                            className="font-mono-num rounded-lg px-2.5 py-1.5 text-[11px] break-all"
                            style={{ background: 'var(--bg-canvas)', color: 'var(--danger)' }}
                          >
                            error_msg: {receipt.error_msg}
                          </div>
                        )}

                        {receipt.request_summary && (
                          <div>
                            <div className="mb-1 text-[10.5px] font-medium" style={{ color: 'var(--ink-secondary)' }}>
                              request_summary（服务端脱敏摘要）
                            </div>
                            <pre
                              className="font-mono-num max-h-40 overflow-auto rounded-lg p-2.5 text-[10.5px]"
                              style={{ background: 'var(--bg-canvas)', color: 'var(--ink-secondary)' }}
                            >
                              {JSON.stringify(receipt.request_summary, null, 2)}
                            </pre>
                          </div>
                        )}

                        {receipt.response_body && (
                          <div>
                            <div className="mb-1 text-[10.5px] font-medium" style={{ color: 'var(--ink-secondary)' }}>
                              response_body
                            </div>
                            <pre
                              className="font-mono-num max-h-28 overflow-auto rounded-lg p-2.5 text-[10.5px] break-all whitespace-pre-wrap"
                              style={{ background: 'var(--bg-canvas)', color: 'var(--ink-secondary)' }}
                            >
                              {receipt.response_body}
                            </pre>
                          </div>
                        )}
                      </div>
                    )}
                  </section>
                </>
              )}
            </div>

            {/* RIGHT COLUMN: Sticky iPhone Lockscreen Live Preview */}
            <div className="space-y-4 lg:sticky lg:top-4 lg:col-span-5">
              <div className="surface-card overflow-hidden p-4 sm:p-5">
                <div className="mb-3 flex items-center justify-between">
                  <div className="flex items-center gap-2">
                    <span className="status-pulse relative inline-flex h-2 w-2 rounded-full bg-emerald-400 text-emerald-400" />
                    <span className="text-[12.5px] font-semibold" style={{ color: 'var(--ink-primary)' }}>
                      iPhone 锁屏实时预览
                    </span>
                  </div>
                  <span
                    className="font-mono-num rounded-full px-2 py-0.5 text-[10px] font-medium"
                    style={{
                      background: 'var(--bg-elevated)',
                      color: 'var(--ink-muted)',
                      border: '1px solid var(--border-subtle)',
                    }}
                  >
                    iOS 18 · Bark v2
                  </span>
                </div>

                {/* iPhone Bezel Mockup */}
                <div className="mx-auto max-w-[356px]">
                  <div
                    className="relative rounded-[46px] p-[10px] shadow-2xl"
                    style={{
                      background: 'linear-gradient(155deg, #334155 0%, #1e293b 35%, #0f172a 70%, #475569 100%)',
                      boxShadow:
                        '0 28px 60px -20px rgba(0, 0, 0, 0.65), 0 0 0 1px rgba(255,255,255,0.14) inset',
                    }}
                  >
                    {/* Side hardware button accents */}
                    <span className="absolute top-[104px] -left-[2.5px] h-7 w-[3px] rounded-l bg-slate-500/80" />
                    <span className="absolute top-[148px] -left-[2.5px] h-12 w-[3px] rounded-l bg-slate-500/80" />
                    <span className="absolute top-[206px] -left-[2.5px] h-12 w-[3px] rounded-l bg-slate-500/80" />
                    <span className="absolute top-[168px] -right-[2.5px] h-16 w-[3px] rounded-r bg-slate-500/80" />

                    {/* Screen Surface */}
                    <div
                      className="relative flex min-h-[600px] flex-col overflow-hidden rounded-[37px] px-4 pt-3 pb-4 text-white"
                      style={{
                        background:
                          levelVal === 'critical'
                            ? 'radial-gradient(120% 70% at 20% 10%, rgba(244,63,94,0.34) 0%, transparent 55%), radial-gradient(90% 60% at 85% 28%, rgba(56,189,248,0.22) 0%, transparent 60%), radial-gradient(100% 75% at 50% 95%, rgba(16,185,129,0.26) 0%, transparent 60%), linear-gradient(180deg, #090d16 0%, #0f172a 55%, #07111a 100%)'
                            : 'radial-gradient(110% 70% at 15% 12%, rgba(16,185,129,0.30) 0%, transparent 58%), radial-gradient(90% 65% at 88% 24%, rgba(99,102,241,0.32) 0%, transparent 60%), radial-gradient(100% 70% at 50% 95%, rgba(14,165,233,0.22) 0%, transparent 60%), linear-gradient(180deg, #090d16 0%, #0f172a 55%, #09131c 100%)',
                      }}
                    >
                      <div
                        className="pointer-events-none absolute inset-x-0 top-0 h-32"
                        style={{ background: 'linear-gradient(180deg, rgba(255,255,255,0.06) 0%, transparent 100%)' }}
                      />

                      {/* Status Bar + Dynamic Island */}
                      <div className="relative z-10 flex items-center justify-between px-2 pt-0.5 text-[11px] font-semibold tracking-tight text-white/90">
                        <div className="flex items-center gap-1">
                          <span className="h-1.5 w-1.5 rounded-full bg-emerald-400" />
                          <span className="text-[10.5px] font-medium">Tailnet</span>
                        </div>
                        <div className="flex h-[24px] w-[88px] items-center justify-between rounded-full bg-black px-2.5 shadow-inner">
                          <span
                            className={`h-2 w-2 rounded-full ${defaults.call && !recalled ? 'animate-pulse bg-rose-500' : 'bg-slate-700/70'}`}
                          />
                          <span className="h-2.5 w-2.5 rounded-full border border-slate-700/60 bg-[#0b1020]" />
                        </div>
                        <div className="flex items-center gap-1.5 text-white/85">
                          <Wifi className="h-3 w-3" strokeWidth={2.4} />
                          <BatteryCharging className="h-3.5 w-3.5 text-emerald-300" strokeWidth={2.2} />
                        </div>
                      </div>

                      {/* Lockscreen Clock */}
                      <div className="relative z-10 mt-6 mb-5 text-center">
                        <div className="flex items-center justify-center gap-1.5 text-[12px] font-medium tracking-wide text-white/75">
                          <Lock className="h-3 w-3 opacity-75" />
                          {formatClockDate(nowClock)}
                        </div>
                        <div
                          className="font-mono-num mt-0.5 text-[62px] leading-none font-extralight tracking-[-0.04em] text-white"
                          style={{ textShadow: '0 4px 20px rgba(0,0,0,0.35)' }}
                        >
                          {formatClockHM(nowClock)}
                        </div>
                      </div>

                      {/* Notification Stack */}
                      <div className="relative z-10 flex-1 space-y-2.5">
                        {!recalled ? (
                          <div key={bannerPulseKey} className="animate-fade-up relative">
                            <div
                              className="mx-3 -mb-14 h-16 rounded-[18px]"
                              style={{
                                background: 'rgba(15, 23, 42, 0.42)',
                                backdropFilter: 'blur(14px)',
                                border: '1px solid rgba(255,255,255,0.08)',
                              }}
                            />

                            <div
                              className="relative rounded-[22px] p-3.5 transition-all"
                              style={{
                                background:
                                  levelVal === 'passive' ? 'rgba(15, 23, 42, 0.56)' : 'rgba(20, 27, 42, 0.68)',
                                backdropFilter: 'blur(26px) saturate(160%)',
                                WebkitBackdropFilter: 'blur(26px) saturate(160%)',
                                border:
                                  levelVal === 'critical'
                                    ? '1px solid rgba(251, 113, 133, 0.48)'
                                    : levelVal === 'timeSensitive'
                                      ? '1px solid rgba(251, 191, 36, 0.4)'
                                      : '1px solid rgba(255, 255, 255, 0.16)',
                                boxShadow:
                                  levelVal === 'critical'
                                    ? '0 12px 32px -8px rgba(244, 63, 94, 0.35), 0 1px 0 rgba(255,255,255,0.14) inset'
                                    : '0 14px 32px -12px rgba(0, 0, 0, 0.55), 0 1px 0 rgba(255,255,255,0.14) inset',
                                opacity: levelVal === 'passive' ? 0.86 : 1,
                              }}
                            >
                              <div className="flex items-start gap-2.5">
                                <div className="relative shrink-0">
                                  <div
                                    className="flex h-9 w-9 items-center justify-center rounded-[10px] shadow-md"
                                    style={{ background: 'linear-gradient(135deg, #10b981 0%, #0ea5e9 100%)' }}
                                  >
                                    <BellRing className="h-4.5 w-4.5 text-white" strokeWidth={2.2} />
                                  </div>
                                  {computedBadge !== undefined && computedBadge > 0 && (
                                    <span className="font-mono-num absolute -top-1.5 -right-1.5 flex h-4.5 min-w-[18px] items-center justify-center rounded-full bg-rose-500 px-1 text-[9.5px] font-bold text-white shadow">
                                      {computedBadge}
                                    </span>
                                  )}
                                </div>

                                <div className="min-w-0 flex-1">
                                  <div className="flex items-center justify-between gap-1.5">
                                    <div className="flex min-w-0 items-center gap-1.5">
                                      <span className="truncate text-[11px] font-semibold tracking-wide text-white/75 uppercase">
                                        Anbo Alert
                                      </span>
                                      {defaults.group && (
                                        <span className="truncate rounded bg-white/10 px-1.5 py-[1px] font-mono-num text-[9.5px] text-white/65">
                                          {defaults.group}
                                        </span>
                                      )}
                                    </div>
                                    <span className="shrink-0 text-[10.5px] text-white/55">现在</span>
                                  </div>

                                  <div className="mt-1 flex flex-wrap items-center gap-1">
                                    {levelVal === 'critical' && (
                                      <span className="inline-flex items-center gap-1 rounded-full bg-rose-500/25 px-1.5 py-[1px] text-[9.5px] font-semibold text-rose-200 ring-1 ring-rose-400/35">
                                        <AlertTriangle className="h-2.5 w-2.5" />
                                        重要警告
                                      </span>
                                    )}
                                    {levelVal === 'timeSensitive' && (
                                      <span className="inline-flex items-center gap-1 rounded-full bg-amber-400/22 px-1.5 py-[1px] text-[9.5px] font-semibold text-amber-200 ring-1 ring-amber-400/35">
                                        <Bell className="h-2.5 w-2.5" />
                                        即时通知
                                      </span>
                                    )}
                                    {levelVal === 'passive' && (
                                      <span className="inline-flex items-center gap-1 rounded-full bg-white/10 px-1.5 py-[1px] text-[9.5px] font-medium text-white/65">
                                        <BellOff className="h-2.5 w-2.5" />
                                        静默送达
                                      </span>
                                    )}
                                    {Boolean(defaults.call) && (
                                      <span className="inline-flex items-center gap-1 rounded-full bg-rose-500/30 px-1.5 py-[1px] text-[9.5px] font-semibold text-rose-100 ring-1 ring-rose-300/40">
                                        <PhoneCall className="h-2.5 w-2.5 animate-pulse" />
                                        call=1 持续响铃 30s
                                      </span>
                                    )}
                                  </div>
                                </div>
                              </div>

                              <div className="mt-2.5 space-y-1">
                                <div className="text-[13.5px] leading-snug font-semibold text-white">
                                  {previewTitle || '（未填写标题）'}
                                </div>
                                {previewSubtitle && (
                                  <div className="text-[11.5px] font-medium text-white/80">{previewSubtitle}</div>
                                )}
                                <div className="space-y-1 pt-0.5 text-[11.5px] leading-relaxed text-white/75">
                                  {bodyLines.length > 0 ? (
                                    bodyLines.map((line, idx) => (
                                      <p key={idx} className="m-0 break-words">
                                        {defaults.use_markdown ? renderInlineMarkdown(line) : line}
                                      </p>
                                    ))
                                  ) : (
                                    <p className="m-0 text-white/40">（正文内容为空）</p>
                                  )}
                                </div>
                              </div>

                              <div className="mt-3 flex flex-wrap items-center gap-1.5 border-t border-white/10 pt-2.5">
                                <span className="font-mono-num inline-flex items-center gap-1 rounded-md bg-white/10 px-1.5 py-0.5 text-[9.5px] text-white/80">
                                  <Volume2 className="h-2.5 w-2.5 text-emerald-300" />
                                  {defaults.sound || 'alarm'} · vol {volumeVal}
                                </span>
                                {Boolean(defaults.autoCopy) && (
                                  <span className="inline-flex items-center gap-1 rounded-md bg-sky-400/18 px-1.5 py-0.5 text-[9.5px] text-sky-200">
                                    <Clipboard className="h-2.5 w-2.5" />
                                    自动复制
                                  </span>
                                )}
                                {defaults.isArchive !== 0 && (
                                  <span className="inline-flex items-center gap-1 rounded-md bg-white/8 px-1.5 py-0.5 text-[9.5px] text-white/65">
                                    <Archive className="h-2.5 w-2.5" />
                                    归档
                                  </span>
                                )}
                                {Boolean(defaults.update_same_id) && (
                                  <span className="font-mono-num rounded-md bg-indigo-400/18 px-1.5 py-0.5 text-[9.5px] text-indigo-200">
                                    同ID更新
                                  </span>
                                )}
                                {Boolean(defaults.recall_on_recovery) && (
                                  <span className="rounded-md bg-purple-400/18 px-1.5 py-0.5 text-[9.5px] text-purple-200">
                                    恢复撤回
                                  </span>
                                )}
                              </div>
                            </div>
                          </div>
                        ) : (
                          <div
                            className="animate-fade-up rounded-[22px] p-4 text-center"
                            style={{
                              background: 'rgba(15, 23, 42, 0.56)',
                              backdropFilter: 'blur(20px)',
                              border: '1px dashed rgba(56, 189, 248, 0.4)',
                            }}
                          >
                            <div className="mx-auto mb-2 flex h-9 w-9 items-center justify-center rounded-full bg-sky-500/20 text-sky-300">
                              <Trash2 className="h-4 w-4" />
                            </div>
                            <div className="text-[12.5px] font-semibold text-sky-100">通知已撤回（delete=1）</div>
                            <div className="font-mono-num mt-1 text-[10.5px] text-white/60">
                              已向服务端下发撤回指令：{recallMsgId}
                            </div>
                            <button
                              type="button"
                              onClick={() => setRecalled(false)}
                              className="mt-3 inline-flex cursor-pointer items-center gap-1 rounded-full bg-white/15 px-3 py-1 text-[11px] font-medium text-white transition hover:bg-white/25"
                            >
                              <RotateCcw className="h-3 w-3" />
                              恢复预览
                            </button>
                          </div>
                        )}

                        <div
                          className="rounded-2xl px-3 py-2.5"
                          style={{
                            background: activeChannel?.enc_enabled ? 'rgba(6, 78, 59, 0.42)' : 'rgba(120, 53, 15, 0.38)',
                            backdropFilter: 'blur(16px)',
                            border: activeChannel?.enc_enabled
                              ? '1px solid rgba(52, 211, 153, 0.32)'
                              : '1px solid rgba(251, 191, 36, 0.32)',
                          }}
                        >
                          <div className="flex items-center justify-between gap-2 text-[10px]">
                            <span
                              className="flex items-center gap-1 font-semibold"
                              style={{ color: activeChannel?.enc_enabled ? '#6ee7b7' : '#fcd34d' }}
                            >
                              {activeChannel?.enc_enabled ? <Lock className="h-3 w-3" /> : <Unlock className="h-3 w-3" />}
                              {activeChannel?.enc_enabled ? `${activeAlgo} ciphertext` : '未加密明文线缆'}
                            </span>
                            <span className="font-mono-num text-white/55">
                              {activeChannel?.enc_enabled
                                ? algoMode === 'ECB'
                                  ? 'no-iv'
                                  : `iv:${activeChannel.enc_iv_mode}`
                                : 'plain'}
                            </span>
                          </div>
                          <div className="font-mono-num mt-1 truncate text-[9.5px] text-white/75">
                            {activeChannel?.enc_enabled
                              ? cryptoSim.shortCipher
                              : `${previewTitle} · ${previewBody.slice(0, 26)}…`}
                          </div>
                        </div>
                      </div>

                      <div className="relative z-10 mt-6 flex items-center justify-between px-4">
                        <span className="flex h-10 w-10 items-center justify-center rounded-full bg-white/12 backdrop-blur-md">
                          <Flashlight className="h-4.5 w-4.5 text-white/90" />
                        </span>
                        <span className="truncate px-2 text-[10px] tracking-wide text-white/45">{channelHost}</span>
                        <span className="flex h-10 w-10 items-center justify-center rounded-full bg-white/12 backdrop-blur-md">
                          <Camera className="h-4.5 w-4.5 text-white/90" />
                        </span>
                      </div>
                      <div className="relative z-10 mx-auto mt-4 h-1 w-28 rounded-full bg-white/60" />
                    </div>
                  </div>
                </div>
              </div>

              {/* Channel Health & Linked Rules Summary */}
              {activeChannel && (
                <div className="surface-card space-y-3 p-4">
                  <div className="flex items-center gap-2.5">
                    <div
                      className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg"
                      style={{
                        background:
                          activeChannel.last_test_status === 'ok'
                            ? 'var(--accent-soft)'
                            : activeChannel.last_test_status === 'failed'
                              ? 'var(--danger-soft)'
                              : 'var(--info-soft)',
                        color:
                          activeChannel.last_test_status === 'ok'
                            ? 'var(--accent-ink)'
                            : activeChannel.last_test_status === 'failed'
                              ? 'var(--danger)'
                              : 'var(--info)',
                      }}
                    >
                      <Shield className="h-4 w-4" />
                    </div>
                    <div className="min-w-0 flex-1">
                      <div className="truncate text-[12.5px] font-semibold" style={{ color: 'var(--ink-primary)' }}>
                        渠道状态与关联规则
                      </div>
                      <div className="mt-0.5 truncate text-[11px]" style={{ color: 'var(--ink-muted)' }}>
                        最近测试：{activeChannel.last_test_at ? formatRelativeTime(activeChannel.last_test_at) : '尚未测试'}
                        {activeChannel.last_test_status ? ` · ${activeChannel.last_test_status}` : ''}
                      </div>
                    </div>
                    <span
                      className="font-mono-num shrink-0 rounded-full px-2 py-0.5 text-[10px] font-semibold"
                      style={{
                        background: activeChannel.enabled ? 'var(--accent-soft)' : 'rgba(148,163,184,0.14)',
                        color: activeChannel.enabled ? 'var(--accent-ink)' : 'var(--ink-muted)',
                      }}
                    >
                      {activeChannel.enabled ? '启用中' : '已禁用'}
                    </span>
                  </div>

                  {activeChannel.last_test_error && (
                    <div
                      className="font-mono-num rounded-lg px-2.5 py-1.5 text-[10.5px] break-all"
                      style={{ background: 'var(--danger-soft)', color: 'var(--danger)' }}
                    >
                      {activeChannel.last_test_error}
                    </div>
                  )}

                  <div className="hairline-t grid grid-cols-3 gap-2 pt-3 text-center">
                    <div className="surface-elevated px-2 py-2">
                      <div className="font-mono-num text-[11.5px] font-semibold" style={{ color: 'var(--ink-primary)' }}>
                        {matchingRules.length} 条
                      </div>
                      <div className="mt-0.5 text-[10px]" style={{ color: 'var(--ink-muted)' }}>
                        已绑定规则
                      </div>
                    </div>
                    <div className="surface-elevated px-2 py-2">
                      <div className="font-mono-num text-[11.5px] font-semibold" style={{ color: 'var(--info)' }}>
                        {activeChannel.is_self_hosted ? '自建' : '官方'}
                      </div>
                      <div className="mt-0.5 text-[10px]" style={{ color: 'var(--ink-muted)' }}>
                        {activeChannel.tls_skip_verify ? '跳过 TLS' : '校验 TLS'}
                      </div>
                    </div>
                    <div className="surface-elevated px-2 py-2">
                      <div className="font-mono-num text-[11.5px] font-semibold" style={{ color: 'var(--accent-ink)' }}>
                        {activeChannel.timeout_ms / 1000}s
                      </div>
                      <div className="mt-0.5 text-[10px]" style={{ color: 'var(--ink-muted)' }}>
                        超时阈值
                      </div>
                    </div>
                  </div>
                </div>
              )}
            </div>
          </div>
        </div>
      )}

      {/* TAB 2: 告警规则 */}
      {tab === 'rules' && canAlerts && (
        <div className="animate-fade-up space-y-4">
          {loadingRules && rules.length === 0 ? (
            <div className="surface-card flex items-center justify-center gap-2 py-12 text-xs" style={{ color: 'var(--ink-muted)' }}>
              <RefreshCw className="h-4 w-4 animate-spin" />
              正在加载告警规则...
            </div>
          ) : rules.length === 0 ? (
            <div className="surface-card flex flex-col items-center justify-center px-6 py-14 text-center">
              <div
                className="mb-3 flex h-12 w-12 items-center justify-center rounded-2xl"
                style={{ background: 'var(--info-soft)', color: 'var(--info)' }}
              >
                <SlidersHorizontal className="h-6 w-6" />
              </div>
              <div className="text-[14px] font-semibold" style={{ color: 'var(--ink-primary)' }}>
                暂无告警规则
              </div>
              <div className="mt-1 max-w-md text-[12px]" style={{ color: 'var(--ink-muted)' }}>
                创建规则将监控状态变化、TLS 到期与心跳超时路由至指定 Bark 渠道，并配置冷却、重复提醒、升级与免打扰窗口。
              </div>
              <Button variant="primary" className="mt-4" onClick={openCreateRule}>
                <Plus className="h-4 w-4" />
                新建告警规则
              </Button>
            </div>
          ) : (
            <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
              {rules.map((rule) => (
                <div key={rule.id} className="surface-card flex flex-col gap-3 p-5" style={{ opacity: rule.enabled ? 1 : 0.65 }}>
                  <div className="flex items-start justify-between gap-3">
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-2">
                        <h3 className="truncate text-[14px] font-semibold" style={{ color: 'var(--ink-primary)' }}>
                          {rule.name}
                        </h3>
                        <span
                          className="font-mono-num rounded-md px-2 py-0.5 text-[10px] font-semibold"
                          style={{ background: 'var(--purple-soft)', color: 'var(--purple)' }}
                        >
                          {rule.scope_type}
                        </span>
                      </div>
                      <div className="mt-1 truncate text-[12px]" style={{ color: 'var(--ink-secondary)' }}>
                        作用范围：{resolveScopeLabel(rule.scope_type, rule.scope_id)}
                      </div>
                    </div>

                    <button
                      type="button"
                      role="switch"
                      aria-checked={rule.enabled}
                      onClick={() => handleToggleRule(rule)}
                      className="inline-flex shrink-0 cursor-pointer items-center gap-1.5 rounded-full px-1 py-0.5"
                    >
                      <span
                        className="relative inline-flex h-5 w-9 items-center rounded-full p-0.5 transition-colors"
                        style={{ background: rule.enabled ? 'var(--accent)' : 'rgba(148,163,184,0.3)' }}
                      >
                        <span
                          className="h-4 w-4 rounded-full bg-white shadow-sm transition-transform"
                          style={{ transform: rule.enabled ? 'translateX(16px)' : 'translateX(0px)' }}
                        />
                      </span>
                    </button>
                  </div>

                  {/* Events */}
                  <div className="flex flex-wrap gap-1.5">
                    {(rule.events ?? []).map((ev) => (
                      <span
                        key={ev}
                        className="font-mono-num rounded-md px-2 py-0.5 text-[10.5px] font-semibold"
                        style={{
                          background:
                            ev === 'DOWN' || ev === 'ESCALATED' || ev === 'HEARTBEAT_MISSED'
                              ? 'var(--danger-soft)'
                              : ev === 'RECOVERED'
                                ? 'var(--accent-soft)'
                                : 'var(--warn-soft)',
                          color:
                            ev === 'DOWN' || ev === 'ESCALATED' || ev === 'HEARTBEAT_MISSED'
                              ? 'var(--danger)'
                              : ev === 'RECOVERED'
                                ? 'var(--accent-ink)'
                                : 'var(--warn)',
                        }}
                      >
                        {ev}
                      </span>
                    ))}
                  </div>

                  {/* Channels & Timing */}
                  <div className="grid grid-cols-2 gap-2 text-[11px]">
                    <div className="surface-elevated px-3 py-2">
                      <div style={{ color: 'var(--ink-muted)' }}>目标 Bark 渠道</div>
                      <div className="mt-1 truncate font-medium" style={{ color: 'var(--ink-primary)' }}>
                        {(rule.channel_ids ?? []).map(resolveChannelName).join('、') || '无'}
                      </div>
                    </div>
                    <div className="surface-elevated px-3 py-2">
                      <div style={{ color: 'var(--ink-muted)' }}>防抖 / 重复 / 升级</div>
                      <div className="font-mono-num mt-1 font-medium" style={{ color: 'var(--ink-primary)' }}>
                        {rule.cooldown_sec}s · {rule.repeat_interval_sec}s×{rule.max_repeats} · {rule.escalate_after_sec}s
                      </div>
                    </div>
                  </div>

                  <div className="hairline-t flex flex-wrap items-center justify-between gap-2 pt-3 text-[11px]">
                    <div className="flex flex-wrap items-center gap-2" style={{ color: 'var(--ink-muted)' }}>
                      {rule.quiet_hours?.enabled ? (
                        <span className="font-mono-num rounded-md px-2 py-0.5" style={{ background: 'var(--warn-soft)', color: 'var(--warn)' }}>
                          免打扰 {rule.quiet_hours.start}–{rule.quiet_hours.end} ({rule.quiet_hours.timezone})
                          {rule.quiet_hours.allow_critical_bypass ? ' · Critical 穿透' : ''}
                        </span>
                      ) : (
                        <span>全天候推送</span>
                      )}
                      {rule.templates && Object.keys(rule.templates).length > 0 && (
                        <span className="rounded-md px-2 py-0.5" style={{ background: 'var(--info-soft)', color: 'var(--info)' }}>
                          自定义模板 ({Object.keys(rule.templates).length})
                        </span>
                      )}
                    </div>

                    <div className="flex items-center gap-1.5">
                      <Button variant="ghost" size="sm" onClick={() => openEditRule(rule)}>
                        <Edit3 className="h-3.5 w-3.5" />
                        编辑
                      </Button>
                      <Button variant="danger" size="sm" onClick={() => setDeleteRuleTarget(rule)}>
                        <Trash2 className="h-3.5 w-3.5" />
                        删除
                      </Button>
                    </div>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {/* TAB 3: 投递日志 */}
      {tab === 'logs' && (
        <div className="animate-fade-up space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-1.5">
              {(['all', 'sent', 'failed', 'pending', 'suppressed'] as const).map((st) => {
                const active = logStatusFilter === st
                return (
                  <button
                    key={st}
                    type="button"
                    onClick={() => setLogStatusFilter(st)}
                    className="font-mono-num cursor-pointer rounded-full px-3 py-1 text-[11.5px] font-medium transition"
                    style={{
                      background: active ? 'var(--bg-active)' : 'var(--bg-surface)',
                      color: active ? 'var(--accent-ink)' : 'var(--ink-secondary)',
                      border: `1px solid ${active ? 'rgba(16,185,129,0.28)' : 'var(--border-subtle)'}`,
                    }}
                  >
                    {st === 'all' ? '全部' : st}
                  </button>
                )
              })}
            </div>
            <span className="font-mono-num text-[11px]" style={{ color: 'var(--ink-muted)' }}>
              最近 {logs.length} 条投递记录（limit=100）
            </span>
          </div>

          <div className="surface-card overflow-hidden">
            <div className="overflow-x-auto">
              <table className="w-full min-w-[880px] border-collapse text-left">
                <thead>
                  <tr
                    className="hairline-b text-[11px] font-semibold tracking-wider uppercase"
                    style={{ color: 'var(--ink-muted)', background: 'color-mix(in srgb, var(--bg-elevated) 60%, transparent)' }}
                  >
                    <th className="px-4 py-3">状态 / 事件</th>
                    <th className="px-4 py-3">渠道 / 加密</th>
                    <th className="px-4 py-3">HTTP / 尝试次数</th>
                    <th className="px-4 py-3">Bark ID / 错误信息</th>
                    <th className="px-4 py-3">时间</th>
                    <th className="px-4 py-3 text-right">操作</th>
                  </tr>
                </thead>
                <tbody>
                  {logs.map((log) => {
                    const expanded = expandedLogId === log.id
                    const stColor =
                      log.status === 'sent'
                        ? { color: 'var(--accent-ink)', bg: 'var(--accent-soft)' }
                        : log.status === 'failed'
                          ? { color: 'var(--danger)', bg: 'var(--danger-soft)' }
                          : log.status === 'pending'
                            ? { color: 'var(--warn)', bg: 'var(--warn-soft)' }
                            : { color: 'var(--ink-muted)', bg: 'rgba(148,163,184,0.14)' }
                    return (
                      <React.Fragment key={log.id}>
                        <tr className="hairline-b transition last:border-b-0">
                          <td className="px-4 py-3">
                            <div className="flex items-center gap-2">
                              <span
                                className="font-mono-num rounded-full px-2 py-0.5 text-[10.5px] font-semibold"
                                style={{ background: stColor.bg, color: stColor.color }}
                              >
                                {log.status}
                              </span>
                              <span className="font-mono-num text-[11.5px] font-semibold" style={{ color: 'var(--ink-primary)' }}>
                                {log.event_type}
                              </span>
                            </div>
                          </td>

                          <td className="px-4 py-3">
                            <div className="text-[12px] font-medium" style={{ color: 'var(--ink-primary)' }}>
                              {resolveChannelName(log.channel_id)}
                            </div>
                            <span
                              className="font-mono-num mt-0.5 inline-flex items-center gap-1 rounded px-1.5 py-[1px] text-[10px]"
                              style={{
                                background: log.encrypted ? 'var(--accent-soft)' : 'rgba(148,163,184,0.14)',
                                color: log.encrypted ? 'var(--accent-ink)' : 'var(--ink-muted)',
                              }}
                            >
                              {log.encrypted ? <Lock className="h-2.5 w-2.5" /> : <Unlock className="h-2.5 w-2.5" />}
                              {log.encrypted ? 'AES 加密' : '明文'}
                            </span>
                          </td>

                          <td className="px-4 py-3">
                            <div className="font-mono-num text-[12px] font-semibold" style={{ color: 'var(--ink-primary)' }}>
                              {log.http_status ? `HTTP ${log.http_status}` : '—'}
                            </div>
                            <div className="font-mono-num text-[10.5px]" style={{ color: 'var(--ink-muted)' }}>
                              {log.attempts} / {log.max_attempts} 次
                            </div>
                          </td>

                          <td className="max-w-[280px] px-4 py-3">
                            {log.bark_message_id && (
                              <button
                                type="button"
                                onClick={() => handleCopyText(log.bark_message_id || '', '已复制 bark_message_id')}
                                className="font-mono-num inline-flex cursor-pointer items-center gap-1 text-[11px] hover:underline"
                                style={{ color: 'var(--info)' }}
                              >
                                {log.bark_message_id}
                                <Copy className="h-2.5 w-2.5" />
                              </button>
                            )}
                            {log.error_msg ? (
                              <div className="font-mono-num mt-0.5 truncate text-[11px]" style={{ color: 'var(--danger)' }} title={log.error_msg}>
                                {log.error_msg}
                              </div>
                            ) : !log.bark_message_id ? (
                              <span className="text-[11px]" style={{ color: 'var(--ink-muted)' }}>
                                —
                              </span>
                            ) : null}
                          </td>

                          <td className="px-4 py-3">
                            <div className="font-mono-num text-[11.5px]" style={{ color: 'var(--ink-secondary)' }}>
                              {formatRelativeTime(log.sent_at || log.created_at)}
                            </div>
                            <div className="font-mono-num text-[10px]" style={{ color: 'var(--ink-muted)' }}>
                              {(log.sent_at || log.created_at).slice(0, 19).replace('T', ' ')}
                            </div>
                          </td>

                          <td className="px-4 py-3 text-right">
                            <div className="inline-flex items-center gap-1.5">
                              <button
                                type="button"
                                onClick={() => setExpandedLogId(expanded ? '' : log.id)}
                                className="cursor-pointer rounded-md px-2 py-1 text-[11px] font-medium"
                                style={{ background: 'var(--bg-elevated)', color: 'var(--ink-secondary)' }}
                              >
                                {expanded ? '收起' : '详情'}
                              </button>
                              <Button
                                variant="secondary"
                                size="sm"
                                disabled={retryingId === log.id}
                                onClick={() => handleRetryLog(log)}
                              >
                                <RefreshCw className={`h-3 w-3 ${retryingId === log.id ? 'animate-spin' : ''}`} />
                                重发
                              </Button>
                            </div>
                          </td>
                        </tr>
                        {expanded && (
                          <tr className="hairline-b" style={{ background: 'color-mix(in srgb, var(--bg-elevated) 55%, transparent)' }}>
                            <td colSpan={6} className="px-5 py-3">
                              <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
                                <div>
                                  <div className="mb-1 text-[10.5px] font-semibold" style={{ color: 'var(--ink-muted)' }}>
                                    request_summary
                                  </div>
                                  <pre
                                    className="font-mono-num max-h-40 overflow-auto rounded-lg p-2.5 text-[10.5px]"
                                    style={{ background: 'var(--bg-canvas)', color: 'var(--ink-secondary)' }}
                                  >
                                    {log.request_summary ? JSON.stringify(log.request_summary, null, 2) : '（无）'}
                                  </pre>
                                </div>
                                <div>
                                  <div className="mb-1 text-[10.5px] font-semibold" style={{ color: 'var(--ink-muted)' }}>
                                    response_body
                                  </div>
                                  <pre
                                    className="font-mono-num max-h-40 overflow-auto rounded-lg p-2.5 text-[10.5px] break-all whitespace-pre-wrap"
                                    style={{ background: 'var(--bg-canvas)', color: 'var(--ink-secondary)' }}
                                  >
                                    {log.response_body || '（无）'}
                                  </pre>
                                  {log.bark_message_id && canBark && (
                                    <button
                                      type="button"
                                      onClick={() => {
                                        setActiveChannelId(log.channel_id)
                                        setRecallMsgId(log.bark_message_id || '')
                                        setTab('channels')
                                      }}
                                      className="mt-2 inline-flex cursor-pointer items-center gap-1 text-[11px] font-medium"
                                      style={{ color: 'var(--info)' }}
                                    >
                                      前往测试台撤回此消息 ({log.bark_message_id})
                                    </button>
                                  )}
                                </div>
                              </div>
                            </td>
                          </tr>
                        )}
                      </React.Fragment>
                    )
                  })}
                  {logs.length === 0 && (
                    <tr>
                      <td colSpan={6} className="px-5 py-12 text-center text-[12.5px]" style={{ color: 'var(--ink-muted)' }}>
                        {loadingLogs ? '正在加载投递日志...' : '当前筛选条件下暂无投递记录'}
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {/* Create / Edit Bark Channel Modal */}
      {channelModalOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4">
          <div className="fixed inset-0 bg-black/60 backdrop-blur-[2px]" onClick={() => setChannelModalOpen(false)} />
          <form
            onSubmit={handleSaveChannel}
            className="animate-fade-up surface-card relative z-10 max-h-[90vh] w-full max-w-2xl overflow-y-auto p-5 sm:p-6"
            style={{ background: 'var(--bg-surface)', border: '1px solid var(--border-strong)' }}
          >
            <div className="mb-4 flex items-start justify-between gap-3">
              <div>
                <h3 className="text-[15px] font-semibold" style={{ color: 'var(--ink-primary)' }}>
                  {editingChannel ? `编辑 Bark 渠道 · ${editingChannel.name}` : '新增 Bark 推送渠道'}
                </h3>
                <p className="mt-0.5 text-[11.5px]" style={{ color: 'var(--ink-muted)' }}>
                  {editingChannel
                    ? '留空 device_keys / enc_key / enc_fixed_iv 将保留后端已加密存储的原值'
                    : '支持官方 api.day.app 或自建 bark-server，密钥将以主密钥落盘加密'}
                </p>
              </div>
              <button
                type="button"
                onClick={() => setChannelModalOpen(false)}
                className="cursor-pointer rounded-lg p-1.5"
                style={{ color: 'var(--ink-muted)' }}
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <div className="space-y-4">
              <div className="grid grid-cols-1 gap-3.5 sm:grid-cols-2">
                <div>
                  <FieldLabel label="渠道名称" mono="name" />
                  <input
                    required
                    value={channelForm.name}
                    onChange={(e) => setChannelForm((f) => ({ ...f, name: e.target.value }))}
                    placeholder="Francis iPhone 16 Pro"
                    className="w-full rounded-lg px-3 py-2 text-[13px] outline-none"
                    style={inputStyle}
                  />
                </div>
                <div>
                  <FieldLabel label="服务端地址" mono="server_url" />
                  <input
                    required
                    value={channelForm.server_url}
                    onChange={(e) => {
                      const val = e.target.value
                      const selfHosted = !val.toLowerCase().includes('api.day.app')
                      setChannelForm((f) => ({
                        ...f,
                        server_url: val,
                        is_self_hosted: selfHosted,
                        batch_size: editingChannel ? f.batch_size : selfHosted ? 100 : 10,
                      }))
                    }}
                    placeholder="https://api.day.app"
                    className="font-mono-num w-full rounded-lg px-3 py-2 text-[12.5px] outline-none"
                    style={inputStyle}
                  />
                </div>
              </div>

              <div>
                <FieldLabel
                  label="Device Keys（逗号或换行分隔，支持批量）"
                  mono="device_keys"
                  right={
                    editingChannel && (
                      <span className="font-mono-num text-[10.5px]" style={{ color: 'var(--ink-muted)' }}>
                        当前：{(editingChannel.device_keys_masked ?? []).map(formatMaskedKey).join(', ')}
                      </span>
                    )
                  }
                />
                <textarea
                  rows={2}
                  value={channelForm.device_keys}
                  onChange={(e) => setChannelForm((f) => ({ ...f, device_keys: e.target.value }))}
                  placeholder={editingChannel ? '留空保持原有密钥不变；填写则全量替换' : '输入 1 个或多个 Bark Device Key'}
                  className="font-mono-num w-full rounded-lg px-3 py-2 text-[12px] outline-none"
                  style={inputStyle}
                />
              </div>

              <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                <div>
                  <FieldLabel label="批量大小" mono="batch_size" />
                  <input
                    type="number"
                    min={1}
                    max={500}
                    value={channelForm.batch_size}
                    onChange={(e) => setChannelForm((f) => ({ ...f, batch_size: Number(e.target.value) }))}
                    className="font-mono-num w-full rounded-lg px-3 py-2 text-[12.5px] outline-none"
                    style={inputStyle}
                  />
                </div>
                <div>
                  <FieldLabel label="超时（ms）" mono="timeout_ms" />
                  <input
                    type="number"
                    min={1000}
                    max={60000}
                    step={500}
                    value={channelForm.timeout_ms}
                    onChange={(e) => setChannelForm((f) => ({ ...f, timeout_ms: Number(e.target.value) }))}
                    className="font-mono-num w-full rounded-lg px-3 py-2 text-[12.5px] outline-none"
                    style={inputStyle}
                  />
                </div>
                <div className="flex flex-col justify-end">
                  <ToggleSwitch
                    checked={channelForm.enabled}
                    onChange={(v) => setChannelForm((f) => ({ ...f, enabled: v }))}
                    label="启用该渠道"
                  />
                </div>
              </div>

              <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
                <ToggleSwitch
                  checked={channelForm.is_self_hosted}
                  onChange={(v) => setChannelForm((f) => ({ ...f, is_self_hosted: v }))}
                  label="自建 bark-server"
                  hint="支持更大批量 device_keys 投递"
                />
                <ToggleSwitch
                  checked={channelForm.tls_skip_verify}
                  onChange={(v) => setChannelForm((f) => ({ ...f, tls_skip_verify: v }))}
                  label="跳过 TLS 证书校验"
                  hint="仅用于内网自签名证书环境"
                  accent="var(--warn)"
                />
              </div>

              <div>
                <FieldLabel
                  label="可选 Auth Headers（JSON 对象）"
                  mono="auth_headers"
                  right={
                    editingChannel?.auth_header_keys?.length ? (
                      <span className="font-mono-num text-[10.5px]" style={{ color: 'var(--ink-muted)' }}>
                        已存字段：{editingChannel.auth_header_keys.join(', ')}
                      </span>
                    ) : undefined
                  }
                />
                <textarea
                  rows={2}
                  value={channelForm.auth_headers_json}
                  onChange={(e) => setChannelForm((f) => ({ ...f, auth_headers_json: e.target.value }))}
                  placeholder={editingChannel ? '留空保持原有请求头；例：{"Authorization":"Basic ..."}' : '{"X-Proxy-Token":"..."}（可选）'}
                  className="font-mono-num w-full rounded-lg px-3 py-2 text-[12px] outline-none"
                  style={inputStyle}
                />
              </div>

              {/* Encryption Config Section */}
              <div className="surface-elevated space-y-3 p-4">
                <ToggleSwitch
                  checked={channelForm.enc_enabled}
                  onChange={(v) => setChannelForm((f) => ({ ...f, enc_enabled: v }))}
                  label="启用 AES 端到端加密（E2E Encryption）"
                  hint="兼容 Finb/Bark 全部 9 种 AES 模式（CBC / ECB / GCM）"
                />

                {channelForm.enc_enabled && (
                  <div className="space-y-3 pt-1">
                    <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                      <div>
                        <FieldLabel label={`加密算法（${catalog.algorithms.length} 种）`} mono="enc_algorithm" />
                        <select
                          value={channelForm.enc_algorithm}
                          onChange={(e) => setChannelForm((f) => ({ ...f, enc_algorithm: e.target.value }))}
                          className="font-mono-num h-[38px] w-full cursor-pointer rounded-lg px-3 text-[12px] outline-none"
                          style={inputStyle}
                        >
                          {catalog.algorithms.map((a) => (
                            <option key={a.name} value={a.name}>
                              {a.name} ({a.key_len}B key{a.iv_len > 0 ? ` / ${a.iv_len}B IV` : ' / no IV'})
                            </option>
                          ))}
                        </select>
                      </div>

                      <div>
                        <FieldLabel label="IV 模式" mono="enc_iv_mode" />
                        <div
                          className="grid h-[38px] grid-cols-2 gap-1 rounded-lg p-1"
                          style={{ background: 'var(--bg-surface)', border: '1px solid var(--border-subtle)' }}
                        >
                          {(['random', 'fixed'] as const).map((m) => (
                            <button
                              key={m}
                              type="button"
                              disabled={selectedFormAlgo.iv_len === 0}
                              onClick={() => setChannelForm((f) => ({ ...f, enc_iv_mode: m }))}
                              className="font-mono-num cursor-pointer rounded-md text-[11px] font-medium transition disabled:cursor-not-allowed disabled:opacity-40"
                              style={{
                                background:
                                  channelForm.enc_iv_mode === m && selectedFormAlgo.iv_len > 0
                                    ? 'var(--bg-active)'
                                    : 'transparent',
                                color:
                                  channelForm.enc_iv_mode === m && selectedFormAlgo.iv_len > 0
                                    ? 'var(--accent-ink)'
                                    : 'var(--ink-secondary)',
                              }}
                            >
                              {m}
                            </button>
                          ))}
                        </div>
                      </div>
                    </div>

                    <div>
                      <FieldLabel
                        label={`加密密钥（需要 ${selectedFormAlgo.key_len} 字节）`}
                        mono="enc_key"
                        right={
                          <div className="flex items-center gap-2">
                            {channelForm.enc_key && (
                              <span
                                className="font-mono-num text-[10.5px]"
                                style={{
                                  color:
                                    utf8ByteLength(channelForm.enc_key) === selectedFormAlgo.key_len
                                      ? 'var(--accent-ink)'
                                      : 'var(--warn)',
                                }}
                              >
                                {utf8ByteLength(channelForm.enc_key)} / {selectedFormAlgo.key_len} B
                              </span>
                            )}
                            <button
                              type="button"
                              onClick={() => setRevealEncKey((v) => !v)}
                              className="inline-flex cursor-pointer items-center gap-1 text-[10.5px]"
                              style={{ color: 'var(--ink-muted)' }}
                            >
                              {revealEncKey ? <EyeOff className="h-3 w-3" /> : <Eye className="h-3 w-3" />}
                              {revealEncKey ? '隐藏' : '显示'}
                            </button>
                          </div>
                        }
                      />
                      <input
                        type={revealEncKey ? 'text' : 'password'}
                        value={channelForm.enc_key}
                        onChange={(e) => setChannelForm((f) => ({ ...f, enc_key: e.target.value }))}
                        placeholder={
                          editingChannel?.enc_key_masked && channelForm.enc_algorithm === editingChannel.enc_algorithm
                            ? `留空保留当前密钥 (${formatMaskedKey(editingChannel.enc_key_masked)})`
                            : `请输入恰好 ${selectedFormAlgo.key_len} 字节密钥`
                        }
                        className="font-mono-num w-full rounded-lg px-3 py-2 text-[12.5px] outline-none"
                        style={inputStyle}
                      />
                    </div>

                    {selectedFormAlgo.iv_len > 0 && channelForm.enc_iv_mode === 'fixed' && (
                      <div>
                        <FieldLabel
                          label={`固定 IV（需要 ${selectedFormAlgo.iv_len} 字节）`}
                          mono="enc_fixed_iv"
                          right={
                            channelForm.enc_fixed_iv ? (
                              <span
                                className="font-mono-num text-[10.5px]"
                                style={{
                                  color:
                                    utf8ByteLength(channelForm.enc_fixed_iv) === selectedFormAlgo.iv_len
                                      ? 'var(--accent-ink)'
                                      : 'var(--warn)',
                                }}
                              >
                                {utf8ByteLength(channelForm.enc_fixed_iv)} / {selectedFormAlgo.iv_len} B
                              </span>
                            ) : undefined
                          }
                        />
                        <input
                          type={revealEncKey ? 'text' : 'password'}
                          value={channelForm.enc_fixed_iv}
                          onChange={(e) => setChannelForm((f) => ({ ...f, enc_fixed_iv: e.target.value }))}
                          placeholder={
                            editingChannel?.enc_fixed_iv_masked
                              ? `留空保留当前 IV (${formatMaskedKey(editingChannel.enc_fixed_iv_masked)})`
                              : `请输入恰好 ${selectedFormAlgo.iv_len} 字节 IV`
                          }
                          className="font-mono-num w-full rounded-lg px-3 py-2 text-[12.5px] outline-none"
                          style={inputStyle}
                        />
                      </div>
                    )}

                    {selectedFormAlgo.mode === 'ECB' && (
                      <div
                        className="flex items-center gap-2 rounded-lg px-3 py-2 text-[11px]"
                        style={{ background: 'var(--warn-soft)', color: 'var(--warn)' }}
                      >
                        <AlertTriangle className="h-3.5 w-3.5 shrink-0" />
                        ECB 模式不使用 IV，建议优先选择 AES-256-GCM 或 AES-256-CBC + 随机 IV。
                      </div>
                    )}
                  </div>
                )}
              </div>
            </div>

            <div className="mt-5 flex items-center justify-end gap-2">
              <Button type="button" variant="ghost" onClick={() => setChannelModalOpen(false)}>
                取消
              </Button>
              <Button type="submit" variant="primary" disabled={savingChannel}>
                {savingChannel && <RefreshCw className="h-3.5 w-3.5 animate-spin" />}
                {editingChannel ? '保存修改' : '创建渠道'}
              </Button>
            </div>
          </form>
        </div>
      )}

      {/* Create / Edit Alert Rule Modal */}
      {ruleModalOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4">
          <div className="fixed inset-0 bg-black/60 backdrop-blur-[2px]" onClick={() => setRuleModalOpen(false)} />
          <form
            onSubmit={handleSaveRule}
            className="animate-fade-up surface-card relative z-10 max-h-[92vh] w-full max-w-3xl overflow-y-auto p-5 sm:p-6"
            style={{ background: 'var(--bg-surface)', border: '1px solid var(--border-strong)' }}
          >
            <div className="mb-4 flex items-start justify-between gap-3">
              <div>
                <h3 className="text-[15px] font-semibold" style={{ color: 'var(--ink-primary)' }}>
                  {editingRule ? `编辑告警规则 · ${editingRule.name}` : '新建告警规则'}
                </h3>
                <p className="mt-0.5 text-[11.5px]" style={{ color: 'var(--ink-muted)' }}>
                  绑定监控作用域、触发事件、Bark 渠道、静默窗口与自定义消息模板
                </p>
              </div>
              <button
                type="button"
                onClick={() => setRuleModalOpen(false)}
                className="cursor-pointer rounded-lg p-1.5"
                style={{ color: 'var(--ink-muted)' }}
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <div className="space-y-4">
              <div className="grid grid-cols-1 gap-3.5 sm:grid-cols-12">
                <div className="sm:col-span-5">
                  <FieldLabel label="规则名称" mono="name" />
                  <input
                    required
                    value={ruleForm.name}
                    onChange={(e) => setRuleForm((f) => ({ ...f, name: e.target.value }))}
                    placeholder="核心生产 P0 告警"
                    className="w-full rounded-lg px-3 py-2 text-[13px] outline-none"
                    style={inputStyle}
                  />
                </div>
                <div className="sm:col-span-3">
                  <FieldLabel label="作用域类型" mono="scope_type" />
                  <select
                    value={ruleForm.scope_type}
                    onChange={(e) => {
                      const next = e.target.value as ResourceType
                      setRuleForm((f) => ({ ...f, scope_type: next, scope_id: '' }))
                    }}
                    className="font-mono-num h-[38px] w-full cursor-pointer rounded-lg px-2.5 text-[12.5px] outline-none"
                    style={inputStyle}
                  >
                    <option value="global">global（全局）</option>
                    <option value="group">group（分组）</option>
                    <option value="node">node（节点）</option>
                    <option value="monitor">monitor（监控）</option>
                  </select>
                </div>
                <div className="sm:col-span-4">
                  <FieldLabel label="目标资源" mono="scope_id" />
                  {ruleForm.scope_type === 'global' ? (
                    <div
                      className="flex h-[38px] items-center rounded-lg px-3 text-[12px]"
                      style={{ background: 'var(--bg-elevated)', color: 'var(--ink-muted)', border: '1px solid var(--border-subtle)' }}
                    >
                      匹配当前用户全部授权资源
                    </div>
                  ) : (
                    <select
                      required
                      value={ruleForm.scope_id}
                      onChange={(e) => setRuleForm((f) => ({ ...f, scope_id: e.target.value }))}
                      className="h-[38px] w-full cursor-pointer rounded-lg px-2.5 text-[12.5px] outline-none"
                      style={inputStyle}
                    >
                      <option value="">请选择目标...</option>
                      {scopeChoices.map((c) => (
                        <option key={c.id} value={c.id}>
                          {c.name}
                        </option>
                      ))}
                    </select>
                  )}
                </div>
              </div>

              {/* Events Checkboxes */}
              <div>
                <FieldLabel label="触发事件" mono="events" />
                <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
                  {catalog.eventTypes
                    .filter((ev) => ev.value !== 'TEST')
                    .map((ev) => {
                      const checked = ruleForm.events.includes(ev.value)
                      return (
                        <label
                          key={ev.value}
                          className="flex cursor-pointer items-start gap-2 rounded-lg px-2.5 py-2 transition"
                          style={{
                            background: checked ? 'var(--bg-active)' : 'var(--bg-elevated)',
                            border: `1px solid ${checked ? 'rgba(16,185,129,0.3)' : 'var(--border-subtle)'}`,
                          }}
                        >
                          <input
                            type="checkbox"
                            checked={checked}
                            onChange={() =>
                              setRuleForm((f) => ({
                                ...f,
                                events: checked ? f.events.filter((x) => x !== ev.value) : [...f.events, ev.value],
                              }))
                            }
                            className="mt-0.5 h-3.5 w-3.5 accent-emerald-500"
                          />
                          <div className="min-w-0">
                            <div className="font-mono-num truncate text-[11px] font-semibold" style={{ color: 'var(--ink-primary)' }}>
                              {ev.value}
                            </div>
                            <div className="truncate text-[10px]" style={{ color: 'var(--ink-muted)' }}>
                              {ev.label}
                            </div>
                          </div>
                        </label>
                      )
                    })}
                </div>
              </div>

              {/* Target Channels */}
              <div>
                <FieldLabel label="投递 Bark 渠道" mono="channel_ids" />
                {channels.length === 0 ? (
                  <div
                    className="rounded-lg px-3 py-2.5 text-[12px]"
                    style={{ background: 'var(--warn-soft)', color: 'var(--warn)' }}
                  >
                    尚未创建任何 Bark 渠道，请先前往「渠道与测试台」新增渠道。
                  </div>
                ) : (
                  <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                    {channels.map((ch) => {
                      const checked = ruleForm.channel_ids.includes(ch.id)
                      return (
                        <label
                          key={ch.id}
                          className="flex cursor-pointer items-center gap-2.5 rounded-lg px-3 py-2 transition"
                          style={{
                            background: checked ? 'var(--bg-active)' : 'var(--bg-elevated)',
                            border: `1px solid ${checked ? 'rgba(16,185,129,0.3)' : 'var(--border-subtle)'}`,
                          }}
                        >
                          <input
                            type="checkbox"
                            checked={checked}
                            onChange={() =>
                              setRuleForm((f) => ({
                                ...f,
                                channel_ids: checked
                                  ? f.channel_ids.filter((x) => x !== ch.id)
                                  : [...f.channel_ids, ch.id],
                              }))
                            }
                            className="h-3.5 w-3.5 accent-emerald-500"
                          />
                          <div className="min-w-0 flex-1">
                            <div className="truncate text-[12px] font-semibold" style={{ color: 'var(--ink-primary)' }}>
                              {ch.name}
                            </div>
                            <div className="font-mono-num truncate text-[10.5px]" style={{ color: 'var(--ink-muted)' }}>
                              {extractHost(ch.server_url)} · {ch.enc_enabled ? ch.enc_algorithm : '明文'}
                            </div>
                          </div>
                        </label>
                      )
                    })}
                  </div>
                )}
              </div>

              {/* Anti-fatigue & Escalation */}
              <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
                <div>
                  <FieldLabel label="冷却（秒）" mono="cooldown_sec" />
                  <input
                    type="number"
                    min={0}
                    value={ruleForm.cooldown_sec}
                    onChange={(e) => setRuleForm((f) => ({ ...f, cooldown_sec: Number(e.target.value) }))}
                    className="font-mono-num w-full rounded-lg px-3 py-2 text-[12.5px] outline-none"
                    style={inputStyle}
                  />
                </div>
                <div>
                  <FieldLabel label="重复间隔（秒）" mono="repeat" />
                  <input
                    type="number"
                    min={0}
                    value={ruleForm.repeat_interval_sec}
                    onChange={(e) => setRuleForm((f) => ({ ...f, repeat_interval_sec: Number(e.target.value) }))}
                    className="font-mono-num w-full rounded-lg px-3 py-2 text-[12.5px] outline-none"
                    style={inputStyle}
                  />
                </div>
                <div>
                  <FieldLabel label="最多重复" mono="max_repeats" />
                  <input
                    type="number"
                    min={0}
                    value={ruleForm.max_repeats}
                    onChange={(e) => setRuleForm((f) => ({ ...f, max_repeats: Number(e.target.value) }))}
                    className="font-mono-num w-full rounded-lg px-3 py-2 text-[12.5px] outline-none"
                    style={inputStyle}
                  />
                </div>
                <div>
                  <FieldLabel label="升级延迟（秒）" mono="escalate" />
                  <input
                    type="number"
                    min={0}
                    value={ruleForm.escalate_after_sec}
                    onChange={(e) => setRuleForm((f) => ({ ...f, escalate_after_sec: Number(e.target.value) }))}
                    className="font-mono-num w-full rounded-lg px-3 py-2 text-[12.5px] outline-none"
                    style={inputStyle}
                  />
                </div>
              </div>

              {/* Quiet Hours */}
              <div className="surface-elevated space-y-3 p-4">
                <ToggleSwitch
                  checked={ruleForm.quiet_enabled}
                  onChange={(v) => setRuleForm((f) => ({ ...f, quiet_enabled: v }))}
                  label="启用免打扰窗口（quiet_hours）"
                  hint="在指定时间段内抑制非严重级别推送"
                  accent="var(--warn)"
                />
                {ruleForm.quiet_enabled && (
                  <div className="grid grid-cols-1 gap-3 sm:grid-cols-12">
                    <div className="sm:col-span-3">
                      <FieldLabel label="开始" mono="start" />
                      <input
                        type="time"
                        value={ruleForm.quiet_start}
                        onChange={(e) => setRuleForm((f) => ({ ...f, quiet_start: e.target.value }))}
                        className="font-mono-num w-full rounded-lg px-2.5 py-1.5 text-[12.5px] outline-none"
                        style={inputStyle}
                      />
                    </div>
                    <div className="sm:col-span-3">
                      <FieldLabel label="结束" mono="end" />
                      <input
                        type="time"
                        value={ruleForm.quiet_end}
                        onChange={(e) => setRuleForm((f) => ({ ...f, quiet_end: e.target.value }))}
                        className="font-mono-num w-full rounded-lg px-2.5 py-1.5 text-[12.5px] outline-none"
                        style={inputStyle}
                      />
                    </div>
                    <div className="sm:col-span-6">
                      <FieldLabel label="时区" mono="timezone" />
                      <input
                        value={ruleForm.quiet_timezone}
                        onChange={(e) => setRuleForm((f) => ({ ...f, quiet_timezone: e.target.value }))}
                        placeholder="Asia/Shanghai"
                        className="font-mono-num w-full rounded-lg px-3 py-1.5 text-[12.5px] outline-none"
                        style={inputStyle}
                      />
                    </div>
                    <div className="sm:col-span-12">
                      <ToggleSwitch
                        checked={ruleForm.quiet_allow_critical}
                        onChange={(v) => setRuleForm((f) => ({ ...f, quiet_allow_critical: v }))}
                        label="allow_critical_bypass · 允许 Critical 穿透免打扰"
                        accent="var(--danger)"
                      />
                    </div>
                  </div>
                )}
              </div>

              {/* Custom Template Editor + Live Preview */}
              <div className="surface-elevated space-y-3 p-4">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <Sparkles className="h-4 w-4" style={{ color: 'var(--info)' }} />
                    <span className="text-[12.5px] font-semibold" style={{ color: 'var(--ink-primary)' }}>
                      自定义消息模板与实时预览
                    </span>
                  </div>
                  <div className="flex items-center gap-2">
                    <select
                      value={ruleForm.preview_event}
                      onChange={(e) => {
                        setRuleForm((f) => ({ ...f, preview_event: e.target.value }))
                        setTplPreviewResult(null)
                      }}
                      className="font-mono-num h-[32px] cursor-pointer rounded-lg px-2 text-[11.5px] outline-none"
                      style={inputStyle}
                    >
                      {catalog.eventTypes
                        .filter((ev) => ev.value !== 'TEST')
                        .map((ev) => (
                          <option key={ev.value} value={ev.value}>
                            {ev.value}
                          </option>
                        ))}
                    </select>
                    <Button type="button" variant="secondary" size="sm" onClick={handlePreviewTemplate} disabled={previewingTpl}>
                      {previewingTpl ? <RefreshCw className="h-3.5 w-3.5 animate-spin" /> : <Eye className="h-3.5 w-3.5" />}
                      预览模板
                    </Button>
                  </div>
                </div>

                {catalog.variables.length > 0 && (
                  <div className="flex flex-wrap gap-1">
                    {catalog.variables.slice(0, 12).map((v) => (
                      <button
                        key={v.key}
                        type="button"
                        title={`${v.description}${v.example ? ` (例: ${v.example})` : ''}`}
                        onClick={() => updateCurrentTpl('body', `${currentTpl.body ?? ''}${v.placeholder}`)}
                        className="font-mono-num cursor-pointer rounded px-1.5 py-0.5 text-[10px] transition hover:brightness-110"
                        style={{ background: 'var(--bg-surface)', color: 'var(--info)', border: '1px solid var(--border-subtle)' }}
                      >
                        {v.placeholder}
                      </button>
                    ))}
                  </div>
                )}

                <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
                  <div>
                    <FieldLabel label="标题模板" mono="title" />
                    <input
                      value={currentTpl.title ?? ''}
                      onChange={(e) => updateCurrentTpl('title', e.target.value)}
                      placeholder="留空使用服务端默认模板"
                      className="font-mono-num w-full rounded-lg px-2.5 py-1.5 text-[12px] outline-none"
                      style={inputStyle}
                    />
                  </div>
                  <div>
                    <FieldLabel label="副标题模板" mono="subtitle" />
                    <input
                      value={currentTpl.subtitle ?? ''}
                      onChange={(e) => updateCurrentTpl('subtitle', e.target.value)}
                      placeholder="{{node.name}} · {{monitor.type}}"
                      className="font-mono-num w-full rounded-lg px-2.5 py-1.5 text-[12px] outline-none"
                      style={inputStyle}
                    />
                  </div>
                  <div className="sm:col-span-2">
                    <FieldLabel label="正文模板" mono="body" />
                    <textarea
                      rows={2}
                      value={currentTpl.body ?? ''}
                      onChange={(e) => updateCurrentTpl('body', e.target.value)}
                      placeholder="{{monitor.name}} 状态异常：{{error}}"
                      className="font-mono-num w-full rounded-lg px-2.5 py-1.5 text-[12px] outline-none"
                      style={inputStyle}
                    />
                  </div>
                  <div>
                    <FieldLabel label="Markdown 模板" mono="markdown" />
                    <input
                      value={currentTpl.markdown ?? ''}
                      onChange={(e) => updateCurrentTpl('markdown', e.target.value)}
                      placeholder="可选，覆盖 body"
                      className="font-mono-num w-full rounded-lg px-2.5 py-1.5 text-[12px] outline-none"
                      style={inputStyle}
                    />
                  </div>
                  <div>
                    <FieldLabel label="分组模板" mono="group" />
                    <input
                      value={currentTpl.group ?? ''}
                      onChange={(e) => updateCurrentTpl('group', e.target.value)}
                      placeholder="{{group.name}}"
                      className="font-mono-num w-full rounded-lg px-2.5 py-1.5 text-[12px] outline-none"
                      style={inputStyle}
                    />
                  </div>
                  <div>
                    <FieldLabel label="跳转 URL 模板" mono="url" />
                    <input
                      value={currentTpl.url ?? ''}
                      onChange={(e) => updateCurrentTpl('url', e.target.value)}
                      placeholder="{{deep_link_url}}"
                      className="font-mono-num w-full rounded-lg px-2.5 py-1.5 text-[12px] outline-none"
                      style={inputStyle}
                    />
                  </div>
                  <div>
                    <FieldLabel label="复制内容模板" mono="copy" />
                    <input
                      value={currentTpl.copy ?? ''}
                      onChange={(e) => updateCurrentTpl('copy', e.target.value)}
                      placeholder="{{incident_id}}"
                      className="font-mono-num w-full rounded-lg px-2.5 py-1.5 text-[12px] outline-none"
                      style={inputStyle}
                    />
                  </div>
                </div>

                {tplPreviewResult && (
                  <div
                    className="space-y-1.5 rounded-xl p-3 text-[12px]"
                    style={{ background: 'var(--bg-canvas)', border: '1px solid rgba(16,185,129,0.28)' }}
                  >
                    <div className="flex items-center justify-between text-[10.5px]">
                      <span className="font-semibold" style={{ color: 'var(--accent-ink)' }}>
                        服务端渲染预览结果（{ruleForm.preview_event}）
                      </span>
                      <StatusPill status="up" label="实时渲染" />
                    </div>
                    <div className="font-semibold" style={{ color: 'var(--ink-primary)' }}>
                      {tplPreviewResult.rendered.title}
                    </div>
                    {tplPreviewResult.rendered.subtitle && (
                      <div className="text-[11.5px]" style={{ color: 'var(--ink-secondary)' }}>
                        {tplPreviewResult.rendered.subtitle}
                      </div>
                    )}
                    <div className="whitespace-pre-wrap text-[11.5px]" style={{ color: 'var(--ink-secondary)' }}>
                      {tplPreviewResult.rendered.markdown || tplPreviewResult.rendered.body}
                    </div>
                    <div className="font-mono-num flex flex-wrap gap-2 pt-1 text-[10px]" style={{ color: 'var(--ink-muted)' }}>
                      {tplPreviewResult.rendered.group && <span>group: {tplPreviewResult.rendered.group}</span>}
                      {tplPreviewResult.rendered.url && <span>url: {tplPreviewResult.rendered.url}</span>}
                    </div>
                  </div>
                )}
              </div>

              <ToggleSwitch
                checked={ruleForm.enabled}
                onChange={(v) => setRuleForm((f) => ({ ...f, enabled: v }))}
                label="立即启用此规则"
              />
            </div>

            <div className="mt-5 flex items-center justify-end gap-2">
              <Button type="button" variant="ghost" onClick={() => setRuleModalOpen(false)}>
                取消
              </Button>
              <Button type="submit" variant="primary" disabled={savingRule}>
                {savingRule && <RefreshCw className="h-3.5 w-3.5 animate-spin" />}
                {editingRule ? '保存规则' : '创建规则'}
              </Button>
            </div>
          </form>
        </div>
      )}

      {/* Delete Bark Channel Confirm Modal */}
      {deleteChannelTarget && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4">
          <div className="fixed inset-0 bg-black/60 backdrop-blur-[2px]" onClick={() => setDeleteChannelTarget(null)} />
          <div
            className="animate-fade-up surface-card relative z-10 w-full max-w-md p-5"
            style={{ background: 'var(--bg-surface)', border: '1px solid var(--border-strong)' }}
          >
            <h3 className="text-[15px] font-semibold" style={{ color: 'var(--ink-primary)' }}>
              确认删除 Bark 渠道？
            </h3>
            <p className="mt-2 text-[12.5px] leading-relaxed" style={{ color: 'var(--ink-secondary)' }}>
              即将永久删除渠道 <strong>{deleteChannelTarget.name}</strong>（{deleteChannelTarget.server_url}）。已绑定此渠道的告警规则将无法继续向其投递。
            </p>
            <div className="mt-5 flex justify-end gap-2">
              <Button variant="ghost" onClick={() => setDeleteChannelTarget(null)}>
                取消
              </Button>
              <Button variant="danger" onClick={handleDeleteChannel}>
                <Trash2 className="h-3.5 w-3.5" />
                确认删除
              </Button>
            </div>
          </div>
        </div>
      )}

      {/* Delete Alert Rule Confirm Modal */}
      {deleteRuleTarget && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4">
          <div className="fixed inset-0 bg-black/60 backdrop-blur-[2px]" onClick={() => setDeleteRuleTarget(null)} />
          <div
            className="animate-fade-up surface-card relative z-10 w-full max-w-md p-5"
            style={{ background: 'var(--bg-surface)', border: '1px solid var(--border-strong)' }}
          >
            <h3 className="text-[15px] font-semibold" style={{ color: 'var(--ink-primary)' }}>
              确认删除告警规则？
            </h3>
            <p className="mt-2 text-[12.5px] leading-relaxed" style={{ color: 'var(--ink-secondary)' }}>
              即将永久删除规则 <strong>{deleteRuleTarget.name}</strong>。
            </p>
            <div className="mt-5 flex justify-end gap-2">
              <Button variant="ghost" onClick={() => setDeleteRuleTarget(null)}>
                取消
              </Button>
              <Button variant="danger" onClick={handleDeleteRule}>
                <Trash2 className="h-3.5 w-3.5" />
                确认删除
              </Button>
            </div>
          </div>
        </div>
      )}
    </div>
  )
}
