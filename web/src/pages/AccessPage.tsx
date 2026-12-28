import React, { useCallback, useEffect, useMemo, useState } from 'react'
import {
  Activity,
  ArrowLeftRight,
  ArrowRight,
  Check,
  Container,
  Copy,
  Cpu,
  Database,
  Eye,
  FileKey2,
  FolderGit2,
  HardDriveDownload,
  History,
  Info,
  KeyRound,
  Layers,
  Lock,
  LogOut,
  Plus,
  Radio,
  RefreshCw,
  Server,
  Shield,
  ShieldCheck,
  Terminal,
  Trash2,
  UserCog,
  UserPlus,
  Users,
  X,
} from 'lucide-react'
import { api } from '../lib/api'
import {
  formatBytes,
  formatDurationSec,
  formatRelativeTime,
  hasPerm,
  type AccessLevel,
  type AuditLog,
  type Group,
  type Monitor,
  type NodeItem,
  type ResourceGrant,
  type ResourceType,
  type Role,
  type SystemStatus,
  type User,
  type UserEffectiveAccessSummary,
} from '../lib/types'
import { Button } from '../components/UI'
import { useToast } from '../components/Toast'

type AccessTab = 'users' | 'grants' | 'audit' | 'system'
type GrantScopeType = 'group' | 'node' | 'monitor'

interface BackupRecord {
  file: string
  path: string
  createdAt: string
}

const PERMISSION_OPTIONS: { key: string; label: string; group: string }[] = [
  { key: 'users.read', label: '查看内部用户列表', group: '治理' },
  { key: 'users.manage', label: '管理内部用户', group: '治理' },
  { key: 'settings.read', label: '查看系统设置', group: '治理' },
  { key: 'settings.manage', label: '修改系统设置', group: '治理' },
  { key: 'audit.read', label: '查看审计日志', group: '治理' },
  { key: 'grants.manage', label: '服务级授权分配', group: '权限' },
  { key: 'groups.create', label: '创建分组', group: '资源' },
  { key: 'nodes.create', label: '创建主机节点', group: '资源' },
  { key: 'monitors.create', label: '创建监控项', group: '资源' },
  { key: 'monitors.docker', label: 'Docker 容器探针', group: '探针' },
  { key: 'monitors.snmp', label: 'SNMP 网络设备探针', group: '探针' },
  { key: 'clash.manage', label: 'Clash 订阅与测速管理', group: '代理' },
  { key: 'bark.manage', label: 'Bark 渠道与加密配置', group: '通知' },
  { key: 'alerts.manage', label: '告警规则管理', group: '告警' },
  { key: 'maintenance.manage', label: '维护窗口管理', group: '告警' },
  { key: 'api_keys.manage', label: 'API 密钥管理', group: '安全' },
]

const ROLE_META: Record<Role, { label: string; color: string; bg: string; gradient: string }> = {
  admin: {
    label: 'admin',
    color: 'var(--danger)',
    bg: 'var(--danger-soft)',
    gradient: 'linear-gradient(135deg, #f43f5e, #f59e0b)',
  },
  operator: {
    label: 'operator',
    color: 'var(--purple)',
    bg: 'var(--purple-soft)',
    gradient: 'linear-gradient(135deg, #6366f1, #0ea5e9)',
  },
  member: {
    label: 'member',
    color: 'var(--info)',
    bg: 'var(--info-soft)',
    gradient: 'linear-gradient(135deg, #0ea5e9, #10b981)',
  },
  viewer: {
    label: 'viewer',
    color: 'var(--ink-secondary)',
    bg: 'rgba(148,163,184,0.16)',
    gradient: 'linear-gradient(135deg, #64748b, #475569)',
  },
}

const ROLE_DEFAULTS: Record<Role, string[]> = {
  admin: PERMISSION_OPTIONS.map((p) => p.key),
  operator: [
    'groups.create',
    'nodes.create',
    'monitors.create',
    'monitors.snmp',
    'clash.manage',
    'bark.manage',
    'alerts.manage',
    'maintenance.manage',
    'api_keys.manage',
  ],
  member: ['bark.manage', 'alerts.manage', 'api_keys.manage'],
  viewer: ['api_keys.manage'],
}

const RESOURCE_TYPE_META: Record<GrantScopeType, { label: string; color: string; bg: string; icon: typeof Layers }> = {
  group: { label: 'group', color: 'var(--purple)', bg: 'var(--purple-soft)', icon: Layers },
  node: { label: 'node', color: 'var(--info)', bg: 'var(--info-soft)', icon: Server },
  monitor: { label: 'monitor', color: 'var(--accent-ink)', bg: 'var(--accent-soft)', icon: Activity },
}

const ACCESS_LEVEL_META: Record<'view' | 'operate' | 'manage', { label: string; desc: string; color: string; bg: string }> = {
  view: { label: 'view', desc: '只读', color: 'var(--ink-secondary)', bg: 'rgba(148,163,184,0.16)' },
  operate: { label: 'operate', desc: '操作', color: 'var(--info)', bg: 'var(--info-soft)' },
  manage: { label: 'manage', desc: '管理', color: 'var(--accent-ink)', bg: 'var(--accent-soft)' },
}

const inputStyle: React.CSSProperties = {
  background: 'var(--bg-elevated)',
  border: '1px solid var(--border-subtle)',
  color: 'var(--ink-primary)',
}

function getInitials(name: string): string {
  const clean = name.replace(/[^\p{L}\p{N}\s.]/gu, '').trim()
  if (!clean) return 'U'
  if (/[\u4e00-\u9fa5]/.test(clean)) return clean.slice(0, 2)
  const parts = clean.split(/[\s._-]+/).filter(Boolean)
  if (parts.length >= 2) return `${parts[0][0]}${parts[1][0]}`.toUpperCase()
  return clean.slice(0, 2).toUpperCase()
}

function auditTone(action: string) {
  if (action.startsWith('admin.user') || action.startsWith('admin.perm') || action.startsWith('grant.')) {
    return { color: 'var(--purple)', bg: 'var(--purple-soft)' }
  }
  if (action.startsWith('bark_channel.') || action.startsWith('alert_rule.')) {
    return { color: 'var(--danger)', bg: 'var(--danger-soft)' }
  }
  if (action.startsWith('clash.')) {
    return { color: 'var(--info)', bg: 'var(--info-soft)' }
  }
  if (action.includes('backup')) {
    return { color: 'var(--accent-ink)', bg: 'var(--accent-soft)' }
  }
  return { color: 'var(--warn)', bg: 'var(--warn-soft)' }
}

export function AccessPage({ user }: { user: User }) {
  const toast = useToast()
  const isAdmin = user.role === 'admin'
  const canUsers = isAdmin || hasPerm(user, 'users.read')
  const canGrants = isAdmin || hasPerm(user, 'grants.manage')
  const canAudit = isAdmin || hasPerm(user, 'audit.read')
  const canSystem = isAdmin

  const tabs: { key: AccessTab; label: string; icon: typeof Users; count?: string; show: boolean }[] = [
    { key: 'users', label: '内部用户', icon: Users, show: canUsers },
    { key: 'grants', label: '服务级授权矩阵', icon: Layers, show: canGrants },
    { key: 'audit', label: '审计日志', icon: History, show: canAudit },
    { key: 'system', label: '系统状态', icon: Cpu, show: canSystem },
  ]
  const visibleTabs = tabs.filter((t) => t.show)

  const [tab, setTab] = useState<AccessTab>(() => visibleTabs[0]?.key ?? 'users')

  // Real data stores
  const [users, setUsers] = useState<User[]>([])
  const [grants, setGrants] = useState<ResourceGrant[]>([])
  const [groups, setGroups] = useState<Group[]>([])
  const [nodes, setNodes] = useState<NodeItem[]>([])
  const [monitors, setMonitors] = useState<Monitor[]>([])
  const [auditLogs, setAuditLogs] = useState<AuditLog[]>([])
  const [sysStatus, setSysStatus] = useState<SystemStatus | null>(null)
  const [backups, setBackups] = useState<BackupRecord[]>([])

  const [loadingUsers, setLoadingUsers] = useState(false)
  const [loadingGrants, setLoadingGrants] = useState(false)
  const [loadingAudit, setLoadingAudit] = useState(false)
  const [loadingSystem, setLoadingSystem] = useState(false)
  const [backingUp, setBackingUp] = useState(false)

  // Filters
  const [grantFilterType, setGrantFilterType] = useState<'all' | GrantScopeType>('all')
  const [showExpiredGrants, setShowExpiredGrants] = useState(false)
  const [auditActionFilter, setAuditActionFilter] = useState('')

  // Add Grant bar
  const [grantUserId, setGrantUserId] = useState('')
  const [grantResType, setGrantResType] = useState<GrantScopeType>('group')
  const [grantResId, setGrantResId] = useState('')
  const [grantLevel, setGrantLevel] = useState<'view' | 'operate' | 'manage'>('operate')
  const [grantExpiresAt, setGrantExpiresAt] = useState('')
  const [grantNote, setGrantNote] = useState('')
  const [addingGrant, setAddingGrant] = useState(false)

  // Transfer Ownership bar (admin only)
  const [transferFromId, setTransferFromId] = useState('')
  const [transferToId, setTransferToId] = useState('')
  const [transferType, setTransferType] = useState<'' | GrantScopeType>('')
  const [transferResId, setTransferResId] = useState('')
  const [transferring, setTransferring] = useState(false)

  // Create User modal
  const [userModalOpen, setUserModalOpen] = useState(false)
  const [newUsername, setNewUsername] = useState('')
  const [newDisplayName, setNewDisplayName] = useState('')
  const [newEmail, setNewEmail] = useState('')
  const [newTimezone, setNewTimezone] = useState(user.timezone || 'Asia/Shanghai')
  const [newRole, setNewRole] = useState<Role>('operator')
  const [newPerms, setNewPerms] = useState<string[]>(ROLE_DEFAULTS.operator)
  const [newPassword, setNewPassword] = useState('')
  const [newMustChange, setNewMustChange] = useState(true)
  const [newMaxGroups, setNewMaxGroups] = useState(0)
  const [newMaxNodes, setNewMaxNodes] = useState(0)
  const [newMaxMonitors, setNewMaxMonitors] = useState(0)
  const [newMinInterval, setNewMinInterval] = useState(0)
  const [creatingUser, setCreatingUser] = useState(false)

  // Edit Permissions modal
  const [permTarget, setPermTarget] = useState<User | null>(null)
  const [editRole, setEditRole] = useState<Role>('member')
  const [editPerms, setEditPerms] = useState<string[]>([])
  const [savingPerms, setSavingPerms] = useState(false)

  // Reset Password modal
  const [resetTarget, setResetTarget] = useState<User | null>(null)
  const [resetCustomPass, setResetCustomPass] = useState('')
  const [resetRevokeSessions, setResetRevokeSessions] = useState(true)
  const [resettingPass, setResettingPass] = useState(false)

  // One-time Temporary Password Display modal
  const [tempPassModal, setTempPassModal] = useState<{ title: string; username: string; password: string } | null>(null)
  const [copiedTempPass, setCopiedTempPass] = useState(false)

  // Effective Access drawer
  const [effectiveOpen, setEffectiveOpen] = useState(false)
  const [effectiveLoading, setEffectiveLoading] = useState(false)
  const [effectiveData, setEffectiveData] = useState<{ user: User; effective_access: UserEffectiveAccessSummary } | null>(null)

  // Confirmation modal for delete / revoke sessions / transfer
  const [confirmAction, setConfirmAction] = useState<{
    title: string
    description: string
    confirmLabel: string
    danger?: boolean
    onConfirm: () => Promise<void>
  } | null>(null)
  const [confirmRunning, setConfirmRunning] = useState(false)

  const loadUsers = useCallback(async () => {
    if (!canUsers) return
    setLoadingUsers(true)
    try {
      const res = await api.listUsers()
      const list = res.items ?? []
      setUsers(list)
      setGrantUserId((prev) => prev || list.find((u) => u.id !== user.id)?.id || list[0]?.id || '')
      setTransferFromId((prev) => prev || list[0]?.id || '')
      setTransferToId((prev) => prev || list.find((u) => u.id !== list[0]?.id)?.id || list[0]?.id || '')
    } catch (err: any) {
      toast.push('加载用户列表失败', err?.message, 'error')
    } finally {
      setLoadingUsers(false)
    }
  }, [canUsers, toast, user.id])

  const loadGrantsData = useCallback(async () => {
    if (!canGrants) return
    setLoadingGrants(true)
    try {
      const [gRes, grpRes, nodeRes, monRes] = await Promise.all([
        api.listGrants({ include_expired: showExpiredGrants }),
        api.listGroups().catch(() => ({ items: [] as Group[] })),
        api.listNodes().catch(() => ({ items: [] as NodeItem[] })),
        api.listMonitors().catch(() => ({ items: [] as Monitor[] })),
      ])
      setGrants(gRes.items ?? [])
      const gs = grpRes.items ?? []
      const ns = nodeRes.items ?? []
      const ms = monRes.items ?? []
      setGroups(gs)
      setNodes(ns)
      setMonitors(ms)
      setGrantResId((prev) => {
        if (prev) return prev
        return gs[0]?.id || ns[0]?.id || ms[0]?.id || ''
      })
    } catch (err: any) {
      toast.push('加载授权矩阵失败', err?.message, 'error')
    } finally {
      setLoadingGrants(false)
    }
  }, [canGrants, showExpiredGrants, toast])

  const loadAudit = useCallback(async () => {
    if (!canAudit) return
    setLoadingAudit(true)
    try {
      const res = await api.listAuditLogs({
        action: auditActionFilter.trim() || undefined,
        limit: 150,
      })
      setAuditLogs(res.items ?? [])
    } catch (err: any) {
      toast.push('加载审计日志失败', err?.message, 'error')
    } finally {
      setLoadingAudit(false)
    }
  }, [canAudit, auditActionFilter, toast])

  const loadSystem = useCallback(async () => {
    if (!canSystem) return
    setLoadingSystem(true)
    try {
      const res = await api.getSystemStatus()
      setSysStatus(res)
    } catch (err: any) {
      toast.push('加载系统状态失败', err?.message, 'error')
    } finally {
      setLoadingSystem(false)
    }
  }, [canSystem, toast])

  useEffect(() => {
    loadUsers()
  }, [loadUsers])

  useEffect(() => {
    if (tab === 'grants') loadGrantsData()
  }, [tab, loadGrantsData])

  useEffect(() => {
    if (tab === 'audit') loadAudit()
  }, [tab, loadAudit])

  useEffect(() => {
    if (tab === 'system') loadSystem()
  }, [tab, loadSystem])

  // Helpers
  const resourceChoicesFor = useCallback(
    (type: GrantScopeType) => {
      if (type === 'group') return groups.map((g) => ({ id: g.id, name: g.name }))
      if (type === 'node') return nodes.map((n) => ({ id: n.id, name: `${n.name} (${n.host})` }))
      return monitors.map((m) => ({ id: m.id, name: `${m.name} [${m.type}]` }))
    },
    [groups, nodes, monitors]
  )

  const grantResourceChoices = useMemo(() => resourceChoicesFor(grantResType), [resourceChoicesFor, grantResType])
  const transferResourceChoices = useMemo(
    () => (transferType ? resourceChoicesFor(transferType) : []),
    [resourceChoicesFor, transferType]
  )

  useEffect(() => {
    if (!grantResourceChoices.some((r) => r.id === grantResId)) {
      setGrantResId(grantResourceChoices[0]?.id ?? '')
    }
  }, [grantResourceChoices, grantResId])

  useEffect(() => {
    if (transferType && !transferResourceChoices.some((r) => r.id === transferResId)) {
      setTransferResId(transferResourceChoices[0]?.id ?? '')
    }
  }, [transferType, transferResourceChoices, transferResId])

  const resolveUsername = (uid: string) => users.find((u) => u.id === uid)?.username || `${uid.slice(0, 8)}…`
  const resolveResourceName = (rt: ResourceType, rid: string) => {
    if (rt === 'group') return groups.find((g) => g.id === rid)?.name || rid
    if (rt === 'node') return nodes.find((n) => n.id === rid)?.name || rid
    if (rt === 'monitor') return monitors.find((m) => m.id === rid)?.name || rid
    return rid
  }

  const getCascadeHint = (rt: ResourceType, rid: string): string | null => {
    if (rt === 'group') {
      const nodeCount = nodes.filter((n) => n.group_id === rid).length
      const monCount = monitors.filter((m) => m.group_id === rid).length
      return `继承至 ${nodeCount} 节点 · ${monCount} 监控`
    }
    if (rt === 'node') {
      const monCount = monitors.filter((m) => m.node_id === rid).length
      return `继承至 ${monCount} 监控项`
    }
    return null
  }

  const filteredGrants = useMemo(
    () => (grantFilterType === 'all' ? grants : grants.filter((g) => g.resource_type === grantFilterType)),
    [grants, grantFilterType]
  )

  // User Actions
  const handleCreateUser = async (e: React.FormEvent) => {
    e.preventDefault()
    if (creatingUser || !newUsername.trim()) return
    if (newPassword && newPassword.length < 8) {
      toast.push('密码过短', '自定义密码至少需要 8 位字符', 'warn')
      return
    }
    setCreatingUser(true)
    try {
      const res = await api.createUser({
        username: newUsername.trim(),
        display_name: newDisplayName.trim() || undefined,
        email: newEmail.trim() || undefined,
        password: newPassword || undefined,
        role: newRole,
        permissions: newRole === 'admin' ? undefined : newPerms,
        must_change_password: newPassword ? newMustChange : true,
        timezone: newTimezone.trim() || 'Asia/Shanghai',
        quota: {
          max_groups: Math.max(0, Number(newMaxGroups) || 0),
          max_nodes: Math.max(0, Number(newMaxNodes) || 0),
          max_monitors: Math.max(0, Number(newMaxMonitors) || 0),
          min_interval_sec: Math.max(0, Number(newMinInterval) || 0),
        },
      })
      setUserModalOpen(false)
      setNewUsername('')
      setNewDisplayName('')
      setNewEmail('')
      setNewPassword('')
      await loadUsers()
      toast.push('已创建内部用户', res.user.username)
      if (res.temporary_password) {
        setCopiedTempPass(false)
        setTempPassModal({
          title: '新用户一次性临时密码',
          username: res.user.username,
          password: res.temporary_password,
        })
      }
    } catch (err: any) {
      toast.push('创建用户失败', err?.message, 'error')
    } finally {
      setCreatingUser(false)
    }
  }

  const handleToggleUserActive = async (target: User) => {
    if (!isAdmin) return
    if (target.id === user.id) {
      toast.push('不可停用当前登录账号', undefined, 'warn')
      return
    }
    try {
      const updated = await api.updateUser(target.id, { active: !target.active })
      setUsers((prev) => prev.map((u) => (u.id === updated.id ? updated : u)))
      toast.push(`${updated.username} 已${updated.active ? '启用' : '停用'}`, undefined, 'info')
    } catch (err: any) {
      toast.push('更新用户状态失败', err?.message, 'error')
    }
  }

  const openEditPermissions = (target: User) => {
    setPermTarget(target)
    setEditRole(target.role)
    setEditPerms(target.role === 'admin' ? PERMISSION_OPTIONS.map((p) => p.key) : [...(target.permissions ?? [])])
  }

  const handleSavePermissions = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!permTarget || savingPerms) return
    setSavingPerms(true)
    try {
      const updated = await api.updateUserPermissions(
        permTarget.id,
        editRole,
        editRole === 'admin' ? [] : editPerms
      )
      setUsers((prev) => prev.map((u) => (u.id === updated.id ? updated : u)))
      setPermTarget(null)
      toast.push('角色与权限已更新', `${updated.username} · ${updated.role}`)
    } catch (err: any) {
      toast.push('更新权限失败', err?.message, 'error')
    } finally {
      setSavingPerms(false)
    }
  }

  const handleResetPassword = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!resetTarget || resettingPass) return
    if (resetCustomPass && resetCustomPass.length < 8) {
      toast.push('密码至少需要 8 位字符', undefined, 'warn')
      return
    }
    setResettingPass(true)
    try {
      const res = await api.resetUserPassword(resetTarget.id, resetCustomPass || undefined, resetRevokeSessions)
      const uname = resetTarget.username
      setResetTarget(null)
      setResetCustomPass('')
      toast.push('密码已重置', `已吊销 ${res.sessions_revoked} 个会话`)
      if (res.temporary_password) {
        setCopiedTempPass(false)
        setTempPassModal({
          title: '重置后一次性临时密码',
          username: uname,
          password: res.temporary_password,
        })
      }
    } catch (err: any) {
      toast.push('重置密码失败', err?.message, 'error')
    } finally {
      setResettingPass(false)
    }
  }

  const handleOpenEffectiveAccess = async (target: User) => {
    setEffectiveOpen(true)
    setEffectiveLoading(true)
    setEffectiveData(null)
    try {
      const res = await api.getEffectiveAccess(target.id)
      setEffectiveData(res)
    } catch (err: any) {
      toast.push('加载生效权限失败', err?.message, 'error')
      setEffectiveOpen(false)
    } finally {
      setEffectiveLoading(false)
    }
  }

  const handleCopyTempPass = async () => {
    if (!tempPassModal) return
    try {
      await navigator.clipboard.writeText(tempPassModal.password)
      setCopiedTempPass(true)
      window.setTimeout(() => setCopiedTempPass(false), 1800)
    } catch {
      toast.push('复制失败', '请手动选中复制', 'warn')
    }
  }

  // Grant Actions
  const handleAddGrant = async (e: React.FormEvent) => {
    e.preventDefault()
    if (addingGrant) return
    if (!grantUserId.trim() || !grantResId) {
      toast.push('请选择目标用户与资源', undefined, 'warn')
      return
    }
    setAddingGrant(true)
    try {
      const expiresISO = grantExpiresAt ? new Date(grantExpiresAt).toISOString() : undefined
      await api.createGrant({
        user_id: grantUserId.trim(),
        resource_type: grantResType,
        resource_id: grantResId,
        access_level: grantLevel,
        expires_at: expiresISO,
        note: grantNote.trim() || undefined,
      })
      setGrantNote('')
      setGrantExpiresAt('')
      await loadGrantsData()
      toast.push('授权已生效', `${resolveUsername(grantUserId)} → ${grantLevel}`)
    } catch (err: any) {
      toast.push('添加授权失败', err?.message, 'error')
    } finally {
      setAddingGrant(false)
    }
  }

  const handleUpdateGrantLevel = async (grant: ResourceGrant, nextLevel: 'view' | 'operate' | 'manage') => {
    if (grant.access_level === nextLevel) return
    try {
      const updated = await api.createGrant({
        user_id: grant.subject_id,
        resource_type: grant.resource_type,
        resource_id: grant.resource_id,
        access_level: nextLevel,
        expires_at: grant.expires_at,
        note: grant.note,
      })
      setGrants((prev) => prev.map((g) => (g.id === grant.id ? updated : g)))
      toast.push('授权级别已更新', `${resolveUsername(grant.subject_id)} → ${nextLevel}`, 'info')
    } catch (err: any) {
      toast.push('更新授权级别失败', err?.message, 'error')
    }
  }

  const handleRevokeGrant = async (grant: ResourceGrant) => {
    try {
      await api.deleteGrant(grant.id)
      setGrants((prev) => prev.filter((g) => g.id !== grant.id))
      toast.push('授权已撤销', `${resolveUsername(grant.subject_id)} · ${resolveResourceName(grant.resource_type, grant.resource_id)}`, 'info')
    } catch (err: any) {
      toast.push('撤销授权失败', err?.message, 'error')
    }
  }

  const handleTransferOwnership = (e: React.FormEvent) => {
    e.preventDefault()
    if (!transferFromId || !transferToId || transferFromId === transferToId) {
      toast.push('请选择不同的源用户和目标用户', undefined, 'warn')
      return
    }
    if (transferType && !transferResId) {
      toast.push('请选择要移交的目标资源', undefined, 'warn')
      return
    }
    setConfirmAction({
      title: '确认移交资源所有权？',
      description: `将 ${resolveUsername(transferFromId)} 名下的${
        transferType ? ` ${transferType}「${resolveResourceName(transferType, transferResId)}」` : '全部资源（分组/节点/监控/故障/维护窗口）'
      }移交给 ${resolveUsername(transferToId)}。`,
      confirmLabel: '确认移交',
      onConfirm: async () => {
        setTransferring(true)
        try {
          await api.transferOwnership({
            from_user_id: transferFromId,
            to_user_id: transferToId,
            resource_type: transferType || undefined,
            resource_id: transferType ? transferResId : undefined,
          })
          toast.push('所有权已移交', `${resolveUsername(transferFromId)} → ${resolveUsername(transferToId)}`)
          await loadGrantsData()
        } catch (err: any) {
          toast.push('移交失败', err?.message, 'error')
        } finally {
          setTransferring(false)
        }
      },
    })
  }

  // Backup Action
  const handleTriggerBackup = async () => {
    if (backingUp) return
    setBackingUp(true)
    try {
      const res = await api.triggerBackup()
      setBackups((prev) => [{ file: res.file, path: res.path, createdAt: new Date().toLocaleTimeString() }, ...prev].slice(0, 6))
      toast.push('SQLite 热备已创建', res.file)
    } catch (err: any) {
      toast.push('创建热备失败', err?.message, 'error')
    } finally {
      setBackingUp(false)
    }
  }

  const runConfirm = async () => {
    if (!confirmAction || confirmRunning) return
    setConfirmRunning(true)
    try {
      await confirmAction.onConfirm()
      setConfirmAction(null)
    } finally {
      setConfirmRunning(false)
    }
  }

  const sortedTableCounts = useMemo(() => {
    if (!sysStatus?.db?.table_counts) return []
    return Object.entries(sysStatus.db.table_counts).sort(([a], [b]) => a.localeCompare(b))
  }, [sysStatus])

  if (visibleTabs.length === 0) {
    return (
      <div className="surface-card p-10 text-center text-[13px]" style={{ color: 'var(--ink-muted)' }}>
        当前账号没有权限访问用户管理、授权矩阵或审计日志。
      </div>
    )
  }

  return (
    <div className="space-y-5 pb-8">
      {/* Segmented Tabs */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div
          className="inline-flex max-w-full flex-wrap gap-1 rounded-xl p-1"
          style={{ background: 'var(--bg-surface)', border: '1px solid var(--border-subtle)', boxShadow: 'var(--shadow-card)' }}
        >
          {visibleTabs.map((t) => {
            const Icon = t.icon
            const active = tab === t.key
            const badge =
              t.key === 'users' && users.length > 0
                ? `${users.length}`
                : t.key === 'grants' && grants.length > 0
                  ? `${grants.length}`
                  : t.key === 'audit' && auditLogs.length > 0
                    ? `${auditLogs.length}`
                    : t.key === 'system' && sysStatus
                      ? `v${sysStatus.version}`
                      : undefined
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
                {badge && (
                  <span
                    className="font-mono-num rounded-full px-1.5 py-[1px] text-[10px] font-semibold"
                    style={{
                      background: active ? 'rgba(16,185,129,0.18)' : 'rgba(148,163,184,0.14)',
                      color: active ? 'var(--accent-ink)' : 'var(--ink-muted)',
                    }}
                  >
                    {badge}
                  </span>
                )}
              </button>
            )
          })}
        </div>

        <div className="flex items-center gap-2">
          {tab === 'users' && isAdmin && (
            <Button variant="primary" onClick={() => setUserModalOpen(true)}>
              <UserPlus className="h-4 w-4" />
              创建内部用户
            </Button>
          )}
          {tab === 'audit' && (
            <Button variant="secondary" size="sm" onClick={loadAudit} disabled={loadingAudit}>
              <RefreshCw className={`h-3.5 w-3.5 ${loadingAudit ? 'animate-spin' : ''}`} />
              刷新
            </Button>
          )}
          {tab === 'system' && (
            <Button variant="secondary" size="sm" onClick={loadSystem} disabled={loadingSystem}>
              <RefreshCw className={`h-3.5 w-3.5 ${loadingSystem ? 'animate-spin' : ''}`} />
              刷新指标
            </Button>
          )}
        </div>
      </div>

      {/* TAB 1: 内部用户 */}
      {tab === 'users' && canUsers && (
        <div className="animate-fade-up space-y-4">
          <div
            className="flex flex-wrap items-center gap-3 rounded-2xl px-4 py-3.5"
            style={{ background: 'var(--info-soft)', border: '1px solid rgba(56, 189, 248, 0.28)' }}
          >
            <div
              className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg"
              style={{ background: 'rgba(56,189,248,0.16)', color: 'var(--info)' }}
            >
              <Lock className="h-4 w-4" />
            </div>
            <div className="min-w-0 flex-1">
              <div className="text-[13px] font-semibold" style={{ color: 'var(--info)' }}>
                内部专用系统 · 已完全关闭自助注册 · 所有账号须由管理员创建
              </div>
              <div className="mt-0.5 text-[11.5px]" style={{ color: 'var(--ink-secondary)' }}>
                服务端不暴露 <code className="font-mono-num">/register</code> 接口；新账号或重置密码可生成一次性临时凭证并强制首次改密。
              </div>
            </div>
            <div className="font-mono-num flex items-center gap-2 text-[11px]" style={{ color: 'var(--ink-secondary)' }}>
              <span className="rounded-md px-2 py-1" style={{ background: 'var(--bg-surface)', border: '1px solid var(--border-subtle)' }}>
                活跃 {users.filter((u) => u.active).length} / {users.length}
              </span>
            </div>
          </div>

          <div className="surface-card overflow-hidden">
            <div className="overflow-x-auto">
              <table className="w-full min-w-[960px] border-collapse text-left">
                <thead>
                  <tr
                    className="hairline-b text-[11px] font-semibold tracking-wider uppercase"
                    style={{ color: 'var(--ink-muted)', background: 'color-mix(in srgb, var(--bg-elevated) 60%, transparent)' }}
                  >
                    <th className="px-5 py-3">成员 / 账号</th>
                    <th className="px-4 py-3">角色</th>
                    <th className="px-4 py-3">权限点</th>
                    <th className="px-4 py-3">配额 / 时区</th>
                    <th className="px-4 py-3">最近登录</th>
                    <th className="px-4 py-3">启用</th>
                    <th className="px-5 py-3 text-right">操作</th>
                  </tr>
                </thead>
                <tbody>
                  {users.map((u) => {
                    const rm = ROLE_META[u.role] ?? ROLE_META.viewer
                    const isSelf = u.id === user.id
                    const isAll = u.role === 'admin' || u.permissions?.includes('*')
                    return (
                      <tr key={u.id} className="hairline-b transition last:border-b-0" style={{ opacity: u.active ? 1 : 0.6 }}>
                        <td className="px-5 py-3.5">
                          <div className="flex items-center gap-3">
                            <div
                              className="flex h-9 w-9 shrink-0 items-center justify-center rounded-full text-[11.5px] font-bold text-white shadow-sm"
                              style={{ background: rm.gradient }}
                            >
                              {getInitials(u.display_name || u.username)}
                            </div>
                            <div className="min-w-0">
                              <div className="flex items-center gap-2">
                                <span className="font-mono-num text-[13px] font-semibold" style={{ color: 'var(--ink-primary)' }}>
                                  {u.username}
                                </span>
                                <span className="text-[12px]" style={{ color: 'var(--ink-secondary)' }}>
                                  {u.display_name || '—'}
                                </span>
                                {isSelf && (
                                  <span
                                    className="rounded px-1.5 py-[1px] text-[9.5px] font-semibold"
                                    style={{ background: 'var(--accent-soft)', color: 'var(--accent-ink)' }}
                                  >
                                    我
                                  </span>
                                )}
                                {u.must_change_password && (
                                  <span
                                    className="rounded px-1.5 py-[1px] text-[9.5px] font-semibold"
                                    style={{ background: 'var(--warn-soft)', color: 'var(--warn)' }}
                                  >
                                    待改密
                                  </span>
                                )}
                              </div>
                              <div className="font-mono-num text-[11px]" style={{ color: 'var(--ink-muted)' }}>
                                {u.email || '未绑定邮箱'}
                              </div>
                            </div>
                          </div>
                        </td>

                        <td className="px-4 py-3.5">
                          <span
                            className="font-mono-num inline-flex items-center rounded-full px-2.5 py-0.5 text-[11px] font-semibold"
                            style={{ background: rm.bg, color: rm.color }}
                          >
                            {rm.label}
                          </span>
                        </td>

                        <td className="px-4 py-3.5">
                          <span
                            title={isAll ? '管理员拥有全部权限' : (u.permissions ?? []).join(', ')}
                            className="font-mono-num inline-flex items-center gap-1 rounded-md px-2 py-0.5 text-[11px] font-medium"
                            style={{
                              background: 'var(--bg-elevated)',
                              color: isAll ? 'var(--accent-ink)' : 'var(--ink-secondary)',
                              border: '1px solid var(--border-subtle)',
                            }}
                          >
                            <KeyRound className="h-3 w-3" />
                            {isAll ? '全部 (*)' : `${u.permissions?.length ?? 0} 项权限`}
                          </span>
                        </td>

                        <td className="px-4 py-3.5">
                          <div className="font-mono-num text-[11px]" style={{ color: 'var(--ink-secondary)' }}>
                            {u.quota?.max_monitors ? `监控≤${u.quota.max_monitors}` : '不限监控'} ·{' '}
                            {u.quota?.max_nodes ? `节点≤${u.quota.max_nodes}` : '不限节点'}
                          </div>
                          <div className="font-mono-num text-[10px]" style={{ color: 'var(--ink-muted)' }}>
                            {u.timezone || 'UTC'}
                          </div>
                        </td>

                        <td className="px-4 py-3.5">
                          <span className="font-mono-num text-[11.5px]" style={{ color: 'var(--ink-muted)' }}>
                            {formatRelativeTime(u.last_login_at)}
                          </span>
                        </td>

                        <td className="px-4 py-3.5">
                          <button
                            type="button"
                            role="switch"
                            disabled={!isAdmin || isSelf}
                            aria-checked={u.active}
                            onClick={() => handleToggleUserActive(u)}
                            className="inline-flex cursor-pointer items-center rounded-full disabled:cursor-not-allowed disabled:opacity-50"
                          >
                            <span
                              className="relative inline-flex h-5 w-9 items-center rounded-full p-0.5 transition-colors"
                              style={{ background: u.active ? 'var(--accent)' : 'rgba(148,163,184,0.3)' }}
                            >
                              <span
                                className="h-4 w-4 rounded-full bg-white shadow-sm transition-transform"
                                style={{ transform: u.active ? 'translateX(16px)' : 'translateX(0px)' }}
                              />
                            </span>
                          </button>
                        </td>

                        <td className="px-5 py-3.5 text-right">
                          <div className="inline-flex flex-wrap items-center justify-end gap-1">
                            <button
                              type="button"
                              title="查看生效权限"
                              onClick={() => handleOpenEffectiveAccess(u)}
                              className="inline-flex cursor-pointer items-center gap-1 rounded-md px-2 py-1 text-[11px] font-medium transition hover:brightness-110"
                              style={{ background: 'var(--bg-elevated)', color: 'var(--info)' }}
                            >
                              <Eye className="h-3 w-3" />
                              生效权限
                            </button>
                            {isAdmin && (
                              <>
                                <button
                                  type="button"
                                  title="编辑角色与权限"
                                  onClick={() => openEditPermissions(u)}
                                  className="cursor-pointer rounded-md p-1.5 transition hover:brightness-110"
                                  style={{ background: 'var(--bg-elevated)', color: 'var(--ink-secondary)' }}
                                >
                                  <UserCog className="h-3.5 w-3.5" />
                                </button>
                                <button
                                  type="button"
                                  title="重置密码"
                                  onClick={() => {
                                    setResetTarget(u)
                                    setResetCustomPass('')
                                    setResetRevokeSessions(true)
                                  }}
                                  className="cursor-pointer rounded-md p-1.5 transition hover:brightness-110"
                                  style={{ background: 'var(--bg-elevated)', color: 'var(--warn)' }}
                                >
                                  <FileKey2 className="h-3.5 w-3.5" />
                                </button>
                                <button
                                  type="button"
                                  title="踢出全部会话"
                                  onClick={() =>
                                    setConfirmAction({
                                      title: `踢出 ${u.username} 的全部会话？`,
                                      description: '将立即吊销该用户在 Web 与移动端的所有登录会话和 Refresh Token。',
                                      confirmLabel: '确认踢出',
                                      danger: true,
                                      onConfirm: async () => {
                                        try {
                                          const res = await api.revokeUserSessions(u.id)
                                          toast.push('会话已吊销', `${u.username} · 共 ${res.revoked} 个`, 'info')
                                        } catch (err: any) {
                                          toast.push('操作失败', err?.message, 'error')
                                        }
                                      },
                                    })
                                  }
                                  className="cursor-pointer rounded-md p-1.5 transition hover:brightness-110"
                                  style={{ background: 'var(--bg-elevated)', color: 'var(--ink-secondary)' }}
                                >
                                  <LogOut className="h-3.5 w-3.5" />
                                </button>
                                {!isSelf && (
                                  <button
                                    type="button"
                                    title="删除账号"
                                    onClick={() =>
                                      setConfirmAction({
                                        title: `永久删除账号 ${u.username}？`,
                                        description: '删除后该账号无法登录，请确认已提前完成必要的所有权移交。',
                                        confirmLabel: '确认删除',
                                        danger: true,
                                        onConfirm: async () => {
                                          try {
                                            await api.deleteUser(u.id)
                                            toast.push('用户已删除', u.username, 'info')
                                            await loadUsers()
                                          } catch (err: any) {
                                            toast.push('删除失败', err?.message, 'error')
                                          }
                                        },
                                      })
                                    }
                                    className="cursor-pointer rounded-md p-1.5 transition hover:brightness-110"
                                    style={{ background: 'var(--danger-soft)', color: 'var(--danger)' }}
                                  >
                                    <Trash2 className="h-3.5 w-3.5" />
                                  </button>
                                )}
                              </>
                            )}
                          </div>
                        </td>
                      </tr>
                    )
                  })}
                  {users.length === 0 && (
                    <tr>
                      <td colSpan={7} className="px-5 py-10 text-center text-[12.5px]" style={{ color: 'var(--ink-muted)' }}>
                        {loadingUsers ? '正在加载内部用户...' : '暂无用户记录'}
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {/* TAB 2: 服务级授权矩阵 */}
      {tab === 'grants' && canGrants && (
        <div className="animate-fade-up space-y-4">
          <div
            className="surface-card flex flex-wrap items-center justify-between gap-4 px-5 py-4"
            style={{
              background:
                'linear-gradient(120deg, color-mix(in srgb, var(--purple-soft) 65%, var(--bg-surface)) 0%, var(--bg-surface) 60%)',
            }}
          >
            <div className="flex items-center gap-3">
              <div
                className="flex h-9 w-9 shrink-0 items-center justify-center rounded-xl"
                style={{ background: 'var(--purple-soft)', color: 'var(--purple)' }}
              >
                <FolderGit2 className="h-4.5 w-4.5" />
              </div>
              <div>
                <div className="text-[13.5px] font-semibold" style={{ color: 'var(--ink-primary)' }}>
                  group 授权 → 自动继承至下属 node 与 monitor · 最高级别优先
                </div>
                <div className="mt-0.5 text-[11.5px]" style={{ color: 'var(--ink-muted)' }}>
                  同一用户命中多层授权时按 <span className="font-mono-num">manage &gt; operate &gt; view</span> 取最大值生效。
                </div>
              </div>
            </div>
            <div className="flex flex-wrap items-center gap-1.5 text-[11px] font-medium">
              {(['group', 'node', 'monitor'] as const).map((rt, idx) => (
                <React.Fragment key={rt}>
                  <span
                    className="font-mono-num rounded-md px-2 py-1"
                    style={{ background: RESOURCE_TYPE_META[rt].bg, color: RESOURCE_TYPE_META[rt].color }}
                  >
                    {rt}
                  </span>
                  {idx < 2 && <ArrowRight className="h-3 w-3" style={{ color: 'var(--ink-muted)' }} />}
                </React.Fragment>
              ))}
            </div>
          </div>

          {/* Add Grant Bar */}
          <form onSubmit={handleAddGrant} className="surface-card p-4">
            <div className="mb-3 flex items-center justify-between gap-2">
              <span className="flex items-center gap-1.5 text-[12.5px] font-semibold" style={{ color: 'var(--ink-primary)' }}>
                <Plus className="h-3.5 w-3.5" style={{ color: 'var(--accent-ink)' }} />
                添加 / 更新服务级授权
              </span>
              <span className="text-[11px]" style={{ color: 'var(--ink-muted)' }}>
                同用户同资源再次提交将自动更新级别（upsert）
              </span>
            </div>

            <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2 lg:grid-cols-12">
              {users.length > 0 ? (
                <select
                  value={grantUserId}
                  onChange={(e) => setGrantUserId(e.target.value)}
                  className="h-[38px] cursor-pointer rounded-lg px-2.5 text-[12.5px] outline-none lg:col-span-3"
                  style={inputStyle}
                >
                  {users.map((u) => (
                    <option key={u.id} value={u.id}>
                      {u.username} · {u.display_name || u.role}
                    </option>
                  ))}
                </select>
              ) : (
                <input
                  required
                  value={grantUserId}
                  onChange={(e) => setGrantUserId(e.target.value)}
                  placeholder="目标用户 ID"
                  className="font-mono-num h-[38px] rounded-lg px-3 text-[12px] outline-none lg:col-span-3"
                  style={inputStyle}
                />
              )}

              <select
                value={grantResType}
                onChange={(e) => {
                  const next = e.target.value as GrantScopeType
                  setGrantResType(next)
                  setGrantResId(resourceChoicesFor(next)[0]?.id ?? '')
                }}
                className="font-mono-num h-[38px] cursor-pointer rounded-lg px-2.5 text-[12.5px] outline-none lg:col-span-2"
                style={inputStyle}
              >
                <option value="group">group（分组）</option>
                <option value="node">node（节点）</option>
                <option value="monitor">monitor（监控）</option>
              </select>

              <select
                value={grantResId}
                onChange={(e) => setGrantResId(e.target.value)}
                className="h-[38px] cursor-pointer rounded-lg px-2.5 text-[12.5px] outline-none lg:col-span-4"
                style={inputStyle}
              >
                {grantResourceChoices.length === 0 ? (
                  <option value="">暂无可用资源</option>
                ) : (
                  grantResourceChoices.map((r) => (
                    <option key={r.id} value={r.id}>
                      {r.name}
                    </option>
                  ))
                )}
              </select>

              <select
                value={grantLevel}
                onChange={(e) => setGrantLevel(e.target.value as 'view' | 'operate' | 'manage')}
                className="font-mono-num h-[38px] cursor-pointer rounded-lg px-2.5 text-[12.5px] outline-none lg:col-span-3"
                style={inputStyle}
              >
                <option value="view">view · 只读</option>
                <option value="operate">operate · 操作</option>
                <option value="manage">manage · 管理</option>
              </select>

              <input
                value={grantNote}
                onChange={(e) => setGrantNote(e.target.value)}
                placeholder="备注说明（可选）"
                className="h-[38px] rounded-lg px-3 text-[12.5px] outline-none lg:col-span-6"
                style={inputStyle}
              />

              <input
                type="datetime-local"
                value={grantExpiresAt}
                onChange={(e) => setGrantExpiresAt(e.target.value)}
                title="可选过期时间，留空为长期有效"
                className="font-mono-num h-[38px] rounded-lg px-3 text-[12px] outline-none lg:col-span-4"
                style={inputStyle}
              />

              <Button type="submit" variant="primary" size="sm" className="h-[38px] lg:col-span-2" disabled={addingGrant}>
                {addingGrant ? <RefreshCw className="h-3.5 w-3.5 animate-spin" /> : <Plus className="h-3.5 w-3.5" />}
                添加授权
              </Button>
            </div>
          </form>

          {/* Transfer Ownership Compact Bar (Admin only) */}
          {isAdmin && users.length >= 2 && (
            <form onSubmit={handleTransferOwnership} className="surface-card p-4">
              <div className="mb-2.5 flex items-center gap-1.5 text-[12.5px] font-semibold" style={{ color: 'var(--ink-primary)' }}>
                <ArrowLeftRight className="h-3.5 w-3.5" style={{ color: 'var(--warn)' }} />
                所有权移交（管理员）
              </div>
              <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2 lg:grid-cols-12">
                <select
                  value={transferFromId}
                  onChange={(e) => setTransferFromId(e.target.value)}
                  className="h-[36px] cursor-pointer rounded-lg px-2.5 text-[12px] outline-none lg:col-span-3"
                  style={inputStyle}
                >
                  {users.map((u) => (
                    <option key={u.id} value={u.id}>
                      从：{u.username}
                    </option>
                  ))}
                </select>
                <select
                  value={transferToId}
                  onChange={(e) => setTransferToId(e.target.value)}
                  className="h-[36px] cursor-pointer rounded-lg px-2.5 text-[12px] outline-none lg:col-span-3"
                  style={inputStyle}
                >
                  {users.map((u) => (
                    <option key={u.id} value={u.id}>
                      至：{u.username}
                    </option>
                  ))}
                </select>
                <select
                  value={transferType}
                  onChange={(e) => {
                    const next = e.target.value as '' | GrantScopeType
                    setTransferType(next)
                    setTransferResId(next ? resourceChoicesFor(next)[0]?.id ?? '' : '')
                  }}
                  className="font-mono-num h-[36px] cursor-pointer rounded-lg px-2.5 text-[12px] outline-none lg:col-span-2"
                  style={inputStyle}
                >
                  <option value="">全部资源</option>
                  <option value="group">指定 group</option>
                  <option value="node">指定 node</option>
                  <option value="monitor">指定 monitor</option>
                </select>
                {transferType ? (
                  <select
                    value={transferResId}
                    onChange={(e) => setTransferResId(e.target.value)}
                    className="h-[36px] cursor-pointer rounded-lg px-2.5 text-[12px] outline-none lg:col-span-2"
                    style={inputStyle}
                  >
                    {transferResourceChoices.map((r) => (
                      <option key={r.id} value={r.id}>
                        {r.name}
                      </option>
                    ))}
                  </select>
                ) : (
                  <div
                    className="flex h-[36px] items-center rounded-lg px-2.5 text-[11px] lg:col-span-2"
                    style={{ background: 'var(--bg-elevated)', color: 'var(--ink-muted)', border: '1px solid var(--border-subtle)' }}
                  >
                    含分组/节点/监控/故障
                  </div>
                )}
                <Button type="submit" variant="secondary" size="sm" className="h-[36px] lg:col-span-2" disabled={transferring}>
                  <ArrowLeftRight className="h-3.5 w-3.5" />
                  移交
                </Button>
              </div>
            </form>
          )}

          {/* Filter Pills */}
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-1.5">
              {(['all', 'group', 'node', 'monitor'] as const).map((rt) => {
                const active = grantFilterType === rt
                const count = rt === 'all' ? grants.length : grants.filter((g) => g.resource_type === rt).length
                return (
                  <button
                    key={rt}
                    type="button"
                    onClick={() => setGrantFilterType(rt)}
                    className="font-mono-num cursor-pointer rounded-full px-3 py-1 text-[11.5px] font-medium transition"
                    style={{
                      background: active ? 'var(--bg-active)' : 'var(--bg-surface)',
                      color: active ? 'var(--accent-ink)' : 'var(--ink-secondary)',
                      border: `1px solid ${active ? 'rgba(16,185,129,0.28)' : 'var(--border-subtle)'}`,
                    }}
                  >
                    {rt === 'all' ? '全部' : rt} ({count})
                  </button>
                )
              })}
            </div>
            <label className="flex cursor-pointer items-center gap-2 text-[11.5px]" style={{ color: 'var(--ink-secondary)' }}>
              <input
                type="checkbox"
                checked={showExpiredGrants}
                onChange={(e) => setShowExpiredGrants(e.target.checked)}
                className="h-3.5 w-3.5 accent-emerald-500"
              />
              包含已过期
            </label>
          </div>

          {/* ACL Table */}
          <div className="surface-card overflow-hidden">
            <div className="overflow-x-auto">
              <table className="w-full min-w-[860px] border-collapse text-left">
                <thead>
                  <tr
                    className="hairline-b text-[11px] font-semibold tracking-wider uppercase"
                    style={{ color: 'var(--ink-muted)', background: 'color-mix(in srgb, var(--bg-elevated) 60%, transparent)' }}
                  >
                    <th className="px-5 py-3">授权用户</th>
                    <th className="px-4 py-3">资源类型</th>
                    <th className="px-4 py-3">资源名称 / 继承范围</th>
                    <th className="px-4 py-3">级联访问级别（点击实时切换）</th>
                    <th className="px-4 py-3">有效期</th>
                    <th className="px-4 py-3">备注</th>
                    <th className="px-5 py-3 text-right">操作</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredGrants.map((grant) => {
                    const rt = (grant.resource_type === 'node' || grant.resource_type === 'monitor' ? grant.resource_type : 'group') as GrantScopeType
                    const rtMeta = RESOURCE_TYPE_META[rt]
                    const RtIcon = rtMeta.icon
                    const cascadeHint = getCascadeHint(grant.resource_type, grant.resource_id)
                    const expired = grant.expires_at ? new Date(grant.expires_at).getTime() < Date.now() : false
                    return (
                      <tr key={grant.id} className="hairline-b transition last:border-b-0" style={{ opacity: expired ? 0.55 : 1 }}>
                        <td className="px-5 py-3.5">
                          <div className="flex items-center gap-2.5">
                            <span
                              className="flex h-7 w-7 shrink-0 items-center justify-center rounded-full text-[10.5px] font-bold text-white"
                              style={{ background: 'linear-gradient(135deg, #4f46e5, #0ea5e9)' }}
                            >
                              {getInitials(resolveUsername(grant.subject_id))}
                            </span>
                            <span className="font-mono-num text-[12.5px] font-semibold" style={{ color: 'var(--ink-primary)' }}>
                              {resolveUsername(grant.subject_id)}
                            </span>
                          </div>
                        </td>
                        <td className="px-4 py-3.5">
                          <span
                            className="font-mono-num inline-flex items-center gap-1.5 rounded-md px-2 py-0.5 text-[11px] font-semibold"
                            style={{ background: rtMeta.bg, color: rtMeta.color }}
                          >
                            <RtIcon className="h-3 w-3" />
                            {rtMeta.label}
                          </span>
                        </td>
                        <td className="px-4 py-3.5">
                          <div className="text-[12.5px] font-medium" style={{ color: 'var(--ink-primary)' }}>
                            {resolveResourceName(grant.resource_type, grant.resource_id)}
                          </div>
                          {cascadeHint && (
                            <div className="mt-0.5 text-[10.5px]" style={{ color: 'var(--ink-muted)' }}>
                              ↳ {cascadeHint}
                            </div>
                          )}
                        </td>
                        <td className="px-4 py-3.5">
                          <div
                            className="inline-flex items-center gap-1 rounded-lg p-0.5"
                            style={{ background: 'var(--bg-elevated)', border: '1px solid var(--border-subtle)' }}
                          >
                            {(['view', 'operate', 'manage'] as const).map((lvl) => {
                              const active = grant.access_level === lvl
                              const meta = ACCESS_LEVEL_META[lvl]
                              return (
                                <button
                                  key={lvl}
                                  type="button"
                                  onClick={() => handleUpdateGrantLevel(grant, lvl)}
                                  className="font-mono-num cursor-pointer rounded-md px-2 py-1 text-[10.5px] font-semibold transition"
                                  style={{
                                    background: active ? meta.bg : 'transparent',
                                    color: active ? meta.color : 'var(--ink-muted)',
                                  }}
                                >
                                  {meta.label}
                                </button>
                              )
                            })}
                          </div>
                        </td>
                        <td className="px-4 py-3.5">
                          <span
                            className="font-mono-num text-[11.5px]"
                            style={{ color: expired ? 'var(--danger)' : 'var(--ink-secondary)' }}
                          >
                            {grant.expires_at ? grant.expires_at.slice(0, 16).replace('T', ' ') : '长期'}
                          </span>
                        </td>
                        <td className="px-4 py-3.5">
                          <span className="text-[12px]" style={{ color: 'var(--ink-muted)' }}>
                            {grant.note || '—'}
                          </span>
                        </td>
                        <td className="px-5 py-3.5 text-right">
                          <button
                            type="button"
                            onClick={() => handleRevokeGrant(grant)}
                            className="inline-flex cursor-pointer items-center gap-1 rounded-lg px-2.5 py-1 text-[11.5px] font-medium transition hover:brightness-110"
                            style={{ background: 'var(--danger-soft)', color: 'var(--danger)' }}
                          >
                            <Trash2 className="h-3 w-3" />
                            撤销
                          </button>
                        </td>
                      </tr>
                    )
                  })}
                  {filteredGrants.length === 0 && (
                    <tr>
                      <td colSpan={7} className="px-5 py-10 text-center text-[12.5px]" style={{ color: 'var(--ink-muted)' }}>
                        {loadingGrants ? '正在加载授权记录...' : '当前筛选条件下暂无授权记录'}
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {/* TAB 3: 审计日志 */}
      {tab === 'audit' && canAudit && (
        <div className="animate-fade-up space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2.5">
            <div className="flex flex-wrap items-center gap-1.5">
              {[
                { val: '', label: '全部' },
                { val: 'auth', label: 'auth' },
                { val: 'admin', label: 'admin' },
                { val: 'grant', label: 'grant' },
                { val: 'bark_channel', label: 'bark' },
                { val: 'alert_rule', label: 'alert' },
                { val: 'clash', label: 'clash' },
              ].map((item) => {
                const active = auditActionFilter === item.val
                return (
                  <button
                    key={item.val || 'all'}
                    type="button"
                    onClick={() => setAuditActionFilter(item.val)}
                    className="font-mono-num cursor-pointer rounded-full px-3 py-1 text-[11.5px] font-medium transition"
                    style={{
                      background: active ? 'var(--bg-active)' : 'var(--bg-surface)',
                      color: active ? 'var(--accent-ink)' : 'var(--ink-secondary)',
                      border: `1px solid ${active ? 'rgba(16,185,129,0.28)' : 'var(--border-subtle)'}`,
                    }}
                  >
                    {item.label}
                  </button>
                )
              })}
            </div>

            <div className="flex items-center gap-2">
              <input
                value={auditActionFilter}
                onChange={(e) => setAuditActionFilter(e.target.value)}
                placeholder="筛选 action 关键字..."
                className="font-mono-num h-[34px] w-48 rounded-lg px-3 text-[12px] outline-none"
                style={inputStyle}
              />
              <span className="font-mono-num text-[11px]" style={{ color: 'var(--ink-muted)' }}>
                {auditLogs.length} 条
              </span>
            </div>
          </div>

          <div className="surface-card overflow-hidden">
            <div className="divide-y" style={{ borderColor: 'var(--border-subtle)' }}>
              {auditLogs.map((entry) => {
                const tone = auditTone(entry.action)
                return (
                  <div
                    key={entry.id}
                    className="flex flex-col gap-2 px-5 py-3.5 sm:flex-row sm:items-center sm:gap-4"
                    style={{ borderColor: 'var(--border-subtle)' }}
                  >
                    <div className="flex shrink-0 items-center gap-2.5 sm:w-[235px]">
                      <span className="h-2 w-2 shrink-0 rounded-full" style={{ background: tone.color }} />
                      <span
                        className="font-mono-num truncate rounded-md px-2 py-0.5 text-[11px] font-semibold"
                        style={{ background: tone.bg, color: tone.color }}
                      >
                        {entry.action}
                      </span>
                    </div>

                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[12.5px]">
                        <span className="font-mono-num font-semibold" style={{ color: 'var(--ink-primary)' }}>
                          {entry.resource_type || 'system'}
                          {entry.resource_id ? ` · ${entry.resource_id}` : ''}
                        </span>
                        {entry.meta && Object.keys(entry.meta).length > 0 && (
                          <span
                            className="font-mono-num truncate text-[11px]"
                            style={{ color: 'var(--ink-secondary)' }}
                            title={JSON.stringify(entry.meta)}
                          >
                            {JSON.stringify(entry.meta)}
                          </span>
                        )}
                      </div>
                      <div
                        className="font-mono-num mt-1 flex flex-wrap items-center gap-x-3 gap-y-0.5 text-[10.5px]"
                        style={{ color: 'var(--ink-muted)' }}
                      >
                        <span>actor: {entry.username || entry.user_id || 'system'}</span>
                        {entry.ip && <span>ip: {entry.ip}</span>}
                      </div>
                    </div>

                    <div className="font-mono-num shrink-0 text-[11px]" style={{ color: 'var(--ink-muted)' }}>
                      {entry.created_at.slice(0, 19).replace('T', ' ')}
                    </div>
                  </div>
                )
              })}
              {auditLogs.length === 0 && (
                <div className="px-5 py-10 text-center text-[12.5px]" style={{ color: 'var(--ink-muted)' }}>
                  {loadingAudit ? '正在加载审计日志...' : '暂无匹配的审计日志'}
                </div>
              )}
            </div>
          </div>
        </div>
      )}

      {/* TAB 4: 系统状态 */}
      {tab === 'system' && canSystem && (
        <div className="animate-fade-up space-y-5">
          {!sysStatus ? (
            <div className="surface-card flex items-center justify-center gap-2 py-14 text-xs" style={{ color: 'var(--ink-muted)' }}>
              <RefreshCw className={`h-4 w-4 ${loadingSystem ? 'animate-spin' : ''}`} />
              {loadingSystem ? '正在采集实时运行指标...' : '暂无系统状态数据'}
            </div>
          ) : (
            <>
              {/* 4 Telemetry KPI Cards */}
              <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
                <div className="surface-card p-4">
                  <div className="flex items-center justify-between">
                    <span className="text-[12px] font-medium" style={{ color: 'var(--ink-secondary)' }}>
                      Go Runtime / 运行时长
                    </span>
                    <Cpu className="h-4 w-4" style={{ color: 'var(--accent-ink)' }} />
                  </div>
                  <div className="font-mono-num mt-2.5 text-[22px] font-bold tracking-tight" style={{ color: 'var(--ink-primary)' }}>
                    {formatDurationSec(sysStatus.uptime_sec)}
                  </div>
                  <div className="font-mono-num mt-1 text-[11px]" style={{ color: 'var(--ink-muted)' }}>
                    {sysStatus.go_version} · goroutines {sysStatus.goroutines} · heap {formatBytes(sysStatus.heap_alloc_bytes)}
                  </div>
                </div>

                <div className="surface-card p-4">
                  <div className="flex items-center justify-between">
                    <span className="text-[12px] font-medium" style={{ color: 'var(--ink-secondary)' }}>
                      SQLite DB / WAL 体积
                    </span>
                    <Database className="h-4 w-4" style={{ color: 'var(--info)' }} />
                  </div>
                  <div className="font-mono-num mt-2.5 text-[22px] font-bold tracking-tight" style={{ color: 'var(--ink-primary)' }}>
                    {formatBytes(sysStatus.db.size_bytes)}
                  </div>
                  <div className="font-mono-num mt-1 text-[11px]" style={{ color: 'var(--ink-secondary)' }}>
                    WAL: {formatBytes(sysStatus.db.wal_bytes)}
                  </div>
                  <div className="font-mono-num mt-1 truncate text-[10px]" style={{ color: 'var(--ink-muted)' }} title={sysStatus.db.path}>
                    {sysStatus.db.path}
                  </div>
                </div>

                <div className="surface-card p-4">
                  <div className="flex items-center justify-between">
                    <span className="text-[12px] font-medium" style={{ color: 'var(--ink-secondary)' }}>
                      Scheduler 调度队列
                    </span>
                    <Activity className="h-4 w-4" style={{ color: 'var(--purple)' }} />
                  </div>
                  <div className="font-mono-num mt-2.5 text-[22px] font-bold tracking-tight" style={{ color: 'var(--ink-primary)' }}>
                    {sysStatus.scheduler_queue_depth} 排队
                  </div>
                  <div className="font-mono-num mt-1 text-[11px]" style={{ color: 'var(--accent-ink)' }}>
                    活跃 worker: {sysStatus.scheduler_active}
                  </div>
                </div>

                <div className="surface-card p-4">
                  <div className="flex items-center justify-between">
                    <span className="text-[12px] font-medium" style={{ color: 'var(--ink-secondary)' }}>
                      SSE 实时订阅者
                    </span>
                    <Radio className="h-4 w-4 text-emerald-400" />
                  </div>
                  <div className="mt-2.5 flex items-center gap-2">
                    <span className="status-pulse relative inline-flex h-2.5 w-2.5 rounded-full bg-emerald-400 text-emerald-400" />
                    <span className="font-mono-num text-[22px] font-bold tracking-tight" style={{ color: 'var(--ink-primary)' }}>
                      {sysStatus.sse_subscribers} 在线
                    </span>
                  </div>
                  <div className="font-mono-num mt-1 text-[11px]" style={{ color: 'var(--ink-muted)' }}>
                    last_event_id #{sysStatus.sse_last_event_id} · v{sysStatus.version}
                  </div>
                </div>
              </div>

              <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
                {/* Left: SQLite Table Counts */}
                <section className="surface-card p-5 lg:col-span-7">
                  <div className="mb-4 flex items-center justify-between gap-2">
                    <div className="flex items-center gap-2.5">
                      <div
                        className="flex h-8 w-8 items-center justify-center rounded-lg"
                        style={{ background: 'var(--accent-soft)', color: 'var(--accent-ink)' }}
                      >
                        <ShieldCheck className="h-4 w-4" />
                      </div>
                      <div>
                        <h3 className="text-[14px] font-semibold" style={{ color: 'var(--ink-primary)' }}>
                          SQLite 表行数统计
                        </h3>
                        <p className="text-[11px]" style={{ color: 'var(--ink-muted)' }}>
                          共 {sortedTableCounts.length} 张持久化表 · 实时统计
                        </p>
                      </div>
                    </div>
                    <span
                      className="font-mono-num rounded-full px-2.5 py-0.5 text-[11px] font-semibold"
                      style={{ background: 'var(--accent-soft)', color: 'var(--accent-ink)' }}
                    >
                      v{sysStatus.version}
                    </span>
                  </div>

                  <div className="grid grid-cols-2 gap-2 sm:grid-cols-3">
                    {sortedTableCounts.map(([tbl, count]) => (
                      <div
                        key={tbl}
                        className="surface-elevated flex items-center justify-between gap-2 px-3 py-2"
                      >
                        <span className="font-mono-num truncate text-[11px]" style={{ color: 'var(--ink-secondary)' }} title={tbl}>
                          {tbl}
                        </span>
                        <span className="font-mono-num shrink-0 text-[12px] font-bold" style={{ color: 'var(--ink-primary)' }}>
                          {count}
                        </span>
                      </div>
                    ))}
                  </div>
                </section>

                {/* Right: ICMP Capability + Docker Probe Status + Hot Backup */}
                <div className="space-y-4 lg:col-span-5">
                  <section className="surface-card p-5">
                    <div className="flex items-start justify-between gap-2">
                      <div className="flex items-center gap-2.5">
                        <div
                          className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg"
                          style={{
                            background: sysStatus.icmp_available ? 'var(--accent-soft)' : 'var(--warn-soft)',
                            color: sysStatus.icmp_available ? 'var(--accent-ink)' : 'var(--warn)',
                          }}
                        >
                          <Terminal className="h-4 w-4" />
                        </div>
                        <div>
                          <h3 className="text-[13.5px] font-semibold" style={{ color: 'var(--ink-primary)' }}>
                            ICMP 能力自检
                          </h3>
                          <p className="text-[11px]" style={{ color: 'var(--ink-muted)' }}>
                            服务端启动及实时 raw/unprivileged socket 检测
                          </p>
                        </div>
                      </div>
                      <span
                        className="font-mono-num shrink-0 rounded-full px-2.5 py-0.5 text-[10.5px] font-semibold"
                        style={{
                          background: sysStatus.icmp_available ? 'var(--accent-soft)' : 'var(--warn-soft)',
                          color: sysStatus.icmp_available ? 'var(--accent-ink)' : 'var(--warn)',
                        }}
                      >
                        {sysStatus.icmp_available ? '可用' : '受限'}
                      </span>
                    </div>

                    <div
                      className="mt-3 flex items-start gap-2 rounded-xl px-3 py-2.5 text-[11.5px] leading-relaxed"
                      style={{ background: 'var(--bg-elevated)', border: '1px solid var(--border-subtle)', color: 'var(--ink-secondary)' }}
                    >
                      <Info
                        className="mt-0.5 h-3.5 w-3.5 shrink-0"
                        style={{ color: sysStatus.icmp_available ? 'var(--accent-ink)' : 'var(--warn)' }}
                      />
                      <span className="font-mono-num break-words">
                        {sysStatus.icmp_reason || (sysStatus.icmp_available ? 'ICMP 探测正常可用' : 'ICMP 探测不可用')}
                      </span>
                    </div>
                  </section>

                  <section className="surface-card p-5">
                    <div className="flex items-start justify-between gap-3">
                      <div className="flex items-center gap-2.5">
                        <div
                          className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg"
                          style={{
                            background: sysStatus.docker_probe_enabled ? 'var(--accent-soft)' : 'rgba(148,163,184,0.14)',
                            color: sysStatus.docker_probe_enabled ? 'var(--accent-ink)' : 'var(--ink-muted)',
                          }}
                        >
                          <Container className="h-4 w-4" />
                        </div>
                        <div>
                          <h3 className="text-[13.5px] font-semibold" style={{ color: 'var(--ink-primary)' }}>
                            Docker 探针状态
                          </h3>
                          <p className="text-[11px]" style={{ color: 'var(--ink-muted)' }}>
                            由服务端环境变量 <code className="font-mono-num">ENABLE_DOCKER_PROBE</code> 控制
                          </p>
                        </div>
                      </div>
                      <span
                        className="font-mono-num shrink-0 rounded-full px-2.5 py-0.5 text-[10.5px] font-semibold"
                        style={{
                          background: sysStatus.docker_probe_enabled ? 'var(--accent-soft)' : 'rgba(148,163,184,0.14)',
                          color: sysStatus.docker_probe_enabled ? 'var(--accent-ink)' : 'var(--ink-muted)',
                        }}
                      >
                        {sysStatus.docker_probe_enabled ? '已启用' : '未启用'}
                      </span>
                    </div>
                  </section>

                  <section className="surface-card p-5">
                    <div className="flex items-center gap-2.5">
                      <div
                        className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg"
                        style={{ background: 'var(--info-soft)', color: 'var(--info)' }}
                      >
                        <HardDriveDownload className="h-4 w-4" />
                      </div>
                      <div>
                        <h3 className="text-[13.5px] font-semibold" style={{ color: 'var(--ink-primary)' }}>
                          SQLite 在线热备
                        </h3>
                        <p className="text-[11px]" style={{ color: 'var(--ink-muted)' }}>
                          调用服务端 <code className="font-mono-num">VACUUM INTO</code> 生成一致性快照
                        </p>
                      </div>
                    </div>

                    <Button variant="primary" onClick={handleTriggerBackup} disabled={backingUp} className="mt-3.5 w-full">
                      {backingUp ? <RefreshCw className="h-4 w-4 animate-spin" /> : <Database className="h-4 w-4" />}
                      {backingUp ? '正在执行 VACUUM INTO…' : '立即创建 SQLite 热备 (VACUUM INTO)'}
                    </Button>

                    {backups.length > 0 && (
                      <div className="mt-3 space-y-2">
                        {backups.map((bk) => (
                          <div key={bk.path} className="surface-elevated px-3 py-2 text-[11px]">
                            <div className="flex items-center justify-between gap-2">
                              <span className="font-mono-num truncate font-semibold" style={{ color: 'var(--accent-ink)' }}>
                                {bk.file}
                              </span>
                              <span className="font-mono-num shrink-0 text-[10px]" style={{ color: 'var(--ink-muted)' }}>
                                {bk.createdAt}
                              </span>
                            </div>
                            <div className="font-mono-num mt-0.5 truncate text-[10px]" style={{ color: 'var(--ink-muted)' }} title={bk.path}>
                              {bk.path}
                            </div>
                          </div>
                        ))}
                      </div>
                    )}
                  </section>
                </div>
              </div>
            </>
          )}
        </div>
      )}

      {/* Create Internal User Modal */}
      {userModalOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4">
          <div className="fixed inset-0 bg-black/60 backdrop-blur-[2px]" onClick={() => setUserModalOpen(false)} />
          <form
            onSubmit={handleCreateUser}
            className="animate-fade-up surface-card relative z-10 max-h-[90vh] w-full max-w-2xl overflow-y-auto p-5 sm:p-6"
            style={{ background: 'var(--bg-surface)', border: '1px solid var(--border-strong)' }}
          >
            <div className="mb-4 flex items-start justify-between gap-3">
              <div>
                <h3 className="flex items-center gap-2 text-[15px] font-semibold" style={{ color: 'var(--ink-primary)' }}>
                  <Shield className="h-4 w-4" style={{ color: 'var(--accent-ink)' }} />
                  创建内部用户账号
                </h3>
                <p className="mt-0.5 text-[11.5px]" style={{ color: 'var(--ink-muted)' }}>
                  系统已关闭自助注册；密码留空将由服务端生成一次性临时密码并仅展示一次
                </p>
              </div>
              <button
                type="button"
                onClick={() => setUserModalOpen(false)}
                className="cursor-pointer rounded-lg p-1.5"
                style={{ color: 'var(--ink-muted)' }}
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div>
                <label className="mb-1 block text-[11.5px] font-medium" style={{ color: 'var(--ink-secondary)' }}>
                  用户名（唯一）
                </label>
                <input
                  required
                  value={newUsername}
                  onChange={(e) => setNewUsername(e.target.value)}
                  placeholder="zhang.san"
                  className="font-mono-num w-full rounded-lg px-3 py-2 text-[13px] outline-none"
                  style={inputStyle}
                />
              </div>
              <div>
                <label className="mb-1 block text-[11.5px] font-medium" style={{ color: 'var(--ink-secondary)' }}>
                  显示名称
                </label>
                <input
                  value={newDisplayName}
                  onChange={(e) => setNewDisplayName(e.target.value)}
                  placeholder="张三 · 网络运维"
                  className="w-full rounded-lg px-3 py-2 text-[13px] outline-none"
                  style={inputStyle}
                />
              </div>
              <div>
                <label className="mb-1 block text-[11.5px] font-medium" style={{ color: 'var(--ink-secondary)' }}>
                  内部邮箱
                </label>
                <input
                  type="email"
                  value={newEmail}
                  onChange={(e) => setNewEmail(e.target.value)}
                  placeholder="zhang.san@anbo.internal"
                  className="font-mono-num w-full rounded-lg px-3 py-2 text-[12.5px] outline-none"
                  style={inputStyle}
                />
              </div>
              <div>
                <label className="mb-1 block text-[11.5px] font-medium" style={{ color: 'var(--ink-secondary)' }}>
                  时区
                </label>
                <input
                  value={newTimezone}
                  onChange={(e) => setNewTimezone(e.target.value)}
                  placeholder="Asia/Shanghai"
                  className="font-mono-num w-full rounded-lg px-3 py-2 text-[12.5px] outline-none"
                  style={inputStyle}
                />
              </div>
            </div>

            <div className="mt-4">
              <label className="mb-1.5 block text-[11.5px] font-medium" style={{ color: 'var(--ink-secondary)' }}>
                基础角色模板
              </label>
              <div
                className="grid grid-cols-2 gap-1.5 rounded-xl p-1 sm:grid-cols-4"
                style={{ background: 'var(--bg-elevated)', border: '1px solid var(--border-subtle)' }}
              >
                {(['admin', 'operator', 'member', 'viewer'] as const).map((r) => {
                  const active = newRole === r
                  const rm = ROLE_META[r]
                  return (
                    <button
                      key={r}
                      type="button"
                      onClick={() => {
                        setNewRole(r)
                        setNewPerms(ROLE_DEFAULTS[r])
                      }}
                      className="font-mono-num cursor-pointer rounded-lg py-1.5 text-[11.5px] font-semibold transition"
                      style={{ background: active ? rm.bg : 'transparent', color: active ? rm.color : 'var(--ink-secondary)' }}
                    >
                      {r}
                    </button>
                  )
                })}
              </div>
            </div>

            <div className="mt-4">
              <div className="mb-2 flex items-center justify-between">
                <span className="text-[11.5px] font-medium" style={{ color: 'var(--ink-secondary)' }}>
                  细粒度功能权限（{newRole === 'admin' ? '全部 *' : `已选 ${newPerms.length} 项`}）
                </span>
                {newRole !== 'admin' && (
                  <button
                    type="button"
                    onClick={() => setNewPerms(ROLE_DEFAULTS[newRole])}
                    className="cursor-pointer text-[11px]"
                    style={{ color: 'var(--accent-ink)' }}
                  >
                    恢复角色默认
                  </button>
                )}
              </div>
              <div className="grid grid-cols-1 gap-1.5 sm:grid-cols-2">
                {PERMISSION_OPTIONS.map((perm) => {
                  const checked = newRole === 'admin' || newPerms.includes(perm.key)
                  return (
                    <label
                      key={perm.key}
                      className="flex cursor-pointer items-center gap-2.5 rounded-lg px-2.5 py-2 transition"
                      style={{
                        background: checked ? 'var(--bg-active)' : 'var(--bg-elevated)',
                        border: `1px solid ${checked ? 'rgba(16,185,129,0.28)' : 'var(--border-subtle)'}`,
                      }}
                    >
                      <input
                        type="checkbox"
                        checked={checked}
                        disabled={newRole === 'admin'}
                        onChange={() =>
                          setNewPerms((prev) =>
                            prev.includes(perm.key) ? prev.filter((k) => k !== perm.key) : [...prev, perm.key]
                          )
                        }
                        className="h-3.5 w-3.5 accent-emerald-500"
                      />
                      <div className="min-w-0">
                        <div className="font-mono-num truncate text-[11px] font-semibold" style={{ color: 'var(--ink-primary)' }}>
                          {perm.key}
                        </div>
                        <div className="truncate text-[10px]" style={{ color: 'var(--ink-muted)' }}>
                          {perm.label}
                        </div>
                      </div>
                    </label>
                  )
                })}
              </div>
            </div>

            <div className="surface-elevated mt-4 grid grid-cols-2 gap-2.5 p-3 sm:grid-cols-4">
              <div>
                <label className="mb-1 block text-[10.5px]" style={{ color: 'var(--ink-muted)' }}>
                  max_groups (0=不限)
                </label>
                <input
                  type="number"
                  min={0}
                  value={newMaxGroups}
                  onChange={(e) => setNewMaxGroups(Number(e.target.value))}
                  className="font-mono-num w-full rounded-lg px-2 py-1 text-[12px] outline-none"
                  style={inputStyle}
                />
              </div>
              <div>
                <label className="mb-1 block text-[10.5px]" style={{ color: 'var(--ink-muted)' }}>
                  max_nodes
                </label>
                <input
                  type="number"
                  min={0}
                  value={newMaxNodes}
                  onChange={(e) => setNewMaxNodes(Number(e.target.value))}
                  className="font-mono-num w-full rounded-lg px-2 py-1 text-[12px] outline-none"
                  style={inputStyle}
                />
              </div>
              <div>
                <label className="mb-1 block text-[10.5px]" style={{ color: 'var(--ink-muted)' }}>
                  max_monitors
                </label>
                <input
                  type="number"
                  min={0}
                  value={newMaxMonitors}
                  onChange={(e) => setNewMaxMonitors(Number(e.target.value))}
                  className="font-mono-num w-full rounded-lg px-2 py-1 text-[12px] outline-none"
                  style={inputStyle}
                />
              </div>
              <div>
                <label className="mb-1 block text-[10.5px]" style={{ color: 'var(--ink-muted)' }}>
                  min_interval_sec
                </label>
                <input
                  type="number"
                  min={0}
                  value={newMinInterval}
                  onChange={(e) => setNewMinInterval(Number(e.target.value))}
                  className="font-mono-num w-full rounded-lg px-2 py-1 text-[12px] outline-none"
                  style={inputStyle}
                />
              </div>
            </div>

            <div className="surface-elevated mt-4 space-y-2.5 p-3.5">
              <div>
                <label className="mb-1 block text-[11.5px] font-medium" style={{ color: 'var(--ink-secondary)' }}>
                  初始密码（留空由服务端自动生成一次性临时密码）
                </label>
                <input
                  type="password"
                  value={newPassword}
                  onChange={(e) => setNewPassword(e.target.value)}
                  placeholder="留空自动生成强随机密码；填写须 ≥8 位"
                  className="font-mono-num w-full rounded-lg px-3 py-1.5 text-[12.5px] outline-none"
                  style={inputStyle}
                />
              </div>
              {newPassword && (
                <label className="flex cursor-pointer items-center gap-2 text-[11.5px]" style={{ color: 'var(--ink-secondary)' }}>
                  <input
                    type="checkbox"
                    checked={newMustChange}
                    onChange={(e) => setNewMustChange(e.target.checked)}
                    className="h-3.5 w-3.5 accent-emerald-500"
                  />
                  首次登录强制修改密码（must_change_password）
                </label>
              )}
            </div>

            <div className="mt-5 flex items-center justify-end gap-2">
              <Button type="button" variant="ghost" onClick={() => setUserModalOpen(false)}>
                取消
              </Button>
              <Button type="submit" variant="primary" disabled={creatingUser}>
                {creatingUser ? <RefreshCw className="h-4 w-4 animate-spin" /> : <UserPlus className="h-4 w-4" />}
                确认创建
              </Button>
            </div>
          </form>
        </div>
      )}

      {/* Edit Role & Granular Permissions Modal */}
      {permTarget && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4">
          <div className="fixed inset-0 bg-black/60 backdrop-blur-[2px]" onClick={() => setPermTarget(null)} />
          <form
            onSubmit={handleSavePermissions}
            className="animate-fade-up surface-card relative z-10 max-h-[90vh] w-full max-w-xl overflow-y-auto p-5"
            style={{ background: 'var(--bg-surface)', border: '1px solid var(--border-strong)' }}
          >
            <div className="mb-4 flex items-center justify-between">
              <div>
                <h3 className="text-[15px] font-semibold" style={{ color: 'var(--ink-primary)' }}>
                  编辑角色与权限 · {permTarget.username}
                </h3>
                <p className="mt-0.5 text-[11.5px]" style={{ color: 'var(--ink-muted)' }}>
                  修改后立即对后续请求生效
                </p>
              </div>
              <button
                type="button"
                onClick={() => setPermTarget(null)}
                className="cursor-pointer rounded-lg p-1.5"
                style={{ color: 'var(--ink-muted)' }}
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <div
              className="mb-4 grid grid-cols-2 gap-1.5 rounded-xl p-1 sm:grid-cols-4"
              style={{ background: 'var(--bg-elevated)', border: '1px solid var(--border-subtle)' }}
            >
              {(['admin', 'operator', 'member', 'viewer'] as const).map((r) => {
                const active = editRole === r
                const rm = ROLE_META[r]
                return (
                  <button
                    key={r}
                    type="button"
                    onClick={() => {
                      setEditRole(r)
                      setEditPerms(ROLE_DEFAULTS[r])
                    }}
                    className="font-mono-num cursor-pointer rounded-lg py-1.5 text-[11.5px] font-semibold transition"
                    style={{ background: active ? rm.bg : 'transparent', color: active ? rm.color : 'var(--ink-secondary)' }}
                  >
                    {r}
                  </button>
                )
              })}
            </div>

            <div className="grid grid-cols-1 gap-1.5 sm:grid-cols-2">
              {PERMISSION_OPTIONS.map((perm) => {
                const checked = editRole === 'admin' || editPerms.includes(perm.key)
                return (
                  <label
                    key={perm.key}
                    className="flex cursor-pointer items-center gap-2.5 rounded-lg px-2.5 py-2 transition"
                    style={{
                      background: checked ? 'var(--bg-active)' : 'var(--bg-elevated)',
                      border: `1px solid ${checked ? 'rgba(16,185,129,0.28)' : 'var(--border-subtle)'}`,
                    }}
                  >
                    <input
                      type="checkbox"
                      checked={checked}
                      disabled={editRole === 'admin'}
                      onChange={() =>
                        setEditPerms((prev) =>
                          prev.includes(perm.key) ? prev.filter((k) => k !== perm.key) : [...prev, perm.key]
                        )
                      }
                      className="h-3.5 w-3.5 accent-emerald-500"
                    />
                    <div className="min-w-0">
                      <div className="font-mono-num truncate text-[11px] font-semibold" style={{ color: 'var(--ink-primary)' }}>
                        {perm.key}
                      </div>
                      <div className="truncate text-[10px]" style={{ color: 'var(--ink-muted)' }}>
                        {perm.label}
                      </div>
                    </div>
                  </label>
                )
              })}
            </div>

            <div className="mt-5 flex justify-end gap-2">
              <Button type="button" variant="ghost" onClick={() => setPermTarget(null)}>
                取消
              </Button>
              <Button type="submit" variant="primary" disabled={savingPerms}>
                {savingPerms && <RefreshCw className="h-3.5 w-3.5 animate-spin" />}
                保存权限
              </Button>
            </div>
          </form>
        </div>
      )}

      {/* Reset Password Modal */}
      {resetTarget && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4">
          <div className="fixed inset-0 bg-black/60 backdrop-blur-[2px]" onClick={() => setResetTarget(null)} />
          <form
            onSubmit={handleResetPassword}
            className="animate-fade-up surface-card relative z-10 w-full max-w-md p-5"
            style={{ background: 'var(--bg-surface)', border: '1px solid var(--border-strong)' }}
          >
            <h3 className="text-[15px] font-semibold" style={{ color: 'var(--ink-primary)' }}>
              重置密码 · {resetTarget.username}
            </h3>
            <p className="mt-1 text-[11.5px]" style={{ color: 'var(--ink-muted)' }}>
              重置后用户下次登录将被强制要求修改密码。
            </p>
            <div className="mt-4 space-y-3">
              <div>
                <label className="mb-1 block text-[11.5px] font-medium" style={{ color: 'var(--ink-secondary)' }}>
                  新密码（留空自动生成临时密码）
                </label>
                <input
                  type="password"
                  value={resetCustomPass}
                  onChange={(e) => setResetCustomPass(e.target.value)}
                  placeholder="留空自动生成强随机密码"
                  className="font-mono-num w-full rounded-lg px-3 py-2 text-[12.5px] outline-none"
                  style={inputStyle}
                />
              </div>
              <label className="flex cursor-pointer items-center gap-2 text-[12px]" style={{ color: 'var(--ink-secondary)' }}>
                <input
                  type="checkbox"
                  checked={resetRevokeSessions}
                  onChange={(e) => setResetRevokeSessions(e.target.checked)}
                  className="h-3.5 w-3.5 accent-emerald-500"
                />
                同时踢出该用户的全部活跃会话
              </label>
            </div>
            <div className="mt-5 flex justify-end gap-2">
              <Button type="button" variant="ghost" onClick={() => setResetTarget(null)}>
                取消
              </Button>
              <Button type="submit" variant="primary" disabled={resettingPass}>
                {resettingPass && <RefreshCw className="h-3.5 w-3.5 animate-spin" />}
                确认重置
              </Button>
            </div>
          </form>
        </div>
      )}

      {/* One-time Temporary Password Display Modal */}
      {tempPassModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4">
          <div className="fixed inset-0 bg-black/70 backdrop-blur-[2px]" />
          <div
            className="animate-fade-up surface-card relative z-10 w-full max-w-md p-5"
            style={{ background: 'var(--bg-surface)', border: '1px solid rgba(245,158,11,0.45)' }}
          >
            <h3 className="flex items-center gap-2 text-[15px] font-semibold" style={{ color: 'var(--ink-primary)' }}>
              <FileKey2 className="h-4.5 w-4.5" style={{ color: 'var(--warn)' }} />
              {tempPassModal.title}
            </h3>
            <p className="mt-1.5 text-[12px] leading-relaxed" style={{ color: 'var(--warn)' }}>
              请立即复制并安全交给成员 <strong>{tempPassModal.username}</strong>。此密码仅展示这一次，关闭后无法再次查看！
            </p>
            <div className="mt-4 flex items-center gap-2">
              <code
                className="font-mono-num flex-1 rounded-lg px-3 py-2 text-[13px] font-bold break-all"
                style={{ background: 'var(--bg-canvas)', color: 'var(--accent-ink)', border: '1px solid var(--border-strong)' }}
              >
                {tempPassModal.password}
              </code>
              <Button type="button" variant="primary" size="sm" onClick={handleCopyTempPass}>
                {copiedTempPass ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                {copiedTempPass ? '已复制' : '复制'}
              </Button>
            </div>
            <div className="mt-5 flex justify-end">
              <Button variant="secondary" onClick={() => setTempPassModal(null)}>
                我已安全保存，关闭
              </Button>
            </div>
          </div>
        </div>
      )}

      {/* Effective Access Drawer */}
      {effectiveOpen && (
        <div className="fixed inset-0 z-50 flex justify-end">
          <div className="fixed inset-0 bg-black/55 backdrop-blur-[2px]" onClick={() => setEffectiveOpen(false)} />
          <div
            className="animate-fade-up relative z-10 flex h-full w-full max-w-lg flex-col overflow-hidden shadow-2xl"
            style={{ background: 'var(--bg-surface)', borderLeft: '1px solid var(--border-strong)' }}
          >
            <div className="hairline-b flex items-center justify-between px-5 py-4">
              <div>
                <h3 className="text-[15px] font-semibold" style={{ color: 'var(--ink-primary)' }}>
                  生效权限视图
                </h3>
                <p className="mt-0.5 text-[11.5px]" style={{ color: 'var(--ink-muted)' }}>
                  {effectiveData ? `${effectiveData.user.username} · role=${effectiveData.effective_access.role}` : '正在解析级联权限...'}
                </p>
              </div>
              <button
                type="button"
                onClick={() => setEffectiveOpen(false)}
                className="cursor-pointer rounded-lg p-1.5"
                style={{ color: 'var(--ink-muted)' }}
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <div className="flex-1 space-y-5 overflow-y-auto p-5">
              {effectiveLoading || !effectiveData ? (
                <div className="flex items-center justify-center gap-2 py-16 text-xs" style={{ color: 'var(--ink-muted)' }}>
                  <RefreshCw className="h-4 w-4 animate-spin" />
                  正在计算级联访问权限...
                </div>
              ) : (
                <>
                  <div>
                    <div className="mb-2 text-[11.5px] font-semibold" style={{ color: 'var(--ink-secondary)' }}>
                      直接授权记录（{effectiveData.effective_access.grants?.length ?? 0}）
                    </div>
                    {(effectiveData.effective_access.grants?.length ?? 0) === 0 ? (
                      <div className="surface-elevated p-3 text-[11.5px]" style={{ color: 'var(--ink-muted)' }}>
                        无显式直接授权
                      </div>
                    ) : (
                      <div className="space-y-1.5">
                        {effectiveData.effective_access.grants.map((g) => (
                          <div key={g.id} className="surface-elevated flex items-center justify-between gap-2 px-3 py-2 text-[11.5px]">
                            <span className="font-mono-num truncate" style={{ color: 'var(--ink-primary)' }}>
                              {g.resource_type} · {g.resource_id}
                            </span>
                            <span
                              className="font-mono-num shrink-0 rounded px-1.5 py-0.5 text-[10px] font-semibold"
                              style={{ background: 'var(--accent-soft)', color: 'var(--accent-ink)' }}
                            >
                              {g.access_level}
                            </span>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>

                  {(
                    [
                      { key: 'groups', label: '可访问分组', items: effectiveData.effective_access.groups ?? [] },
                      { key: 'nodes', label: '可访问节点', items: effectiveData.effective_access.nodes ?? [] },
                      { key: 'monitors', label: '可访问监控项', items: effectiveData.effective_access.monitors ?? [] },
                    ] as const
                  ).map((sec) => (
                    <div key={sec.key}>
                      <div className="mb-2 text-[11.5px] font-semibold" style={{ color: 'var(--ink-secondary)' }}>
                        {sec.label}（{sec.items.length}）
                      </div>
                      {sec.items.length === 0 ? (
                        <div className="surface-elevated p-3 text-[11.5px]" style={{ color: 'var(--ink-muted)' }}>
                          无
                        </div>
                      ) : (
                        <div className="space-y-1.5">
                          {sec.items.map((item) => {
                            const lvl = (item.access_level || 'view') as Exclude<AccessLevel, ''>
                            const lm = ACCESS_LEVEL_META[lvl] ?? ACCESS_LEVEL_META.view
                            return (
                              <div key={item.id} className="surface-elevated flex items-center justify-between gap-2 px-3 py-2 text-[12px]">
                                <div className="min-w-0">
                                  <div className="truncate font-medium" style={{ color: 'var(--ink-primary)' }}>
                                    {item.name}
                                  </div>
                                  <div className="font-mono-num truncate text-[10px]" style={{ color: 'var(--ink-muted)' }}>
                                    {item.shared ? 'shared · ' : ''}
                                    {item.owner_id === effectiveData.user.id ? 'owner' : `owner:${item.owner_id.slice(0, 8)}…`}
                                  </div>
                                </div>
                                <span
                                  className="font-mono-num shrink-0 rounded px-1.5 py-0.5 text-[10px] font-semibold"
                                  style={{ background: lm.bg, color: lm.color }}
                                >
                                  {lm.label}
                                </span>
                              </div>
                            )
                          })}
                        </div>
                      )}
                    </div>
                  ))}
                </>
              )}
            </div>
          </div>
        </div>
      )}

      {/* Generic Confirm Modal */}
      {confirmAction && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4">
          <div className="fixed inset-0 bg-black/60 backdrop-blur-[2px]" onClick={() => setConfirmAction(null)} />
          <div
            className="animate-fade-up surface-card relative z-10 w-full max-w-md p-5"
            style={{ background: 'var(--bg-surface)', border: '1px solid var(--border-strong)' }}
          >
            <h3 className="text-[15px] font-semibold" style={{ color: 'var(--ink-primary)' }}>
              {confirmAction.title}
            </h3>
            <p className="mt-2 text-[12.5px] leading-relaxed" style={{ color: 'var(--ink-secondary)' }}>
              {confirmAction.description}
            </p>
            <div className="mt-5 flex justify-end gap-2">
              <Button variant="ghost" onClick={() => setConfirmAction(null)} disabled={confirmRunning}>
                取消
              </Button>
              <Button variant={confirmAction.danger ? 'danger' : 'primary'} onClick={runConfirm} disabled={confirmRunning}>
                {confirmRunning && <RefreshCw className="h-3.5 w-3.5 animate-spin" />}
                {confirmAction.confirmLabel}
              </Button>
            </div>
          </div>
        </div>
      )}
    </div>
  )
}
