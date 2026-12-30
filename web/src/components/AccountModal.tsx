import { useEffect, useState } from 'react'
import { Copy, KeyRound, Laptop, Loader2, Plus, Smartphone, Trash2, X } from 'lucide-react'
import { api } from '../lib/api'
import type { APIKey, Session, User } from '../lib/types'
import { formatRelativeTime, hasPerm } from '../lib/types'
import { Button } from './UI'
import { useToast } from './Toast'

export function AccountModal({
  user,
  onClose,
  onUserUpdated,
}: {
  user: User
  onClose: () => void
  onUserUpdated: (u: User) => void
}) {
  const toast = useToast()
  const [tab, setTab] = useState<'profile' | 'sessions' | 'keys'>('profile')
  const [displayName, setDisplayName] = useState(user.display_name || '')
  const [email, setEmail] = useState(user.email || '')
  const [timezone, setTimezone] = useState(user.timezone || 'Asia/Shanghai')
  const [curPass, setCurPass] = useState('')
  const [newPass, setNewPass] = useState('')
  const [saving, setSaving] = useState(false)

  const [sessions, setSessions] = useState<Session[]>([])
  const [curSessionId, setCurSessionId] = useState('')
  const [keys, setKeys] = useState<APIKey[]>([])
  const [newKeyName, setNewKeyName] = useState('')
  const [createdKeyToken, setCreatedKeyToken] = useState('')
  const [loadingList, setLoadingList] = useState(false)

  const loadSessions = async () => {
    setLoadingList(true)
    try {
      const res = await api.listSessions()
      setSessions(res.items || [])
      setCurSessionId(res.current_session_id || '')
    } catch (err: any) {
      toast.push('加载会话失败', err?.message, 'error')
    } finally {
      setLoadingList(false)
    }
  }

  const loadKeys = async () => {
    if (!hasPerm(user, 'api_keys.manage')) return
    setLoadingList(true)
    try {
      const res = await api.listAPIKeys()
      setKeys(res.items || [])
    } catch (err: any) {
      toast.push('加载 API Key 失败', err?.message, 'error')
    } finally {
      setLoadingList(false)
    }
  }

  useEffect(() => {
    if (tab === 'sessions') loadSessions()
    if (tab === 'keys') loadKeys()
  }, [tab])

  const saveProfile = async () => {
    setSaving(true)
    try {
      const updated = await api.updateMe({ display_name: displayName, email, timezone })
      onUserUpdated(updated)
      toast.push('个人信息已保存')
    } catch (err: any) {
      toast.push('保存失败', err?.message, 'error')
    } finally {
      setSaving(false)
    }
  }

  const savePassword = async () => {
    if (!curPass || newPass.length < 8) {
      toast.push('请填写当前密码及至少 8 位新密码', undefined, 'warn')
      return
    }
    setSaving(true)
    try {
      await api.changePassword(curPass, newPass)
      setCurPass('')
      setNewPass('')
      toast.push('密码已更新')
    } catch (err: any) {
      toast.push('修改密码失败', err?.message, 'error')
    } finally {
      setSaving(false)
    }
  }

  const createKey = async () => {
    if (!newKeyName.trim()) return
    try {
      const res = await api.createAPIKey({ name: newKeyName.trim() })
      setCreatedKeyToken(res.token)
      setNewKeyName('')
      await loadKeys()
      toast.push('API Key 已创建', '请立即复制明文密钥，关闭后不再显示')
    } catch (err: any) {
      toast.push('创建失败', err?.message, 'error')
    }
  }

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4 backdrop-blur-[2px]">
      <div className="surface-card animate-fade-up flex max-h-[85vh] w-full max-w-[620px] flex-col overflow-hidden">
        <div className="hairline-b flex items-center justify-between px-5 py-4">
          <div>
            <h3 className="text-sm font-semibold" style={{ color: 'var(--ink-primary)' }}>
              个人设置与设备会话
            </h3>
            <p className="text-[11px]" style={{ color: 'var(--ink-muted)' }}>
              {user.username} · 角色：{user.role}
            </p>
          </div>
          <button onClick={onClose} className="cursor-pointer rounded-lg p-1.5" style={{ color: 'var(--ink-muted)' }}>
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="hairline-b flex gap-1 px-5 py-2">
          {[
            { k: 'profile', label: '资料与密码' },
            { k: 'sessions', label: '在线设备' },
            ...(hasPerm(user, 'api_keys.manage') ? [{ k: 'keys', label: '个人 API Key' }] : []),
          ].map((t) => (
            <button
              key={t.k}
              onClick={() => setTab(t.k as any)}
              className="cursor-pointer rounded-lg px-3 py-1.5 text-xs font-medium transition"
              style={{
                background: tab === t.k ? 'var(--bg-active)' : 'transparent',
                color: tab === t.k ? 'var(--accent-ink)' : 'var(--ink-secondary)',
              }}
            >
              {t.label}
            </button>
          ))}
        </div>

        <div className="flex-1 space-y-5 overflow-y-auto p-5">
          {tab === 'profile' && (
            <>
              <div className="grid gap-3 sm:grid-cols-2">
                <div>
                  <label className="mb-1 block text-[11px]" style={{ color: 'var(--ink-muted)' }}>显示名称</label>
                  <input value={displayName} onChange={(e) => setDisplayName(e.target.value)} className="w-full rounded-lg px-3 py-2 text-xs outline-none" style={{ background: 'var(--bg-elevated)', border: '1px solid var(--border-subtle)', color: 'var(--ink-primary)' }} />
                </div>
                <div>
                  <label className="mb-1 block text-[11px]" style={{ color: 'var(--ink-muted)' }}>邮箱</label>
                  <input value={email} onChange={(e) => setEmail(e.target.value)} className="w-full rounded-lg px-3 py-2 text-xs outline-none" style={{ background: 'var(--bg-elevated)', border: '1px solid var(--border-subtle)', color: 'var(--ink-primary)' }} />
                </div>
                <div className="sm:col-span-2">
                  <label className="mb-1 block text-[11px]" style={{ color: 'var(--ink-muted)' }}>时区</label>
                  <input value={timezone} onChange={(e) => setTimezone(e.target.value)} className="font-mono-num w-full rounded-lg px-3 py-2 text-xs outline-none" style={{ background: 'var(--bg-elevated)', border: '1px solid var(--border-subtle)', color: 'var(--ink-primary)' }} />
                </div>
              </div>
              <Button variant="primary" size="sm" onClick={saveProfile} disabled={saving}>
                保存资料
              </Button>

              <div className="hairline-t space-y-3 pt-4">
                <div className="text-xs font-semibold" style={{ color: 'var(--ink-primary)' }}>修改密码</div>
                <div className="grid gap-3 sm:grid-cols-2">
                  <input type="password" value={curPass} onChange={(e) => setCurPass(e.target.value)} placeholder="当前密码" className="w-full rounded-lg px-3 py-2 text-xs outline-none" style={{ background: 'var(--bg-elevated)', border: '1px solid var(--border-subtle)', color: 'var(--ink-primary)' }} />
                  <input type="password" value={newPass} onChange={(e) => setNewPass(e.target.value)} placeholder="新密码（>= 8 位）" className="w-full rounded-lg px-3 py-2 text-xs outline-none" style={{ background: 'var(--bg-elevated)', border: '1px solid var(--border-subtle)', color: 'var(--ink-primary)' }} />
                </div>
                <Button variant="secondary" size="sm" onClick={savePassword} disabled={saving}>
                  <KeyRound className="h-3.5 w-3.5" /> 更新密码
                </Button>
              </div>
            </>
          )}

          {tab === 'sessions' && (
            <div className="space-y-2.5">
              {loadingList ? (
                <div className="flex items-center justify-center py-8 text-xs" style={{ color: 'var(--ink-muted)' }}>
                  <Loader2 className="mr-2 h-4 w-4 animate-spin" /> 加载会话中...
                </div>
              ) : sessions.length === 0 ? (
                <div className="py-8 text-center text-xs" style={{ color: 'var(--ink-muted)' }}>暂无活跃会话</div>
              ) : (
                sessions.map((s) => (
                  <div key={s.id} className="surface-elevated flex items-center justify-between gap-3 p-3">
                    <div className="flex min-w-0 items-center gap-3">
                      {s.platform === 'ios' ? (
                        <Smartphone className="h-4 w-4 shrink-0" style={{ color: 'var(--purple)' }} />
                      ) : (
                        <Laptop className="h-4 w-4 shrink-0" style={{ color: 'var(--info)' }} />
                      )}
                      <div className="min-w-0">
                        <div className="flex items-center gap-2 text-xs font-medium" style={{ color: 'var(--ink-primary)' }}>
                          <span className="truncate">{s.device_name || s.platform}</span>
                          {s.id === curSessionId && (
                            <span className="rounded px-1.5 py-0.5 text-[10px]" style={{ background: 'var(--accent-soft)', color: 'var(--accent-ink)' }}>当前</span>
                          )}
                        </div>
                        <div className="font-mono-num mt-0.5 truncate text-[10px]" style={{ color: 'var(--ink-muted)' }}>
                          {s.ip} · {s.platform.toUpperCase()} · {formatRelativeTime(s.last_seen_at)}
                        </div>
                      </div>
                    </div>
                    {s.id !== curSessionId && (
                      <Button
                        variant="danger"
                        size="sm"
                        onClick={async () => {
                          await api.revokeSession(s.id)
                          toast.push('设备已踢出')
                          loadSessions()
                        }}
                      >
                        踢出
                      </Button>
                    )}
                  </div>
                ))
              )}
            </div>
          )}

          {tab === 'keys' && (
            <div className="space-y-3">
              <div className="flex gap-2">
                <input value={newKeyName} onChange={(e) => setNewKeyName(e.target.value)} placeholder="如：iPhone 快捷指令 / CI 脚本" className="flex-1 rounded-lg px-3 py-2 text-xs outline-none" style={{ background: 'var(--bg-elevated)', border: '1px solid var(--border-subtle)', color: 'var(--ink-primary)' }} />
                <Button variant="primary" size="sm" onClick={createKey}>
                  <Plus className="h-3.5 w-3.5" /> 创建
                </Button>
              </div>
              {createdKeyToken && (
                <div className="rounded-xl p-3" style={{ background: 'var(--accent-soft)', border: '1px solid rgba(16,185,129,0.28)' }}>
                  <div className="mb-1 text-[11px] font-semibold" style={{ color: 'var(--accent-ink)' }}>新密钥（仅显示一次，请妥善保存）</div>
                  <div className="flex items-center gap-2">
                    <code className="font-mono-num flex-1 break-all text-xs" style={{ color: 'var(--ink-primary)' }}>{createdKeyToken}</code>
                    <Button
                      size="sm"
                      variant="secondary"
                      onClick={() => {
                        navigator.clipboard.writeText(createdKeyToken)
                        toast.push('已复制到剪贴板')
                      }}
                    >
                      <Copy className="h-3 w-3" /> 复制
                    </Button>
                  </div>
                </div>
              )}

              {(() => {
                const basePath = (window as any).__ANBO_BASE_PATH__ || ''
                const mcpUrl = `${window.location.origin}${basePath}/mcp`
                const tokenPlaceholder = createdKeyToken || '<你的 anbo_ API Key>'
                const snippet = JSON.stringify(
                  {
                    mcpServers: {
                      'anbo-alert': {
                        url: mcpUrl,
                        headers: {
                          Authorization: `Bearer ${tokenPlaceholder}`,
                        },
                      },
                    },
                  },
                  null,
                  2,
                )
                return (
                  <div className="surface-elevated space-y-2 p-3">
                    <div className="flex items-center justify-between gap-2">
                      <div>
                        <div className="text-xs font-semibold" style={{ color: 'var(--ink-primary)' }}>
                          AI MCP 接入配置
                        </div>
                        <div className="font-mono-num mt-0.5 text-[10px]" style={{ color: 'var(--ink-muted)' }}>
                          Streamable HTTP：{mcpUrl}
                        </div>
                      </div>
                      <Button
                        size="sm"
                        variant="secondary"
                        onClick={() => {
                          navigator.clipboard.writeText(snippet)
                          toast.push('MCP 配置已复制')
                        }}
                      >
                        <Copy className="h-3 w-3" /> 复制 JSON
                      </Button>
                    </div>
                    <pre
                      className="font-mono-num overflow-x-auto rounded-lg p-2.5 text-[10.5px] leading-relaxed"
                      style={{ background: 'var(--bg-surface)', color: 'var(--ink-secondary)', border: '1px solid var(--border-subtle)' }}
                    >
                      {snippet}
                    </pre>
                  </div>
                )
              })()}
              {keys.map((k) => (
                <div key={k.id} className="surface-elevated flex items-center justify-between gap-3 p-3">
                  <div>
                    <div className="text-xs font-medium" style={{ color: 'var(--ink-primary)' }}>{k.name}</div>
                    <div className="font-mono-num text-[10px]" style={{ color: 'var(--ink-muted)' }}>
                      {k.key_prefix}**** · {k.revoked_at ? '已吊销' : `创建于 ${formatRelativeTime(k.created_at)}`}
                    </div>
                  </div>
                  {!k.revoked_at && (
                    <Button
                      variant="danger"
                      size="sm"
                      onClick={async () => {
                        await api.revokeAPIKey(k.id)
                        toast.push('API Key 已吊销')
                        loadKeys()
                      }}
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </Button>
                  )}
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  )
}
