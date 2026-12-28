import React, { useState } from 'react'
import { Activity, KeyRound, Loader2, Lock, ShieldAlert, ShieldCheck } from 'lucide-react'
import { api } from '../lib/api'
import type { User } from '../lib/types'
import { Button } from './UI'

export function LoginScreen({ onSuccess }: { onSuccess: (user: User) => void }) {
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [deviceName, setDeviceName] = useState('Web Console')
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')

  const submit = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!username.trim() || !password) {
      setError('请输入用户名和密码')
      return
    }
    setError('')
    setLoading(true)
    try {
      const res = await api.login({ username: username.trim(), password, device_name: deviceName.trim() || 'Web Console' })
      onSuccess(res.user)
    } catch (err: any) {
      setError(err?.message || '登录失败，请检查账号或密码')
    } finally {
      setLoading(false)
    }
  }

  return (
    <div className="flex min-h-screen items-center justify-center p-4">
      <div className="surface-card animate-fade-up w-full max-w-[420px] p-7">
        <div className="mb-6 flex items-center gap-3">
          <div
            className="flex h-11 w-11 items-center justify-center rounded-2xl shadow-sm"
            style={{ background: 'linear-gradient(135deg, #10b981 0%, #0ea5e9 100%)' }}
          >
            <Activity className="h-6 w-6 text-white" strokeWidth={2.4} />
          </div>
          <div>
            <div className="text-lg font-bold tracking-tight" style={{ color: 'var(--ink-primary)' }}>
              Anbo Alert
            </div>
            <div className="text-xs" style={{ color: 'var(--ink-muted)' }}>
              实时在线监测 · Clash 测速 · Bark 告警控制台
            </div>
          </div>
        </div>

        <div
          className="mb-5 flex items-start gap-2 rounded-xl px-3 py-2.5 text-[11px]"
          style={{ background: 'var(--accent-soft)', color: 'var(--accent-ink)', border: '1px solid rgba(16,185,129,0.2)' }}
        >
          <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0" />
          <span>内部专用系统 · 已关闭自助注册 · 所有账号须由管理员创建并授权服务范围</span>
        </div>

        <form onSubmit={submit} className="space-y-4">
          <div>
            <label className="mb-1.5 block text-xs font-medium" style={{ color: 'var(--ink-secondary)' }}>
              用户名
            </label>
            <input
              autoFocus
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              placeholder="admin"
              className="w-full rounded-xl px-3.5 py-2.5 text-sm outline-none transition"
              style={{
                background: 'var(--bg-elevated)',
                border: '1px solid var(--border-strong)',
                color: 'var(--ink-primary)',
              }}
            />
          </div>

          <div>
            <label className="mb-1.5 block text-xs font-medium" style={{ color: 'var(--ink-secondary)' }}>
              密码
            </label>
            <input
              type="password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder="请输入密码"
              className="w-full rounded-xl px-3.5 py-2.5 text-sm outline-none transition"
              style={{
                background: 'var(--bg-elevated)',
                border: '1px solid var(--border-strong)',
                color: 'var(--ink-primary)',
              }}
            />
          </div>

          <div>
            <label className="mb-1.5 block text-xs font-medium" style={{ color: 'var(--ink-secondary)' }}>
              设备标识（可选，用于会话管理）
            </label>
            <input
              value={deviceName}
              onChange={(e) => setDeviceName(e.target.value)}
              placeholder="MacBook Browser"
              className="w-full rounded-xl px-3.5 py-2 text-xs outline-none transition"
              style={{
                background: 'var(--bg-elevated)',
                border: '1px solid var(--border-subtle)',
                color: 'var(--ink-primary)',
              }}
            />
          </div>

          {error && (
            <div
              className="flex items-center gap-2 rounded-xl px-3 py-2 text-xs"
              style={{ background: 'var(--danger-soft)', color: 'var(--danger)' }}
            >
              <ShieldAlert className="h-4 w-4 shrink-0" />
              <span>{error}</span>
            </div>
          )}

          <Button type="submit" variant="primary" disabled={loading} className="w-full py-2.5">
            {loading ? <Loader2 className="h-4 w-4 animate-spin" /> : <Lock className="h-4 w-4" />}
            {loading ? '正在验证...' : '登录控制台'}
          </Button>
        </form>
      </div>
    </div>
  )
}

export function ForcePasswordChange({ user, onChanged }: { user: User; onChanged: () => void }) {
  const [currentPass, setCurrentPass] = useState('')
  const [newPass, setNewPass] = useState('')
  const [confirmPass, setConfirmPass] = useState('')
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')

  const submit = async (e: React.FormEvent) => {
    e.preventDefault()
    if (newPass.length < 8) {
      setError('新密码至少需要 8 位字符')
      return
    }
    if (newPass !== confirmPass) {
      setError('两次输入的新密码不一致')
      return
    }
    setError('')
    setLoading(true)
    try {
      await api.changePassword(currentPass, newPass)
      onChanged()
    } catch (err: any) {
      setError(err?.message || '修改密码失败')
    } finally {
      setLoading(false)
    }
  }

  return (
    <div className="flex min-h-screen items-center justify-center p-4">
      <div className="surface-card animate-fade-up w-full max-w-[420px] p-7">
        <div className="mb-5 flex items-center gap-3">
          <span
            className="flex h-10 w-10 items-center justify-center rounded-xl"
            style={{ background: 'var(--warn-soft)', color: 'var(--warn)' }}
          >
            <KeyRound className="h-5 w-5" />
          </span>
          <div>
            <h1 className="text-base font-semibold" style={{ color: 'var(--ink-primary)' }}>
              首次登录请修改密码
            </h1>
            <p className="text-xs" style={{ color: 'var(--ink-muted)' }}>
              当前账号：{user.username}（临时密码需立即更换）
            </p>
          </div>
        </div>

        <form onSubmit={submit} className="space-y-3.5">
          <input
            type="password"
            value={currentPass}
            onChange={(e) => setCurrentPass(e.target.value)}
            placeholder="当前临时密码"
            className="w-full rounded-xl px-3.5 py-2.5 text-sm outline-none"
            style={{ background: 'var(--bg-elevated)', border: '1px solid var(--border-strong)', color: 'var(--ink-primary)' }}
          />
          <input
            type="password"
            value={newPass}
            onChange={(e) => setNewPass(e.target.value)}
            placeholder="新密码（至少 8 位）"
            className="w-full rounded-xl px-3.5 py-2.5 text-sm outline-none"
            style={{ background: 'var(--bg-elevated)', border: '1px solid var(--border-strong)', color: 'var(--ink-primary)' }}
          />
          <input
            type="password"
            value={confirmPass}
            onChange={(e) => setConfirmPass(e.target.value)}
            placeholder="确认新密码"
            className="w-full rounded-xl px-3.5 py-2.5 text-sm outline-none"
            style={{ background: 'var(--bg-elevated)', border: '1px solid var(--border-strong)', color: 'var(--ink-primary)' }}
          />
          {error && (
            <div className="rounded-xl px-3 py-2 text-xs" style={{ background: 'var(--danger-soft)', color: 'var(--danger)' }}>
              {error}
            </div>
          )}
          <Button type="submit" variant="primary" disabled={loading} className="w-full py-2.5">
            {loading ? <Loader2 className="h-4 w-4 animate-spin" /> : null}
            保存新密码并进入控制台
          </Button>
        </form>
      </div>
    </div>
  )
}
